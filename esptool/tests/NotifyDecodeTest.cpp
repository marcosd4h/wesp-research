#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <string>
#include <vector>

#include "esp/EspEventIds.h"
#include "esp/EspEventSchema.h"
#include "esp/EspNotifyAbi.h"
#include "esp/EspNotifyDecode.h"

TEST_CASE("32B ESP_EVENT_NOTIFICATION and 168B ESP_EVENT_NOTIFICATION_DATA_V1 decode deterministically") {
  using namespace esptool::esp;

  CHECK(sizeof(EspEventNotificationRaw) == 32);
  CHECK(sizeof(EspNotificationDataV1Raw) == 168);

  // Rejects nullptr, version != 1, null data, or invalid event_type
  DecodedNotificationRaw out{};
  CHECK_FALSE(DecodeEventNotification(nullptr, out));

  EspNotificationDataV1Raw data{};
  data.event_id = 777;
  data.rule_id.data1 = 0xAABBCCDDu;
  data.rule_action = 1;
  data.notification_flags = kNotificationFlagDisconnected;
  data.event_type = kEventProcessCreate;

  EspEventNotificationRaw header{};
  header.event_queue_id.data1 = 0x11223344u;
  header.version = 0;  // invalid version
  header.notification_data = &data;
  CHECK_FALSE(DecodeEventNotification(
      reinterpret_cast<const std::byte*>(&header), out));

  header.version = kEventNotificationVersion1;
  data.event_type = 999999u;  // invalid sparse event ID
  CHECK_FALSE(DecodeEventNotification(
      reinterpret_cast<const std::byte*>(&header), out));

  // Valid V1 notification with ParentProcessInfo* chain + cycle guard
  data.event_type = kEventProcessCreate;
  EspProcessInfoRaw grandparent{};
  grandparent.object_info.object = reinterpret_cast<void*>(0x3003);
  EspProcessInfoRaw parent{};
  parent.object_info.object = reinterpret_cast<void*>(0x3002);
  parent.parent_process_info = &grandparent;
  grandparent.parent_process_info = &parent;  // cycle! must terminate safely

  data.current_thread.object_info.object = reinterpret_cast<void*>(0x2001);
  data.current_process.object_info.object = reinterpret_cast<void*>(0x3001);
  data.current_process.parent_process_info = &parent;

  const wchar_t cmdline[] = L"cmd.exe /c ver";
  EspProcessCreateParametersRaw params{};
  params.process.object_info.object = reinterpret_cast<void*>(0x4001);
  params.file_object.object_info.object = reinterpret_cast<void*>(0x5001);
  params.creating_thread.object_info.object = reinterpret_cast<void*>(0x6001);
  params.original_command_line.byte_length =
      static_cast<std::uint16_t>(wcslen(cmdline) * sizeof(wchar_t));
  params.original_command_line.buffer = cmdline;
  data.event_parameters = &params;

  REQUIRE(DecodeEventNotification(
      reinterpret_cast<const std::byte*>(&header), out));
  CHECK(out.event_queue_id.data1 == 0x11223344u);
  CHECK(out.version == 1);
  CHECK(out.event_id == 777);
  CHECK(out.rule_id.data1 == 0xAABBCCDDu);
  CHECK(out.rule_action == 1);
  CHECK(out.notification_flags == kNotificationFlagDisconnected);
  CHECK(out.event_type == kEventProcessCreate);
  CHECK(out.parameters_decoded);

  // Verify CurrentThread, CurrentProcess, 2 parents (stopped at cycle), and ProcessCreate objects
  bool saw_parent_1 = false;
  bool saw_parent_2 = false;
  bool saw_target_proc = false;
  bool saw_file_obj = false;
  bool saw_creating_thread = false;
  for (const NotificationObjectSlot& slot : out.object_slots) {
    if (slot.role == "current_process.parent[1]") {
      saw_parent_1 = true;
    } else if (slot.role == "current_process.parent[2]") {
      saw_parent_2 = true;
    } else if (slot.role == "target_process") {
      saw_target_proc = true;
    } else if (slot.role == "image_file_object") {
      saw_file_obj = true;
    } else if (slot.role == "creating_thread") {
      saw_creating_thread = true;
    }
  }
  CHECK(saw_parent_1);
  CHECK(saw_parent_2);
  CHECK(saw_target_proc);
  CHECK(saw_file_obj);
  CHECK(saw_creating_thread);

  bool saw_cmdline = false;
  for (const NotificationParamField& pf : out.param_fields) {
    if (pf.name == "OriginalCommandLine" && pf.value == "cmd.exe /c ver") {
      saw_cmdline = true;
    }
  }
  CHECK(saw_cmdline);
}

TEST_CASE("All 46 active WESP events have non-zero EventParametersSize and decode deterministically") {
  using namespace esptool::esp;

  std::vector<std::byte> zero_params(256, std::byte{0});
  std::size_t count = 0;
  for (const EventSchemaEntry& entry : kEventSchemas) {
    if (entry.event_type == 0) {
      continue;
    }
    ++count;
    const std::size_t expected_sz = EventParametersSize(entry.event_type);
    INFO("Event ID: " << entry.event_type << " (" << entry.pascal_name << ")");
    CHECK(expected_sz >= 24);
    CHECK(expected_sz <= 184);

    DecodedNotificationRaw decoded{};
    REQUIRE(DecodeEventParameters(entry.event_type, zero_params.data(),
                                  decoded));
  }
  CHECK(count == 46);
  CHECK(EventParametersSize(999999u) == 0);
}

TEST_CASE("DecodeEventParameters walks FileObject target union, RegistryKeyObject, KtmTransaction, ObHandle, and BootLoadDriver") {
  using namespace esptool::esp;

  // 2000 FoCreate with FileObject target_object_type == 3 (Pipe) + transaction
  {
    EspPipeInfoRaw pipe{};
    pipe.object_info.object = reinterpret_cast<void*>(0x7001);
    EspKtmTransactionInfoRaw ktm{};
    ktm.object_info.object = reinterpret_cast<void*>(0x7002);
    EspFileObjectInfoRaw fo{};
    fo.object_info.object = reinterpret_cast<void*>(0x7000);
    fo.transaction_info = &ktm;
    fo.target_object_type = 3;  // PIPE
    fo.target_object_info = &pipe;

    EspFoCreateParametersRaw p{};
    p.operation.target_file_object = &fo;
    p.desired_access = 0x80000000u;
    p.create_disposition = 1;

    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFoCreate, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(out.object_slots.size() == 3);
    CHECK(out.object_slots[0].object_type == EspEventObjectType::FileObject);
    CHECK(out.object_slots[1].object_type == EspEventObjectType::KtmTransaction);
    CHECK(out.object_slots[2].object_type == EspEventObjectType::Pipe);
  }

  // 7003 RegSetValueKey with RegistryKeyObject -> RegistryKey + Transaction
  {
    EspRegistryKeyInfoRaw rk{};
    rk.object_info.object = reinterpret_cast<void*>(0x8002);
    EspKtmTransactionInfoRaw ktm{};
    ktm.object_info.object = reinterpret_cast<void*>(0x8003);
    EspRegistryKeyObjectInfoRaw rko{};
    rko.object_info.object = reinterpret_cast<void*>(0x8001);
    rko.registry_key_info = &rk;
    rko.transaction_info = &ktm;

    const wchar_t vname[] = L"TestValue";
    EspRegSetValueKeyParametersRaw p{};
    p.registry_key_object = rko;
    p.value_name = {18, 0, 0, vname};
    p.new_data.data_type = 4;  // REG_DWORD
    const std::uint32_t dword_val = 42;
    p.new_data.data_size = sizeof(dword_val);
    p.new_data.data = &dword_val;

    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventRegSetValueKey, reinterpret_cast<const std::byte*>(&p), out));
    REQUIRE(out.object_slots.size() == 3);
    CHECK(out.object_slots[0].object_type ==
          EspEventObjectType::RegistryKeyObject);
    CHECK(out.object_slots[1].object_type == EspEventObjectType::RegistryKey);
    CHECK(out.object_slots[2].object_type ==
          EspEventObjectType::KtmTransaction);
  }

  // 2001 FoOpen exact 168B layout and strict 168B page-boundary decode
  {
    CHECK(sizeof(EspFoOpenParametersRaw) == 168);
    CHECK(EventParametersSize(kEventFoOpen) == 168);
    CHECK(offsetof(EspFoOpenParametersRaw, ecp_list) == 64);
    CHECK(offsetof(EspFoOpenParametersRaw, remote_client) == 80);
    CHECK(offsetof(EspFoOpenParametersRaw, access_state) == 136);

    static EspTokenInfoRaw subj_token{};
    subj_token.object_info.object = reinterpret_cast<void*>(0x7101);
    static const wchar_t share[] = L"\\\\srv\\share";

    alignas(8) static std::array<std::byte, 168> exact_buf{};
    auto* p = new (exact_buf.data()) EspFoOpenParametersRaw{};
    p->desired_access = 0x80100080u;
    p->create_options = 0x60u;
    p->create_disposition = 1u;
    p->file_attributes = 0x80u;
    p->share_access = 0x07u;
    p->remote_client.is_present = 1u;
    p->remote_client.share_name = {
        static_cast<std::uint16_t>(wcslen(share) * sizeof(wchar_t)), 0, 0,
        share};
    p->access_state.subject_token_info = &subj_token;

    const auto strict_168b_readable = +[](const std::byte* ptr,
                                          std::size_t sz) noexcept -> bool {
      if (ptr == nullptr || sz == 0) {
        return false;
      }
      const auto addr = reinterpret_cast<std::uintptr_t>(ptr);
      const auto buf_start =
          reinterpret_cast<std::uintptr_t>(exact_buf.data());
      const auto buf_end = buf_start + exact_buf.size();
      if (addr >= buf_start && addr < buf_end) {
        return sz <= (buf_end - addr);
      }
      return true;
    };

    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(kEventFoOpen, exact_buf.data(), out,
                                  strict_168b_readable));
    REQUIRE(out.object_slots.size() == 1);
    CHECK(out.object_slots[0].object_type == EspEventObjectType::Token);
    CHECK(out.object_slots[0].role == "access_state.token");
    bool saw_share = false;
    for (const NotificationParamField& pf : out.param_fields) {
      if (pf.name == "RemoteClient.ShareName" && pf.value == "\\\\srv\\share") {
        saw_share = true;
      }
    }
    CHECK(saw_share);
  }

  // 8000 ObCreateHandle with TargetObjectType == 10 (Desktop)
  {
    EspDesktopInfoRaw desk{};
    desk.object_info.object = reinterpret_cast<void*>(0x9001);
    EspObCreateHandleParametersRaw p{};
    p.target_object_type = static_cast<std::uint32_t>(EspEventObjectType::Desktop);
    p.target_object.desktop = desk;
    p.original_desired_access = 0x1FFu;

    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventObCreateHandle, reinterpret_cast<const std::byte*>(&p), out));
    REQUIRE(out.object_slots.size() == 1);
    CHECK(out.object_slots[0].object_type == EspEventObjectType::Desktop);
  }
}
