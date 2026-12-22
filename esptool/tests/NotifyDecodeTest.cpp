#include <Windows.h>
#include <sddl.h>
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <string>
#include <string_view>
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

TEST_CASE("G-09: DecodeEventParameters decodes all extended parameter fields safely") {
  using namespace esptool::esp;

  auto find_param = [](const DecodedNotificationRaw& n,
                       std::string_view name) -> std::string {
    for (const NotificationParamField& pf : n.param_fields) {
      if (pf.name == name) {
        return pf.value;
      }
    }
    return {};
  };

  PSECURITY_DESCRIPTOR raw_sd = nullptr;
  ULONG sd_size = 0;
  REQUIRE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
      L"O:SYG:SYD:(A;;GA;;;SY)", SDDL_REVISION_1, &raw_sd, &sd_size));
  PSID owner_sid = nullptr;
  BOOL owner_def = FALSE;
  REQUIRE(GetSecurityDescriptorOwner(raw_sd, &owner_sid, &owner_def));
  REQUIRE(owner_sid != nullptr);

  // 1002 ProcessLoadImage: image_base_basic
  {
    EspMemoryAddressBasicRaw mbi{};
    mbi.base_address = 0x140000000ULL;
    mbi.allocation_base = 0x140000000ULL;
    mbi.allocation_protect = 0x80u;
    mbi.partition_id = 2u;
    mbi.region_size = 0x2000u;
    mbi.state = 0x1000u;
    mbi.protect = 0x20u;
    mbi.type = 0x1000000u;
    EspProcessLoadImageParametersRaw p{};
    p.image_base = 0x140000000ULL;
    p.image_base_basic = &mbi;
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventProcessLoadImage, reinterpret_cast<const std::byte*>(&p), out));
    const std::string basic = find_param(out, "ImageBaseBasic");
    CHECK(basic.find("base=0x140000000") != std::string::npos);
    CHECK(basic.find("alloc_protect=0x80") != std::string::npos);
    CHECK(basic.find("partition=2") != std::string::npos);
  }

  // 2000 FoCreate: FileAttributes, ShareAccess, AllocationSize, EcpList, RemoteClient (IPv4+SID+Port), AccessState
  {
    const std::array<std::uint8_t, 4> ecp_ctx = {0xCA, 0xFE, 0xBA, 0xBE};
    EspEcpDescriptorRaw ecp{};
    ecp.ecp.data1 = 0x11223344u;
    ecp.is_from_user_mode = 1u;
    ecp.ecp_context_size = static_cast<std::uint32_t>(ecp_ctx.size());
    ecp.ecp_context = ecp_ctx.data();

    EspFoCreateParametersRaw p{};
    p.file_attributes = 0x20u;
    p.share_access = 0x07u;
    p.allocation_size = 4096ULL;
    p.ecp_list = {1u, 0u, &ecp};
    p.remote_client.is_present = 1u;
    p.remote_client.user_sid = owner_sid;
    p.remote_client.ip_address.address_family = 1u;  // WESP IPv4
    p.remote_client.ip_address.address[0] = 10;
    p.remote_client.ip_address.address[1] = 20;
    p.remote_client.ip_address.address[2] = 30;
    p.remote_client.ip_address.address[3] = 40;
    p.remote_client.port = 445u;
    p.access_state.flags = 0x10u;
    p.access_state.remaining_desired_access = 0x20u;
    p.access_state.previously_granted_access = 0x30u;
    p.access_state.original_granted_access = 0x40u;
    p.access_state.security_descriptor = raw_sd;

    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFoCreate, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "FileAttributes") == "0x20");
    CHECK(find_param(out, "ShareAccess") == "0x7");
    CHECK(find_param(out, "AllocationSize") == "4096");
    CHECK(find_param(out, "EcpList.Count") == "1");
    CHECK(find_param(out, "EcpList[0]").find("11223344") != std::string::npos);
    CHECK(find_param(out, "EcpList[0]").find("cafebabe") != std::string::npos);
    CHECK(find_param(out, "RemoteClient.UserSid") == "S-1-5-18");
    CHECK(find_param(out, "RemoteClient.IpAddress") == "10.20.30.40");
    CHECK(find_param(out, "RemoteClient.Port") == "445");
    CHECK(find_param(out, "AccessState.Flags") == "0x10");
    CHECK(find_param(out, "AccessState.RemainingDesiredAccess") == "0x20");
    CHECK(find_param(out, "AccessState.PreviouslyGrantedAccess") == "0x30");
    CHECK(find_param(out, "AccessState.OriginalGrantedAccess") == "0x40");
    CHECK(find_param(out, "AccessState.SecurityDescriptor").find("SY") !=
          std::string::npos);
  }

  // 2001 FoOpen: IPv6 RemoteClient + FileAttributes + ShareAccess + AccessState
  {
    EspFoOpenParametersRaw p{};
    p.file_attributes = 0x80u;
    p.share_access = 0x03u;
    p.remote_client.is_present = 1u;
    p.remote_client.ip_address.address_family = 2u;  // WESP IPv6 ::1
    p.remote_client.ip_address.address[15] = 1u;
    p.remote_client.port = 54321u;
    p.access_state.original_granted_access = 0x120089u;
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFoOpen, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "FileAttributes") == "0x80");
    CHECK(find_param(out, "ShareAccess") == "0x3");
    CHECK(find_param(out, "RemoteClient.IpAddress") == "::1");
    CHECK(find_param(out, "RemoteClient.Port") == "54321");
    CHECK(find_param(out, "AccessState.OriginalGrantedAccess") == "0x120089");

    // Unknown address families (0u, Winsock 23u) fall back cleanly.
    EspRemoteIpAddressRaw unk0{};
    unk0.address_family = 0u;
    CHECK(FormatRemoteIpAddressParam(unk0).starts_with("family=0 hex="));
    EspRemoteIpAddressRaw unk23{};
    unk23.address_family = 23u;
    unk23.address[15] = 1u;
    CHECK(FormatRemoteIpAddressParam(unk23).starts_with("family=23 hex="));
  }

  // CA-L07: WalkProcessInfo seeds root_ptr so direct self-loop emits zero parent[1] duplicates.
  {
    EspProcessTerminateParametersRaw p{};
    p.process.object_info.object = reinterpret_cast<void*>(0x1234);
    p.process.parent_process_info = &p.process;
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventProcessTerminate, reinterpret_cast<const std::byte*>(&p), out));
    REQUIRE(out.object_slots.size() == 1);
    CHECK(out.object_slots[0].role == "target_process");
  }

  // 5000 PipeCreate & 6000 MailslotCreate: CreateOptions, ShareAccess, AccessState
  {
    EspPipeCreateParametersRaw pp{};
    pp.create_options = 0x40u;
    pp.share_access = 0x03u;
    pp.access_state.flags = 0x5u;
    DecodedNotificationRaw out_p{};
    REQUIRE(DecodeEventParameters(
        kEventPipeCreate, reinterpret_cast<const std::byte*>(&pp), out_p));
    CHECK(find_param(out_p, "CreateOptions") == "0x40");
    CHECK(find_param(out_p, "ShareAccess") == "0x3");
    CHECK(find_param(out_p, "AccessState.Flags") == "0x5");

    EspMailslotCreateParametersRaw mp{};
    mp.create_options = 0x20u;
    mp.share_access = 0x01u;
    mp.access_state.previously_granted_access = 0x99u;
    DecodedNotificationRaw out_m{};
    REQUIRE(DecodeEventParameters(
        kEventMailslotCreate, reinterpret_cast<const std::byte*>(&mp), out_m));
    CHECK(find_param(out_m, "CreateOptions") == "0x20");
    CHECK(find_param(out_m, "ShareAccess") == "0x1");
    CHECK(find_param(out_m, "AccessState.PreviouslyGrantedAccess") == "0x99");
  }

  // 2003 FoWrite: WriteBuffer bytes
  {
    const std::array<std::uint8_t, 4> wb = {0xDE, 0xAD, 0xBE, 0xEF};
    EspFoWriteParametersRaw p{};
    p.write_buffer_size = 4u;
    p.write_buffer = wb.data();
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFoWrite, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "WriteBuffer") == "size=4 hex=deadbeef");
  }

  // 3002 FsSetFileInformation: InformationBufferSize + InformationBuffer
  {
    const std::array<std::uint8_t, 3> ib = {0x01, 0x02, 0x03};
    EspFsSetFileInformationParametersRaw p{};
    p.information_buffer_size = 3u;
    p.information_buffer = ib.data();
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFsSetFileInformation, reinterpret_cast<const std::byte*>(&p),
        out));
    CHECK(find_param(out, "InformationBufferSize") == "3");
    CHECK(find_param(out, "InformationBuffer") == "size=3 hex=010203");
  }

  // 3003 FsSetFileSecurity, 7000 RegCreateKey, 7008 RegSetKeySecurity: SecurityDescriptor + 7000/7001 Wow64Flags/Attributes
  {
    EspFsSetFileSecurityParametersRaw fs_sec{};
    fs_sec.security_descriptor = raw_sd;
    DecodedNotificationRaw out_fs{};
    REQUIRE(DecodeEventParameters(
        kEventFsSetFileSecurity, reinterpret_cast<const std::byte*>(&fs_sec),
        out_fs));
    CHECK(find_param(out_fs, "SecurityDescriptor").find("SY") !=
          std::string::npos);

    EspRegCreateKeyParametersRaw rc{};
    rc.security_descriptor = raw_sd;
    rc.wow64_flags = 0x100u;
    rc.attributes = 0x40u;
    DecodedNotificationRaw out_rc{};
    REQUIRE(DecodeEventParameters(
        kEventRegCreateKey, reinterpret_cast<const std::byte*>(&rc), out_rc));
    CHECK(find_param(out_rc, "SecurityDescriptor").find("SY") !=
          std::string::npos);
    CHECK(find_param(out_rc, "Wow64Flags") == "0x100");
    CHECK(find_param(out_rc, "Attributes") == "0x40");

    EspRegOpenKeyParametersRaw ro{};
    ro.wow64_flags = 0x200u;
    ro.attributes = 0x240u;
    DecodedNotificationRaw out_ro{};
    REQUIRE(DecodeEventParameters(
        kEventRegOpenKey, reinterpret_cast<const std::byte*>(&ro), out_ro));
    CHECK(find_param(out_ro, "Wow64Flags") == "0x200");
    CHECK(find_param(out_ro, "Attributes") == "0x240");

    EspRegSetKeySecurityParametersRaw rs{};
    rs.security_descriptor = raw_sd;
    DecodedNotificationRaw out_rs{};
    REQUIRE(DecodeEventParameters(
        kEventRegSetKeySecurity, reinterpret_cast<const std::byte*>(&rs),
        out_rs));
    CHECK(find_param(out_rs, "SecurityDescriptor").find("SY") !=
          std::string::npos);
  }

  // 3005 FsFsctlFile & 4002 VolumeFsctl: InputBuffer bytes
  {
    const std::array<std::uint8_t, 2> inb = {0xAA, 0x55};
    EspFsFsctlFileParametersRaw f{};
    f.input_buffer_size = 2u;
    f.input_buffer = inb.data();
    DecodedNotificationRaw out_f{};
    REQUIRE(DecodeEventParameters(
        kEventFsFsctlFile, reinterpret_cast<const std::byte*>(&f), out_f));
    CHECK(find_param(out_f, "InputBuffer") == "size=2 hex=aa55");

    EspVolumeFsctlParametersRaw v{};
    v.input_buffer_size = 2u;
    v.input_buffer = inb.data();
    DecodedNotificationRaw out_v{};
    REQUIRE(DecodeEventParameters(
        kEventVolumeFsctl, reinterpret_cast<const std::byte*>(&v), out_v));
    CHECK(find_param(out_v, "InputBuffer") == "size=2 hex=aa55");
  }

  // 3006 FsSetEa: individual ESP_EA_DESCRIPTOR entries
  {
    const char ea0_name[] = "EA_ONE";
    const std::array<std::uint8_t, 2> ea0_val = {0x11, 0x22};
    EspEaDescriptorRaw eas[1]{};
    eas[0].flags = 0x80u;
    eas[0].ea_name = ea0_name;
    eas[0].ea_value_size = 2u;
    eas[0].ea_value = ea0_val.data();
    EspFsSetEaParametersRaw p{};
    p.extended_attributes = {1u, 0u, eas};
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventFsSetEa, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "ExtendedAttributesCount") == "1");
    const std::string ea0 = find_param(out, "ExtendedAttributes[0]");
    CHECK(ea0.find("EA_ONE") != std::string::npos);
    CHECK(ea0.find("1122") != std::string::npos);
  }

  // 7003 RegSetValueKey (OldData + NewData bytes) & 7004 RegDeleteValueKey (Data bytes)
  {
    const std::array<std::uint8_t, 4> old_b = {0x01, 0x00, 0x00, 0x00};
    const std::array<std::uint8_t, 4> new_b = {0x2A, 0x00, 0x00, 0x00};
    EspRegSetValueKeyParametersRaw p{};
    p.old_data = {4u, 4u, old_b.data()};
    p.new_data = {4u, 4u, new_b.data()};
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventRegSetValueKey, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "OldData.DataType") == "4");
    CHECK(find_param(out, "OldData.DataSize") == "4");
    CHECK(find_param(out, "OldData.Data") == "size=4 hex=01000000");
    CHECK(find_param(out, "NewData.Data") == "size=4 hex=2a000000");

    EspRegDeleteValueKeyParametersRaw d{};
    d.data = {1u, 4u, new_b.data()};
    DecodedNotificationRaw out_d{};
    REQUIRE(DecodeEventParameters(
        kEventRegDeleteValueKey, reinterpret_cast<const std::byte*>(&d),
        out_d));
    CHECK(find_param(out_d, "Data.DataType") == "1");
    CHECK(find_param(out_d, "Data.DataSize") == "4");
    CHECK(find_param(out_d, "Data.Data") == "size=4 hex=2a000000");
  }

  // 9000 BootLoadDriver: ImageHash & CertificateThumbprint
  {
    const std::array<std::uint8_t, 4> img_h = {0xAB, 0xCD, 0xEF, 0x01};
    const std::array<std::uint8_t, 3> thumb = {0x99, 0x88, 0x77};
    EspBootLoadDriverParametersRaw p{};
    p.image_hash_size = 4u;
    p.image_hash = img_h.data();
    p.certificate_thumbprint_size = 3u;
    p.certificate_thumbprint = thumb.data();
    DecodedNotificationRaw out{};
    REQUIRE(DecodeEventParameters(
        kEventBootLoadDriver, reinterpret_cast<const std::byte*>(&p), out));
    CHECK(find_param(out, "ImageHashSize") == "4");
    CHECK(find_param(out, "ImageHash") == "size=4 hex=abcdef01");
    CHECK(find_param(out, "CertificateThumbprintSize") == "3");
    CHECK(find_param(out, "CertificateThumbprint") == "size=3 hex=998877");
  }

  LocalFree(raw_sd);
}
