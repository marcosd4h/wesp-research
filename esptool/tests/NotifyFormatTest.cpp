#include <Windows.h>
#include <doctest.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "esp/EspEventIds.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspNotifyAbi.h"
#include "esp/EspNotifyFormat.h"

TEST_CASE("DecodeNotificationKeys rejects nullptr and all-zero committed buffer") {
  esptool::esp::NotificationKeys keys;
  CHECK_FALSE(esptool::esp::DecodeNotificationKeys(nullptr, keys));

  std::vector<std::byte> zeroed(1024, std::byte{0});
  CHECK_FALSE(esptool::esp::DecodeNotificationKeys(zeroed.data(), keys));
  CHECK(keys.event_type == 0);
  CHECK(keys.pid == 0);
  CHECK(keys.name.empty());
}

TEST_CASE("FormatEmptyNotificationLine and unreadable page fallback") {
  using esptool::esp::FormatEmptyNotificationLine;
  using esptool::esp::FormatQueueNotification;

  CHECK(FormatEmptyNotificationLine(3) ==
        "notification 3 id=0 ver=0 action=0 flags=0x0 event=0(None) pid=0 "
        "tid=0 name=-");
  CHECK(FormatQueueNotification(nullptr, 3) == FormatEmptyNotificationLine(3));

  void* no_access = VirtualAlloc(nullptr, 4096, MEM_COMMIT, PAGE_NOACCESS);
  REQUIRE(no_access != nullptr);
  const auto* unread = static_cast<const std::byte*>(no_access);
  CHECK(FormatQueueNotification(unread, 3) == FormatEmptyNotificationLine(3));
  CHECK(VirtualFree(no_access, 0, MEM_RELEASE));

  void* guard_page =
      VirtualAlloc(nullptr, 4096, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
  REQUIRE(guard_page != nullptr);
  const auto* guarded = static_cast<const std::byte*>(guard_page);
  CHECK(FormatQueueNotification(guarded, 3) == FormatEmptyNotificationLine(3));
  // Verify PAGE_GUARD was NOT consumed by SafeProbeRead!
  MEMORY_BASIC_INFORMATION mbi{};
  REQUIRE(VirtualQuery(guard_page, &mbi, sizeof(mbi)) == sizeof(mbi));
  CHECK((mbi.Protect & PAGE_GUARD) != 0);
  CHECK(VirtualFree(guard_page, 0, MEM_RELEASE));
}

TEST_CASE("LookupPropertyName, EventFamilyName, and EventTypePascalName match 143-property and 46-event schemas") {
  using esptool::esp::EventFamilyName;
  using esptool::esp::EventTypePascalName;
  using esptool::esp::LookupPropertyName;
  using esptool::esp::MakeContextKeyPropertyId;

  // Official schema property names (replacing misattributed legacy table)
  CHECK(LookupPropertyName("Process", 1) == "CommandLine");
  CHECK(LookupPropertyName("Process", 2) == "CreateTime");
  CHECK(LookupPropertyName("Process", 6) == "Pid");
  CHECK(LookupPropertyName("Process", 13) == "SessionId");
  CHECK(LookupPropertyName("Process", 20) == "ImageFileNtPath");
  CHECK(LookupPropertyName("Thread", 1) == "Tid");
  CHECK(LookupPropertyName("Thread", 3) == "IsSystemThread");
  CHECK(LookupPropertyName("FileObject", 1) == "NormalizedNtPath");
  CHECK(LookupPropertyName("FileObject", 28) == "TargetObjectType");
  CHECK(LookupPropertyName("Token", 1) == "DefaultDacl");
  CHECK(LookupPropertyName("Pipe", 1) == "NtPath");
  CHECK(LookupPropertyName("Mailslot", 1) == "NtPath");
  CHECK(LookupPropertyName("RegistryKey", 1) == "NtPath");
  CHECK(LookupPropertyName("Process", MakeContextKeyPropertyId(7)) ==
        "ContextKey_7");

  // Phantom "Handle" family was deleted; unknown families fall back to Prop_<id>
  CHECK(LookupPropertyName("Handle", 1) == "Prop_1");
  CHECK(LookupPropertyName("Unknown", 42) == "Prop_42");

  // Event 3009 is FsUnlockFile (NOT FsLockControl)
  CHECK(EventTypePascalName(3009) == "FsUnlockFile");
  CHECK(EventFamilyName(3009) == "Filesystem");
  CHECK(EventFamilyName(8000) == "ObHandle");
}

TEST_CASE("FormatQueueNotification decodes 32B header, 168B V1 data, properties, and >MAX_PATH non-ASCII paths") {
  using namespace esptool::esp;

  std::wstring long_path = L"\\Device\\HarddiskVolume4\\";
  while (long_path.size() < 520) {
    long_path += L"sub_\u00E9\u4E2D\u6587\\";
  }
  long_path += L"app.exe";
  EspUnicodeStringRaw path_us{
      static_cast<std::uint16_t>(long_path.size() * sizeof(wchar_t)), 0, 0,
      long_path.data()};

  const std::array<EspPropertyRaw, 2> proc_props = {{
      {6, static_cast<std::uint32_t>(EspVariantType::Uint32), 5123ULL},
      {20, static_cast<std::uint32_t>(EspVariantType::UnicodeString),
       reinterpret_cast<std::uintptr_t>(&path_us)},
  }};
  const std::array<EspPropertyRaw, 1> thread_props = {{
      {1, static_cast<std::uint32_t>(EspVariantType::Uint32), 9001ULL},
  }};

  EspProcessCreateParametersRaw params{};
  params.process.object_info.object = reinterpret_cast<void*>(0x4001);
  params.process.object_info.property_query.properties_count =
      static_cast<std::uint32_t>(proc_props.size());
  params.process.object_info.property_query.properties = proc_props.data();

  EspNotificationDataV1Raw data{};
  data.event_id = 42;
  data.rule_action = 1;
  data.event_type = kEventProcessCreate;
  data.current_thread.object_info.object = reinterpret_cast<void*>(0x2001);
  data.current_thread.object_info.property_query.properties_count = 1;
  data.current_thread.object_info.property_query.properties =
      thread_props.data();
  data.event_parameters = &params;

  EspEventNotificationRaw notif{};
  notif.event_queue_id.data1 = 0x12345678u;
  notif.version = kEventNotificationVersion1;
  notif.notification_data = &data;

  NotificationKeys keys;
  REQUIRE(DecodeNotificationKeys(reinterpret_cast<const std::byte*>(&notif),
                                 keys));
  CHECK(keys.event_id == 42);
  CHECK(keys.event_type == kEventProcessCreate);
  CHECK(keys.pid == 5123);
  CHECK(keys.tid == 9001);
  CHECK(keys.name.size() > 520);
  CHECK(keys.name.find("\xC3\xA9\xE4\xB8\xAD\xE6\x96\x87") != std::string::npos);

  const std::string formatted = FormatQueueNotification(
      reinterpret_cast<const std::byte*>(&notif), 1);
  CHECK(formatted.find("notification 1 id=42 ver=1 action=1 flags=0x0 "
                       "event=1000(ProcessCreate) pid=5123 tid=9001") !=
        std::string::npos);
  CHECK(formatted.find("prop[Process:6] (Pid, role=target_process, "
                       "type=UINT32): 5123") != std::string::npos);
  CHECK(formatted.find("prop[Process:20] (ImageFileNtPath, "
                       "role=target_process, type=UNICODE_STRING):") !=
        std::string::npos);
}

TEST_CASE("DecodeNotificationKeys prefers requestor_process/thread over current_* and ignores Error variants on Process:6 / Thread:1") {
  using namespace esptool::esp;

  // target/requestor Process:6 with EspVariantType::Error must NOT corrupt pid;
  // requestor_process/requestor_thread Uint32 must beat current_process/current_thread.
  const std::array<EspPropertyRaw, 1> cur_proc_props = {{
      {6, static_cast<std::uint32_t>(EspVariantType::Uint32), 1111ULL},
  }};
  const std::array<EspPropertyRaw, 1> cur_thr_props = {{
      {1, static_cast<std::uint32_t>(EspVariantType::Uint32), 2222ULL},
  }};
  const std::array<EspPropertyRaw, 1> req_proc_props = {{
      {6, static_cast<std::uint32_t>(EspVariantType::Uint32), 7777ULL},
  }};
  const std::array<EspPropertyRaw, 1> req_thr_props = {{
      {1, static_cast<std::uint32_t>(EspVariantType::Uint32), 8888ULL},
  }};

  EspProcessInfoRaw req_proc{};
  req_proc.object_info.object = reinterpret_cast<void*>(0x5001);
  req_proc.object_info.property_query = {1, 0, req_proc_props.data()};

  EspThreadInfoRaw req_thr{};
  req_thr.object_info.object = reinterpret_cast<void*>(0x5002);
  req_thr.object_info.property_query = {1, 0, req_thr_props.data()};

  EspFoReadParametersRaw fo_read{};
  fo_read.operation.requestor_process = &req_proc;
  fo_read.operation.requestor_thread = &req_thr;

  EspNotificationDataV1Raw data{};
  data.event_id = 100;
  data.event_type = kEventFoRead;
  data.current_process.object_info.object = reinterpret_cast<void*>(0x3001);
  data.current_process.object_info.property_query = {1, 0, cur_proc_props.data()};
  data.current_thread.object_info.object = reinterpret_cast<void*>(0x2001);
  data.current_thread.object_info.property_query = {1, 0, cur_thr_props.data()};
  data.event_parameters = &fo_read;

  EspEventNotificationRaw notif{};
  notif.version = kEventNotificationVersion1;
  notif.notification_data = &data;

  NotificationKeys keys;
  REQUIRE(DecodeNotificationKeys(reinterpret_cast<const std::byte*>(&notif),
                                 keys));
  CHECK(keys.pid == 7777u);
  CHECK(keys.tid == 8888u);

  // Now set requestor_process Process:6 and requestor_thread Thread:1 to Error
  // (0x80070005) — must fall back cleanly to current_process (1111) and
  // current_thread (2222) rather than interpreting 0x80070005 as PID/TID!
  const std::array<EspPropertyRaw, 1> err_proc_props = {{
      {6, static_cast<std::uint32_t>(EspVariantType::Error), 0x80070005ULL},
  }};
  const std::array<EspPropertyRaw, 1> err_thr_props = {{
      {1, static_cast<std::uint32_t>(EspVariantType::Error), 0x80070005ULL},
  }};
  req_proc.object_info.property_query = {1, 0, err_proc_props.data()};
  req_thr.object_info.property_query = {1, 0, err_thr_props.data()};

  REQUIRE(DecodeNotificationKeys(reinterpret_cast<const std::byte*>(&notif),
                                 keys));
  CHECK(keys.pid == 1111u);
  CHECK(keys.tid == 2222u);
}

TEST_CASE("FormatQueueNotification and FormatQueueNotificationJson emit extended G-09 param_fields and properties") {
  using namespace esptool::esp;

  const std::array<std::uint8_t, 4> img_hash = {0x12, 0x34, 0x56, 0x78};
  const std::array<std::uint8_t, 2> thumb = {0xFE, 0xDC};
  EspBootLoadDriverParametersRaw params{};
  params.image_flags = 0x3u;
  params.image_hash_algorithm = 0x800Cu;
  params.image_hash_size = 4u;
  params.image_hash = img_hash.data();
  params.thumbprint_hash_algorithm = 0x8004u;
  params.certificate_thumbprint_size = 2u;
  params.certificate_thumbprint = thumb.data();

  EspNotificationDataV1Raw data{};
  data.event_id = 555;
  data.rule_action = 1;
  data.event_type = kEventBootLoadDriver;
  data.event_parameters = &params;

  EspEventNotificationRaw notif{};
  notif.version = kEventNotificationVersion1;
  notif.notification_data = &data;

  const std::string text = FormatQueueNotification(
      reinterpret_cast<const std::byte*>(&notif), 2);
  CHECK(text.find("param[ImageHash]: size=4 hex=12345678") !=
        std::string::npos);
  CHECK(text.find("param[CertificateThumbprint]: size=2 hex=fedc") !=
        std::string::npos);

  const std::string json = FormatQueueNotificationJson(
      reinterpret_cast<const std::byte*>(&notif), 2);
  CHECK(json.find("\"event_type\":9000") != std::string::npos);
  CHECK(json.find("\"ImageHash\":\"size=4 hex=12345678\"") !=
        std::string::npos);
  CHECK(json.find("\"CertificateThumbprint\":\"size=2 hex=fedc\"") !=
        std::string::npos);
}

TEST_CASE("CA-M24/CA-L06: DecodeNotificationKeys uses exact role equality and FormatQueueNotificationJson fallback includes queue_id/rule_id") {
  using namespace esptool::esp;

  // Build ObDuplicateHandle where target_process_dest has PID=9999 and
  // target_process has PID=4321; exact role matching must select 4321, and
  // target_process.parent[1] must not masquerade as target_process.
  EspPropertyRaw dest_pid{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                          9999u};
  EspPropertyRaw parent_pid{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                            7777u};
  EspPropertyRaw req_pid{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                         4321u};
  EspProcessInfoRaw parent_proc{};
  parent_proc.object_info.property_query = {1u, 0u, &parent_pid};

  EspObDuplicateHandleParametersRaw params{};
  params.target_object_type = 2u;  // Process
  params.target_object.process.parent_process_info = &parent_proc;
  params.target_process.object_info.property_query = {1u, 0u, &dest_pid};
  params.source_process.object_info.property_query = {1u, 0u, &req_pid};

  // Make current_process have PID=5555; target_process itself has no PID, so
  // neither target_process.parent[1] nor target_process_dest should steal
  // the preferred target_process slot.
  EspPropertyRaw target_pid{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                            2222u};
  params.target_object.process.object_info.property_query = {1u, 0u, &target_pid};

  EspNotificationDataV1Raw data{};
  data.event_id = 100;
  data.rule_action = 1;
  data.event_type = kEventObDuplicateHandle;
  data.event_parameters = &params;

  EspEventNotificationRaw notif{};
  notif.version = kEventNotificationVersion1;
  notif.notification_data = &data;

  NotificationKeys keys{};
  REQUIRE(DecodeNotificationKeys(reinterpret_cast<const std::byte*>(&notif),
                                 keys));
  CHECK(keys.pid == 2222u);

  // Now omit target_process PID on FoCreate while target_process.parent[1] has
  // PID=7777 and requestor_process has PID=4321: requestor_process must win
  // over target_process.parent[1]!
  EspProcessCreateParametersRaw pc{};
  pc.process.parent_process_info = &parent_proc;
  EspPropertyRaw actor_pid{6, static_cast<std::uint32_t>(EspVariantType::Uint32),
                           4321u};
  data.event_type = kEventProcessCreate;
  data.event_parameters = &pc;
  data.current_process.object_info.property_query = {1u, 0u, &actor_pid};
  REQUIRE(DecodeNotificationKeys(reinterpret_cast<const std::byte*>(&notif),
                                 keys));
  // target_process has no PID, so pass 1 does NOT match target_process.parent[1]
  // (it falls through to general pass 3 where current_process precedes
  // target_process.parent[1] in object_slots).
  CHECK(keys.pid == 4321u);

  // CA-L06: decode-failure fallback must include queue_id and rule_id keys.
  const std::string fallback_json = FormatQueueNotificationJson(nullptr, 5);
  CHECK(fallback_json.find("\"queue_id\":") != std::string::npos);
  CHECK(fallback_json.find("\"rule_id\":") != std::string::npos);
  CHECK(fallback_json.find("\"index\":5") != std::string::npos);
}
