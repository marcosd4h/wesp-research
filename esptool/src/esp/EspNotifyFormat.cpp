#include "esp/EspNotifyFormat.h"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspEventIds.h"
#include "esp/EspEventSchema.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspNotifyDecode.h"
#include "esp/EspPropertyDecode.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

[[nodiscard]] bool SafeProbeRead(const void* ptr, std::size_t size) noexcept {
  if (ptr == nullptr || size == 0) {
    return false;
  }
  __try {
    const volatile char* p = static_cast<const volatile char*>(ptr);
    volatile char dummy = p[0];
    dummy = p[size - 1];
    (void)dummy;
    return true;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return false;
  }
}

[[nodiscard]] bool IsCommittedReadable(const std::byte* pointer,
                                       std::size_t size) noexcept {
  if (pointer == nullptr || size == 0) {
    return false;
  }
  const auto start_addr = reinterpret_cast<std::uintptr_t>(pointer);
  if (size > std::numeric_limits<std::uintptr_t>::max() - start_addr) {
    return false;
  }
  auto* cursor = pointer;
  std::size_t remaining = size;
  while (remaining > 0) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(static_cast<LPCVOID>(cursor), &info, sizeof(info)) == 0 ||
        info.State != MEM_COMMIT) {
      return false;
    }
    if ((info.Protect & PAGE_GUARD) != 0) {
      return false;
    }
    const DWORD protect = info.Protect & 0xFFu;
    if (protect == PAGE_NOACCESS || protect == PAGE_EXECUTE) {
      return false;
    }
    const auto base_addr = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    if (info.RegionSize >
        std::numeric_limits<std::uintptr_t>::max() - base_addr) {
      return false;
    }
    const auto* region_end =
        static_cast<const std::byte*>(info.BaseAddress) + info.RegionSize;
    if (cursor >= region_end) {
      return false;
    }
    const std::size_t chunk = static_cast<std::size_t>(region_end - cursor);
    const std::size_t take = chunk < remaining ? chunk : remaining;
    cursor += take;
    remaining -= take;
  }
  return SafeProbeRead(pointer, size);
}

[[nodiscard]] std::string CapitalizeCamelAlias(std::string_view alias) {
  if (alias.empty()) {
    return {};
  }
  std::string out(alias);
  if (out[0] >= 'a' && out[0] <= 'z') {
    out[0] = static_cast<char>(out[0] - 'a' + 'A');
  }
  return out;
}

void AppendDecodedQuery(const EspPropertyQueryRaw& query,
                        std::string_view family, std::string_view role,
                        std::vector<DecodedProperty>& out) {
  if (query.properties_count == 0 || query.properties == nullptr) {
    return;
  }
  const std::vector<DecodedEspProperty> decoded = DecodeEspPropertyArray(
      query.properties, query.properties_count, family, IsCommittedReadable);
  for (const DecodedEspProperty& item : decoded) {
    DecodedProperty prop{};
    prop.family = item.family;
    prop.role = std::string(role);
    prop.id = item.property_id;
    prop.type = item.type;
    prop.raw_value = item.raw_value;
    prop.name = item.property_name;
    prop.formatted_value = item.formatted_value;
    prop.json_value = item.json_value;
    prop.is_string = item.is_string;
    out.push_back(std::move(prop));
  }
}

[[nodiscard]] bool IsPrimaryNameProperty(std::string_view family,
                                         std::uint32_t id) noexcept {
  if (family == "Process") {
    return id == 20 || id == 21 || id == 1;
  }
  if (family == "FileObject") {
    return id == 1 || id == 2 || id == 8 || id == 9 || id == 10;
  }
  if (family == "FileStream" || family == "Desktop") {
    return id == 1;
  }
  if (family == "RegistryKey" || family == "Registry" || family == "Volume" ||
      family == "Disk" || family == "Pipe" || family == "Mailslot") {
    return id == 1 || id == 2;
  }
  return false;
}

}  // namespace

std::string_view EventTypePascalName(std::uint32_t event_type) noexcept {
  if (const EventSchemaEntry* entry = FindEventSchema(event_type)) {
    return entry->pascal_name;
  }
  return "Unknown";
}

std::string_view EventFamilyName(std::uint32_t event_type) noexcept {
  if (IsThreadEventType(event_type)) {
    return "Thread";
  }
  if (event_type >= kEventProcessCreate &&
      event_type <= kEventProcessLoadImage) {
    return "Process";
  }
  if (IsFoIoEvent(event_type)) {
    return "FileObject";
  }
  if (IsFsIoEvent(event_type)) {
    return "Filesystem";
  }
  if (IsKtmEventType(event_type)) {
    return "KtmTransaction";
  }
  if (event_type >= kEventVolumeMin && event_type <= kEventVolumeMax) {
    return "Volume";
  }
  if (event_type == kEventPipeCreate) {
    return "Pipe";
  }
  if (event_type == kEventMailslotCreate) {
    return "Mailslot";
  }
  if (IsRegistryEventType(event_type)) {
    return "RegistryKey";
  }
  if (IsObHandleEventType(event_type)) {
    return "ObHandle";
  }
  if (event_type == kEventBootLoadDriver) {
    return "BootLoadDriver";
  }
  return "Unknown";
}

std::string LookupPropertyName(std::string_view family,
                               std::uint32_t property_id) {
  if (IsContextKeyPropertyId(property_id)) {
    return std::format("ContextKey_{}", ExtractContextKeyId(property_id));
  }
  if (const std::optional<std::int32_t> ctor =
          ResolveFilterConstructorByName(family)) {
    if (const PropertySchemaEntry* schema =
            FindPropertySchema(*ctor, property_id)) {
      return CapitalizeCamelAlias(schema->alias);
    }
    return std::format("{}Prop_{}", family, property_id);
  }
  return std::format("Prop_{}", property_id);
}

bool DecodeNotificationKeys(const std::byte* bytes, NotificationKeys& out) {
  out = NotificationKeys{};
  DecodedNotificationRaw raw{};
  if (!DecodeEventNotification(bytes, raw, IsCommittedReadable)) {
    return false;
  }

  out.event_queue_id = raw.event_queue_id;
  out.version = raw.version;
  out.event_id = raw.event_id;
  out.rule_id = raw.rule_id;
  out.rule_action = raw.rule_action;
  out.notification_flags = raw.notification_flags;
  out.event_type = raw.event_type;
  out.object_slots = raw.object_slots;
  out.param_fields = raw.param_fields;

  AppendDecodedQuery(raw.client_query, "Client", "client", out.properties);
  AppendDecodedQuery(raw.event_query, "Event", "event", out.properties);
  for (const NotificationObjectSlot& slot : raw.object_slots) {
    AppendDecodedQuery(slot.property_query, slot.family, slot.role,
                       out.properties);
  }

  // Prefer target_process -> requestor_process -> current_process PID (and
  // target_thread -> requestor_thread -> current_thread TID), requiring
  // ESP_VARIANT_TYPE_UINT32 so Error variants never corrupt PID/TID.
  constexpr std::uint32_t kVariantUint32 =
      static_cast<std::uint32_t>(EspVariantType::Uint32);
  for (const DecodedProperty& prop : out.properties) {
    if (prop.family == "Process" && prop.id == 6 &&
        prop.type == kVariantUint32 &&
        prop.role.starts_with("target_process")) {
      out.pid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
      break;
    }
  }
  if (out.pid == 0) {
    for (const DecodedProperty& prop : out.properties) {
      if (prop.family == "Process" && prop.id == 6 &&
          prop.type == kVariantUint32 &&
          prop.role.starts_with("requestor_process")) {
        out.pid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
        break;
      }
    }
  }
  if (out.pid == 0) {
    for (const DecodedProperty& prop : out.properties) {
      if (prop.family == "Process" && prop.id == 6 &&
          prop.type == kVariantUint32) {
        out.pid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
        break;
      }
    }
  }

  for (const DecodedProperty& prop : out.properties) {
    if (prop.family == "Thread" && prop.id == 1 &&
        prop.type == kVariantUint32 &&
        prop.role.starts_with("target_thread")) {
      out.tid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
      break;
    }
  }
  if (out.tid == 0) {
    for (const DecodedProperty& prop : out.properties) {
      if (prop.family == "Thread" && prop.id == 1 &&
          prop.type == kVariantUint32 &&
          prop.role.starts_with("requestor_thread")) {
        out.tid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
        break;
      }
    }
  }
  if (out.tid == 0) {
    for (const DecodedProperty& prop : out.properties) {
      if (prop.family == "Thread" && prop.id == 1 &&
          prop.type == kVariantUint32) {
        out.tid = static_cast<std::uint32_t>(prop.raw_value & 0xFFFFFFFFu);
        break;
      }
    }
  }

  // Extract primary display name: prefer target object properties first, then
  // string parameters (e.g. ValueName, ImageBaseMappedFilePath, ImagePath),
  // then actor properties.
  for (const DecodedProperty& prop : out.properties) {
    if (!prop.is_string || prop.formatted_value.empty()) {
      continue;
    }
    if (!prop.role.starts_with("current_") &&
        IsPrimaryNameProperty(prop.family, prop.id)) {
      out.name = prop.formatted_value;
      break;
    }
  }
  if (out.name.empty()) {
    for (const NotificationParamField& pf : out.param_fields) {
      if (pf.is_string && !pf.value.empty()) {
        out.name = pf.value;
        break;
      }
    }
  }
  if (out.name.empty()) {
    for (const DecodedProperty& prop : out.properties) {
      if (prop.is_string && !prop.formatted_value.empty() &&
          IsPrimaryNameProperty(prop.family, prop.id)) {
        out.name = prop.formatted_value;
        break;
      }
    }
  }

  return true;
}

std::string FormatEmptyNotificationLine(unsigned index) {
  return std::format(
      "notification {} id=0 ver=0 action=0 flags=0x0 event=0(None) pid=0 tid=0 "
      "name=-",
      index);
}

std::string FormatQueueNotification(const std::byte* bytes, unsigned index) {
  NotificationKeys keys;
  if (!DecodeNotificationKeys(bytes, keys)) {
    return FormatEmptyNotificationLine(index);
  }
  const std::string_view event_name = EventTypePascalName(keys.event_type);
  std::string line = std::format(
      "notification {} id={} ver={} action={} flags=0x{:X} event={}({}) pid={} "
      "tid={} name={}",
      index, keys.event_id, keys.version, keys.rule_action,
      keys.notification_flags, keys.event_type, event_name, keys.pid, keys.tid,
      keys.name.empty() ? "-" : keys.name);

  for (const NotificationParamField& pf : keys.param_fields) {
    line += std::format("\n  param[{}]: {}", pf.name, pf.value);
  }
  for (const DecodedProperty& prop : keys.properties) {
    line += std::format(
        "\n  prop[{}:{}] ({}, role={}, type={}): {}", prop.family, prop.id,
        prop.name.empty() ? "Property" : prop.name,
        prop.role.empty() ? "-" : prop.role, VariantTypeName(prop.type),
        prop.formatted_value);
  }
  return line;
}

std::string FormatNotificationKeysJson(const NotificationKeys& keys,
                                       unsigned index) {
  const std::string_view event_name = EventTypePascalName(keys.event_type);
  const auto queue_bytes =
      std::bit_cast<std::array<std::uint8_t, 16>>(keys.event_queue_id);
  const auto rule_bytes =
      std::bit_cast<std::array<std::uint8_t, 16>>(keys.rule_id);
  std::string json = std::format(
      "{{\"index\":{},\"event_id\":{},\"version\":{},\"action\":{},\"flags\":{},"
      "\"event_type\":{},\"event_name\":\"{}\",\"queue_id\":\"{}\","
      "\"rule_id\":\"{}\",\"pid\":{},\"tid\":{},\"name\":\"{}\",\"params\":{{",
      index, keys.event_id, keys.version, keys.rule_action,
      keys.notification_flags, keys.event_type, EscapeJsonString(event_name),
      EscapeJsonString(text::FormatGuid(queue_bytes)),
      EscapeJsonString(text::FormatGuid(rule_bytes)), keys.pid, keys.tid,
      EscapeJsonString(keys.name));
  for (std::size_t i = 0; i < keys.param_fields.size(); ++i) {
    if (i > 0) {
      json += ",";
    }
    json += std::format("\"{}\":\"{}\"",
                        EscapeJsonString(keys.param_fields[i].name),
                        EscapeJsonString(keys.param_fields[i].value));
  }
  json += "},\"properties\":[";
  for (std::size_t i = 0; i < keys.properties.size(); ++i) {
    const DecodedProperty& prop = keys.properties[i];
    if (i > 0) {
      json += ",";
    }
    const std::string val_json =
        prop.json_value.empty()
            ? std::format("\"{}\"", EscapeJsonString(prop.formatted_value))
            : prop.json_value;
    json += std::format(
        "{{\"family\":\"{}\",\"id\":{},\"name\":\"{}\",\"role\":\"{}\","
        "\"type\":\"{}\",\"value\":{}}}",
        EscapeJsonString(prop.family), prop.id, EscapeJsonString(prop.name),
        EscapeJsonString(prop.role),
        EscapeJsonString(VariantTypeName(prop.type)), val_json);
  }
  json += "]}";
  return json;
}

std::string FormatQueueNotificationJson(const std::byte* bytes,
                                        unsigned index) {
  NotificationKeys keys;
  if (!DecodeNotificationKeys(bytes, keys)) {
    return std::format(
        "{{\"index\":{},\"event_id\":0,\"version\":0,\"action\":0,\"flags\":0,"
        "\"event_type\":0,\"event_name\":\"None\",\"pid\":0,\"tid\":0,"
        "\"name\":\"\",\"params\":{{}},\"properties\":[]}}",
        index);
  }
  return FormatNotificationKeysJson(keys, index);
}

}  // namespace esptool::esp
