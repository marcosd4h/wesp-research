#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "esp/EspCore.h"
#include "esp/EspNotifyDecode.h"

namespace esptool::esp {

struct DecodedProperty {
  std::string family;
  std::string role;
  std::uint32_t id = 0;
  std::uint32_t type = 0;
  std::uint64_t raw_value = 0;
  std::string name;
  std::string formatted_value;
  std::string json_value;
  bool is_string = false;
};

struct NotificationKeys {
  Guid event_queue_id{};
  std::uint32_t version = 0;
  std::uint64_t event_id = 0;
  Guid rule_id{};
  std::uint32_t rule_action = 0;
  std::uint32_t notification_flags = 0;
  std::uint32_t event_type = 0;
  std::uint32_t pid = 0;
  std::uint32_t tid = 0;
  std::string name;
  std::vector<DecodedProperty> properties;
  std::vector<NotificationObjectSlot> object_slots;
  std::vector<NotificationParamField> param_fields;
};

[[nodiscard]] bool IsCommittedReadable(const std::byte* pointer,
                                       std::size_t size) noexcept;

[[nodiscard]] std::string_view EventFamilyName(
    std::uint32_t event_type) noexcept;
[[nodiscard]] std::string_view EventTypePascalName(
    std::uint32_t event_type) noexcept;
[[nodiscard]] std::string LookupPropertyName(std::string_view family,
                                             std::uint32_t property_id);

[[nodiscard]] bool DecodeNotificationKeys(const std::byte* bytes,
                                          NotificationKeys& out);
[[nodiscard]] std::string FormatEmptyNotificationLine(unsigned index);
[[nodiscard]] std::string FormatQueueNotification(const std::byte* bytes,
                                                  unsigned index);
[[nodiscard]] std::string FormatNotificationKeysJson(
    const NotificationKeys& keys, unsigned index);
[[nodiscard]] std::string FormatQueueNotificationJson(const std::byte* bytes,
                                                      unsigned index);

}  // namespace esptool::esp
