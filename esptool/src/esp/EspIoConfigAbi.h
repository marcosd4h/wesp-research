#pragma once

#include <cstddef>
#include <cstdint>

#include "esp/EspEventIds.h"
#include "esp/EspRefAbi.h"

namespace esptool::esp {

constexpr std::size_t kRuleFoIoConfigPtrOffset = 96;
constexpr std::size_t kRuleEventConfigPtrOffset = kRuleFoIoConfigPtrOffset;
constexpr std::size_t kFoIoFileObjectFilterOffset = 936;
constexpr std::size_t kFoIoConfigSize = 2048;
static_assert(kFoIoConfigSize >= 1864,
              "covers maximum ESP_FS_SET_FILE_INFORMATION_CONFIG size (1864B)");

// Relative offsets inside every ESP_<DOMAIN>_CONFIG header (64B base):
// +0 Flags, +8 Filter, +16/+24 ContextConfig, +32 IncludeInNotification,
// +36/+40 Bindings, +48/+56 Properties.
constexpr std::size_t kObjCfgModeFlagsRelOffset = 0;
constexpr std::size_t kObjCfgFilterRelOffset = 8;
constexpr std::size_t kObjCfgContextCountRelOffset = 16;
constexpr std::size_t kObjCfgContextPtrRelOffset = 24;
constexpr std::size_t kObjCfgIncludeRelOffset = 32;
constexpr std::size_t kObjCfgBindingsCountRelOffset = 36;
constexpr std::size_t kObjCfgBindingsPtrRelOffset = 40;
constexpr std::size_t kObjCfgQueryCountRelOffset = 48;
constexpr std::size_t kObjCfgQueryPtrRelOffset = 56;
constexpr std::size_t kObjCfgHeaderSize = 64;

struct CfgQuerySlot {
  std::size_t include;
  [[nodiscard]] constexpr std::size_t count() const noexcept {
    return include + 16;
  }
  [[nodiscard]] constexpr std::size_t ptr() const noexcept {
    return include + 24;
  }
};

// Base offsets inside ESP_IO_OPERATION_CONFIG (1,384B):
// +0 IoFlagsConfig (16B), +16 RequestorThreadConfig (520B),
// +536 RequestorProcessConfig (392B), +928 TargetFileObjectConfig (392B).
constexpr std::size_t kIoOpThreadConfigBase = 16;
constexpr std::size_t kIoOpProcessConfigBase = 536;
constexpr std::size_t kIoOpFileObjectConfigBase = 928;
constexpr std::size_t kIoOpFileObjectUnionBase = 1064;
constexpr std::size_t kIoOpConfigSize = 1384;

constexpr std::size_t kCfgThreadIncludeOffset =
    kIoOpThreadConfigBase + kObjCfgIncludeRelOffset;
constexpr std::size_t kCfgProcessIncludeOffset =
    kIoOpProcessConfigBase + kObjCfgIncludeRelOffset;
constexpr std::size_t kCfgFileObjectIncludeOffset =
    kIoOpFileObjectConfigBase + kObjCfgIncludeRelOffset;
constexpr std::size_t kCfgFoTargetOffset = 1056;

// Exclusively for FileObjectConfig TargetUnionTag == 3 (2001 FoOpen pipe union).
constexpr std::size_t kCfgFoUnionPipeIncludeOffset =
    kIoOpFileObjectUnionBase + kObjCfgIncludeRelOffset;

// ESP_PIPE_CREATE_CONFIG (5000) embeds ESP_PIPE_CONFIG at +1384 (*+1384 == 0,
// Filter at +1392, IncludeInNotification at +1416, Query at +1432/+1440).
constexpr std::size_t kCfgPipeCreateConfigBase = 1384;
constexpr std::size_t kCfgPipeCreateFilterOffset =
    kCfgPipeCreateConfigBase + kObjCfgFilterRelOffset;
constexpr std::size_t kCfgPipeCreateIncludeOffset =
    kCfgPipeCreateConfigBase + kObjCfgIncludeRelOffset;

// ESP_MAILSLOT_CREATE_CONFIG (6000) embeds ESP_MAILSLOT_CONFIG at +1384
// (*+1384 == 0, Filter at +1392, IncludeInNotification at +1416, Query at +1432/+1440).
constexpr std::size_t kCfgMailslotConfigBase = 1384;
constexpr std::size_t kCfgMailslotFilterOffset =
    kCfgMailslotConfigBase + kObjCfgFilterRelOffset;
constexpr std::size_t kCfgMailslotIncludeOffset =
    kCfgMailslotConfigBase + kObjCfgIncludeRelOffset;

constexpr std::uint32_t kCfgIncludeEnabled = 1;
constexpr std::uint32_t kFoTargetNone = 0;
constexpr std::uint32_t kFoTargetFileStream = 1;
constexpr std::uint32_t kFoTargetVolume = 2;
constexpr std::uint32_t kFoTargetPipe = 3;
constexpr std::uint32_t kFoTargetMailslot = 4;

inline constexpr CfgQuerySlot kCfgThreadSlot{kCfgThreadIncludeOffset};
inline constexpr CfgQuerySlot kCfgProcessSlot{kCfgProcessIncludeOffset};
inline constexpr CfgQuerySlot kCfgFileObjectSlot{kCfgFileObjectIncludeOffset};
inline constexpr CfgQuerySlot kCfgFoUnionPipeSlot{kCfgFoUnionPipeIncludeOffset};
inline constexpr CfgQuerySlot kCfgPipeCreateSlot{kCfgPipeCreateIncludeOffset};
inline constexpr CfgQuerySlot kCfgMailslotSlot{kCfgMailslotIncludeOffset};

constexpr std::size_t kCfgThreadQueryCountOffset = kCfgThreadSlot.count();
constexpr std::size_t kCfgThreadQueryPtrOffset = kCfgThreadSlot.ptr();
constexpr std::size_t kCfgProcessQueryCountOffset = kCfgProcessSlot.count();
constexpr std::size_t kCfgProcessQueryPtrOffset = kCfgProcessSlot.ptr();
constexpr std::size_t kCfgFileObjectQueryCountOffset =
    kCfgFileObjectSlot.count();
constexpr std::size_t kCfgFileObjectQueryPtrOffset = kCfgFileObjectSlot.ptr();
constexpr std::size_t kCfgFoUnionPipeQueryCountOffset =
    kCfgFoUnionPipeSlot.count();
constexpr std::size_t kCfgFoUnionPipeQueryPtrOffset = kCfgFoUnionPipeSlot.ptr();
constexpr std::size_t kCfgPipeCreateQueryCountOffset =
    kCfgPipeCreateSlot.count();
constexpr std::size_t kCfgPipeCreateQueryPtrOffset = kCfgPipeCreateSlot.ptr();
constexpr std::size_t kCfgMailslotQueryCountOffset = kCfgMailslotSlot.count();
constexpr std::size_t kCfgMailslotQueryPtrOffset = kCfgMailslotSlot.ptr();

static_assert(kCfgThreadIncludeOffset == 48);
static_assert(kCfgThreadQueryCountOffset == 64);
static_assert(kCfgThreadQueryPtrOffset == 72);
static_assert(kCfgProcessIncludeOffset == 568);
static_assert(kCfgProcessQueryCountOffset == 584);
static_assert(kCfgProcessQueryPtrOffset == 592);
static_assert(kIoOpFileObjectConfigBase + kObjCfgFilterRelOffset ==
              kFoIoFileObjectFilterOffset);
static_assert(kCfgFileObjectIncludeOffset == 960);
static_assert(kCfgFileObjectQueryCountOffset == 976);
static_assert(kCfgFileObjectQueryPtrOffset == 984);
static_assert(kCfgFoUnionPipeIncludeOffset == 1096);
static_assert(kCfgFoUnionPipeQueryCountOffset == 1112);
static_assert(kCfgFoUnionPipeQueryPtrOffset == 1120);
static_assert(kCfgPipeCreateFilterOffset == 1392);
static_assert(kCfgPipeCreateIncludeOffset == 1416);
static_assert(kCfgPipeCreateQueryCountOffset == 1432);
static_assert(kCfgPipeCreateQueryPtrOffset == 1440);
static_assert(kCfgMailslotFilterOffset == 1392);
static_assert(kCfgMailslotIncludeOffset == 1416);
static_assert(kCfgMailslotQueryCountOffset == 1432);
static_assert(kCfgMailslotQueryPtrOffset == 1440);

// Official ESP_PROPERTY_BINDING (16B, esptypes.h):
// { UINT32 PropertyId (+0), pad[4], UINT64 BindingKey (+8) }.
struct alignas(8) EspPropertyBindingRaw {
  std::uint32_t property_id = 0;
  std::uint32_t pad = 0;
  std::uint64_t binding_key = 0;
};
static_assert(sizeof(EspPropertyBindingRaw) == 16,
              "ESP_PROPERTY_BINDING must be 16 bytes");
static_assert(alignof(EspPropertyBindingRaw) == 8,
              "ESP_PROPERTY_BINDING must be 8-byte aligned");
static_assert(offsetof(EspPropertyBindingRaw, property_id) == 0);
static_assert(offsetof(EspPropertyBindingRaw, binding_key) == 8);

// Official ESP_CONTEXT_KEY_CONFIG (16B, esptypes.h):
// { UINT32 UpdatesCount (+0), pad[4], const ESP_CONTEXT_KEY_UPDATE* Updates (+8) }.
struct alignas(8) EspContextKeyConfigRaw {
  std::uint32_t updates_count = 0;
  std::uint32_t pad = 0;
  const EspContextKeyUpdateRaw* updates = nullptr;
};
static_assert(sizeof(EspContextKeyConfigRaw) == 16,
              "ESP_CONTEXT_KEY_CONFIG must be 16 bytes");
static_assert(alignof(EspContextKeyConfigRaw) == 8,
              "ESP_CONTEXT_KEY_CONFIG must be 8-byte aligned");
static_assert(offsetof(EspContextKeyConfigRaw, updates_count) == 0);
static_assert(offsetof(EspContextKeyConfigRaw, updates) == 8);

struct alignas(8) PropertyQueryStore {
  std::int32_t process_ids[4] = {6, 20, 1, 2};
  std::int32_t thread_ids[2] = {1, 2};
  std::int32_t pipe_ids[2] = {1, 2};
  std::int32_t file_object_ids[3] = {1, 9, 28};
  std::int32_t registry_ids[2] = {1, 2};
  std::int32_t mailslot_ids[2] = {1, 2};
  std::int32_t ktm_ids[3] = {1, 2, 3};
  std::int32_t volume_ids[2] = {1, 2};
};
static_assert(alignof(PropertyQueryStore) >= 8,
              "query arrays must be 8-aligned");

struct alignas(8) FoIoConfigBlob {
  std::uint8_t bytes[kFoIoConfigSize]{};
};
static_assert(alignof(FoIoConfigBlob) >= 8,
              "EventConfig pointer must be 8-aligned");
static_assert(sizeof(FoIoConfigBlob) == kFoIoConfigSize,
              "EventConfig blob size");
static_assert(kEventFoCleanup - kEventFoCreate == 4, "Fo* cases are 2000-2004");

}  // namespace esptool::esp
