#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>

#include "esp/EspEventConfigAbi.h"
#include "esp/EspEventIds.h"
#include "esp/EspFilterSchema.h"
#include "esp/EspIoConfigAbi.h"
#include "esp/EspRuleAbi.h"

namespace esptool::esp {

constexpr std::size_t kNoSlotOffset = std::numeric_limits<std::size_t>::max();

enum class SlotTarget : std::uint8_t {
  Descriptor = 0,  // Top-level RuleDescriptor header/actor slot
  EventBlob = 1,   // Per-event FoIoConfigBlob at RuleDescriptor + 96
};

// Describes one typed object config slot (ESP_<DOMAIN>_CONFIG or Event/Client)
// inside either per-event EventTypeConfig (blob) or top-level RuleDescriptor.
struct ObjectSlotSpec {
  SlotTarget target = SlotTarget::EventBlob;
  std::int32_t ctor = 0;
  std::string_view kind;
  std::string_view scope;
  std::size_t mode_flags_offset = kNoSlotOffset;
  std::size_t filter_offset = kNoSlotOffset;
  std::size_t context_count_offset = kNoSlotOffset;
  std::size_t context_ptr_offset = kNoSlotOffset;
  std::size_t include_offset = kNoSlotOffset;
  std::size_t bindings_count_offset = kNoSlotOffset;
  std::size_t bindings_ptr_offset = kNoSlotOffset;
  std::size_t query_count_offset = kNoSlotOffset;
  std::size_t query_ptr_offset = kNoSlotOffset;
  // Optional union discriminant written into blob when this slot is activated
  // (e.g. +1056 = 1 on IoOperationConfig FileObject union, +520 = 1 on
  // ProcessCreate/LoadImage ImageFileObject union, +320 = 1 on 7007/7011
  // HiveFileObject union, or +0 = {1, 2, 10} on 8000/8001 TargetObjectTag).
  std::size_t union_tag_offset = kNoSlotOffset;
  std::uint32_t union_tag_value = 0;
  bool completion_only = false;
};

[[nodiscard]] constexpr ObjectSlotSpec MakeDomainBlobSlot(
    std::int32_t ctor, std::string_view kind, std::string_view scope,
    std::size_t base_offset, std::size_t union_tag_offset = kNoSlotOffset,
    std::uint32_t union_tag_value = 0, bool completion_only = false) noexcept {
  return ObjectSlotSpec{
      SlotTarget::EventBlob,
      ctor,
      kind,
      scope,
      base_offset + kObjCfgModeFlagsRelOffset,
      base_offset + kObjCfgFilterRelOffset,
      base_offset + kObjCfgContextCountRelOffset,
      base_offset + kObjCfgContextPtrRelOffset,
      base_offset + kObjCfgIncludeRelOffset,
      base_offset + kObjCfgBindingsCountRelOffset,
      base_offset + kObjCfgBindingsPtrRelOffset,
      base_offset + kObjCfgQueryCountRelOffset,
      base_offset + kObjCfgQueryPtrRelOffset,
      union_tag_offset,
      union_tag_value,
      completion_only,
  };
}

// Describes one standalone FFI 3 (EspCreateFilter) ESP_*_CONFIG value slot
// inside per-event EventTypeConfig (blob).
enum class ValueConfigKind : std::uint8_t {
  Integer = 0,             // ESP_INTEGER_CONFIG (16B)
  Bool = 1,                // ESP_BOOL_CONFIG (16B)
  String = 2,              // ESP_STRING_CONFIG (24B)
  Binary = 3,              // ESP_BINARY_CONFIG (24B)
  Path = 4,                // ESP_PATH_CONFIG (24B: +20 format 1=DOS, 2=NT)
  ByteRange = 5,           // ESP_BYTE_RANGE_CONFIG (24B: +8 offset, +16 length)
  Sid = 6,                 // ESP_SID_CONFIG (24B)
  SecurityDescriptor = 7,  // ESP_SECURITY_DESCRIPTOR_CONFIG (24B)
  MemoryAddressBasic = 8,  // ESP_MEMORY_ADDRESS_BASIC_CONFIG (24B)
  NetworkIpAddress = 9,    // ESP_NETWORK_IP_ADDRESS_CONFIG (8B)
  NetworkPort = 10,        // ESP_NETWORK_PORT_CONFIG (8B)
  EaList = 11,             // ESP_EA_LIST_CONFIG (16B)
  EcpList = 12,            // ESP_ECP_LIST_CONFIG (24B)
  RegData = 13,            // ESP_REG_DATA_CONFIG (24B)
};

struct ValueSlotSpec {
  std::string_view name;
  std::size_t filter_offset;
  EspComparisonType comparison_type;
  ValueConfigKind config_kind;
  std::size_t parent_include_offset = kNoSlotOffset;
  bool completion_only = false;
};

[[nodiscard]] constexpr ObjectSlotSpec MakeDomainDescriptorSlot(
    std::int32_t ctor, std::string_view kind, std::string_view scope,
    std::size_t base_offset) noexcept {
  return ObjectSlotSpec{
      SlotTarget::Descriptor,
      ctor,
      kind,
      scope,
      base_offset + kObjCfgModeFlagsRelOffset,
      base_offset + kObjCfgFilterRelOffset,
      base_offset + kObjCfgContextCountRelOffset,
      base_offset + kObjCfgContextPtrRelOffset,
      base_offset + kObjCfgIncludeRelOffset,
      base_offset + kObjCfgBindingsCountRelOffset,
      base_offset + kObjCfgBindingsPtrRelOffset,
      base_offset + kObjCfgQueryCountRelOffset,
      base_offset + kObjCfgQueryPtrRelOffset,
      kNoSlotOffset,
      0,
      false,
  };
}

// Top-level RuleDescriptor actor/header slots (+40..+1071), available on every
// active event (and event 0 for offline schema inspection).
inline constexpr std::array<ObjectSlotSpec, 16> kRuleDescriptorFallbackSlots{{
    // [0] EventConfig at RuleDescriptor + 40 (64B)
    ObjectSlotSpec{SlotTarget::Descriptor, kFilterCtorEvent, "event", "actor",
                   kNoSlotOffset, 40, 48, 56, kNoSlotOffset, 80, 88, 64, 72},
    // [1] ClientConfig at RuleDescriptor + 104 (56B)
    ObjectSlotSpec{SlotTarget::Descriptor, kFilterCtorClient, "client", "actor",
                   kNoSlotOffset, 104, 112, 120, kNoSlotOffset, 144, 152, 128,
                   136},
    // [2] CurrentThreadConfig at RuleDescriptor + 160 (520B)
    MakeDomainDescriptorSlot(kFilterCtorThread, "thread", "actor", 160),
    // [3] CurrentThreadConfig.TokenConfig at RuleDescriptor + 224 (64B)
    MakeDomainDescriptorSlot(kFilterCtorToken, "thread-token", "actor", 224),
    // [4] CurrentProcessConfig at RuleDescriptor + 680 (392B)
    MakeDomainDescriptorSlot(kFilterCtorProcess, "process", "actor", 680),
    // [5] CurrentProcessConfig.TokenConfig at RuleDescriptor + 744 (64B)
    MakeDomainDescriptorSlot(kFilterCtorToken, "token", "actor", 744),
    // [6..9] CurrentProcessConfig.ImageFileConfig at RuleDescriptor + 808 (256B)
    MakeDomainDescriptorSlot(kFilterCtorFileStream, "filestream", "actor-image",
                             808),
    MakeDomainDescriptorSlot(kFilterCtorFile, "file", "actor-image", 872),
    MakeDomainDescriptorSlot(kFilterCtorVolume, "volume", "actor-image", 936),
    MakeDomainDescriptorSlot(kFilterCtorDisk, "disk", "actor-image", 1000),
    // [10..15] CurrentThreadConfig.OwningProcessConfig at RuleDescriptor + 288 (392B)
    MakeDomainDescriptorSlot(kFilterCtorProcess, "process",
                             "actor-thread-process", 288),
    MakeDomainDescriptorSlot(kFilterCtorToken, "token", "actor-thread-process",
                             352),
    MakeDomainDescriptorSlot(kFilterCtorFileStream, "filestream",
                             "actor-thread-image", 416),
    MakeDomainDescriptorSlot(kFilterCtorFile, "file", "actor-thread-image",
                             480),
    MakeDomainDescriptorSlot(kFilterCtorVolume, "volume", "actor-thread-image",
                             544),
    MakeDomainDescriptorSlot(kFilterCtorDisk, "disk", "actor-thread-image",
                             608),
}};

// Per-event ObjectSlotSpec arrays.
inline constexpr std::array<ObjectSlotSpec, 0> kNoObjectSlots{};

// Events 1..3: ThreadConfig at +0 (+0 Thread, +64 Token, +128 OwningProcess,
// +192 OwningProcess.Token, +256..+448 OwningProcess.ImageFile).
inline constexpr std::array kThreadEventSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "target", 0),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 64),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 128),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "owning-process", 192),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "owning-process",
                       256),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "owning-process", 320),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "owning-process", 384),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "owning-process", 448),
};

// Event 1000 (PROCESS_CREATE, 1328B):
// +0 Child Process (+64 Token, +128..+320 ImageFile), +392 ImageFileObject
// (union tag=1 at +520 -> +528..+720), +808 CreatingThread (+872 Token,
// +936 OwningProcess, +1000 Token, +1064..+1256 ImageFile).
inline constexpr std::array kProcessCreateSlots{
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 0),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 64),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 392),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 456),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 528, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 592, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 656, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 720, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "creator", 808),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "process-image",
                       128),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "process-image", 192),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "process-image", 256),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "process-image", 320),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "creator", 872),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "creator", 936),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "creator-process", 1000),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "creator-image",
                       1064),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "creator-image", 1128),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "creator-image", 1192),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "creator-image", 1256),
};

// Event 1001 (PROCESS_TERMINATE, 392B):
// +0 Process (+8), +64 Token (+72), +128 FileStream (+136), +192 File (+200),
// +256 Volume (+264), +320 Disk (+328).
inline constexpr std::array kProcessTerminateSlots{
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 0),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 64),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 128),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 192),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 256),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 320),
};

// Event 1002 (PROCESS_LOAD_IMAGE, 880B):
// +0 Process (+64 Token, +128..+320 ImageFile), +392 ImageFileObject (union
// tag=1 at +520 -> +528..+720).
inline constexpr std::array kProcessLoadImageSlots{
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 0),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 64),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 392),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 456),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 528, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 592, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 656, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 720, 520,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "process-image",
                       128),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "process-image", 192),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "process-image", 256),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "process-image", 320),
};

// Common IoOperationConfig events (2002..2004, 3000..3001, 3003..3007):
// +16 RequestorThread (+80 Token, +144 OwningProcess, +208 Token, +272..+464
// ImageFile), +536 RequestorProcess (+600 Token, +664..+856 ImageFile),
// +928 FileObject (+992 Ktm, union at +1056: 1=FileStream, 2=Volume, 3=Pipe,
// 4=Mailslot).
inline constexpr std::array kIoCommonSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
};

// Event 2000 (FO_CREATE, 1760B): IoCommon + AccessState.SubjectToken at +1680.
inline constexpr std::array kFoCreateSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "subject", 1680),
};

// Event 2001 (FO_OPEN, 1728B): IoCommon + AccessState.SubjectToken at +1664.
inline constexpr std::array kFoOpenSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "subject", 1664),
};

// Event 3002 (FS_SET_FILE_INFORMATION, 1864B): adds ParentOfTarget FileObjectConfig at +1400.
inline constexpr std::array kFsSetFileInfoSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "parent", 1400),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "parent", 1464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "parent", 1536,
                       1528, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "parent", 1600, 1528,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "parent", 1664, 1528,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "parent", 1728, 1528,
                       kFoTargetFileStream),
};

// Event 3008 (FS_LOCK_FILE, 1848B): adds LockOwner ProcessConfig at +1424.
inline constexpr std::array kFsLockFileSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "lock-owner", 1424),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "lock-owner", 1488),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "lock-owner-image",
                       1552),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "lock-owner-image", 1616),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "lock-owner-image", 1680),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "lock-owner-image", 1744),
};

// Event 3009 (FS_UNLOCK_FILE, 1832B): adds LockOwner ProcessConfig at +1440.
inline constexpr std::array kFsUnlockFileSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 1064,
                       1056, kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 1128, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1192, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1256, 1056,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1064, 1056,
                       kFoTargetPipe),
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1064, 1056,
                       kFoTargetMailslot),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "lock-owner", 1440),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "lock-owner", 1504),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "lock-owner-image",
                       1568),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "lock-owner-image", 1632),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "lock-owner-image", 1696),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "lock-owner-image", 1760),
};

// Events 3010, 3011 (KTM_TRANSACTION_COMMIT / ROLLBACK, 64B): Ktm at +0 (+8 Filter).
inline constexpr std::array kKtmEventSlots{
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 0),
};

// Events 4000, 4002 (VOLUME_MOUNT 1528B, VOLUME_FSCTL 1568B):
// IoOperationConfig (+0..+1383) + VolumeConfig at +1384 (+1392 Volume, +1456 Disk).
inline constexpr std::array kVolumeIoEventSlots{
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 1384),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 1448),
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 1064,
                       1056, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 1128, 1056,
                       kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
};

// Event 4001 (VOLUME_DISMOUNT, 128B): VolumeConfig at +0 (+8 Volume, +72 Disk).
inline constexpr std::array kVolumeDismountSlots{
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 0),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 64),
};

// Event 5000 (PIPE_CREATE, 1680B):
// IoOperationConfig (+0..+1383, TargetUnionTag=3 at +1056) + PipeConfig at +1384
// + AccessStateConfig at +1528 (SubjectToken at +1616).
inline constexpr std::array kPipeCreateSlots{
    MakeDomainBlobSlot(kFilterCtorPipe, "pipe", "target", 1384),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "subject", 1616),
};

// Event 6000 (MAILSLOT_CREATE, 1648B):
// IoOperationConfig (+0..+1383, TargetUnionTag=4 at +1056) + MailslotConfig at +1384
// + AccessStateConfig at +1496 (SubjectToken at +1584).
inline constexpr std::array kMailslotCreateSlots{
    MakeDomainBlobSlot(kFilterCtorMailslot, "mailslot", "target", 1384),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 928),
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "requestor", 16),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "requestor", 80),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "requestor", 536),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor", 600),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 992),
    MakeDomainBlobSlot(kFilterCtorProcess, "process",
                       "requestor-thread-process", 144),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "requestor-thread-process",
                       208),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "requestor-thread-image", 272),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-thread-image", 336),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-thread-image",
                       400),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-thread-image", 464),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "requestor-image",
                       664),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "requestor-image", 728),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "requestor-image", 792),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "requestor-image", 856),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "subject", 1584),
};

// Event 7000 (REG_CREATE_KEY, 384B):
// +0 RegistryKeyConfig (+8 Filter, +48/+56 Query), +192 ResultObjectConfig
// (completion-only: +192 RegistryKeyObject, +256 RegistryKey, +320 Ktm).
inline constexpr std::array kRegCreateKeySlots{
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "target", 0),
    MakeDomainBlobSlot(kFilterCtorRegistryKeyObject, "registry-key-object",
                       "result", 192, kNoSlotOffset, 0, true),
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "result", 256,
                       kNoSlotOffset, 0, true),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "result", 320, kNoSlotOffset, 0,
                       true),
};

// Event 7001 (REG_OPEN_KEY, 336B):
// +0 RegistryKeyConfig (+8 Filter, +48/+56 Query), +144 ResultObjectConfig
// (completion-only: +144 RegistryKeyObject, +208 RegistryKey, +272 Ktm).
inline constexpr std::array kRegOpenKeySlots{
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "target", 0),
    MakeDomainBlobSlot(kFilterCtorRegistryKeyObject, "registry-key-object",
                       "result", 144, kNoSlotOffset, 0, true),
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "result", 208,
                       kNoSlotOffset, 0, true),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "result", 272, kNoSlotOffset, 0,
                       true),
};

// Events 7002..7006, 7008..7010, 7013..7014:
// +0 RegistryKeyObjectConfig (+8 Filter, +48/+56 Query 1..2),
// +64 nested RegistryKeyConfig (+72 Filter, +112/+120 Query 1..4),
// +128 nested KtmTransactionConfig (+136 Filter, +176/+184 Query 1..3).
inline constexpr std::array kRegHandleCommonSlots{
    MakeDomainBlobSlot(kFilterCtorRegistryKeyObject, "registry-key-object",
                       "target", 0),
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "target", 64),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 128),
};

// Events 7007 (REG_RESTORE_KEY, 600B) & 7011 (REG_SAVE_KEY, 600B):
// +0 RegistryKeyObjectConfig, +192 FileConfig (FileObject +192, Transaction
// +256, union at +320: 1=FileStream +328..+520, 2=Volume +328..+392).
inline constexpr std::array kRegHiveFileSlots{
    MakeDomainBlobSlot(kFilterCtorRegistryKeyObject, "registry-key-object",
                       "target", 0),
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "target", 64),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 128),
    MakeDomainBlobSlot(kFilterCtorFileObject, "fileobject", "target", 192),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "file-ktm", 256),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 328, 320,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 392, 320,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 456, 320,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 520, 320,
                       kFoTargetFileStream),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "fileobject-volume", 328,
                       320, kFoTargetVolume),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "fileobject-volume", 392, 320,
                       kFoTargetVolume),
};

// Event 7012 (REG_LOAD_KEY, 320B):
// +0 RegistryKeyObjectConfig, +256 FileAccessTokenConfig (+264 Token).
inline constexpr std::array kRegLoadKeySlots{
    MakeDomainBlobSlot(kFilterCtorRegistryKeyObject, "registry-key-object",
                       "target", 0),
    MakeDomainBlobSlot(kFilterCtorRegistryKey, "registry", "target", 64),
    MakeDomainBlobSlot(kFilterCtorKtm, "ktm", "target", 128),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 256),
};

// Event 8000 (OB_CREATE_HANDLE, 576B):
// TargetObjectTag at +0: {0=None, 1=Thread, 2=Process, 10=Desktop},
// union at +8 (*+8 == 0 ModeFlags), Filter at +16, Query at +56/+64.
inline constexpr std::array kObCreateHandleSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "target", 8, 0, 1),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 8, 0, 2),
    MakeDomainBlobSlot(kFilterCtorDesktop, "desktop", "target", 8, 0, 10),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 72, 0, 2),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 136, 0,
                       2),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 200, 0, 2),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 264, 0, 2),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 328, 0, 2),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "target-thread", 72, 0,
                       1),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target-thread-process",
                       136, 0, 1),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target-thread-process", 200,
                       0, 1),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "target-thread-image", 264, 0, 1),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target-thread-image", 328, 0,
                       1),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target-thread-image", 392,
                       0, 1),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target-thread-image", 456, 0,
                       1),
};

// Event 8001 (OB_DUPLICATE_HANDLE, 1360B):
// Target union at +8 (tag {1,2,10} at +0) + SourceProcess at +528 + TargetProcess at +920.
inline constexpr std::array kObDuplicateHandleSlots{
    MakeDomainBlobSlot(kFilterCtorThread, "thread", "target", 8, 0, 1),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target", 8, 0, 2),
    MakeDomainBlobSlot(kFilterCtorDesktop, "desktop", "target", 8, 0, 10),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "source", 528),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target-process", 920),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target", 72, 0, 2),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "target", 136, 0,
                       2),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target", 200, 0, 2),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target", 264, 0, 2),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target", 328, 0, 2),
    MakeDomainBlobSlot(kFilterCtorToken, "thread-token", "target-thread", 72, 0,
                       1),
    MakeDomainBlobSlot(kFilterCtorProcess, "process", "target-thread-process",
                       136, 0, 1),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target-thread-process", 200,
                       0, 1),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "target-thread-image", 264, 0, 1),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target-thread-image", 328, 0,
                       1),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target-thread-image", 392,
                       0, 1),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target-thread-image", 456, 0,
                       1),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "source", 592),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream", "source-image",
                       656),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "source-image", 720),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "source-image", 784),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "source-image", 848),
    MakeDomainBlobSlot(kFilterCtorToken, "token", "target-process", 984),
    MakeDomainBlobSlot(kFilterCtorFileStream, "filestream",
                       "target-process-image", 1048),
    MakeDomainBlobSlot(kFilterCtorFile, "file", "target-process-image", 1112),
    MakeDomainBlobSlot(kFilterCtorVolume, "volume", "target-process-image",
                       1176),
    MakeDomainBlobSlot(kFilterCtorDisk, "disk", "target-process-image", 1240),
};

// FFI 3 ValueSlotSpec tables for standalone ESP_*_CONFIG fields.
inline constexpr std::array<ValueSlotSpec, 0> kNoValueSlots{};

inline constexpr std::array kThreadCreateValueSlots{
    ValueSlotSpec{"Flags", 520, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kProcessCreateValueSlots{
    ValueSlotSpec{"OriginalCommandLine", 784, EspComparisonType::String,
                  ValueConfigKind::String},
};

inline constexpr std::array kProcessLoadImageValueSlots{
    ValueSlotSpec{"ImageBase", 784, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ImageBaseBasic", 800, EspComparisonType::MemoryAddressBasic,
                  ValueConfigKind::MemoryAddressBasic},
    ValueSlotSpec{"ImageBaseMappedFilePath", 824, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"ImagePath", 824, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"ImageSize", 848, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Properties", 864, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kIoBaseValueSlots{
    ValueSlotSpec{"IoFlags", 0, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"IrpFlags", 1320, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"OperationFlags", 1336, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"RequestorModeIsKernelMode", 1352, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"IoPriorityHint", 1368, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kFoCreateValueSlots{
    ValueSlotSpec{"IoFlags", 0, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"DesiredAccess", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateOptions", 1400, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateDisposition", 1416, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"FileAttributes", 1432, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ShareAccess", 1448, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AllocationSize", 1464, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"EcpList", 1480, EspComparisonType::EcpList,
                  ValueConfigKind::EcpList},
    ValueSlotSpec{"RemoteClient.IsPresent", 1504, EspComparisonType::Bool,
                  ValueConfigKind::Bool, 1584},
    ValueSlotSpec{"RemoteClient.ShareName", 1520, EspComparisonType::String,
                  ValueConfigKind::String, 1584},
    ValueSlotSpec{"RemoteClient.UserSid", 1544, EspComparisonType::Sid,
                  ValueConfigKind::Sid, 1584},
    ValueSlotSpec{"RemoteClient.IpAddress", 1568,
                  EspComparisonType::NetworkIpAddress,
                  ValueConfigKind::NetworkIpAddress, 1584},
    ValueSlotSpec{"RemoteClient.Port", 1576, EspComparisonType::NetworkPort,
                  ValueConfigKind::NetworkPort, 1584},
    ValueSlotSpec{"AccessState.Flags", 1592, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.RemainingDesiredAccess", 1608,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.PreviouslyGrantedAccess", 1624,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.OriginalGrantedAccess", 1640,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.SecurityDescriptor", 1656,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
    ValueSlotSpec{"CreateOutcome", 1744, EspComparisonType::Integer,
                  ValueConfigKind::Integer, kNoSlotOffset, true},
};

inline constexpr std::array kFoOpenValueSlots{
    ValueSlotSpec{"DesiredAccess", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateOptions", 1400, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateDisposition", 1416, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"FileAttributes", 1432, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ShareAccess", 1448, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"EcpList", 1464, EspComparisonType::EcpList,
                  ValueConfigKind::EcpList},
    ValueSlotSpec{"RemoteClient.IsPresent", 1488, EspComparisonType::Bool,
                  ValueConfigKind::Bool, 1568},
    ValueSlotSpec{"RemoteClient.ShareName", 1504, EspComparisonType::String,
                  ValueConfigKind::String, 1568},
    ValueSlotSpec{"RemoteClient.UserSid", 1528, EspComparisonType::Sid,
                  ValueConfigKind::Sid, 1568},
    ValueSlotSpec{"RemoteClient.IpAddress", 1552,
                  EspComparisonType::NetworkIpAddress,
                  ValueConfigKind::NetworkIpAddress, 1568},
    ValueSlotSpec{"RemoteClient.Port", 1560, EspComparisonType::NetworkPort,
                  ValueConfigKind::NetworkPort, 1568},
    ValueSlotSpec{"AccessState.Flags", 1576, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.RemainingDesiredAccess", 1592,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.PreviouslyGrantedAccess", 1608,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.OriginalGrantedAccess", 1624,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.SecurityDescriptor", 1640,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
};

inline constexpr std::array kFoReadValueSlots{
    ValueSlotSpec{"ReadRange", 1384, EspComparisonType::ByteRange,
                  ValueConfigKind::ByteRange},
};

inline constexpr std::array kFoWriteValueSlots{
    ValueSlotSpec{"WriteRange", 1384, EspComparisonType::ByteRange,
                  ValueConfigKind::ByteRange},
    ValueSlotSpec{"WriteBufferSize", 1408, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"WriteBuffer", 1424, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
};

inline constexpr std::array kFsCreateSectionValueSlots{
    ValueSlotSpec{"PageProtection", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Flags", 1400, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"DesiredReadAlignment", 1416, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kFsQueryInfoValueSlots{
    ValueSlotSpec{"InformationClass", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kFsSetInfoValueSlots{
    ValueSlotSpec{"InformationClass", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ReplaceIfExists", 1792, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"AdvanceOnly", 1808, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"InformationBufferSize", 1824, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InformationBuffer", 1840, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
};

inline constexpr std::array kFsSetSecurityValueSlots{
    ValueSlotSpec{"SecurityInformation", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"SecurityDescriptor", 1400,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
};

inline constexpr std::array kFsQueryDirValueSlots{
    ValueSlotSpec{"FileNameMatch", 1384, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"SearchPattern", 1384, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"InformationClass", 1408, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kFsFsctlValueSlots{
    ValueSlotSpec{"ControlCode", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InputBufferSize", 1400, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InputBuffer", 1416, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
};

inline constexpr std::array kFsSetEaValueSlots{
    ValueSlotSpec{"ExtendedAttributes", 1384, EspComparisonType::EaList,
                  ValueConfigKind::EaList},
    ValueSlotSpec{"EaFilter", 1384, EspComparisonType::EaList,
                  ValueConfigKind::EaList},
};

inline constexpr std::array kFsQueryOpenValueSlots{
    ValueSlotSpec{"InformationClass", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"IsBindLink", 1400, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
};

inline constexpr std::array kFsLockValueSlots{
    ValueSlotSpec{"LockRange", 1384, EspComparisonType::ByteRange,
                  ValueConfigKind::ByteRange},
    ValueSlotSpec{"Key", 1408, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"FailImmediately", 1816, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"ExclusiveLock", 1832, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
};

inline constexpr std::array kFsUnlockValueSlots{
    ValueSlotSpec{"UnlockType", 1384, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"LockRange", 1400, EspComparisonType::ByteRange,
                  ValueConfigKind::ByteRange},
    ValueSlotSpec{"Key", 1424, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kVolumeMountValueSlots{
    ValueSlotSpec{"DeviceType", 1512, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kVolumeFsctlValueSlots{
    ValueSlotSpec{"ControlCode", 1512, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InputBufferSize", 1528, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InputBuffer", 1544, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
};

inline constexpr std::array kPipeCreateValueSlots{
    ValueSlotSpec{"DesiredAccess", 1448, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateOptions", 1464, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ShareAccess", 1480, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"NamedPipeType", 1496, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ReadMode", 1512, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.Flags", 1528, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.RemainingDesiredAccess", 1544,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.PreviouslyGrantedAccess", 1560,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.OriginalGrantedAccess", 1576,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.SecurityDescriptor", 1592,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
};

inline constexpr std::array kMailslotCreateValueSlots{
    ValueSlotSpec{"DesiredAccess", 1448, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CreateOptions", 1464, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ShareAccess", 1480, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.Flags", 1496, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.RemainingDesiredAccess", 1512,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.PreviouslyGrantedAccess", 1528,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.OriginalGrantedAccess", 1544,
                  EspComparisonType::Integer, ValueConfigKind::Integer},
    ValueSlotSpec{"AccessState.SecurityDescriptor", 1560,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
};

inline constexpr std::array kRegCreateKeyValueSlots{
    ValueSlotSpec{"CreateOptions", 64, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Class", 80, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"SecurityDescriptor", 104,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
    ValueSlotSpec{"DesiredAccess", 128, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"GrantedAccess", 144, EspComparisonType::Integer,
                  ValueConfigKind::Integer, kNoSlotOffset, true},
    ValueSlotSpec{"Wow64Flags", 160, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Attributes", 176, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegOpenKeyValueSlots{
    ValueSlotSpec{"Options", 64, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"DesiredAccess", 80, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"GrantedAccess", 96, EspComparisonType::Integer,
                  ValueConfigKind::Integer, kNoSlotOffset, true},
    ValueSlotSpec{"Wow64Flags", 112, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Attributes", 128, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegSetValueSlots{
    ValueSlotSpec{"ValueName", 192, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"OldData.DataType", 216, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 272},
    ValueSlotSpec{"OldData.DataSize", 232, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 272},
    ValueSlotSpec{"OldData.Data", 248, EspComparisonType::RegData,
                  ValueConfigKind::RegData, 272},
    ValueSlotSpec{"NewData.DataType", 280, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 336},
    ValueSlotSpec{"NewData.DataSize", 296, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 336},
    ValueSlotSpec{"NewData.Data", 312, EspComparisonType::RegData,
                  ValueConfigKind::RegData, 336},
    ValueSlotSpec{"NewData", 312, EspComparisonType::RegData,
                  ValueConfigKind::RegData, 336},
};

inline constexpr std::array kRegDeleteValueSlots{
    ValueSlotSpec{"ValueName", 192, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"Data.DataType", 216, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 272},
    ValueSlotSpec{"Data.DataSize", 232, EspComparisonType::Integer,
                  ValueConfigKind::Integer, 272},
    ValueSlotSpec{"Data", 248, EspComparisonType::RegData,
                  ValueConfigKind::RegData, 272},
};

inline constexpr std::array kRegRenameValueSlots{
    ValueSlotSpec{"NewName", 192, EspComparisonType::String,
                  ValueConfigKind::String},
};

inline constexpr std::array kRegReplaceValueSlots{
    ValueSlotSpec{"OldFilePath", 192, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"NewFilePath", 216, EspComparisonType::Path,
                  ValueConfigKind::Path},
};

inline constexpr std::array kRegHiveFlagsValueSlots{
    ValueSlotSpec{"Flags", 584, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"Format", 584, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegSetSecurityValueSlots{
    ValueSlotSpec{"SecurityInformation", 192, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"SecurityDescriptor", 208,
                  EspComparisonType::SecurityDescriptor,
                  ValueConfigKind::SecurityDescriptor},
};

inline constexpr std::array kRegQueryKeyValueSlots{
    ValueSlotSpec{"InformationClass", 192, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegQueryValueSlots{
    ValueSlotSpec{"ValueName", 192, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"InformationClass", 216, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegLoadValueSlots{
    ValueSlotSpec{"RootKeyName", 192, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"SourceFilePath", 216, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"DesiredAccess", 240, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kRegEnumValueSlots{
    ValueSlotSpec{"Index", 192, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"InformationClass", 208, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kObCreateValueSlots{
    ValueSlotSpec{"KernelHandle", 528, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"DesiredAccess", 544, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"OriginalDesiredAccess", 560, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kObDuplicateValueSlots{
    ValueSlotSpec{"KernelHandle", 1312, EspComparisonType::Bool,
                  ValueConfigKind::Bool},
    ValueSlotSpec{"DesiredAccess", 1328, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"OriginalDesiredAccess", 1344, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

inline constexpr std::array kBootLoadDriverValueSlots{
    ValueSlotSpec{"ImageFlags", 0, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ImagePath", 16, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"RegistryPath", 40, EspComparisonType::Path,
                  ValueConfigKind::Path},
    ValueSlotSpec{"CertificatePublisher", 64, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"CertificateIssuer", 88, EspComparisonType::String,
                  ValueConfigKind::String},
    ValueSlotSpec{"ImageHashSize", 112, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ImageHash", 128, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
    ValueSlotSpec{"CertificateThumbprintSize", 152, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"CertificateThumbprint", 168, EspComparisonType::Binary,
                  ValueConfigKind::Binary},
    ValueSlotSpec{"ImageHashAlgorithm", 192, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
    ValueSlotSpec{"ThumbprintHashAlgorithm", 208, EspComparisonType::Integer,
                  ValueConfigKind::Integer},
};

struct EventSchemaEntry {
  std::uint32_t event_type;
  std::string_view official_name;
  std::string_view pascal_name;
  std::string_view snake_name;
  std::size_t blob_size;
  std::uint32_t caps_mask;
  std::uint8_t boot_support;  // 0=none, 1=registry early-boot, 2=mandatory early-boot (9000)
  std::uint32_t modify_type;
  std::span<const ObjectSlotSpec> object_slots;
  std::span<const ValueSlotSpec> value_slots;
};

// Complete 47-entry EventSchema table (0 = NONE + 46 active events).
inline constexpr std::array<EventSchemaEntry, 47> kEventSchemas{{
    {0, "ESP_EVENT_TYPE_NONE", "None", "none", 0, 0x00, 0, 0, kNoObjectSlots,
     kNoValueSlots},
    {1, "ESP_EVENT_TYPE_THREAD_CREATE", "ThreadCreate", "thread_create", 536,
     0x01, 0, 0, kThreadEventSlots, kThreadCreateValueSlots},
    {2, "ESP_EVENT_TYPE_THREAD_START", "ThreadStart", "thread_start", 520, 0x01,
     0, 0, kThreadEventSlots, kNoValueSlots},
    {3, "ESP_EVENT_TYPE_THREAD_TERMINATE", "ThreadTerminate",
     "thread_terminate", 520, 0x01, 0, 0, kThreadEventSlots, kNoValueSlots},
    {1000, "ESP_EVENT_TYPE_PROCESS_CREATE", "ProcessCreate", "process_create",
     1328, 0x03, 0, 0, kProcessCreateSlots, kProcessCreateValueSlots},
    {1001, "ESP_EVENT_TYPE_PROCESS_TERMINATE", "ProcessTerminate",
     "process_terminate", 392, 0x01, 0, 0, kProcessTerminateSlots,
     kNoValueSlots},
    {1002, "ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE", "ProcessLoadImage",
     "process_load_image", 880, 0x01, 0, 0, kProcessLoadImageSlots,
     kProcessLoadImageValueSlots},
    {2000, "ESP_EVENT_TYPE_FO_CREATE", "FoCreate", "fo_create", 1760, 0x1B, 0,
     3, kFoCreateSlots, kFoCreateValueSlots},
    {2001, "ESP_EVENT_TYPE_FO_OPEN", "FoOpen", "fo_open", 1728, 0x03, 0, 0,
     kFoOpenSlots, kFoOpenValueSlots},
    {2002, "ESP_EVENT_TYPE_FO_READ", "FoRead", "fo_read", 1408, 0x0B, 0, 0,
     kIoCommonSlots, kFoReadValueSlots},
    {2003, "ESP_EVENT_TYPE_FO_WRITE", "FoWrite", "fo_write", 1448, 0x0B, 0, 0,
     kIoCommonSlots, kFoWriteValueSlots},
    {2004, "ESP_EVENT_TYPE_FO_CLEANUP", "FoCleanup", "fo_cleanup", 1384, 0x09,
     0, 0, kIoCommonSlots, kIoBaseValueSlots},
    {3000, "ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION", "FsCreateFileSection",
     "fs_create_file_section", 1432, 0x0B, 0, 0, kIoCommonSlots,
     kFsCreateSectionValueSlots},
    {3001, "ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION", "FsQueryFileInformation",
     "fs_query_file_information", 1400, 0x0B, 0, 0, kIoCommonSlots,
     kFsQueryInfoValueSlots},
    {3002, "ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION", "FsSetFileInformation",
     "fs_set_file_information", 1864, 0x0B, 0, 0, kFsSetFileInfoSlots,
     kFsSetInfoValueSlots},
    {3003, "ESP_EVENT_TYPE_FS_SET_FILE_SECURITY", "FsSetFileSecurity",
     "fs_set_file_security", 1424, 0x0B, 0, 0, kIoCommonSlots,
     kFsSetSecurityValueSlots},
    {3004, "ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION",
     "FsQueryDirectoryInformation", "fs_query_directory_information", 1424,
     0x0B, 0, 0, kIoCommonSlots, kFsQueryDirValueSlots},
    {3005, "ESP_EVENT_TYPE_FS_FSCTL_FILE", "FsFsctlFile", "fs_fsctl_file", 1440,
     0x0B, 0, 0, kIoCommonSlots, kFsFsctlValueSlots},
    {3006, "ESP_EVENT_TYPE_FS_SET_EA", "FsSetEa", "fs_set_ea", 1400, 0x0B, 0, 0,
     kIoCommonSlots, kFsSetEaValueSlots},
    {3007, "ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE", "FsQueryOpenFile",
     "fs_query_open_file", 1416, 0x19, 0, 4, kIoCommonSlots,
     kFsQueryOpenValueSlots},
    {3008, "ESP_EVENT_TYPE_FS_LOCK_FILE", "FsLockFile", "fs_lock_file", 1848,
     0x0B, 0, 0, kFsLockFileSlots, kFsLockValueSlots},
    {3009, "ESP_EVENT_TYPE_FS_UNLOCK_FILE", "FsUnlockFile", "fs_unlock_file",
     1832, 0x09, 0, 0, kFsUnlockFileSlots, kFsUnlockValueSlots},
    {3010, "ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT", "KtmTransactionCommit",
     "ktm_transaction_commit", 64, 0x01, 0, 0, kKtmEventSlots, kNoValueSlots},
    {3011, "ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK", "KtmTransactionRollback",
     "ktm_transaction_rollback", 64, 0x01, 0, 0, kKtmEventSlots, kNoValueSlots},
    {4000, "ESP_EVENT_TYPE_VOLUME_MOUNT", "VolumeMount", "volume_mount", 1528,
     0x0B, 0, 0, kVolumeIoEventSlots, kVolumeMountValueSlots},
    {4001, "ESP_EVENT_TYPE_VOLUME_DISMOUNT", "VolumeDismount",
     "volume_dismount", 128, 0x01, 0, 0, kVolumeDismountSlots, kNoValueSlots},
    {4002, "ESP_EVENT_TYPE_VOLUME_FSCTL", "VolumeFsctl", "volume_fsctl", 1568,
     0x0B, 0, 0, kVolumeIoEventSlots, kVolumeFsctlValueSlots},
    {5000, "ESP_EVENT_TYPE_PIPE_CREATE", "PipeCreate", "pipe_create", 1680,
     0x0B, 0, 0, kPipeCreateSlots, kPipeCreateValueSlots},
    {6000, "ESP_EVENT_TYPE_MAILSLOT_CREATE", "MailslotCreate",
     "mailslot_create", 1648, 0x0B, 0, 0, kMailslotCreateSlots,
     kMailslotCreateValueSlots},
    {7000, "ESP_EVENT_TYPE_REG_CREATE_KEY", "RegCreateKey", "reg_create_key",
     384, 0x1B, 1, 0, kRegCreateKeySlots, kRegCreateKeyValueSlots},
    {7001, "ESP_EVENT_TYPE_REG_OPEN_KEY", "RegOpenKey", "reg_open_key", 336,
     0x1B, 1, 0, kRegOpenKeySlots, kRegOpenKeyValueSlots},
    {7002, "ESP_EVENT_TYPE_REG_DELETE_KEY", "RegDeleteKey", "reg_delete_key",
     192, 0x0B, 1, 0, kRegHandleCommonSlots, kNoValueSlots},
    {7003, "ESP_EVENT_TYPE_REG_SET_VALUE_KEY", "RegSetValueKey",
     "reg_set_value_key", 344, 0x0B, 1, 0, kRegHandleCommonSlots,
     kRegSetValueSlots},
    {7004, "ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY", "RegDeleteValueKey",
     "reg_delete_value_key", 280, 0x0B, 1, 0, kRegHandleCommonSlots,
     kRegDeleteValueSlots},
    {7005, "ESP_EVENT_TYPE_REG_RENAME_KEY", "RegRenameKey", "reg_rename_key",
     216, 0x0B, 1, 0, kRegHandleCommonSlots, kRegRenameValueSlots},
    {7006, "ESP_EVENT_TYPE_REG_REPLACE_KEY", "RegReplaceKey", "reg_replace_key",
     240, 0x0B, 1, 0, kRegHandleCommonSlots, kRegReplaceValueSlots},
    {7007, "ESP_EVENT_TYPE_REG_RESTORE_KEY", "RegRestoreKey", "reg_restore_key",
     600, 0x0B, 1, 0, kRegHiveFileSlots, kRegHiveFlagsValueSlots},
    {7008, "ESP_EVENT_TYPE_REG_SET_KEY_SECURITY", "RegSetKeySecurity",
     "reg_set_key_security", 232, 0x0B, 1, 0, kRegHandleCommonSlots,
     kRegSetSecurityValueSlots},
    {7009, "ESP_EVENT_TYPE_REG_QUERY_KEY", "RegQueryKey", "reg_query_key", 208,
     0x0B, 1, 0, kRegHandleCommonSlots, kRegQueryKeyValueSlots},
    {7010, "ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY", "RegQueryValueKey",
     "reg_query_value_key", 232, 0x0B, 1, 0, kRegHandleCommonSlots,
     kRegQueryValueSlots},
    {7011, "ESP_EVENT_TYPE_REG_SAVE_KEY", "RegSaveKey", "reg_save_key", 600,
     0x0B, 1, 0, kRegHiveFileSlots, kRegHiveFlagsValueSlots},
    {7012, "ESP_EVENT_TYPE_REG_LOAD_KEY", "RegLoadKey", "reg_load_key", 320,
     0x0B, 1, 0, kRegLoadKeySlots, kRegLoadValueSlots},
    {7013, "ESP_EVENT_TYPE_REG_ENUM_KEY", "RegEnumKey", "reg_enum_key", 224,
     0x0B, 1, 0, kRegHandleCommonSlots, kRegEnumValueSlots},
    {7014, "ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY", "RegEnumValueKey",
     "reg_enum_value_key", 224, 0x0B, 1, 0, kRegHandleCommonSlots,
     kRegEnumValueSlots},
    {8000, "ESP_EVENT_TYPE_OB_CREATE_HANDLE", "ObCreateHandle",
     "ob_create_handle", 576, 0x19, 0, 1, kObCreateHandleSlots,
     kObCreateValueSlots},
    {8001, "ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE", "ObDuplicateHandle",
     "ob_duplicate_handle", 1360, 0x19, 0, 2, kObDuplicateHandleSlots,
     kObDuplicateValueSlots},
    {9000, "ESP_EVENT_TYPE_BOOT_LOAD_DRIVER", "BootLoadDriver",
     "boot_load_driver", 224, 0x07, 2, 0, kNoObjectSlots,
     kBootLoadDriverValueSlots},
}};

[[nodiscard]] constexpr const EventSchemaEntry* FindEventSchema(
    std::uint32_t event_type) noexcept {
  for (const EventSchemaEntry& entry : kEventSchemas) {
    if (entry.event_type == event_type) {
      return &entry;
    }
  }
  return nullptr;
}

[[nodiscard]] constexpr bool ValidateAllEventSchemaInvariants() noexcept {
  std::size_t block_count = 0;
  for (const EventSchemaEntry& entry : kEventSchemas) {
    if (entry.blob_size > kFoIoConfigSize) {
      return false;
    }
    if (entry.event_type != 0 && !IsSparseEventType(entry.event_type)) {
      return false;
    }
    if (entry.event_type != 0 &&
        entry.caps_mask != EventCapabilitiesMask(entry.event_type)) {
      return false;
    }
    if ((entry.caps_mask & kEventCapBlock) != 0u) {
      ++block_count;
    }
    for (const ObjectSlotSpec& slot : entry.object_slots) {
      if (slot.query_ptr_offset + 8 > entry.blob_size) {
        return false;
      }
    }
  }
  return block_count == 33;
}

static_assert(kEventSchemas.size() == 47,
              "EventSchema must cover 0 + all 46 active sparse event IDs");
static_assert(ValidateAllEventSchemaInvariants(),
              "All 47 EventSchema entries must fit FoIoConfigBlob and yield 33 BLOCK events");
static_assert(FindEventSchema(0)->blob_size == 0);
static_assert(FindEventSchema(1)->blob_size == 536);
static_assert(FindEventSchema(1000)->blob_size == 1328);
static_assert(FindEventSchema(2000)->blob_size == 1760);
static_assert(FindEventSchema(3002)->blob_size == 1864);
static_assert(FindEventSchema(5000)->blob_size == 1680);
static_assert(FindEventSchema(6000)->blob_size == 1648);
static_assert(FindEventSchema(7000)->blob_size == 384);
static_assert(FindEventSchema(7003)->blob_size == 344);
static_assert(FindEventSchema(8000)->blob_size == 576);
static_assert(FindEventSchema(8001)->blob_size == 1360);
static_assert(FindEventSchema(9000)->blob_size == 224);

// Resolves official ESP_EVENT_TYPE_*, PascalCase, snake_case, and established
// XML corpus event names across all 46 active events (plus explicit "none" -> 0).
// Returns std::nullopt on unknown event names so RuleParser fails closed.
[[nodiscard]] constexpr std::optional<std::uint32_t> ResolveEventTypeByName(
    std::string_view name) noexcept {
  if (name.empty()) {
    return std::nullopt;
  }
  for (const EventSchemaEntry& entry : kEventSchemas) {
    if (EqualsAsciiCaseInsensitive(name, entry.official_name) ||
        EqualsIdentifierNormalized(name, entry.pascal_name) ||
        EqualsIdentifierNormalized(name, entry.snake_name)) {
      return entry.event_type;
    }
  }
  // Concise XML corpus aliases across existing rules/*.xml fixtures.
  if (EqualsIdentifierNormalized(name, "loadimage") ||
      EqualsIdentifierNormalized(name, "imageload")) {
    return kEventProcessLoadImage;
  }
  if (EqualsIdentifierNormalized(name, "filecreate")) {
    return kEventFoCreate;
  }
  if (EqualsIdentifierNormalized(name, "fileopen")) {
    return kEventFoOpen;
  }
  if (EqualsIdentifierNormalized(name, "fileread")) {
    return kEventFoRead;
  }
  if (EqualsIdentifierNormalized(name, "filewrite")) {
    return kEventFoWrite;
  }
  if (EqualsIdentifierNormalized(name, "filecleanup")) {
    return kEventFoCleanup;
  }
  if (EqualsIdentifierNormalized(name, "fslock") ||
      EqualsIdentifierNormalized(name, "filelock")) {
    return kEventFsLockFile;
  }
  if (EqualsIdentifierNormalized(name, "fsunlock") ||
      EqualsIdentifierNormalized(name, "fileunlock")) {
    return kEventFsUnlockFile;
  }
  if (EqualsIdentifierNormalized(name, "fsqueryopen") ||
      EqualsIdentifierNormalized(name, "filequeryopen")) {
    return kEventFsQueryOpenFile;
  }
  if (EqualsIdentifierNormalized(name, "ktmcommit")) {
    return kEventKtmTransactionCommit;
  }
  if (EqualsIdentifierNormalized(name, "ktmrollback")) {
    return kEventKtmTransactionRollback;
  }
  return std::nullopt;
}

[[nodiscard]] constexpr const ValueSlotSpec* ResolveEventValueSlot(
    std::uint32_t event_type, std::string_view field_name,
    EspComparisonType fallback_cmp = EspComparisonType::None) noexcept {
  const EventSchemaEntry* schema = FindEventSchema(event_type);
  if (schema == nullptr) {
    return nullptr;
  }
  if (!field_name.empty()) {
    for (const ValueSlotSpec& slot : schema->value_slots) {
      if (EqualsIdentifierNormalized(field_name, slot.name)) {
        return &slot;
      }
    }
    // All 19 minifilter I/O events embed ESP_IO_OPERATION_CONFIG at +0,
    // exposing IoFlags (+0), IrpFlags (+1320), OperationFlags (+1336),
    // RequestorModeIsKernelMode (+1352), and IoPriorityHint (+1368).
    if (NeedsTypedIoConfig(event_type)) {
      for (const ValueSlotSpec& slot : kIoBaseValueSlots) {
        if (EqualsIdentifierNormalized(field_name, slot.name)) {
          return &slot;
        }
      }
    }
    return nullptr;
  }
  if (fallback_cmp == EspComparisonType::None) {
    return nullptr;
  }
  // If field_name was omitted on an FFI 3 filter, succeed only when the event
  // has a unique value slot for that comparison type.
  const ValueSlotSpec* match = nullptr;
  for (const ValueSlotSpec& slot : schema->value_slots) {
    if (slot.comparison_type == fallback_cmp) {
      if (match != nullptr && match->filter_offset != slot.filter_offset) {
        return nullptr;  // Ambiguous without explicit field="..."
      }
      match = &slot;
    }
  }
  if (NeedsTypedIoConfig(event_type)) {
    for (const auto& slot : kIoBaseValueSlots) {
      if (slot.comparison_type != fallback_cmp) {
        continue;
      }
      if (match != nullptr && match->filter_offset != slot.filter_offset) {
        return nullptr;
      }
      match = &slot;
    }
  }
  return match;
}

}  // namespace esptool::esp
