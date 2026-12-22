#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "esp/EspComparandEncode.h"
#include "esp/EspEventConfigAbi.h"
#include "esp/EspEventSchema.h"
#include "esp/EspFilterAttach.h"
#include "esp/EspMemoryView.h"
#include "esp/EspNtPath.h"
#include "esp/EspSession.h"
#include "esp/EspStatus.h"
#include "util/Log.h"
#include "util/StrHelpers.h"

namespace esptool::esp {
namespace {

class ScopedFilterGuard {
 public:
  ScopedFilterGuard() = default;
  ScopedFilterGuard(Filter handle, CloseFilterFn closer) noexcept
      : handle_(handle), closer_(closer) {}
  ~ScopedFilterGuard() { Reset(); }

  ScopedFilterGuard(const ScopedFilterGuard&) = delete;
  ScopedFilterGuard& operator=(const ScopedFilterGuard&) = delete;

  ScopedFilterGuard(ScopedFilterGuard&& other) noexcept
      : handle_(other.Release()), closer_(other.closer_) {}
  ScopedFilterGuard& operator=(ScopedFilterGuard&& other) noexcept {
    if (this != &other) {
      Reset();
      closer_ = other.closer_;
      handle_ = other.Release();
    }
    return *this;
  }

  void Reset(Filter next = {}) noexcept {
    if (handle_ && closer_ != nullptr) {
      closer_(AsSharedWrapper(handle_));
    }
    handle_ = next;
  }

  [[nodiscard]] Filter Get() const noexcept { return handle_; }
  [[nodiscard]] Filter Release() noexcept {
    Filter out = handle_;
    handle_.reset();
    return out;
  }

 private:
  Filter handle_{};
  CloseFilterFn closer_ = nullptr;
};

template <class T, std::size_t N>
void WriteSlotQueryArray(FoIoConfigBlob& blob, const ObjectSlotSpec& slot,
                         const T (&ids)[N]) noexcept {
  if (slot.include_offset != kNoSlotOffset) {
    WriteU32At(blob.bytes, slot.include_offset, kCfgIncludeEnabled);
  }
  WriteU32At(blob.bytes, slot.query_count_offset, static_cast<std::uint32_t>(N));
  WritePtrAt(blob.bytes, slot.query_ptr_offset, ids);
}

void BindConfigBlob(RuleDescriptor& descriptor, FoIoConfigBlob& blob) noexcept {
  WritePtrAt(&descriptor, kRuleEventConfigPtrOffset, blob.bytes);
}

[[nodiscard]] std::uint32_t ReadU32At(const void* base,
                                      std::size_t offset) noexcept {
  std::uint32_t val = 0;
  std::memcpy(&val, static_cast<const std::byte*>(base) + offset, sizeof(val));
  return val;
}

[[nodiscard]] void* ReadPtrAt(const void* base, std::size_t offset) noexcept {
  void* ptr = nullptr;
  std::memcpy(&ptr, static_cast<const std::byte*>(base) + offset, sizeof(ptr));
  return ptr;
}

// Ensures union discriminant at `union_tag_offset` is compatible and written,
// failing closed if two predicates on the same rule demand conflicting union
// variants (e.g. ObCreateHandle Thread=1 and Desktop=10 simultaneously).
[[nodiscard]] bool ApplyUnionTag(FoIoConfigBlob& blob,
                                 std::size_t union_tag_offset,
                                 std::uint32_t union_tag_value) noexcept {
  if (union_tag_offset == kNoSlotOffset || union_tag_value == 0) {
    return true;
  }
  const std::uint32_t existing = ReadU32At(blob.bytes, union_tag_offset);
  if (existing != 0 && existing != union_tag_value) {
    return false;
  }
  WriteU32At(blob.bytes, union_tag_offset, union_tag_value);
  return true;
}

// Propagates IncludeInNotification == 1 up nested ESP_<DOMAIN>_CONFIG chains
// (including recursive parent_process_config pointers and RuleDescriptor actor
// slots) so child queries/inclusions are never orphaned beneath an excluded
// parent.
void PropagateProcessPtrInclusions(EspProcessConfigRaw* proc,
                                   unsigned depth_guard = 0) noexcept {
  if (proc == nullptr || depth_guard > 16u) {
    return;
  }
  if (proc->image_file_config.file_config.volume_config.disk_config
          .object_config.include_in_notification != 0u) {
    proc->image_file_config.file_config.volume_config.base.object_config
        .include_in_notification = 1u;
  }
  if (proc->image_file_config.file_config.volume_config.base.object_config
          .include_in_notification != 0u) {
    proc->image_file_config.file_config.base.object_config
        .include_in_notification = 1u;
  }
  if (proc->image_file_config.file_config.base.object_config
          .include_in_notification != 0u) {
    proc->image_file_config.base.object_config.include_in_notification = 1u;
  }
  if (proc->parent_process_config != nullptr) {
    auto* parent = const_cast<EspProcessConfigRaw*>(proc->parent_process_config);
    PropagateProcessPtrInclusions(parent, depth_guard + 1u);
    if (parent->base.object_config.include_in_notification != 0u) {
      proc->base.object_config.include_in_notification = 1u;
    }
  }
  if (proc->token_config.object_config.include_in_notification != 0u ||
      proc->image_file_config.base.object_config.include_in_notification !=
          0u) {
    proc->base.object_config.include_in_notification = 1u;
  }
}

void PropagateNestedDomainInclusions(std::uint32_t event_type,
                                     RuleDescriptor& descriptor,
                                     FoIoConfigBlob* blob) noexcept {
  auto propagate_process_at = [&](void* base, std::size_t proc_base) noexcept {
    EspProcessConfigRaw* proc = nullptr;
    auto* raw_ptr = static_cast<std::uint8_t*>(base) + proc_base;
    // Propagate nested FileStream -> Process and parent_process_config chain.
    proc = reinterpret_cast<EspProcessConfigRaw*>(raw_ptr);
    PropagateProcessPtrInclusions(proc);
  };

  auto propagate_thread_at = [&](void* base, std::size_t thread_base) noexcept {
    propagate_process_at(base, thread_base + 128);
    if (ReadU32At(base, thread_base + 64 + kObjCfgIncludeRelOffset) != 0 ||
        ReadU32At(base, thread_base + 128 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(base, thread_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  // Always propagate RuleDescriptor actor slots (CurrentThreadConfig +160 and
  // CurrentProcessConfig +680), including their recursive parent chains.
  propagate_thread_at(&descriptor, 160);
  propagate_process_at(&descriptor, 680);

  if (blob == nullptr) {
    return;
  }

  auto propagate_file_stream_chain = [&](std::size_t stream_base) {
    const std::size_t file_base = stream_base + 64;
    const std::size_t vol_base = file_base + 64;
    const std::size_t disk_base = vol_base + 64;
    if (ReadU32At(blob->bytes, disk_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, vol_base + kObjCfgIncludeRelOffset, 1u);
    }
    if (ReadU32At(blob->bytes, vol_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, file_base + kObjCfgIncludeRelOffset, 1u);
    }
    if (ReadU32At(blob->bytes, file_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, stream_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_file_object = [&](std::size_t fo_base) {
    const std::uint32_t tag = ReadU32At(blob->bytes, fo_base + 128);
    const std::size_t union_base = fo_base + 136;
    if (tag == kFoTargetFileStream) {
      propagate_file_stream_chain(union_base);
      if (ReadU32At(blob->bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob->bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    } else if (tag == kFoTargetVolume) {
      if (ReadU32At(blob->bytes, union_base + 64 + kObjCfgIncludeRelOffset) !=
          0) {
        WriteU32At(blob->bytes, union_base + kObjCfgIncludeRelOffset, 1u);
      }
      if (ReadU32At(blob->bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob->bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    } else if (tag == kFoTargetPipe || tag == kFoTargetMailslot) {
      if (ReadU32At(blob->bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob->bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    }
    if (ReadU32At(blob->bytes, fo_base + 64 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_process = [&](std::size_t proc_base) {
    propagate_process_at(blob->bytes, proc_base);
  };

  auto propagate_thread = [&](std::size_t thread_base) {
    propagate_thread_at(blob->bytes, thread_base);
  };

  auto propagate_reg_key_obj = [&](std::size_t rko_base) {
    if (ReadU32At(blob->bytes, rko_base + 64 + kObjCfgIncludeRelOffset) != 0 ||
        ReadU32At(blob->bytes, rko_base + 128 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, rko_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  if (IsThreadEventType(event_type)) {
    propagate_thread(0);
  } else if (event_type == kEventProcessCreate) {
    propagate_process(0);
    propagate_file_object(392);
    propagate_thread(808);
  } else if (event_type == kEventProcessTerminate) {
    propagate_process(0);
  } else if (event_type == kEventProcessLoadImage) {
    propagate_process(0);
    propagate_file_object(392);
  } else if (NeedsTypedIoConfig(event_type)) {
    propagate_thread(kIoOpThreadConfigBase);
    propagate_process(kIoOpProcessConfigBase);
    if (event_type != kEventVolumeMount) {
      propagate_file_object(kIoOpFileObjectConfigBase);
    }
    if (event_type == kEventFsSetFileInformation) {
      propagate_file_object(1400);
    } else if (event_type == kEventFsLockFile) {
      propagate_process(1424);
    } else if (event_type == kEventFsUnlockFile) {
      propagate_process(1440);
    } else if (event_type == kEventVolumeMount ||
               event_type == kEventVolumeFsctl) {
      if (ReadU32At(blob->bytes, 1448 + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob->bytes, 1384 + kObjCfgIncludeRelOffset, 1u);
      }
    }
  } else if (event_type == kEventVolumeDismount) {
    if (ReadU32At(blob->bytes, 64 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob->bytes, kObjCfgIncludeRelOffset, 1u);
    }
  } else if (event_type == kEventRegCreateKey) {
    propagate_reg_key_obj(192);
  } else if (event_type == kEventRegOpenKey) {
    propagate_reg_key_obj(144);
  } else if (event_type >= kEventRegDeleteKey && event_type <= kEventRegMax) {
    propagate_reg_key_obj(0);
    if (event_type == kEventRegRestoreKey || event_type == kEventRegSaveKey) {
      propagate_file_object(192);
    }
  } else if (event_type == kEventObCreateHandle ||
             event_type == kEventObDuplicateHandle) {
    const std::uint32_t tag = ReadU32At(blob->bytes, 0);
    if (tag == 1) {
      propagate_thread(8);
    } else if (tag == 2) {
      propagate_process(8);
    }
    if (event_type == kEventObDuplicateHandle) {
      propagate_process(528);
      propagate_process(920);
    }
  }
}

void PopulateDefaultNotificationQueries(std::uint32_t event_type,
                                        FoIoConfigBlob& blob,
                                        const PropertyQueryStore& queries,
                                        bool early_boot) noexcept {
  if (early_boot) {
    if (event_type == kEventRegCreateKey || event_type == kEventRegOpenKey) {
      WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
      WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 2u);
      WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.registry_ids);
    } else if (event_type >= kEventRegDeleteKey && event_type <= kEventRegMax) {
      WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
      WriteU32At(blob.bytes, 64 + kObjCfgIncludeRelOffset, 1u);
      WriteU32At(blob.bytes, 64 + kObjCfgQueryCountRelOffset, 2u);
      WritePtrAt(blob.bytes, 64 + kObjCfgQueryPtrRelOffset,
                 queries.registry_ids);
    }
    return;
  }

  if (IsThreadEventType(event_type)) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 2u);
    WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.thread_ids);
    return;
  }
  if (event_type == kEventProcessCreate ||
      event_type == kEventProcessTerminate ||
      event_type == kEventProcessLoadImage) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 4u);
    WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.process_ids);
    return;
  }
  if (NeedsTypedIoConfig(event_type)) {
    WriteU32At(blob.bytes, kCfgThreadIncludeOffset, 1u);
    WriteU32At(blob.bytes, kCfgThreadQueryCountOffset, 2u);
    WritePtrAt(blob.bytes, kCfgThreadQueryPtrOffset, queries.thread_ids);

    WriteU32At(blob.bytes, kCfgProcessIncludeOffset, 1u);
    WriteU32At(blob.bytes, kCfgProcessQueryCountOffset, 4u);
    WritePtrAt(blob.bytes, kCfgProcessQueryPtrOffset, queries.process_ids);

    if (event_type != kEventVolumeMount) {
      WriteU32At(blob.bytes, kCfgFileObjectIncludeOffset, 1u);
    }
    if (IsFoIoEvent(event_type)) {
      WriteU32At(blob.bytes, kCfgFileObjectQueryCountOffset, 3u);
      WritePtrAt(blob.bytes, kCfgFileObjectQueryPtrOffset,
                 queries.file_object_ids);
    }
    if (event_type == kEventPipeCreate) {
      WriteU32At(blob.bytes, kCfgPipeCreateIncludeOffset, 1u);
      WriteU32At(blob.bytes, kCfgPipeCreateQueryCountOffset, 2u);
      WritePtrAt(blob.bytes, kCfgPipeCreateQueryPtrOffset, queries.pipe_ids);
    } else if (event_type == kEventMailslotCreate) {
      WriteU32At(blob.bytes, kCfgMailslotIncludeOffset, 1u);
      WriteU32At(blob.bytes, kCfgMailslotQueryCountOffset, 2u);
      WritePtrAt(blob.bytes, kCfgMailslotQueryPtrOffset, queries.mailslot_ids);
    } else if (event_type == kEventVolumeMount ||
               event_type == kEventVolumeFsctl) {
      WriteU32At(blob.bytes, 1384 + kObjCfgIncludeRelOffset, 1u);
      WriteU32At(blob.bytes, 1384 + kObjCfgQueryCountRelOffset, 2u);
      WritePtrAt(blob.bytes, 1384 + kObjCfgQueryPtrRelOffset,
                 queries.volume_ids);
    }
    return;
  }
  if (IsKtmEventType(event_type)) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 3u);
    WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.ktm_ids);
    return;
  }
  if (event_type == kEventVolumeDismount) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 2u);
    WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.volume_ids);
    return;
  }
  if (event_type == kEventRegCreateKey || event_type == kEventRegOpenKey) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, kObjCfgQueryCountRelOffset, 2u);
    WritePtrAt(blob.bytes, kObjCfgQueryPtrRelOffset, queries.registry_ids);
    return;
  }
  if (event_type >= kEventRegDeleteKey && event_type <= kEventRegMax) {
    WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, 64 + kObjCfgIncludeRelOffset, 1u);
    WriteU32At(blob.bytes, 64 + kObjCfgQueryCountRelOffset, 2u);
    WritePtrAt(blob.bytes, 64 + kObjCfgQueryPtrRelOffset, queries.registry_ids);
  }
}

[[nodiscard]] std::uint32_t LifetimeToFfi(
    const model::RuleSpec& spec) noexcept {
  return static_cast<std::uint32_t>(spec.lifetime);
}

[[nodiscard]] std::uint32_t ResolveSpecSelector(
    const model::RuleSpec& spec) noexcept {
  const std::uint32_t fallback =
      spec.action != 0 ? static_cast<std::uint32_t>(spec.action)
                       : kActionNotify;
  const std::uint32_t named = ActionSelectorForName(spec.actionName, fallback);
  return spec.selector_override.value_or(named);
}

[[nodiscard]] bool ApplyValueInclude(
    std::uint32_t event_type, FoIoConfigBlob& blob,
    const model::ValueIncludeSpec& vi, bool allow_completion,
    std::vector<std::pair<std::size_t, EspEcpDescriptorConfigRaw>>&
        pending_ecps) noexcept {
  const std::uint32_t inc = vi.include ? 1u : 0u;
  // G-12: Direct composite container inclusion for RemoteClient (2000/2001)
  // and RegValueQuery (OldData on 7003).
  if (EqualsIdentifierNormalized(vi.field, "RemoteClient")) {
    if (event_type == kEventFoCreate) {
      WriteU32At(blob.bytes, 1584, inc);
      return true;
    }
    if (event_type == kEventFoOpen) {
      WriteU32At(blob.bytes, 1568, inc);
      return true;
    }
    return false;
  }
  if (EqualsIdentifierNormalized(vi.field, "OldData") &&
      event_type == kEventRegSetValueKey) {
    WriteU32At(blob.bytes, 272, inc);
    return true;
  }

  const ValueSlotSpec* vslot = ResolveEventValueSlot(event_type, vi.field);
  if (vslot == nullptr || (vslot->completion_only && !allow_completion)) {
    return false;
  }
  switch (vslot->config_kind) {
    case ValueConfigKind::String:
    case ValueConfigKind::Binary:
    case ValueConfigKind::Sid:
    case ValueConfigKind::SecurityDescriptor:
    case ValueConfigKind::MemoryAddressBasic:
      WriteU32At(blob.bytes, vslot->filter_offset + 16, inc);
      break;
    case ValueConfigKind::Path: {
      WriteU32At(blob.bytes, vslot->filter_offset + 16, inc);
      const std::uint32_t fmt =
          inc == 0u ? kEspPathFormatNone
                    : (vi.pathFormat == kEspPathFormatDos ? kEspPathFormatDos
                                                          : kEspPathFormatNt);
      WriteU32At(blob.bytes, vslot->filter_offset + 20, fmt);
      break;
    }
    case ValueConfigKind::EaList:
      WriteU32At(blob.bytes, vslot->filter_offset + 8,
                 (inc != 0u || vi.includeEaBuffers) ? 1u : 0u);
      WriteU32At(blob.bytes, vslot->filter_offset + 12,
                 vi.includeEaBuffers ? 1u : 0u);
      break;
    case ValueConfigKind::EcpList: {
      // G-07: Populate ESP_ECP_DESCRIPTOR_CONFIG entries for ESP_ECP_LIST_CONFIG.
      std::array<std::uint8_t, text::kGuidOctets> guid_bytes{};
      if (vi.ecpGuid.empty() || !text::ParseGuid(vi.ecpGuid, guid_bytes)) {
        return false;
      }
      EspEcpDescriptorConfigRaw desc{};
      desc.ecp = std::bit_cast<Guid>(guid_bytes);
      desc.include_in_notification =
          (inc != 0u || vi.includeEcpContext) ? 1u : 0u;
      desc.include_ecp_context = vi.includeEcpContext ? 1u : 0u;
      PropagateParentNotificationInclusion(desc);
      pending_ecps.emplace_back(vslot->filter_offset, desc);
      return true;
    }
    case ValueConfigKind::RegData:
      WriteU32At(blob.bytes, vslot->filter_offset + 20, inc);
      break;
    case ValueConfigKind::Bool:
    case ValueConfigKind::Integer:
    case ValueConfigKind::NetworkIpAddress:
    case ValueConfigKind::NetworkPort:
      // G-12: Standalone IncludeInNotification on RemoteClient / RegValueQuery
      // sub-fields that carry a composite parent_include_offset.
      if (vslot->parent_include_offset == kNoSlotOffset) {
        return false;
      }
      WriteU32At(blob.bytes, vslot->parent_include_offset, inc);
      return true;
    default:
      return false;
  }
  if (inc != 0u && vslot->parent_include_offset != kNoSlotOffset) {
    WriteU32At(blob.bytes, vslot->parent_include_offset, 1u);
  }
  return true;
}

[[nodiscard]] bool ApplyValueBinding(std::uint32_t event_type,
                                     FoIoConfigBlob& blob,
                                     const model::PropertyBindingSpec& bind,
                                     bool allow_completion) noexcept {
  const ValueSlotSpec* vslot = ResolveEventValueSlot(event_type, bind.field);
  if (vslot == nullptr || (vslot->completion_only && !allow_completion)) {
    return false;
  }
  if (vslot->config_kind == ValueConfigKind::ByteRange) {
    // G-13: Allow OffsetBindingKey alone, LengthBindingKey alone, or both.
    if (bind.bindingKey == 0 && bind.lengthBindingKey == 0) {
      return false;
    }
    if (bind.bindingKey != 0) {
      WriteU64At(blob.bytes, vslot->filter_offset + 8, bind.bindingKey);
    }
    if (bind.lengthBindingKey != 0) {
      WriteU64At(blob.bytes, vslot->filter_offset + 16, bind.lengthBindingKey);
    }
    return true;
  }
  if (bind.bindingKey == 0) {
    return false;
  }
  switch (vslot->config_kind) {
    case ValueConfigKind::Integer:
    case ValueConfigKind::Bool:
    case ValueConfigKind::String:
    case ValueConfigKind::Binary:
    case ValueConfigKind::Path:
    case ValueConfigKind::Sid:
    case ValueConfigKind::SecurityDescriptor:
    case ValueConfigKind::MemoryAddressBasic:
      WriteU64At(blob.bytes, vslot->filter_offset + 8, bind.bindingKey);
      return true;
    case ValueConfigKind::RegData: {
      const std::uint32_t dtype = bind.dataType != 0 ? bind.dataType : 2u;
      if (dtype < 1u || dtype > 3u) {
        return false;
      }
      WriteU64At(blob.bytes, vslot->filter_offset + 8, bind.bindingKey);
      WriteU32At(blob.bytes, vslot->filter_offset + 16, dtype);
      return true;
    }
    default:
      return false;
  }
}

[[nodiscard]] bool BuildRuleContextUpdate(
    const model::ContextWriteSpec& cw, ComparandArena& arena,
    EspContextKeyUpdateRaw& out_update) {
  out_update = {};
  if (cw.keyId > kContextKeyMaxUserId || cw.lifetime < 1 || cw.lifetime > 2 ||
      cw.operation < 1 || cw.operation > 5) {
    return false;
  }
  out_update.key_id = static_cast<std::int32_t>(cw.keyId);
  out_update.lifetime = cw.lifetime;
  out_update.operation = cw.operation;
  out_update.flags = 0;
  if (cw.operation == kContextKeyOpDelete) {
    out_update.numeric_modify_op = kContextKeyModifyNone;
    out_update.value_kind = kContextKeyValueNone;
    return ValidateContextKeyUpdate(out_update, true);
  }
  if (cw.operation == kContextKeyOpModify) {
    if (cw.transform < kEspTransformAdd ||
        cw.transform > kEspTransformBitwiseNot) {
      return false;
    }
    out_update.numeric_modify_op = cw.transform;
  }
  out_update.value_kind = cw.valueType;
  if (cw.valueType == kContextKeyValueUint64 ||
      cw.valueType == kContextKeyValueBindingKey) {
    std::uint64_t val = 0;
    if (cw.operation == kContextKeyOpModify &&
        cw.transform == kEspTransformBitwiseNot && cw.value.empty()) {
      val = 0;
    } else if (!text::ParseUnsigned(text::Trim(cw.value), val)) {
      return false;
    }
    out_update.value.u64_val = val;
  } else if (cw.valueType == kContextKeyValueUnicodeString) {
    const std::wstring wide = ExpandFilterValue(cw.value);
    EspUnicodeStringRaw u{};
    if (!arena.TryStoreUnicodeString(wide, /*non_null_empty=*/false, u)) {
      return false;
    }
    out_update.value.unicode_string = u;
  } else if (cw.valueType == kContextKeyValueBinary) {
    std::vector<std::uint8_t> bytes;
    if (!ParseBinaryFilterBytes(cw.value, /*allow_ascii_raw=*/false, bytes)) {
      return false;
    }
    const auto len = static_cast<std::uint32_t>(bytes.size());
    out_update.value.binary.byte_length = len;
    out_update.value.binary.buffer = arena.StoreBytes(std::move(bytes));
  } else {
    return false;
  }
  return ValidateContextKeyUpdate(out_update, true);
}

[[nodiscard]] bool ApplyDomainObjectFlags(void* target_base,
                                          std::size_t mode_flags_offset,
                                          std::int32_t ctor,
                                          std::uint32_t flags) noexcept {
  if (flags == kObjFlagNone) {
    return true;
  }
  if (target_base == nullptr || mode_flags_offset == kNoSlotOffset) {
    return false;
  }
  if (!IsValidDomainObjectFlags(ctor, flags)) {
    return false;
  }
  const std::uint32_t existing = ReadU32At(target_base, mode_flags_offset);
  const std::uint32_t merged = existing | flags;
  if (!IsValidDomainObjectFlags(ctor, merged)) {
    return false;
  }
  WriteU32At(target_base, mode_flags_offset, merged);
  return true;
}

[[nodiscard]] bool WriteResolvedFilterPtr(
    RuleDescriptor& descriptor, FoIoConfigBlob* blob,
    const ResolvedFilterSlot& slot, Filter filter,
    std::optional<std::uint32_t> object_flags = std::nullopt) noexcept {
  if (!filter || slot.filter_offset == kNoSlotOffset) {
    return false;
  }
  void* target_base = nullptr;
  std::size_t max_size = 0;
  if (slot.target == SlotTarget::EventBlob) {
    if (blob == nullptr) {
      return false;
    }
    if (!ApplyUnionTag(*blob, slot.union_tag_offset, slot.union_tag_value)) {
      return false;
    }
    target_base = blob->bytes;
    max_size = sizeof(blob->bytes);
  } else {
    target_base = &descriptor;
    max_size = sizeof(descriptor);
  }
  if (slot.filter_offset + sizeof(void*) > max_size) {
    return false;
  }
  if (object_flags.has_value()) {
    if (!ApplyDomainObjectFlags(target_base, slot.mode_flags_offset, slot.ctor,
                                *object_flags)) {
      return false;
    }
  } else if (slot.mode_flags_offset != kNoSlotOffset) {
    const std::uint32_t existing = ReadU32At(target_base, slot.mode_flags_offset);
    if (!IsValidDomainObjectFlags(slot.ctor, existing)) {
      return false;
    }
  }
  WritePtrAt(target_base, slot.filter_offset, filter);
  return true;
}

// Walks or allocates the nested parent_process_config chain hanging off either
// an EventBlob or RuleDescriptor ESP_PROCESS_CONFIG and returns the node at
// 1-based depth `depth` (1..8). Existing nodes are preserved so multiple
// predicates/queries/bindings/context-writes share the same parent chain.
[[nodiscard]] EspProcessConfigRaw* EnsureParentChainNode(
    RuleDescriptor& descriptor, FoIoConfigBlob* blob,
    const ResolvedFilterSlot& slot, std::uint32_t depth,
    std::deque<EspProcessConfigRaw>& arena) {
  if (!slot.parent_chain_scope || slot.process_config_base == kNoSlotOffset ||
      depth < 1u || depth > 8u) {
    return nullptr;
  }
  void* target_base = nullptr;
  std::size_t max_size = 0;
  if (slot.target == SlotTarget::EventBlob) {
    if (blob == nullptr ||
        !ApplyUnionTag(*blob, slot.union_tag_offset, slot.union_tag_value)) {
      return nullptr;
    }
    target_base = blob->bytes;
    max_size = sizeof(blob->bytes);
  } else {
    target_base = &descriptor;
    max_size = sizeof(descriptor);
  }
  const std::size_t child_parent_ptr_offset =
      slot.process_config_base + kProcessParentConfigPtrRelOffset;
  if (child_parent_ptr_offset + sizeof(void*) > max_size) {
    return nullptr;
  }

  auto* head = static_cast<EspProcessConfigRaw*>(
      ReadPtrAt(target_base, child_parent_ptr_offset));
  if (head == nullptr) {
    arena.emplace_back();
    head = &arena.back();
    WritePtrAt(target_base, child_parent_ptr_offset, head);
  }
  EspProcessConfigRaw* cursor = head;
  for (std::uint32_t step = 1u; step < depth; ++step) {
    if (cursor->parent_process_config == nullptr) {
      arena.emplace_back();
      cursor->parent_process_config = &arena.back();
    }
    cursor = const_cast<EspProcessConfigRaw*>(cursor->parent_process_config);
  }
  return cursor;
}

}  // namespace

EspResult EspSession::AttachParentChainProcessFilter(
    RuleDescriptor& descriptor, FoIoConfigBlob* blob,
    const ResolvedFilterSlot& slot, Filter filter,
    const model::FilterNode& leaf) {
  if (!filter || !slot.parent_chain_scope ||
      slot.process_config_base == kNoSlotOffset) {
    return kInvalidArg;
  }

  std::optional<std::uint32_t> obj_flags;
  std::optional<std::uint32_t> proc_flags;
  std::optional<std::uint32_t> parent_flags;
  std::optional<std::uint32_t> parent_depth;
  if (!CollectTreeConfigAttrs(leaf, obj_flags, parent_flags, parent_depth,
                              &proc_flags)) {
    return kInvalidArg;
  }

  const bool ancestors = slot.parent_chain_ancestors ||
                         EqualsIdentifierNormalized(leaf.scope, "ancestors");
  const std::uint32_t depth = parent_depth.value_or(1u);
  if (depth < 1u || depth > 8u) {
    return kInvalidArg;
  }

  // Official MSDN & live wesp.sys 29712.1013 semantics:
  // - 0x00 evaluates only the single node at exact depth N (no walk).
  // - 0x08 = FILTER_MATCH_ANY_PARENT (matches this process or any ancestor).
  // - 0x10 = FILTER_MATCH_ALL_PARENTS (matches this process and every ancestor).
  // - 0x08 and 0x10 are mutually exclusive; flags >= 0x20 are rejected.
  // For scope="ancestors" without explicit parentFlags, default to
  // kProcessFlagFilterMatchAnyParent (0x08) so the rule matches ANY ancestor.
  const std::uint32_t chain_flags =
      parent_flags.value_or(ancestors ? kProcessFlagFilterMatchAnyParent : 0u);
  if (!IsValidDomainObjectFlags(kFilterCtorProcess, chain_flags)) {
    return kInvalidArg;
  }

  // Validate union-tag compatibility, sub-object flags, and optional child
  // processFlags BEFORE mutating either child_base or parent_process_configs_
  // so conflicting union variants (e.g. ObCreateHandle Thread=1 vs Process=2)
  // fail closed atomically.
  void* child_base = nullptr;
  if (slot.target == SlotTarget::EventBlob) {
    if (blob == nullptr) {
      return kInvalidArg;
    }
    if (slot.union_tag_offset != kNoSlotOffset && slot.union_tag_value != 0) {
      const std::uint32_t existing_tag =
          ReadU32At(blob->bytes, slot.union_tag_offset);
      if (existing_tag != 0 && existing_tag != slot.union_tag_value) {
        return kInvalidArg;
      }
    }
    child_base = blob->bytes;
  } else {
    child_base = &descriptor;
  }
  if (obj_flags.has_value() &&
      !IsValidDomainObjectFlags(slot.ctor, *obj_flags)) {
    return kInvalidArg;
  }
  if (proc_flags.has_value()) {
    const std::uint32_t existing_child_flags =
        ReadU32At(child_base, slot.process_config_base);
    if (!IsValidDomainObjectFlags(kFilterCtorProcess, *proc_flags) ||
        !IsValidDomainObjectFlags(kFilterCtorProcess,
                                  existing_child_flags | *proc_flags)) {
      return kInvalidArg;
    }
  }

  EspProcessConfigRaw* target_node = EnsureParentChainNode(
      descriptor, blob, slot, depth, parent_process_configs_);
  if (target_node == nullptr) {
    return kInvalidArg;
  }

  auto* sub_bytes = reinterpret_cast<std::uint8_t*>(target_node) +
                    slot.parent_subobject_rel_offset;
  if (ReadPtrAt(sub_bytes, kObjCfgFilterRelOffset) != nullptr) {
    // One filter per (parent depth, sub-object) slot; combine siblings with
    // <and>/<or> instead of overwriting.
    return kInvalidArg;
  }

  // Validate & merge chain_flags on the target parent node, unified objectFlags
  // on sub_bytes inside target_node (matching <query>/<bind-property>/
  // <context-write>), and optional child processFlags on child_base before
  // writing the filter pointer.
  if (!ApplyDomainObjectFlags(target_node, kObjCfgModeFlagsRelOffset,
                              kFilterCtorProcess, chain_flags)) {
    return kInvalidArg;
  }
  if (obj_flags.has_value() &&
      !ApplyDomainObjectFlags(sub_bytes, kObjCfgModeFlagsRelOffset, slot.ctor,
                              *obj_flags)) {
    return kInvalidArg;
  }
  if (proc_flags.has_value() &&
      !ApplyDomainObjectFlags(child_base, slot.process_config_base,
                              kFilterCtorProcess, *proc_flags)) {
    return kInvalidArg;
  }
  WritePtrAt(sub_bytes, kObjCfgFilterRelOffset, filter);
  Record(std::format("filter:parent-chain:depth={}:flags=0x{:x}", depth,
                     chain_flags),
         kOk, true);
  return kOk;
}

bool DocumentNeedsQueue(const model::RuleDocument& document) noexcept {
  return std::ranges::any_of(document.rules, [](const model::RuleSpec& spec) {
    return ResolvedActionNeedsQueue(spec.action, spec.actionName,
                                    spec.selector_override, spec.notify);
  });
}

std::uint32_t DocumentRequiredQueueLifetime(
    const model::RuleDocument& document) noexcept {
  std::uint32_t qlife = kEventQueueLifetimeClientSession;
  const std::size_t n = document.rules.size();
  auto escalate = [&](const model::RuleSpec& spec) noexcept {
    const std::uint32_t rl =
        spec.modifier_override.value_or(LifetimeToFfi(spec));
    if (rl >= kRuleLifetimePersisted) {
      qlife = kEventQueueLifetimePersisted;
    } else if (rl == kRuleLifetimeBootSession &&
               qlife < kEventQueueLifetimeBootSession) {
      qlife = kEventQueueLifetimeBootSession;
    }
  };
  auto find_idx = [&](std::string_view ref) noexcept -> std::optional<std::size_t> {
    std::array<std::uint8_t, text::kGuidOctets> gbytes{};
    const bool is_guid = text::ParseGuid(ref, gbytes);
    const Guid ref_guid = is_guid ? std::bit_cast<Guid>(gbytes) : Guid{};
    for (std::size_t i = 0; i < n; ++i) {
      if (!document.rules[i].name.empty() && document.rules[i].name == ref) {
        return i;
      }
      if (is_guid && document.rules[i].hasId &&
          std::memcmp(&document.rules[i].id, &ref_guid, sizeof(Guid)) == 0) {
        return i;
      }
    }
    return std::nullopt;
  };
  for (std::size_t i = 0; i < n; ++i) {
    const model::RuleSpec& spec = document.rules[i];
    if (ResolvedActionNeedsQueue(spec.action, spec.actionName,
                                 spec.selector_override, spec.notify)) {
      escalate(spec);
      continue;
    }
    if (ResolveSpecSelector(spec) == kActionMatchSubrules) {
      bool has_queued_descendant = false;
      std::vector<bool> visited(n, false);
      std::vector<std::size_t> work;
      visited[i] = true;
      auto push_children = [&](std::size_t parent_idx) {
        const model::RuleSpec& parent = document.rules[parent_idx];
        if (!parent.subruleRefs.empty()) {
          for (const std::string& ref : parent.subruleRefs) {
            if (const auto cidx = find_idx(ref);
                cidx.has_value() && !visited[*cidx]) {
              visited[*cidx] = true;
              work.push_back(*cidx);
            }
          }
        } else if (parent_idx > 0 && !visited[parent_idx - 1]) {
          visited[parent_idx - 1] = true;
          work.push_back(parent_idx - 1);
        }
      };
      push_children(i);
      while (!work.empty() && !has_queued_descendant) {
        const std::size_t cur = work.back();
        work.pop_back();
        const model::RuleSpec& child = document.rules[cur];
        if (ResolvedActionNeedsQueue(child.action, child.actionName,
                                     child.selector_override, child.notify)) {
          has_queued_descendant = true;
          break;
        }
        if (ResolveSpecSelector(child) == kActionMatchSubrules) {
          push_children(cur);
        }
      }
      if (has_queued_descendant) {
        escalate(spec);
      }
    }
  }
  return qlife;
}

bool EspSession::IsEmptyFilter(const model::FilterNode& node) noexcept {
  return node.kind == model::FilterKind::Leaf && node.type == 0 &&
         node.children.empty() && node.field.empty() &&
         node.comparandType == 0 && !node.hasComparand &&
         node.opName.empty() && !node.hasValue && node.value.empty() &&
         node.collectionName.empty() && !node.hasBindingKey;
}

std::uint32_t EspSession::ResolveActionSelector(std::uint64_t action) noexcept {
  return action != 0 ? static_cast<std::uint32_t>(action) : kActionQueueBacked;
}

bool EspSession::TryBuildRuleFilter(const model::RuleSpec& spec,
                                    Filter& filter) {
  filter.reset();
  const model::FilterNode& root =
      spec.filters.size() == 1 ? spec.filters.front() : spec.filter;
  if (IsEmptyFilter(root)) {
    return true;
  }
  const std::string label = spec.name.empty() ? spec.eventName : spec.name;
  const EspResult filter_result = CreateFilterTree(root, filter);
  Record(std::format("filter:{}", label), filter_result);
  if (Failed(filter_result) || !filter) {
    return false;
  }
  filters_.push_back(filter);
  return true;
}

EspResult EspSession::AttachFilterToDescriptor(RuleDescriptor& descriptor,
                                               const model::RuleSpec& spec,
                                               Filter filter) {
  const EventSchemaEntry* schema = FindEventSchema(spec.eventType);
  if (schema == nullptr || spec.eventType == kEventNone) {
    return kInvalidArg;
  }

  const std::uint32_t selector = ResolveSpecSelector(spec);
  const bool allow_completion =
      (selector == kActionNotifyOnCompletion) ||
      ((spec.flags & kRuleFlagNotifyOnCompletion) != 0);
  const std::uint32_t eff_lifetime =
      spec.modifier_override.value_or(LifetimeToFfi(spec));
  const bool early_boot = (eff_lifetime == kRuleLifetimePersistedEarlyBoot);
  const bool needs_queue = ResolvedActionNeedsQueue(
      spec.action, spec.actionName, spec.selector_override, spec.notify);

  FoIoConfigBlob* blob = nullptr;
  if (schema->blob_size > 0) {
    void* existing_ptr = ReadPtrAt(&descriptor, kRuleEventConfigPtrOffset);
    if (existing_ptr != nullptr) {
      blob = reinterpret_cast<FoIoConfigBlob*>(existing_ptr);
    } else {
      fo_io_configs_.emplace_back();
      blob = &fo_io_configs_.back();
      if (spec.eventType == kEventPipeCreate) {
        WriteU32At(blob->bytes, kCfgFoTargetOffset, kFoTargetPipe);
      } else if (spec.eventType == kEventMailslotCreate) {
        WriteU32At(blob->bytes, kCfgFoTargetOffset, kFoTargetMailslot);
      }
      if (needs_queue) {
        PopulateDefaultNotificationQueries(spec.eventType, *blob, query_store_,
                                           early_boot);
      }
      BindConfigBlob(descriptor, *blob);
    }
  }

  // Route explicit <query> elements fail-closed across EventConfig,
  // RuleDescriptor, and nested parent-chain ProcessConfig slots.
  for (const model::QueryRecipe& recipe : spec.queries) {
    const ObjectSlotSpec* qslot = ResolveEventObjectSlotByKind(
        spec.eventType, recipe.kind, recipe.scope, allow_completion);
    if (qslot == nullptr) {
      const auto ptarget = ResolveParentChainObjectTarget(
          spec.eventType, recipe.kind, recipe.scope, allow_completion);
      if (!ptarget.has_value()) {
        return kInvalidArg;
      }
      const std::uint32_t depth = recipe.parentDepth.value_or(1u);
      const std::uint32_t pflags = recipe.parentFlags.value_or(0u);
      if (!IsValidDomainObjectFlags(kFilterCtorProcess, pflags)) {
        return kInvalidArg;
      }
      EspProcessConfigRaw* pnode = EnsureParentChainNode(
          descriptor, blob, *ptarget, depth, parent_process_configs_);
      if (pnode == nullptr ||
          !ApplyDomainObjectFlags(pnode, kObjCfgModeFlagsRelOffset,
                                  kFilterCtorProcess, pflags)) {
        return kInvalidArg;
      }
      auto* sub_bytes = reinterpret_cast<std::uint8_t*>(pnode) +
                        ptarget->parent_subobject_rel_offset;
      if (recipe.objectFlags.has_value() &&
          !ApplyDomainObjectFlags(sub_bytes, kObjCfgModeFlagsRelOffset,
                                  ptarget->ctor, *recipe.objectFlags)) {
        return kInvalidArg;
      }
      WriteU32At(sub_bytes, kObjCfgIncludeRelOffset, kCfgIncludeEnabled);
      if (!recipe.properties.empty()) {
        std::vector<std::int32_t> ids;
        ids.reserve(recipe.properties.size());
        for (const unsigned prop : recipe.properties) {
          const auto prop_u32 = static_cast<std::uint32_t>(prop);
          if (!IsContextKeyPropertyId(prop_u32)) {
            const PropertySchema* pschema =
                FindPropertySchema(ptarget->ctor, prop_u32);
            if (pschema == nullptr || !pschema->query_supported) {
              return kInvalidArg;
            }
          }
          ids.push_back(static_cast<std::int32_t>(prop_u32));
        }
        dynamic_queries_.push_back(std::move(ids));
        WriteU32At(sub_bytes, kObjCfgQueryCountRelOffset,
                   static_cast<std::uint32_t>(dynamic_queries_.back().size()));
        WritePtrAt(sub_bytes, kObjCfgQueryPtrRelOffset,
                   dynamic_queries_.back().data());
      }
      continue;
    }
    if (qslot->query_count_offset == kNoSlotOffset ||
        qslot->query_ptr_offset == kNoSlotOffset) {
      return kInvalidArg;
    }
    void* q_target_base = nullptr;
    if (qslot->target == SlotTarget::EventBlob) {
      if (blob == nullptr || !ApplyUnionTag(*blob, qslot->union_tag_offset,
                                            qslot->union_tag_value)) {
        return kInvalidArg;
      }
      q_target_base = blob->bytes;
    } else {
      q_target_base = &descriptor;
    }
    if (recipe.objectFlags.has_value() &&
        !ApplyDomainObjectFlags(q_target_base, qslot->mode_flags_offset,
                                qslot->ctor, *recipe.objectFlags)) {
      return kInvalidArg;
    }
    if (qslot->include_offset != kNoSlotOffset) {
      WriteU32At(q_target_base, qslot->include_offset, kCfgIncludeEnabled);
    }

    if (!recipe.properties.empty()) {
      std::vector<std::int32_t> ids;
      ids.reserve(recipe.properties.size());
      for (const unsigned prop : recipe.properties) {
        const auto prop_u32 = static_cast<std::uint32_t>(prop);
        if (!IsContextKeyPropertyId(prop_u32)) {
          const PropertySchema* pschema =
              FindPropertySchema(qslot->ctor, prop_u32);
          if (pschema == nullptr || !pschema->query_supported) {
            return kInvalidArg;
          }
        }
        ids.push_back(static_cast<std::int32_t>(prop_u32));
      }
      dynamic_queries_.push_back(std::move(ids));
      WriteU32At(q_target_base, qslot->query_count_offset,
                 static_cast<std::uint32_t>(dynamic_queries_.back().size()));
      WritePtrAt(q_target_base, qslot->query_ptr_offset,
                 dynamic_queries_.back().data());
    }
  }

  // Route <include-value> elements fail-closed (including G-07 ECP descriptors
  // and G-12 RemoteClient/RegValueQuery standalone IncludeInNotification).
  std::vector<std::pair<std::size_t, EspEcpDescriptorConfigRaw>> pending_ecps;
  for (const model::ValueIncludeSpec& vi : spec.valueIncludes) {
    if (blob == nullptr ||
        !ApplyValueInclude(spec.eventType, *blob, vi, allow_completion,
                           pending_ecps)) {
      return kInvalidArg;
    }
  }
  if (!pending_ecps.empty() && blob != nullptr) {
    // Group ECP descriptors by their ESP_ECP_LIST_CONFIG blob offset.
    std::vector<std::size_t> seen_offsets;
    for (const auto& [offset, _] : pending_ecps) {
      if (std::ranges::find(seen_offsets, offset) == seen_offsets.end()) {
        seen_offsets.push_back(offset);
      }
    }
    for (const std::size_t offset : seen_offsets) {
      std::vector<EspEcpDescriptorConfigRaw> descs;
      for (const auto& [off, desc] : pending_ecps) {
        if (off == offset) {
          descs.push_back(desc);
        }
      }
      ecp_descriptor_configs_.push_back(std::move(descs));
      WriteU32At(
          blob->bytes, offset + 8,
          static_cast<std::uint32_t>(ecp_descriptor_configs_.back().size()));
      WritePtrAt(blob->bytes, offset + 16,
                 ecp_descriptor_configs_.back().data());
    }
  }

  // Route <bind-property> elements fail-closed (grouping object property
  // bindings per slot while writing standalone value BindingKeys directly).
  if (!spec.bindings.empty()) {
    struct SlotBindGroup {
      void* target_base = nullptr;
      std::size_t count_offset = kNoSlotOffset;
      std::size_t ptr_offset = kNoSlotOffset;
      std::size_t union_tag_offset = kNoSlotOffset;
      std::uint32_t union_tag_value = 0;
      bool is_event_blob = false;
      std::vector<EspPropertyBindingRaw> items;
    };
    std::vector<SlotBindGroup> groups;
    for (const model::PropertyBindingSpec& bind : spec.bindings) {
      if (!bind.field.empty()) {
        if (blob == nullptr ||
            !ApplyValueBinding(spec.eventType, *blob, bind, allow_completion)) {
          return kInvalidArg;
        }
        continue;
      }
      if (bind.bindingKey == 0) {
        return kInvalidArg;
      }
      const ObjectSlotSpec* bslot = ResolveEventObjectSlotByKind(
          spec.eventType, bind.target, bind.scope, allow_completion);
      void* target_base = nullptr;
      std::size_t count_off = kNoSlotOffset;
      std::size_t ptr_off = kNoSlotOffset;
      std::size_t utag_off = kNoSlotOffset;
      std::uint32_t utag_val = 0;
      std::int32_t bctor = 0;
      bool is_blob = false;
      if (bslot != nullptr) {
        if (bslot->bindings_count_offset == kNoSlotOffset ||
            bslot->bindings_ptr_offset == kNoSlotOffset) {
          return kInvalidArg;
        }
        is_blob = (bslot->target == SlotTarget::EventBlob);
        if (is_blob && blob == nullptr) {
          return kInvalidArg;
        }
        target_base = is_blob ? static_cast<void*>(blob->bytes)
                              : static_cast<void*>(&descriptor);
        count_off = bslot->bindings_count_offset;
        ptr_off = bslot->bindings_ptr_offset;
        utag_off = bslot->union_tag_offset;
        utag_val = bslot->union_tag_value;
        bctor = bslot->ctor;
        if (bind.objectFlags.has_value() &&
            !ApplyDomainObjectFlags(target_base, bslot->mode_flags_offset,
                                    bctor, *bind.objectFlags)) {
          return kInvalidArg;
        }
      } else {
        const auto ptarget = ResolveParentChainObjectTarget(
            spec.eventType, bind.target, bind.scope, allow_completion);
        if (!ptarget.has_value()) {
          return kInvalidArg;
        }
        const std::uint32_t depth = bind.parentDepth.value_or(1u);
        const std::uint32_t pflags = bind.parentFlags.value_or(0u);
        if (!IsValidDomainObjectFlags(kFilterCtorProcess, pflags)) {
          return kInvalidArg;
        }
        EspProcessConfigRaw* pnode = EnsureParentChainNode(
            descriptor, blob, *ptarget, depth, parent_process_configs_);
        if (pnode == nullptr ||
            !ApplyDomainObjectFlags(pnode, kObjCfgModeFlagsRelOffset,
                                    kFilterCtorProcess, pflags)) {
          return kInvalidArg;
        }
        target_base = reinterpret_cast<std::uint8_t*>(pnode) +
                      ptarget->parent_subobject_rel_offset;
        count_off = kObjCfgBindingsCountRelOffset;
        ptr_off = kObjCfgBindingsPtrRelOffset;
        bctor = ptarget->ctor;
        if (bind.objectFlags.has_value() &&
            !ApplyDomainObjectFlags(target_base, kObjCfgModeFlagsRelOffset,
                                    bctor, *bind.objectFlags)) {
          return kInvalidArg;
        }
      }
      if (!IsContextKeyPropertyId(bind.propertyId) &&
          FindPropertySchema(bctor, bind.propertyId) == nullptr) {
        return kInvalidArg;
      }
      auto it = std::ranges::find_if(groups, [&](const SlotBindGroup& g) {
        return g.target_base == target_base && g.count_offset == count_off;
      });
      if (it == groups.end()) {
        groups.push_back(SlotBindGroup{target_base, count_off, ptr_off,
                                       utag_off, utag_val, is_blob, {}});
        it = std::prev(groups.end());
      }
      it->items.push_back(EspPropertyBindingRaw{bind.propertyId, 0u,
                                                bind.bindingKey});
    }
    for (SlotBindGroup& g : groups) {
      if (g.is_event_blob) {
        if (blob == nullptr ||
            !ApplyUnionTag(*blob, g.union_tag_offset, g.union_tag_value)) {
          return kInvalidArg;
        }
      }
      property_bindings_.push_back(std::move(g.items));
      WriteU32At(g.target_base, g.count_offset,
                 static_cast<std::uint32_t>(property_bindings_.back().size()));
      WritePtrAt(g.target_base, g.ptr_offset,
                 property_bindings_.back().data());
    }
  }

  // Route <context-write> elements fail-closed per slot (including parent-chain
  // ProcessConfig targets).
  if (!spec.contextWrites.empty()) {
    struct SlotCtxGroup {
      void* target_base = nullptr;
      std::size_t count_offset = kNoSlotOffset;
      std::size_t ptr_offset = kNoSlotOffset;
      std::size_t union_tag_offset = kNoSlotOffset;
      std::uint32_t union_tag_value = 0;
      bool is_event_blob = false;
      std::vector<EspContextKeyUpdateRaw> items;
    };
    std::vector<SlotCtxGroup> groups;
    for (const model::ContextWriteSpec& cw : spec.contextWrites) {
      EspContextKeyUpdateRaw raw_upd{};
      if (!BuildRuleContextUpdate(cw, comparand_arena_, raw_upd)) {
        return kInvalidArg;
      }
      const ObjectSlotSpec* cslot = ResolveEventObjectSlotByKind(
          spec.eventType, cw.target, cw.scope, allow_completion);
      void* target_base = nullptr;
      std::size_t count_off = kNoSlotOffset;
      std::size_t ptr_off = kNoSlotOffset;
      std::size_t utag_off = kNoSlotOffset;
      std::uint32_t utag_val = 0;
      bool is_blob = false;
      if (cslot != nullptr) {
        if (cslot->context_count_offset == kNoSlotOffset ||
            cslot->context_ptr_offset == kNoSlotOffset) {
          return kInvalidArg;
        }
        is_blob = (cslot->target == SlotTarget::EventBlob);
        if (is_blob && blob == nullptr) {
          return kInvalidArg;
        }
        target_base = is_blob ? static_cast<void*>(blob->bytes)
                              : static_cast<void*>(&descriptor);
        count_off = cslot->context_count_offset;
        ptr_off = cslot->context_ptr_offset;
        utag_off = cslot->union_tag_offset;
        utag_val = cslot->union_tag_value;
        if (cw.objectFlags.has_value() &&
            !ApplyDomainObjectFlags(target_base, cslot->mode_flags_offset,
                                    cslot->ctor, *cw.objectFlags)) {
          return kInvalidArg;
        }
      } else {
        const auto ptarget = ResolveParentChainObjectTarget(
            spec.eventType, cw.target, cw.scope, allow_completion);
        if (!ptarget.has_value()) {
          return kInvalidArg;
        }
        const std::uint32_t depth = cw.parentDepth.value_or(1u);
        const std::uint32_t pflags = cw.parentFlags.value_or(0u);
        if (!IsValidDomainObjectFlags(kFilterCtorProcess, pflags)) {
          return kInvalidArg;
        }
        EspProcessConfigRaw* pnode = EnsureParentChainNode(
            descriptor, blob, *ptarget, depth, parent_process_configs_);
        if (pnode == nullptr ||
            !ApplyDomainObjectFlags(pnode, kObjCfgModeFlagsRelOffset,
                                    kFilterCtorProcess, pflags)) {
          return kInvalidArg;
        }
        target_base = reinterpret_cast<std::uint8_t*>(pnode) +
                      ptarget->parent_subobject_rel_offset;
        count_off = kObjCfgContextCountRelOffset;
        ptr_off = kObjCfgContextPtrRelOffset;
        if (cw.objectFlags.has_value() &&
            !ApplyDomainObjectFlags(target_base, kObjCfgModeFlagsRelOffset,
                                    ptarget->ctor, *cw.objectFlags)) {
          return kInvalidArg;
        }
      }
      auto it = std::ranges::find_if(groups, [&](const SlotCtxGroup& g) {
        return g.target_base == target_base && g.count_offset == count_off;
      });
      if (it == groups.end()) {
        groups.push_back(SlotCtxGroup{target_base, count_off, ptr_off,
                                      utag_off, utag_val, is_blob, {}});
        it = std::prev(groups.end());
      }
      it->items.push_back(raw_upd);
    }
    for (SlotCtxGroup& g : groups) {
      if (g.is_event_blob) {
        if (blob == nullptr ||
            !ApplyUnionTag(*blob, g.union_tag_offset, g.union_tag_value)) {
          return kInvalidArg;
        }
      }
      context_updates_.push_back(std::move(g.items));
      WriteU32At(g.target_base, g.count_offset,
                 static_cast<std::uint32_t>(context_updates_.back().size()));
      WritePtrAt(g.target_base, g.ptr_offset, context_updates_.back().data());
    }
  }

  // Route single filter node if provided.
  const model::FilterNode& single_node =
      spec.filters.size() == 1 ? spec.filters.front() : spec.filter;
  if (!IsEmptyFilter(single_node) || filter) {
    if (!filter || IsEmptyFilter(single_node)) {
      return kInvalidArg;
    }
    const auto target = ValidateHomogeneousFilterCtor(single_node);
    if (!target.has_value()) {
      return kInvalidArg;
    }
    const auto resolved = ResolveEventFilterSlot(
        spec.eventType, target->ctor, target->scope, target->field,
        target->untyped_cmp, allow_completion);
    if (!resolved.has_value()) {
      return kInvalidArg;
    }
    if (resolved->parent_chain_scope) {
      // VG-19 / G-01 ancestry predicate: route to the nested parent config
      // chain instead of the process config's own Filter slot.
      const EspResult chain_res = AttachParentChainProcessFilter(
          descriptor, blob, *resolved, filter, single_node);
      if (Failed(chain_res)) {
        return chain_res;
      }
    } else {
      std::optional<std::uint32_t> obj_flags;
      std::optional<std::uint32_t> proc_flags;
      std::optional<std::uint32_t> unused_pf;
      std::optional<std::uint32_t> unused_pd;
      if (!CollectTreeConfigAttrs(single_node, obj_flags, unused_pf, unused_pd,
                                  &proc_flags)) {
        return kInvalidArg;
      }
      if (proc_flags.has_value()) {
        obj_flags = obj_flags.value_or(0u) | *proc_flags;
      }
      if (!WriteResolvedFilterPtr(descriptor, blob, *resolved, filter,
                                  obj_flags)) {
        return kInvalidArg;
      }
    }
  }

  PropagateNestedDomainInclusions(spec.eventType, descriptor, blob);
  return kOk;
}

EspResult EspSession::BuildAndAttachRuleConfig(RuleDescriptor& descriptor,
                                               const model::RuleSpec& spec) {
  std::vector<const model::FilterNode*> active_roots;
  if (!spec.filters.empty()) {
    for (const model::FilterNode& root : spec.filters) {
      if (!IsEmptyFilter(root)) {
        active_roots.push_back(&root);
      }
    }
  } else if (!IsEmptyFilter(spec.filter)) {
    active_roots.push_back(&spec.filter);
  }

  const std::string label = spec.name.empty() ? spec.eventName : spec.name;
  const auto close_fn = RequireTyped<CloseFilterFn>("EspCloseFilter");

  if (active_roots.empty()) {
    model::RuleSpec no_filter_spec = spec;
    no_filter_spec.filters.clear();
    no_filter_spec.filter = model::FilterNode{};
    return AttachFilterToDescriptor(descriptor, no_filter_spec, Filter{});
  }

  if (active_roots.size() == 1) {
    model::RuleSpec single_spec = spec;
    single_spec.filters = {*active_roots[0]};
    single_spec.filter = *active_roots[0];

    Filter raw_filter;
    const EspResult build_res = CreateFilterTree(*active_roots[0], raw_filter);
    Record(std::format("filter:{}", label), build_res);
    if (Failed(build_res) || !raw_filter) {
      return Failed(build_res) ? build_res : kInvalidArg;
    }
    ScopedFilterGuard guard(raw_filter, close_fn);
    const EspResult attach_res =
        AttachFilterToDescriptor(descriptor, single_spec, guard.Get());
    if (Failed(attach_res)) {
      return attach_res;
    }
    filters_.push_back(guard.Release());
    return kOk;
  }

  // >= 2 top-level <filter> / combinator siblings: attach baseline config +
  // queries/bindings/context-writes first, then group roots by resolved
  // (target, filter_offset, ctor), left-folding via EspCreateAndFilter strictly
  // when >= 2 roots map to the same slot.
  model::RuleSpec base_spec = spec;
  base_spec.filters.clear();
  base_spec.filter = model::FilterNode{};
  const EspResult base_res =
      AttachFilterToDescriptor(descriptor, base_spec, Filter{});
  if (Failed(base_res)) {
    return base_res;
  }

  const std::uint32_t selector = ResolveSpecSelector(spec);
  const bool allow_completion =
      (selector == kActionNotifyOnCompletion) ||
      ((spec.flags & kRuleFlagNotifyOnCompletion) != 0);

  struct SlotBucket {
    ResolvedFilterSlot slot{};
    std::vector<const model::FilterNode*> nodes;
  };
  struct ParentChainBucket {
    ResolvedFilterSlot slot{};
    std::uint32_t depth = 1;
    std::vector<const model::FilterNode*> nodes;
  };
  std::vector<SlotBucket> buckets;
  std::vector<ParentChainBucket> parent_chain_buckets;
  for (const model::FilterNode* root : active_roots) {
    const auto target = ValidateHomogeneousFilterCtor(*root);
    if (!target.has_value()) {
      Record(std::format("filter:{}", label), kInvalidArg);
      return kInvalidArg;
    }
    const auto resolved = ResolveEventFilterSlot(
        spec.eventType, target->ctor, target->scope, target->field,
        target->untyped_cmp, allow_completion);
    if (!resolved.has_value()) {
      Record(std::format("filter:{}", label), kInvalidArg);
      return kInvalidArg;
    }
    if (resolved->parent_chain_scope) {
      std::optional<std::uint32_t> obj_flags;
      std::optional<std::uint32_t> proc_flags;
      std::optional<std::uint32_t> parent_flags;
      std::optional<std::uint32_t> parent_depth;
      if (!CollectTreeConfigAttrs(*root, obj_flags, parent_flags, parent_depth,
                                  &proc_flags)) {
        Record(std::format("filter:{}", label), kInvalidArg);
        return kInvalidArg;
      }
      const std::uint32_t depth = parent_depth.value_or(1u);
      if (depth < 1u || depth > 8u) {
        Record(std::format("filter:{}", label), kInvalidArg);
        return kInvalidArg;
      }
      auto pit = std::ranges::find_if(
          parent_chain_buckets, [&](const ParentChainBucket& b) {
            return b.slot.target == resolved->target &&
                   b.slot.process_config_base ==
                       resolved->process_config_base &&
                   b.slot.parent_subobject_rel_offset ==
                       resolved->parent_subobject_rel_offset &&
                   b.slot.ctor == resolved->ctor && b.depth == depth;
          });
      if (pit == parent_chain_buckets.end()) {
        parent_chain_buckets.push_back(ParentChainBucket{*resolved, depth, {root}});
      } else {
        if (pit->slot.union_tag_offset != kNoSlotOffset &&
            resolved->union_tag_offset != kNoSlotOffset &&
            pit->slot.union_tag_value != resolved->union_tag_value) {
          Record(std::format("filter:{}", label), kInvalidArg);
          return kInvalidArg;
        }
        pit->slot.parent_chain_ancestors =
            pit->slot.parent_chain_ancestors ||
            resolved->parent_chain_ancestors;
        pit->nodes.push_back(root);
      }
      continue;
    }
    auto it = std::ranges::find_if(buckets, [&](const SlotBucket& b) {
      return b.slot.target == resolved->target &&
             b.slot.filter_offset == resolved->filter_offset &&
             b.slot.ctor == resolved->ctor;
    });
    if (it == buckets.end()) {
      buckets.push_back(SlotBucket{*resolved, {root}});
    } else {
      if (it->slot.union_tag_offset != kNoSlotOffset &&
          resolved->union_tag_offset != kNoSlotOffset &&
          it->slot.union_tag_value != resolved->union_tag_value) {
        Record(std::format("filter:{}", label), kInvalidArg);
        return kInvalidArg;
      }
      it->nodes.push_back(root);
    }
  }

  auto* blob = static_cast<FoIoConfigBlob*>(
      ReadPtrAt(&descriptor, kRuleEventConfigPtrOffset));
  std::vector<ScopedFilterGuard> built_slot_guards;
  built_slot_guards.reserve(buckets.size() + parent_chain_buckets.size());

  // VG-19 parent-chain buckets: left-fold siblings targeting the same
  // (process_config_base, sub-object, depth) via EspCreateAndFilter before
  // attaching to the nested parent config chain.
  for (const ParentChainBucket& bucket : parent_chain_buckets) {
    Filter first_raw;
    EspResult res = CreateFilterTree(*bucket.nodes[0], first_raw);
    Record(std::format("filter:{}", label), res);
    if (Failed(res) || !first_raw) {
      return Failed(res) ? res : kInvalidArg;
    }
    ScopedFilterGuard acc(first_raw, close_fn);

    for (std::size_t i = 1; i < bucket.nodes.size(); ++i) {
      Filter next_raw;
      res = CreateFilterTree(*bucket.nodes[i], next_raw);
      Record(std::format("filter:{}", label), res);
      if (Failed(res) || !next_raw) {
        return Failed(res) ? res : kInvalidArg;
      }
      ScopedFilterGuard rhs(next_raw, close_fn);

      Filter combined_raw;
      res = CreateBinaryFilter(model::FilterKind::And, acc.Get(), rhs.Get(),
                               combined_raw);
      if (Failed(res) || !combined_raw) {
        return Failed(res) ? res : kInvalidArg;
      }
      acc.Reset(combined_raw);
    }

    model::FilterNode merged_meta{};
    merged_meta.scope = bucket.slot.parent_chain_ancestors ? "ancestors" : "parent";
    merged_meta.parentDepth = bucket.depth;
    for (const model::FilterNode* node_ptr : bucket.nodes) {
      std::optional<std::uint32_t> nf;
      std::optional<std::uint32_t> npf;
      std::optional<std::uint32_t> np;
      std::optional<std::uint32_t> nd;
      if (!CollectTreeConfigAttrs(*node_ptr, nf, np, nd, &npf)) {
        Record(std::format("filter:{}", label), kInvalidArg);
        return kInvalidArg;
      }
      if (nf.has_value()) {
        merged_meta.objectFlags = merged_meta.objectFlags.value_or(0u) | *nf;
      }
      if (npf.has_value()) {
        merged_meta.processFlags = merged_meta.processFlags.value_or(0u) | *npf;
      }
      if (np.has_value()) {
        merged_meta.parentFlags = merged_meta.parentFlags.value_or(0u) | *np;
      }
    }
    const EspResult attach_res = AttachParentChainProcessFilter(
        descriptor, blob, bucket.slot, acc.Get(), merged_meta);
    if (Failed(attach_res)) {
      Record(std::format("filter:{}", label), attach_res);
      return attach_res;
    }
    built_slot_guards.push_back(std::move(acc));
  }

  for (const SlotBucket& bucket : buckets) {
    Filter first_raw;
    EspResult res = CreateFilterTree(*bucket.nodes[0], first_raw);
    Record(std::format("filter:{}", label), res);
    if (Failed(res) || !first_raw) {
      return Failed(res) ? res : kInvalidArg;
    }
    ScopedFilterGuard acc(first_raw, close_fn);

    for (std::size_t i = 1; i < bucket.nodes.size(); ++i) {
      Filter next_raw;
      res = CreateFilterTree(*bucket.nodes[i], next_raw);
      Record(std::format("filter:{}", label), res);
      if (Failed(res) || !next_raw) {
        return Failed(res) ? res : kInvalidArg;
      }
      ScopedFilterGuard rhs(next_raw, close_fn);

      Filter combined_raw;
      res = CreateBinaryFilter(model::FilterKind::And, acc.Get(), rhs.Get(),
                               combined_raw);
      if (Failed(res) || !combined_raw) {
        return Failed(res) ? res : kInvalidArg;
      }
      acc.Reset(combined_raw);
    }

    std::optional<std::uint32_t> merged_obj_flags;
    for (const model::FilterNode* node_ptr : bucket.nodes) {
      std::optional<std::uint32_t> nf;
      std::optional<std::uint32_t> npf;
      std::optional<std::uint32_t> unused_pf;
      std::optional<std::uint32_t> unused_pd;
      if (!CollectTreeConfigAttrs(*node_ptr, nf, unused_pf, unused_pd, &npf)) {
        Record(std::format("filter:{}", label), kInvalidArg);
        return kInvalidArg;
      }
      if (nf.has_value()) {
        merged_obj_flags = merged_obj_flags.value_or(0u) | *nf;
      }
      if (npf.has_value()) {
        merged_obj_flags = merged_obj_flags.value_or(0u) | *npf;
      }
    }
    if (!WriteResolvedFilterPtr(descriptor, blob, bucket.slot, acc.Get(),
                                merged_obj_flags)) {
      return kInvalidArg;
    }
    built_slot_guards.push_back(std::move(acc));
  }

  PropagateNestedDomainInclusions(spec.eventType, descriptor, blob);
  for (ScopedFilterGuard& guard : built_slot_guards) {
    filters_.push_back(guard.Release());
  }
  return kOk;
}

EspResult EspSession::EncodeRuleEventModify(RuleDescriptor& descriptor,
                                            const model::RuleSpec& spec) {
  descriptor.event_modify_count = kEventModifyTypeNone;
  descriptor.event_modify_size = 0;
  descriptor.event_modify_ptr = nullptr;
  const std::uint32_t expected_type = EventModifyKindForEvent(spec.eventType);
  if (spec.modifications.empty()) {
    if (spec.modify_kind_override.has_value() &&
        *spec.modify_kind_override != kEventModifyTypeNone) {
      // Cannot request a non-zero modifyKind without a <modify> payload.
      return kInvalidArg;
    }
    return kOk;
  }

  const std::uint32_t selector = ResolveSpecSelector(spec);
  if (selector == kActionBlock) {
    // esptool fail-closed guardrail: espclient.dll validates EventModify only
    // against (EventType, EventModify.Type) and accepts Action = 5 (BLOCK) +
    // EventModify.Type = 3 on FoCreate (2000), whereas wesp.sys aborts the
    // pre-op with FLT_PREOP_COMPLETE, superseding the DesiredAccess rewrite.
    // Reject BLOCK + <modify> locally so callers cannot install a no-op modify.
    return kInvalidArg;
  }
  if (expected_type == kEventModifyTypeNone) {
    return kInvalidArg;
  }
  if (spec.modify_kind_override.has_value() &&
      *spec.modify_kind_override != expected_type) {
    return kInvalidArg;
  }
  for (const model::EventModifySpec& mod : spec.modifications) {
    if (mod.type != expected_type) {
      return kInvalidArg;
    }
  }

  if (expected_type == kEventModifyTypeFsQueryOpenFile) {
    if (spec.modifications.size() != 1) {
      return kInvalidArg;
    }
    fs_query_open_mods_.push_back(EspFsQueryOpenModifyRaw{
        spec.modifications[0].shouldVetoBinding ? 1u : 0u});
    descriptor.event_modify_count = expected_type;
    descriptor.event_modify_size = sizeof(EspFsQueryOpenModifyRaw);
    descriptor.event_modify_ptr = &fs_query_open_mods_.back();
    return kOk;
  }

  std::vector<EspAccessMaskModificationRaw> items;
  items.reserve(spec.modifications.size());
  for (const model::EventModifySpec& mod : spec.modifications) {
    if ((mod.accessToSet & mod.accessToClear) != 0u) {
      return kInvalidArg;
    }
    items.push_back(
        EspAccessMaskModificationRaw{mod.accessToSet, mod.accessToClear});
  }
  access_mod_items_.push_back(std::move(items));
  access_mod_lists_.push_back(EspAccessMaskModificationListRaw{
      static_cast<std::uint32_t>(access_mod_items_.back().size()), 0u,
      access_mod_items_.back().data()});
  descriptor.event_modify_count = expected_type;
  descriptor.event_modify_size = sizeof(EspAccessMaskModificationListRaw);
  descriptor.event_modify_ptr = &access_mod_lists_.back();
  return kOk;
}

bool EspSession::SubmitRuleBatch(const std::vector<RuleUpdateEntry>& entries,
                                 std::uint32_t flags) {
  const auto update_rules_fn = RequireTyped<UpdateRulesFn>("EspUpdateRules");
  if (update_rules_fn == nullptr || !client_handle_ || entries.empty() ||
      flags > kRuleUpdateFlagRemoveAllExisting) {
    return false;
  }
  const EspResult update_result = update_rules_fn(
      AsSharedWrapper(client_handle_), flags,
      static_cast<unsigned>(entries.size()), entries.data());
  Record("EspUpdateRules", update_result);
  return Succeeded(update_result);
}

bool EspSession::ApplyRuleIdUpdates(std::uint32_t update_type,
                                    const std::vector<Guid>& rule_ids) {
  if (!client_handle_ || rule_ids.empty()) {
    return false;
  }
  std::vector<RuleUpdateEntry> entries;
  entries.reserve(rule_ids.size());
  for (const Guid& id : rule_ids) {
    if (IsNull(id)) {
      return false;
    }
    if (update_type == kRuleUpdateTypeRemove) {
      entries.push_back(RuleUpdateEntry::MakeRemove(id));
    } else if (update_type == kRuleUpdateTypeEnable) {
      entries.push_back(RuleUpdateEntry::MakeEnable(id));
    } else if (update_type == kRuleUpdateTypeDisable) {
      entries.push_back(RuleUpdateEntry::MakeDisable(id));
    } else {
      return false;
    }
  }
  return SubmitRuleBatch(entries, kRuleUpdateFlagsNone);
}

bool EspSession::DeleteRulesByIds(const std::vector<Guid>& rule_ids) {
  return ApplyRuleIdUpdates(kRuleUpdateTypeRemove, rule_ids);
}

bool EspSession::EnableRulesByIds(const std::vector<Guid>& rule_ids) {
  return ApplyRuleIdUpdates(kRuleUpdateTypeEnable, rule_ids);
}

bool EspSession::DisableRulesByIds(const std::vector<Guid>& rule_ids) {
  return ApplyRuleIdUpdates(kRuleUpdateTypeDisable, rule_ids);
}

InstallStatus EspSession::InstallRules(const model::RuleDocument& document,
                                       std::uint32_t update_type,
                                       std::uint32_t update_flags) {
  if (!client_handle_ || document.rules.empty()) {
    Warn("InstallRules requires a connected client and at least one rule");
    return InstallStatus::Failed;
  }
  if (update_type != kRuleUpdateTypeAdd &&
      update_type != kRuleUpdateTypeAddOrReplace) {
    Warn("InstallRules update_type must be ADD (1) or ADD_OR_REPLACE (2)");
    return InstallStatus::Failed;
  }

  if (DocumentNeedsQueue(document) && !queue_handle_) {
    Warn("InstallRules requires a created queue for queue-backed rules");
    return InstallStatus::Failed;
  }

  const auto create_rule_fn = RequireTyped<CreateRuleFn>("EspCreateRule");
  if (create_rule_fn == nullptr ||
      RequireTyped<UpdateRulesFn>("EspUpdateRules") == nullptr) {
    return InstallStatus::Failed;
  }

  notify_queries_.clear();
  named_collections_.clear();
  named_collection_types_.clear();
  if (!InstallDocumentCollections(document)) {
    Warn("InstallDocumentCollections failed");
    return InstallStatus::Failed;
  }
  for (const model::RuleSpec& spec : document.rules) {
    for (const model::QueryRecipe& recipe : spec.queries) {
      notify_queries_.emplace_back(spec.eventType, recipe);
    }
  }

  const std::size_t n_rules = document.rules.size();
  std::vector<bool> is_subrule(n_rules, false);
  auto find_rule_index = [&](std::string_view ref) -> std::optional<std::size_t> {
    std::array<std::uint8_t, text::kGuidOctets> gbytes{};
    const bool is_guid = text::ParseGuid(ref, gbytes);
    const Guid ref_guid = is_guid ? std::bit_cast<Guid>(gbytes) : Guid{};
    for (std::size_t i = 0; i < n_rules; ++i) {
      if (!document.rules[i].name.empty() && document.rules[i].name == ref) {
        return i;
      }
      if (is_guid && document.rules[i].hasId &&
          std::memcmp(&document.rules[i].id, &ref_guid, sizeof(Guid)) == 0) {
        return i;
      }
    }
    return std::nullopt;
  };

  for (std::size_t i = 0; i < n_rules; ++i) {
    const model::RuleSpec& spec = document.rules[i];
    if (spec.subrule) {
      is_subrule[i] = true;
    }
    if (ResolveSpecSelector(spec) == kActionMatchSubrules) {
      if (!spec.subruleRefs.empty()) {
        for (const std::string& ref : spec.subruleRefs) {
          if (const auto idx = find_rule_index(ref)) {
            is_subrule[*idx] = true;
          }
        }
      } else if (i > 0) {
        is_subrule[i - 1] = true;
      }
    }
  }

  struct BuiltDocRule {
    Rule handle{};
    Guid assigned_id{};
    std::string label;
    std::uint32_t event_type = 0;
    std::vector<std::size_t> child_doc_indices;
  };
  std::vector<BuiltDocRule> built(n_rules);
  const auto close_rule_fn = RequireTyped<CloseOutFn>("EspCloseRule");

  bool all_ok = true;
  for (std::size_t idx = 0; idx < n_rules; ++idx) {
    const model::RuleSpec& spec = document.rules[idx];
    const std::string label = spec.name.empty() ? spec.eventName : spec.name;
    if (spec.eventType == 0 || FindEventSchema(spec.eventType) == nullptr) {
      Warn("rule has invalid or missing event type: " + label);
      all_ok = false;
      continue;
    }

    const std::uint32_t named = ActionSelectorForName(
        spec.actionName,
        spec.action != 0 ? static_cast<std::uint32_t>(spec.action)
                         : kActionNotify);
    if (!spec.actionName.empty() && spec.selector_override.has_value() &&
        *spec.selector_override != named) {
      Warn("rule '" + label + "': selector " +
           std::to_string(*spec.selector_override) +
           " conflicts with action \"" + spec.actionName + "\"");
      all_ok = false;
      continue;
    }
    const std::uint32_t selector = spec.selector_override.value_or(named);
    if (selector < kActionNotify || selector > kActionMax) {
      Warn("rule '" + label + "': invalid action selector " +
           std::to_string(selector));
      all_ok = false;
      continue;
    }
    if (selector == kActionContinueMatchingNextSubrule && !is_subrule[idx]) {
      Warn("rule '" + label +
           "': CONTINUE_MATCHING_NEXT_SUBRULE (9) is valid only on subrules");
      all_ok = false;
      continue;
    }
    if (spec.actionName.empty() && selector == kActionIgnore) {
      Warn("rule '" + label +
           "': selector 4 ignores evaluation without blocking; use "
           "action=\"block\" for enforcement");
    }

    const std::uint32_t eff_lifetime =
        spec.modifier_override.value_or(LifetimeToFfi(spec));
    if (eff_lifetime < kRuleLifetimeClientSession ||
        eff_lifetime > kRuleLifetimePersistedEarlyBoot) {
      Warn("rule '" + label + "': invalid lifetime " +
           std::to_string(eff_lifetime));
      all_ok = false;
      continue;
    }
    const EventSchemaEntry* ev_schema = FindEventSchema(spec.eventType);
    if (eff_lifetime == kRuleLifetimePersistedEarlyBoot &&
        ev_schema->boot_support == 0) {
      Warn("rule '" + label +
           "': lifetime 4 (persisted-early-boot) is supported only on "
           "7000..7014 and 9000");
      all_ok = false;
      continue;
    }
    if (spec.eventType == kEventBootLoadDriver && !is_subrule[idx] &&
        eff_lifetime != kRuleLifetimePersistedEarlyBoot) {
      Warn("rule '" + label +
           "': event 9000 (BootLoadDriver) requires lifetime 4 "
           "(persisted-early-boot)");
      all_ok = false;
      continue;
    }

    RuleDescriptor descriptor{};
    if (spec.hasId) {
      descriptor.id = spec.id;
    }
    descriptor.opaque16 = spec.hasOrderGroup ? spec.orderGroup : kRuleOrderKey;
    descriptor.lifetime = eff_lifetime;
    descriptor.flags = spec.flags;
    descriptor.event_type = spec.eventType;
    descriptor.action_selector = selector;

    if (selector == kActionBlock) {
      if (!SupportsEnforcePayload(spec.eventType)) {
        Warn("rule '" + label +
             "': BLOCK (5) is unavailable for event type " +
             std::to_string(spec.eventType));
        all_ok = false;
        continue;
      }
      const bool is_boot_driver = (spec.eventType == kEventBootLoadDriver);
      const std::uint32_t default_reason =
          is_boot_driver ? kBlockReasonBadImage : kBlockReasonNotFound;
      const std::uint32_t reason =
          spec.block_reason_override.value_or(default_reason);
      const bool reason_valid =
          is_boot_driver ? (reason >= kBlockReasonBadImage &&
                            reason <= kBlockReasonBadImageBootCritical)
                         : (reason >= kBlockReasonVirusInfected &&
                            reason <= kBlockReasonNotFound);
      if (!reason_valid) {
        Warn("rule '" + label + "': block reason " + std::to_string(reason) +
             (is_boot_driver ? " must be 4..5 for BootLoadDriver (9000)"
                             : " must be 1..3 for runtime events"));
        all_ok = false;
        continue;
      }
      if (spec.notify && !queue_handle_) {
        Warn("rule '" + label +
             "': queue handle required when notify=\"true\"");
        all_ok = false;
        continue;
      }
      WriteU32At(&descriptor, kRuleBlockReasonOffset, reason);
      WritePtrAt(&descriptor, kRuleBlockQueueOffset,
                 spec.notify ? queue_handle_.abi() : nullptr);
    } else if (selector == kActionAllow) {
      if (spec.notify && !queue_handle_) {
        Warn("rule '" + label +
             "': queue handle required when notify=\"true\"");
        all_ok = false;
        continue;
      }
      descriptor.event_queue = spec.notify ? queue_handle_.abi() : nullptr;
    } else if (selector == kActionNotify ||
               selector == kActionNotifyOnCompletion) {
      if (!queue_handle_) {
        Warn("rule '" + label + "': queue handle required");
        all_ok = false;
        continue;
      }
      descriptor.event_queue = queue_handle_.abi();
    } else if (selector == kActionMatchSubrules) {
      std::vector<void*> child_ptrs;
      std::vector<std::size_t> child_indices;
      bool sub_ok = true;
      if (!spec.subruleRefs.empty()) {
        for (const std::string& ref : spec.subruleRefs) {
          const auto child_idx = find_rule_index(ref);
          if (!child_idx.has_value() || *child_idx >= idx ||
              !built[*child_idx].handle ||
              built[*child_idx].event_type != spec.eventType) {
            Warn("rule '" + label + "': invalid or unbuilt subrule ref '" +
                 ref + "'");
            sub_ok = false;
            break;
          }
          child_ptrs.push_back(built[*child_idx].handle.abi());
          child_indices.push_back(*child_idx);
        }
      } else if (idx > 0 && built[idx - 1].handle &&
                 built[idx - 1].event_type == spec.eventType) {
        child_ptrs.push_back(built[idx - 1].handle.abi());
        child_indices.push_back(idx - 1);
      } else {
        Warn("rule '" + label +
             "': MATCH_SUBRULES (7) requires at least one valid subrule");
        sub_ok = false;
      }
      if (!sub_ok || child_ptrs.empty()) {
        all_ok = false;
        continue;
      }
      subrule_arrays_.push_back(std::move(child_ptrs));
      built[idx].child_doc_indices = std::move(child_indices);
      WriteU32At(&descriptor, kRuleSubruleCountOffset,
                 static_cast<std::uint32_t>(subrule_arrays_.back().size()));
      WritePtrAt(&descriptor, kRuleSubruleArrayOffset,
                 subrule_arrays_.back().data());
    } else {
      descriptor.event_queue = nullptr;
    }

    const EspResult mod_res = EncodeRuleEventModify(descriptor, spec);
    if (Failed(mod_res)) {
      Warn("rule '" + label + "': invalid event modification specification");
      Record(std::format("modify:{}", label), mod_res);
      all_ok = false;
      continue;
    }

    const EspResult cfg_res = BuildAndAttachRuleConfig(descriptor, spec);
    if (Failed(cfg_res)) {
      Warn("rule '" + label + "': failed to attach filter/query config");
      all_ok = false;
      continue;
    }

    void* raw = nullptr;
    const EspResult rule_result = create_rule_fn(&descriptor, &raw);
    Record(std::format("EspCreateRule:{}", label), rule_result);
    if (Failed(rule_result) || raw == nullptr) {
      all_ok = false;
      continue;
    }
    built[idx].handle = Rule{raw};
    built[idx].label = label;
    built[idx].event_type = spec.eventType;
    if (spec.hasId) {
      built[idx].assigned_id = spec.id;
    }
    rules_.push_back(built[idx].handle);
    if (const ExportDescriptor* id_desc = api_.Find("EspGetRuleId");
        id_desc != nullptr && id_desc->address != nullptr) {
      Guid assigned_id{};
      bool id_valid = true;
      if (!GetRuleId(built[idx].handle, assigned_id) || IsNull(assigned_id)) {
        Warn(std::format("EspGetRuleId returned null/failed for rule '{}'",
                         label));
        id_valid = false;
      } else {
        built[idx].assigned_id = assigned_id;
        if (spec.hasId && !IsNull(spec.id) && assigned_id != spec.id) {
          Warn(std::format("EspGetRuleId mismatch for rule '{}'", label));
          id_valid = false;
        }
      }
      if (!id_valid) {
        all_ok = false;
        if (close_rule_fn != nullptr) {
          close_rule_fn(AsSharedWrapper(built[idx].handle));
        }
        if (!rules_.empty() && rules_.back().get() == built[idx].handle.get()) {
          rules_.pop_back();
        }
        built[idx].handle.reset();
      }
    }
  }

  // Collect top-level entries only (excluding subrules, which EspUpdateRules
  // automatically registers via EnsureSubrule from their parent's Subrules[]).
  struct TopLevelCandidate {
    std::size_t doc_idx = 0;
    RuleUpdateEntry entry{};
  };
  std::vector<TopLevelCandidate> top_entries;
  for (std::size_t idx = 0; idx < n_rules; ++idx) {
    if (is_subrule[idx] || !built[idx].handle) {
      continue;
    }
    const RuleUpdateEntry entry =
        update_type == kRuleUpdateTypeAddOrReplace
            ? RuleUpdateEntry::MakeAddOrReplace(built[idx].handle.abi())
            : RuleUpdateEntry::MakeAdd(built[idx].handle.abi());
    top_entries.push_back(TopLevelCandidate{idx, entry});
  }

  auto close_uncommitted_rule = [&](Rule target) {
    if (!target) {
      return;
    }
    for (Rule& r : rules_) {
      if (r.get() == target.get()) {
        if (close_rule_fn != nullptr) {
          close_rule_fn(AsSharedWrapper(r));
        }
        r.reset();
      }
    }
  };

  if (top_entries.empty()) {
    for (std::size_t i = 0; i < n_rules; ++i) {
      close_uncommitted_rule(built[i].handle);
      built[i].handle.reset();
    }
    std::erase_if(rules_, [](const Rule& r) { return !static_cast<bool>(r); });
    return InstallStatus::Failed;
  }

  // Submit each top-level entry individually (applying REMOVE_ALL_EXISTING only
  // on the first committed entry when requested) so one driver-refused rule
  // cannot drop valid sibling rules.
  std::size_t committed = 0;
  std::size_t refused_at_submit = 0;
  bool clear_pending = (update_flags & kRuleUpdateFlagRemoveAllExisting) != 0u;
  std::vector<bool> subrule_used_by_committed(n_rules, false);

  if ((update_flags & kRuleUpdateFlagRemoveAllExisting) != 0u) {
    installed_rule_summaries_.clear();
  }
  for (const TopLevelCandidate& cand : top_entries) {
    const std::uint32_t call_flags = clear_pending
                                         ? kRuleUpdateFlagRemoveAllExisting
                                         : kRuleUpdateFlagsNone;
    if (SubmitRuleBatch({cand.entry}, call_flags)) {
      clear_pending = false;
      ++committed;
      installed_rule_summaries_.push_back(InstalledRuleSummary{
          built[cand.doc_idx].assigned_id, built[cand.doc_idx].label,
          built[cand.doc_idx].event_type, 0u});
      std::vector<std::size_t> sub_work(
          built[cand.doc_idx].child_doc_indices.begin(),
          built[cand.doc_idx].child_doc_indices.end());
      while (!sub_work.empty()) {
        const std::size_t child_idx = sub_work.back();
        sub_work.pop_back();
        if (child_idx >= n_rules || subrule_used_by_committed[child_idx]) {
          continue;
        }
        subrule_used_by_committed[child_idx] = true;
        for (const std::size_t grand_idx : built[child_idx].child_doc_indices) {
          if (grand_idx < n_rules && !subrule_used_by_committed[grand_idx]) {
            sub_work.push_back(grand_idx);
          }
        }
      }
      continue;
    }
    ++refused_at_submit;
    close_uncommitted_rule(built[cand.doc_idx].handle);
    built[cand.doc_idx].handle.reset();
  }

  for (std::size_t idx = 0; idx < n_rules; ++idx) {
    if (is_subrule[idx] && built[idx].handle &&
        !subrule_used_by_committed[idx]) {
      close_uncommitted_rule(built[idx].handle);
      built[idx].handle.reset();
    }
  }
  std::erase_if(rules_, [](const Rule& r) { return !static_cast<bool>(r); });

  if (committed == 0) {
    return InstallStatus::Failed;
  }
  return (all_ok && refused_at_submit == 0) ? InstallStatus::Complete
                                            : InstallStatus::Partial;
}

}  // namespace esptool::esp
