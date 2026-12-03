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

// Propagates IncludeInNotification == 1 up nested ESP_<DOMAIN>_CONFIG chains so
// child queries/inclusions are never orphaned beneath an excluded parent.
void PropagateNestedDomainInclusions(std::uint32_t event_type,
                                     FoIoConfigBlob& blob) noexcept {
  auto propagate_file_stream_chain = [&](std::size_t stream_base) {
    const std::size_t file_base = stream_base + 64;
    const std::size_t vol_base = file_base + 64;
    const std::size_t disk_base = vol_base + 64;
    if (ReadU32At(blob.bytes, disk_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, vol_base + kObjCfgIncludeRelOffset, 1u);
    }
    if (ReadU32At(blob.bytes, vol_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, file_base + kObjCfgIncludeRelOffset, 1u);
    }
    if (ReadU32At(blob.bytes, file_base + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, stream_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_file_object = [&](std::size_t fo_base) {
    const std::uint32_t tag = ReadU32At(blob.bytes, fo_base + 128);
    const std::size_t union_base = fo_base + 136;
    if (tag == kFoTargetFileStream) {
      propagate_file_stream_chain(union_base);
      if (ReadU32At(blob.bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob.bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    } else if (tag == kFoTargetVolume) {
      if (ReadU32At(blob.bytes, union_base + 64 + kObjCfgIncludeRelOffset) !=
          0) {
        WriteU32At(blob.bytes, union_base + kObjCfgIncludeRelOffset, 1u);
      }
      if (ReadU32At(blob.bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob.bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    } else if (tag == kFoTargetPipe || tag == kFoTargetMailslot) {
      if (ReadU32At(blob.bytes, union_base + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob.bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
      }
    }
    if (ReadU32At(blob.bytes, fo_base + 64 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, fo_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_process = [&](std::size_t proc_base) {
    propagate_file_stream_chain(proc_base + 128);
    if (ReadU32At(blob.bytes, proc_base + 64 + kObjCfgIncludeRelOffset) != 0 ||
        ReadU32At(blob.bytes, proc_base + 128 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, proc_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_thread = [&](std::size_t thread_base) {
    propagate_process(thread_base + 128);
    if (ReadU32At(blob.bytes, thread_base + 64 + kObjCfgIncludeRelOffset) !=
            0 ||
        ReadU32At(blob.bytes, thread_base + 128 + kObjCfgIncludeRelOffset) !=
            0) {
      WriteU32At(blob.bytes, thread_base + kObjCfgIncludeRelOffset, 1u);
    }
  };

  auto propagate_reg_key_obj = [&](std::size_t rko_base) {
    if (ReadU32At(blob.bytes, rko_base + 64 + kObjCfgIncludeRelOffset) != 0 ||
        ReadU32At(blob.bytes, rko_base + 128 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, rko_base + kObjCfgIncludeRelOffset, 1u);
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
      if (ReadU32At(blob.bytes, 1448 + kObjCfgIncludeRelOffset) != 0) {
        WriteU32At(blob.bytes, 1384 + kObjCfgIncludeRelOffset, 1u);
      }
    }
  } else if (event_type == kEventVolumeDismount) {
    if (ReadU32At(blob.bytes, 64 + kObjCfgIncludeRelOffset) != 0) {
      WriteU32At(blob.bytes, kObjCfgIncludeRelOffset, 1u);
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
    const std::uint32_t tag = ReadU32At(blob.bytes, 0);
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

[[nodiscard]] bool ApplyValueInclude(std::uint32_t event_type,
                                     FoIoConfigBlob& blob,
                                     const model::ValueIncludeSpec& vi,
                                     bool allow_completion) noexcept {
  const ValueSlotSpec* vslot = ResolveEventValueSlot(event_type, vi.field);
  if (vslot == nullptr || (vslot->completion_only && !allow_completion)) {
    return false;
  }
  const std::uint32_t inc = vi.include ? 1u : 0u;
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
    case ValueConfigKind::RegData:
      WriteU32At(blob.bytes, vslot->filter_offset + 20, inc);
      break;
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
  if (vslot == nullptr || bind.bindingKey == 0 ||
      (vslot->completion_only && !allow_completion)) {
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
    case ValueConfigKind::ByteRange:
      WriteU64At(blob.bytes, vslot->filter_offset + 8, bind.bindingKey);
      WriteU64At(blob.bytes, vslot->filter_offset + 16, bind.lengthBindingKey);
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

[[nodiscard]] bool WriteResolvedFilterPtr(RuleDescriptor& descriptor,
                                          FoIoConfigBlob* blob,
                                          const ResolvedFilterSlot& slot,
                                          Filter filter) noexcept {
  if (!filter || slot.filter_offset == kNoSlotOffset) {
    return false;
  }
  if (slot.target == SlotTarget::EventBlob) {
    if (blob == nullptr ||
        slot.filter_offset + sizeof(void*) > sizeof(blob->bytes)) {
      return false;
    }
    if (!ApplyUnionTag(*blob, slot.union_tag_offset, slot.union_tag_value)) {
      return false;
    }
    if (slot.mode_flags_offset != kNoSlotOffset &&
        ReadU32At(blob->bytes, slot.mode_flags_offset) != 0) {
      return false;
    }
    WritePtrAt(blob->bytes, slot.filter_offset, filter);
    return true;
  }
  if (slot.filter_offset + sizeof(void*) > sizeof(descriptor)) {
    return false;
  }
  WritePtrAt(&descriptor, slot.filter_offset, filter);
  return true;
}

}  // namespace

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
      bool has_queued_child = false;
      if (!spec.subruleRefs.empty()) {
        for (const std::string& ref : spec.subruleRefs) {
          if (const auto cidx = find_idx(ref);
              cidx.has_value() &&
              ResolvedActionNeedsQueue(
                  document.rules[*cidx].action, document.rules[*cidx].actionName,
                  document.rules[*cidx].selector_override,
                  document.rules[*cidx].notify)) {
            has_queued_child = true;
          }
        }
      } else if (i > 0 &&
                 ResolvedActionNeedsQueue(
                     document.rules[i - 1].action,
                     document.rules[i - 1].actionName,
                     document.rules[i - 1].selector_override,
                     document.rules[i - 1].notify)) {
        has_queued_child = true;
      }
      if (has_queued_child) {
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

  // Route explicit <query> elements fail-closed across EventConfig and
  // RuleDescriptor slots.
  for (const model::QueryRecipe& recipe : spec.queries) {
    const ObjectSlotSpec* qslot = ResolveEventObjectSlotByKind(
        spec.eventType, recipe.kind, recipe.scope, allow_completion);
    if (qslot == nullptr || qslot->query_count_offset == kNoSlotOffset ||
        qslot->query_ptr_offset == kNoSlotOffset) {
      return kInvalidArg;
    }
    if (qslot->target == SlotTarget::EventBlob) {
      if (blob == nullptr || !ApplyUnionTag(*blob, qslot->union_tag_offset,
                                            qslot->union_tag_value)) {
        return kInvalidArg;
      }
      if (qslot->include_offset != kNoSlotOffset) {
        WriteU32At(blob->bytes, qslot->include_offset, kCfgIncludeEnabled);
      }
    } else if (qslot->include_offset != kNoSlotOffset) {
      WriteU32At(&descriptor, qslot->include_offset, kCfgIncludeEnabled);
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
      void* target_base = qslot->target == SlotTarget::EventBlob
                              ? static_cast<void*>(blob->bytes)
                              : static_cast<void*>(&descriptor);
      WriteU32At(target_base, qslot->query_count_offset,
                 static_cast<std::uint32_t>(dynamic_queries_.back().size()));
      WritePtrAt(target_base, qslot->query_ptr_offset,
                 dynamic_queries_.back().data());
    }
  }

  // Route <include-value> elements fail-closed.
  for (const model::ValueIncludeSpec& vi : spec.valueIncludes) {
    if (blob == nullptr ||
        !ApplyValueInclude(spec.eventType, *blob, vi, allow_completion)) {
      return kInvalidArg;
    }
  }

  // Route <bind-property> elements fail-closed (grouping object property
  // bindings per slot while writing standalone value BindingKeys directly).
  if (!spec.bindings.empty()) {
    struct SlotBindGroup {
      const ObjectSlotSpec* slot = nullptr;
      std::vector<EspPropertyBindingRaw> items;
    };
    std::vector<SlotBindGroup> groups;
    for (const model::PropertyBindingSpec& bind : spec.bindings) {
      if (bind.bindingKey == 0) {
        return kInvalidArg;
      }
      if (!bind.field.empty()) {
        if (blob == nullptr ||
            !ApplyValueBinding(spec.eventType, *blob, bind, allow_completion)) {
          return kInvalidArg;
        }
        continue;
      }
      const ObjectSlotSpec* bslot = ResolveEventObjectSlotByKind(
          spec.eventType, bind.target, bind.scope, allow_completion);
      if (bslot == nullptr || bslot->bindings_count_offset == kNoSlotOffset ||
          bslot->bindings_ptr_offset == kNoSlotOffset) {
        return kInvalidArg;
      }
      if (!IsContextKeyPropertyId(bind.propertyId) &&
          FindPropertySchema(bslot->ctor, bind.propertyId) == nullptr) {
        return kInvalidArg;
      }
      auto it = std::ranges::find_if(groups, [&](const SlotBindGroup& g) {
        return g.slot->target == bslot->target &&
               g.slot->bindings_count_offset == bslot->bindings_count_offset;
      });
      if (it == groups.end()) {
        groups.push_back(SlotBindGroup{bslot, {}});
        it = std::prev(groups.end());
      }
      it->items.push_back(EspPropertyBindingRaw{bind.propertyId, 0u,
                                                bind.bindingKey});
    }
    for (SlotBindGroup& g : groups) {
      if (g.slot->target == SlotTarget::EventBlob) {
        if (blob == nullptr || !ApplyUnionTag(*blob, g.slot->union_tag_offset,
                                              g.slot->union_tag_value)) {
          return kInvalidArg;
        }
      }
      property_bindings_.push_back(std::move(g.items));
      void* target_base = g.slot->target == SlotTarget::EventBlob
                              ? static_cast<void*>(blob->bytes)
                              : static_cast<void*>(&descriptor);
      WriteU32At(target_base, g.slot->bindings_count_offset,
                 static_cast<std::uint32_t>(property_bindings_.back().size()));
      WritePtrAt(target_base, g.slot->bindings_ptr_offset,
                 property_bindings_.back().data());
    }
  }

  // Route <context-write> elements fail-closed per slot.
  if (!spec.contextWrites.empty()) {
    struct SlotCtxGroup {
      const ObjectSlotSpec* slot = nullptr;
      std::vector<EspContextKeyUpdateRaw> items;
    };
    std::vector<SlotCtxGroup> groups;
    for (const model::ContextWriteSpec& cw : spec.contextWrites) {
      const ObjectSlotSpec* cslot = ResolveEventObjectSlotByKind(
          spec.eventType, cw.target, cw.scope, allow_completion);
      if (cslot == nullptr || cslot->context_count_offset == kNoSlotOffset ||
          cslot->context_ptr_offset == kNoSlotOffset) {
        return kInvalidArg;
      }
      EspContextKeyUpdateRaw raw_upd{};
      if (!BuildRuleContextUpdate(cw, comparand_arena_, raw_upd)) {
        return kInvalidArg;
      }
      auto it = std::ranges::find_if(groups, [&](const SlotCtxGroup& g) {
        return g.slot->target == cslot->target &&
               g.slot->context_count_offset == cslot->context_count_offset;
      });
      if (it == groups.end()) {
        groups.push_back(SlotCtxGroup{cslot, {}});
        it = std::prev(groups.end());
      }
      it->items.push_back(raw_upd);
    }
    for (SlotCtxGroup& g : groups) {
      if (g.slot->target == SlotTarget::EventBlob) {
        if (blob == nullptr || !ApplyUnionTag(*blob, g.slot->union_tag_offset,
                                              g.slot->union_tag_value)) {
          return kInvalidArg;
        }
      }
      context_updates_.push_back(std::move(g.items));
      void* target_base = g.slot->target == SlotTarget::EventBlob
                              ? static_cast<void*>(blob->bytes)
                              : static_cast<void*>(&descriptor);
      WriteU32At(target_base, g.slot->context_count_offset,
                 static_cast<std::uint32_t>(context_updates_.back().size()));
      WritePtrAt(target_base, g.slot->context_ptr_offset,
                 context_updates_.back().data());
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
    if (!WriteResolvedFilterPtr(descriptor, blob, *resolved, filter)) {
      return kInvalidArg;
    }
  }

  if (blob != nullptr) {
    PropagateNestedDomainInclusions(spec.eventType, *blob);
  }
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
  std::vector<SlotBucket> buckets;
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
  built_slot_guards.reserve(buckets.size());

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

    if (!WriteResolvedFilterPtr(descriptor, blob, bucket.slot, acc.Get())) {
      return kInvalidArg;
    }
    built_slot_guards.push_back(std::move(acc));
  }

  if (blob != nullptr) {
    PropagateNestedDomainInclusions(spec.eventType, *blob);
  }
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
  if (spec.modifications.empty()) {
    return kOk;
  }

  const std::uint32_t selector = ResolveSpecSelector(spec);
  if (selector == kActionBlock) {
    return kInvalidArg;
  }
  const std::uint32_t expected_type = EventModifyKindForEvent(spec.eventType);
  if (expected_type == kEventModifyTypeNone) {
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
          spec.modify_kind_override.value_or(default_reason);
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
      if (!GetRuleId(built[idx].handle, assigned_id) || IsNull(assigned_id)) {
        Warn(std::format("EspGetRuleId returned null/failed for rule '{}'",
                         label));
        all_ok = false;
      } else {
        built[idx].assigned_id = assigned_id;
        if (spec.hasId && !IsNull(spec.id) && assigned_id != spec.id) {
          Warn(std::format("EspGetRuleId mismatch for rule '{}'", label));
          all_ok = false;
        }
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
      for (const std::size_t child_idx : built[cand.doc_idx].child_doc_indices) {
        subrule_used_by_committed[child_idx] = true;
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
