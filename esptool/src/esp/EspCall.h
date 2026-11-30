#pragma once

#include <Windows.h>

#include <cstdint>

#include "esp/EspTypes.h"

namespace esptool::esp {

using RawExportFn5 = std::int64_t (*)(std::uintptr_t, std::uintptr_t,
                                      std::uintptr_t, std::uintptr_t,
                                      std::uintptr_t);

template <class... Args>
using EspCall = EspResult(__fastcall*)(Args...);

using CloseOutFn = EspCall<void**>;

using ConnectClientFn = EspCall<Guid*, void**>;
using RegisterClientFn = EspCall<ClientRegisterDescriptor*>;
using UnregisterClientFn = EspCall<Guid*>;
using EnumerateClientsFn = EspCall<int*, void**>;
using QueryClientDescriptorFn = EspCall<Guid*, void**>;

using CreateEventQueueFn = EspCall<void**, void*, void**>;
using OpenEventQueueFn = EspCall<void**, Guid*, void**>;
using ConnectQueueIocpFn = EspCall<void**, std::uint32_t, HANDLE*>;
using ConnectQueueCallbackFn = EspCall<void**, std::uint32_t, void*, void*>;
using SetStateChangeCallbackFn =
    EspCall<void**, void*, void*, std::uint8_t, std::uint8_t>;
using RemoveStateChangeCallbackFn = CloseOutFn;
using DisconnectEventQueueFn = CloseOutFn;
using GetEventQueueIdFn = EspCall<void**, Guid*>;
using EnumerateEventQueueIdsFn = EspCall<void**, int, int*, void**>;

using AllocateNotificationFn = void*(__stdcall*)();
using ArmNotificationFn = EspCall<void**, void*>;
using CompleteNotificationFn = EspCall<void*>;
using FreeNotificationFn = void(__fastcall*)(void*);
using ClearEventQueueFn = CloseOutFn;
using GetEventCapabilitiesFn = EspCall<void**, int, std::uint32_t*>;

using CreateFilterFn = EspCall<int, const void*, void**>;
using CreateTypedFilterFn = EspCall<int, int, const void*, void**>;
using CreateBinaryFilterFn = EspCall<void**, void**, void**>;
using CreateNotFilterFn = EspCall<void**, void**>;
using CloseFilterFn = CloseOutFn;

using CreateRuleFn = EspCall<RuleDescriptor*, void**>;
using UpdateRulesFn =
    EspCall<void**, unsigned, unsigned, const RuleUpdateEntry*>;
using EnumerateRuleIdsFn = EspCall<void**, int, int*, void**>;
using EnumerateAllRulesFn = EspCall<void**, int*, void**>;
using GetRuleIdFn = EspCall<void**, Guid*>;
using RemoveRulesFn = EspCall<void**, int>;
using RemoveAllRulesFn = EspCall<void**>;

using CreatePidReferenceFn = EspCall<void**, int, void**>;
using CreatePathDescriptorReferenceFn = EspCall<void**, const void*, void**>;
using CreateFileIdReferenceFn =
    EspCall<void**, const Guid*, const void*, void**>;
using CreateStreamByIdFn =
    EspCall<void**, const Guid*, const void*, const wchar_t*, void**>;
using CreateEventByIdFn = EspCall<void**, std::uint64_t, void**>;
using CreateEventObjectReferenceFn = EspCall<const void*, void**>;
using CreateVolumeReferenceFn = EspCall<void**, const Guid*, void**>;
using CreateDesktopReferenceFn = EspCall<void**, const wchar_t*, void**>;
using DuplicateReferenceFn = EspCall<void**, void**>;
using GetEventObjectFn = EspCall<void**, void**>;
using GetEventObjectIdFn = EspCall<const void*, std::uint64_t*>;
using GetEventObjectTypeFn = EspCall<const void*, int*>;

using QueryPropertiesFn = EspCall<const void*, unsigned, const unsigned*, void**>;
using IsPropertySupportedFn = EspCall<void**, unsigned, std::uint32_t*>;

using CreateCollectionFn = EspCall<void**, const void*, void**>;
using OpenCollectionFn = EspCall<void**, const Guid*, void**>;
using CloseCollectionFn = CloseOutFn;
using UpdateCollectionFn = EspCall<void**, unsigned, unsigned, const void*>;
using EnumerateCollectionEntriesFn = EspCall<void**, int*, void**>;
using EnumerateCollectionIdsFn = EspCall<void**, int, int*, void**>;
using GetCollectionIdFn = EspCall<void**, Guid*>;
using GetCollectionTypeFn = EspCall<void**, int*>;

using SetClientContextKeyFn = EspCall<void**, const void*>;
using SetEventObjectContextKeyFn = EspCall<const void*, const void*>;
using EnumerateClientContextKeysFn = EspCall<void**, int*, void**>;
using EnumerateEventObjectContextKeysFn = EspCall<const void*, int*, void**>;

using InitUnicodeStringFn = EspCall<const wchar_t*, void*>;
using StringMatchesPatternFn = EspCall<const void*, const void*, int*>;
using FreeMemoryFn = void(__fastcall*)(void*);

}  // namespace esptool::esp
