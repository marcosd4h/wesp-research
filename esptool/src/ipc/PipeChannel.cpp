#include "ipc/PipeChannel.h"

#include <Windows.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <span>
#include <string_view>

#include "util/StrHelpers.h"
#include "util/UniqueHandle.h"

namespace esptool::ipc {
namespace {

constexpr DWORD kPipeBufferSize = 64 * 1024;
constexpr std::size_t kFrameTagBytes = sizeof(std::uint32_t);
constexpr std::size_t kStandbyInstanceCount = 12;
constexpr DWORD kBusyWaitMs = 1000;
constexpr int kConnectAttempts = 5;
constexpr wchar_t kLocalPipePrefix[] = L"\\\\.\\pipe\\";
constexpr std::uint32_t kStructuredWireVersionV1 = 1u;
constexpr std::uint32_t kStructuredWireVersion = 2u;
constexpr std::uint32_t kMaxStringVectorItems = 4096u;

inline void FreeLocalBuffer(HLOCAL mem) noexcept { LocalFree(mem); }
using ScopedLocalBuffer = UniqueCloser<HLOCAL, FreeLocalBuffer>;

void AppendUint32(std::vector<std::byte>& out, std::uint32_t value) {
  for (int shift = 0; shift < 32; shift += 8) {
    out.push_back(static_cast<std::byte>((value >> shift) & 0xFFu));
  }
}

void AppendString(std::vector<std::byte>& out, std::string_view value) {
  AppendUint32(out, static_cast<std::uint32_t>(value.size()));
  const auto bytes = std::as_bytes(std::span(value.data(), value.size()));
  out.insert(out.end(), bytes.begin(), bytes.end());
}

[[nodiscard]] std::optional<std::uint32_t> ReadUint32(
    std::span<const std::byte>& remaining) noexcept {
  constexpr std::size_t kBytes = sizeof(std::uint32_t);
  if (remaining.size() < kBytes) {
    return std::nullopt;
  }
  std::uint32_t value = 0;
  for (std::size_t index = 0; index < kBytes; ++index) {
    value |= static_cast<std::uint32_t>(remaining[index]) << (index * 8);
  }
  remaining = remaining.subspan(kBytes);
  return value;
}

[[nodiscard]] bool ReadString(std::span<const std::byte>& remaining,
                              std::string& out) {
  const auto len = ReadUint32(remaining);
  if (!len || remaining.size() < *len) {
    return false;
  }
  out.assign(reinterpret_cast<const char*>(remaining.data()), *len);
  remaining = remaining.subspan(*len);
  return true;
}

[[nodiscard]] std::uint32_t PackOptionFlags(const IpcRequestOptions& o) noexcept {
  std::uint32_t f = 0;
  auto set_bit = [&](unsigned bit, bool v) {
    if (v) {
      f |= (1u << bit);
    }
  };
  set_bit(0, o.duration_set);
  set_bit(1, o.max_notifications_set);
  set_bit(2, o.collection_type_set);
  set_bit(3, o.lifetime_set);
  set_bit(4, o.collection_lifetime_set);
  set_bit(5, o.client_name_set);
  set_bit(6, o.pattern_set);
  set_bit(7, o.input_set);
  set_bit(8, o.mvi_guid_requested);
  set_bit(9, o.isolated);
  set_bit(10, o.json);
  set_bit(11, o.iocp);
  set_bit(12, o.enforce_compat);
  set_bit(13, o.add_or_replace);
  set_bit(14, o.replace_all);
  set_bit(15, o.fresh);
  set_bit(16, o.all);
  set_bit(17, o.all_client);
  set_bit(18, o.connected);
  set_bit(19, o.descriptor);
  set_bit(20, o.clear_queue);
  set_bit(21, o.ignore_case);
  set_bit(22, o.from_notify);
  set_bit(23, o.duplicate);
  set_bit(24, o.context_set);
  set_bit(25, o.context_enum);
  set_bit(26, o.enum_ids);
  set_bit(27, o.open_collection);
  set_bit(28, o.context_remove);
  set_bit(29, o.expect_zero);
  set_bit(30, o.allow_zero);
  return f;
}

void UnpackOptionFlags(std::uint32_t f, IpcRequestOptions& o) noexcept {
  auto bit = [&](unsigned b) noexcept -> bool { return (f & (1u << b)) != 0u; };
  o.duration_set = bit(0);
  o.max_notifications_set = bit(1);
  o.collection_type_set = bit(2);
  o.lifetime_set = bit(3);
  o.collection_lifetime_set = bit(4);
  o.client_name_set = bit(5);
  o.pattern_set = bit(6);
  o.input_set = bit(7);
  o.mvi_guid_requested = bit(8);
  o.isolated = bit(9);
  o.json = bit(10);
  o.iocp = bit(11);
  o.enforce_compat = bit(12);
  o.add_or_replace = bit(13);
  o.replace_all = bit(14);
  o.fresh = bit(15);
  o.all = bit(16);
  o.all_client = bit(17);
  o.connected = bit(18);
  o.descriptor = bit(19);
  o.clear_queue = bit(20);
  o.ignore_case = bit(21);
  o.from_notify = bit(22);
  o.duplicate = bit(23);
  o.context_set = bit(24);
  o.context_enum = bit(25);
  o.enum_ids = bit(26);
  o.open_collection = bit(27);
  o.context_remove = bit(28);
  o.expect_zero = bit(29);
  o.allow_zero = bit(30);
}

void AppendStringVector(std::vector<std::byte>& out,
                        const std::vector<std::string>& items) {
  const std::uint32_t count = static_cast<std::uint32_t>(
      std::min<std::size_t>(items.size(), kMaxStringVectorItems));
  AppendUint32(out, count);
  for (std::uint32_t i = 0; i < count; ++i) {
    AppendString(out, items[i]);
  }
}

[[nodiscard]] bool ReadStringVector(std::span<const std::byte>& remaining,
                                    std::vector<std::string>& out) {
  out.clear();
  const auto count = ReadUint32(remaining);
  if (!count || *count > kMaxStringVectorItems) {
    return false;
  }
  out.reserve(*count);
  for (std::uint32_t i = 0; i < *count; ++i) {
    std::string item;
    if (!ReadString(remaining, item)) {
      return false;
    }
    out.push_back(std::move(item));
  }
  return true;
}

[[nodiscard]] std::uint32_t PackOptionFlags2(
    const IpcRequestOptions& o) noexcept {
  std::uint32_t f = 0;
  auto set_bit = [&](unsigned bit, bool v) {
    if (v) {
      f |= (1u << bit);
    }
  };
  set_bit(0, o.collection_string_flags_set);
  set_bit(1, o.no_pattern_match);
  set_bit(2, o.case_sensitive);
  set_bit(3, o.max_workers_set);
  set_bit(4, o.queue_buffers_set);
  set_bit(5, o.require_all_properties);
  return f;
}

void UnpackOptionFlags2(std::uint32_t f, IpcRequestOptions& o) noexcept {
  auto bit = [&](unsigned b) noexcept -> bool { return (f & (1u << b)) != 0u; };
  o.collection_string_flags_set = bit(0);
  o.no_pattern_match = bit(1);
  o.case_sensitive = bit(2);
  o.max_workers_set = bit(3);
  o.queue_buffers_set = bit(4);
  o.require_all_properties = bit(5);
}

void EncodeStructuredBody(const Request& req, std::vector<std::byte>& body) {
  const IpcRequestOptions& o = req.options;
  AppendUint32(body, kStructuredWireVersion);
  AppendUint32(body, PackOptionFlags(o));
  AppendUint32(body, o.duration_ms);
  AppendUint32(body, o.max_notifications);
  AppendUint32(body, o.collection_type);
  AppendUint32(body, o.collection_lifetime);
  AppendString(body, req.payload);
  AppendString(body, o.guid);
  AppendString(body, o.collection_id);
  AppendString(body, o.mvi_guid);
  AppendString(body, o.client_name);
  AppendString(body, o.altitude);
  AppendString(body, o.kind);
  AppendString(body, o.pid);
  AppendString(body, o.tid);
  AppendString(body, o.path);
  AppendString(body, o.file_id);
  AppendString(body, o.volume);
  AppendString(body, o.stream);
  AppendString(body, o.object_name);
  AppendString(body, o.event_id);
  AppendString(body, o.properties);
  AppendString(body, o.supported);
  AppendString(body, o.event_filter);
  AppendString(body, o.pattern);
  AppendString(body, o.pattern_input);
  AppendString(body, o.rule_id);
  AppendString(body, o.remove_rule);
  AppendString(body, o.enable_rule);
  AppendString(body, o.disable_rule);
  AppendString(body, o.state_callback);
  AppendString(body, o.call_one_target);
  AppendString(body, o.context_key);
  AppendString(body, o.context_value);
  AppendString(body, o.context_lifetime);
  // Wire version 2 appends these fields after the original options.
  AppendUint32(body, PackOptionFlags2(o));
  AppendUint32(body, o.collection_string_flags);
  AppendUint32(body, o.max_workers);
  AppendUint32(body, o.queue_buffers);
  AppendString(body, o.context_value_type);
  AppendString(body, o.context_op);
  AppendString(body, o.context_transform);
  AppendString(body, o.queue_guid);
  AppendStringVector(body, o.collection_add);
  AppendStringVector(body, o.collection_remove);
}

[[nodiscard]] bool DecodeStructuredBody(std::span<const std::byte> raw,
                                        Request& out) {
  auto rem = raw;
  const auto ver = ReadUint32(rem);
  const auto flags = ReadUint32(rem);
  const auto dur = ReadUint32(rem);
  const auto max_n = ReadUint32(rem);
  const auto ctype = ReadUint32(rem);
  const auto clife = ReadUint32(rem);
  if (!ver ||
      (*ver != kStructuredWireVersionV1 && *ver != kStructuredWireVersion) ||
      !flags || !dur || !max_n || !ctype || !clife) {
    return false;
  }
  out.has_options = true;
  IpcRequestOptions& o = out.options;
  o = IpcRequestOptions{};
  UnpackOptionFlags(*flags, o);
  o.duration_ms = *dur;
  o.max_notifications = *max_n;
  o.collection_type = *ctype;
  o.collection_lifetime = *clife;

  if (!(ReadString(rem, out.payload) && ReadString(rem, o.guid) &&
        ReadString(rem, o.collection_id) && ReadString(rem, o.mvi_guid) &&
        ReadString(rem, o.client_name) && ReadString(rem, o.altitude) &&
        ReadString(rem, o.kind) && ReadString(rem, o.pid) &&
        ReadString(rem, o.tid) && ReadString(rem, o.path) &&
        ReadString(rem, o.file_id) && ReadString(rem, o.volume) &&
        ReadString(rem, o.stream) && ReadString(rem, o.object_name) &&
        ReadString(rem, o.event_id) && ReadString(rem, o.properties) &&
        ReadString(rem, o.supported) && ReadString(rem, o.event_filter) &&
        ReadString(rem, o.pattern) && ReadString(rem, o.pattern_input) &&
        ReadString(rem, o.rule_id) && ReadString(rem, o.remove_rule) &&
        ReadString(rem, o.enable_rule) && ReadString(rem, o.disable_rule) &&
        ReadString(rem, o.state_callback) &&
        ReadString(rem, o.call_one_target) && ReadString(rem, o.context_key) &&
        ReadString(rem, o.context_value) &&
        ReadString(rem, o.context_lifetime))) {
    return false;
  }
  if (*ver == kStructuredWireVersionV1) {
    return rem.empty();
  }
  const auto flags2 = ReadUint32(rem);
  const auto sflags = ReadUint32(rem);
  const auto max_w = ReadUint32(rem);
  const auto qbufs = ReadUint32(rem);
  if (!flags2 || !sflags || !max_w || !qbufs) {
    return false;
  }
  UnpackOptionFlags2(*flags2, o);
  o.collection_string_flags = *sflags;
  o.max_workers = *max_w;
  o.queue_buffers = *qbufs;
  return ReadString(rem, o.context_value_type) &&
         ReadString(rem, o.context_op) &&
         ReadString(rem, o.context_transform) &&
         ReadString(rem, o.queue_guid) &&
         ReadStringVector(rem, o.collection_add) &&
         ReadStringVector(rem, o.collection_remove) && rem.empty();
}

using text::Win32Message;

// Cancels an overlapped I/O operation and blocks in GetOverlappedResult(..., TRUE)
// until the kernel completes/cancels the IRP, guaranteeing stack OVERLAPPED and
// caller buffers can never be written after return.
void CancelAndDrainOverlapped(HANDLE pipe, OVERLAPPED& overlapped) noexcept {
  (void)CancelIoEx(pipe, &overlapped);
  DWORD drained = 0;
  (void)GetOverlappedResult(pipe, &overlapped, &drained, TRUE);
}

template <typename StartIo>
[[nodiscard]] bool TransferBounded(HANDLE pipe, HANDLE stop_event,
                                   DWORD timeout_ms, bool reading,
                                   StartIo&& start, DWORD& transferred,
                                   std::string& error) {
  OVERLAPPED overlapped{};
  UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  overlapped.hEvent = event.get();
  if (!event) {
    error = Win32Message("CreateEvent failed", GetLastError());
    return false;
  }
  transferred = 0;
  const BOOL started = start(overlapped, transferred);
  if (started) {
    return true;
  }
  const DWORD pending = GetLastError();
  if (pending != ERROR_IO_PENDING) {
    error = Win32Message(reading ? "pipe read failed" : "pipe write failed",
                         pending);
    return false;
  }

  DWORD wait = WAIT_FAILED;
  if (stop_event != nullptr) {
    const std::array<HANDLE, 2> waits{stop_event, overlapped.hEvent};
    wait = WaitForMultipleObjects(static_cast<DWORD>(waits.size()),
                                  waits.data(), FALSE, timeout_ms);
    if (wait == WAIT_OBJECT_0 + 1) {
      if (GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) {
        return true;
      }
      error = Win32Message(reading ? "pipe read failed" : "pipe write failed",
                           GetLastError());
      return false;
    }
    if (wait == WAIT_OBJECT_0) {
      CancelAndDrainOverlapped(pipe, overlapped);
      error = "pipe operation cancelled by stop signal";
      return false;
    }
  } else {
    wait = WaitForSingleObject(overlapped.hEvent, timeout_ms);
    if (wait == WAIT_OBJECT_0) {
      if (GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) {
        return true;
      }
      error = Win32Message(reading ? "pipe read failed" : "pipe write failed",
                           GetLastError());
      return false;
    }
  }

  const DWORD wait_err = GetLastError();
  CancelAndDrainOverlapped(pipe, overlapped);
  if (wait == WAIT_TIMEOUT) {
    error = reading ? "pipe read timed out" : "pipe write timed out";
    return false;
  }
  error = Win32Message("pipe wait failed", wait_err);
  return false;
}

[[nodiscard]] bool TransferRead(HANDLE pipe, HANDLE stop_event,
                                DWORD timeout_ms, std::span<std::byte> buffer,
                                DWORD& transferred, std::string& error) {
  const DWORD size = static_cast<DWORD>(buffer.size());
  return TransferBounded(
      pipe, stop_event, timeout_ms, true,
      [&](OVERLAPPED& overlapped, DWORD& done) {
        return ReadFile(pipe, buffer.data(), size, &done, &overlapped);
      },
      transferred, error);
}

[[nodiscard]] bool TransferWrite(HANDLE pipe, HANDLE stop_event,
                                 DWORD timeout_ms,
                                 std::span<const std::byte> buffer,
                                 DWORD& transferred, std::string& error) {
  const DWORD size = static_cast<DWORD>(buffer.size());
  return TransferBounded(
      pipe, stop_event, timeout_ms, false,
      [&](OVERLAPPED& overlapped, DWORD& done) {
        return WriteFile(pipe, buffer.data(), size, &done, &overlapped);
      },
      transferred, error);
}

[[nodiscard]] bool ReadExactly(HANDLE pipe, HANDLE stop_event, DWORD timeout_ms,
                               std::span<std::byte> buffer,
                               std::string& error) {
  auto remaining = buffer;
  while (!remaining.empty()) {
    DWORD transferred = 0;
    if (!TransferRead(pipe, stop_event, timeout_ms, remaining, transferred,
                      error)) {
      return false;
    }
    if (transferred == 0) {
      error = "the pipe connection closed";
      return false;
    }
    remaining = remaining.subspan(transferred);
  }
  return true;
}

[[nodiscard]] bool WriteExactly(HANDLE pipe, HANDLE stop_event,
                                DWORD timeout_ms,
                                std::span<const std::byte> buffer,
                                std::string& error) {
  auto remaining = buffer;
  while (!remaining.empty()) {
    DWORD transferred = 0;
    if (!TransferWrite(pipe, stop_event, timeout_ms, remaining, transferred,
                       error)) {
      return false;
    }
    if (transferred == 0) {
      error = "the pipe connection closed while writing";
      return false;
    }
    remaining = remaining.subspan(transferred);
  }
  return true;
}

enum class AcceptStatus {
  Connected,
  ClientDisconnected,
  Timeout,
  Stopped,
  Error,
};

[[nodiscard]] std::wstring NormalizeShortPipeName(std::wstring_view raw) {
  constexpr std::wstring_view kPrefix = kLocalPipePrefix;
  if (raw.size() >= kPrefix.size() &&
      CompareStringOrdinal(raw.data(), static_cast<int>(kPrefix.size()),
                           kPrefix.data(), static_cast<int>(kPrefix.size()),
                           TRUE) == CSTR_EQUAL) {
    raw.remove_prefix(kPrefix.size());
  }
  return std::wstring(raw);
}

[[nodiscard]] AcceptStatus AcceptConnection(HANDLE pipe, HANDLE stop_event,
                                            DWORD timeout_ms,
                                            std::string& error) {
  OVERLAPPED connect{};
  UniqueHandle connect_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  connect.hEvent = connect_event.get();
  if (!connect_event) {
    error = Win32Message("CreateEvent failed", GetLastError());
    return AcceptStatus::Error;
  }

  const BOOL connecting = ConnectNamedPipe(pipe, &connect);
  if (connecting) {
    return AcceptStatus::Connected;
  }
  const DWORD connect_error = GetLastError();
  if (connect_error == ERROR_PIPE_CONNECTED) {
    return AcceptStatus::Connected;
  }
  if (connect_error == ERROR_NO_DATA || connect_error == ERROR_BROKEN_PIPE) {
    return AcceptStatus::ClientDisconnected;
  }
  if (connect_error != ERROR_IO_PENDING) {
    error = Win32Message("ConnectNamedPipe failed", connect_error);
    return AcceptStatus::Error;
  }

  const std::array<HANDLE, 2> waits{stop_event, connect.hEvent};
  const DWORD wait = WaitForMultipleObjects(
      static_cast<DWORD>(waits.size()), waits.data(), FALSE, timeout_ms);
  if (wait == WAIT_OBJECT_0 + 1) {
    DWORD transferred = 0;
    if (GetOverlappedResult(pipe, &connect, &transferred, FALSE)) {
      return AcceptStatus::Connected;
    }
    const DWORD ov_err = GetLastError();
    if (ov_err == ERROR_PIPE_CONNECTED) {
      return AcceptStatus::Connected;
    }
    if (ov_err == ERROR_NO_DATA || ov_err == ERROR_BROKEN_PIPE) {
      return AcceptStatus::ClientDisconnected;
    }
    error = Win32Message("ConnectNamedPipe completion failed", ov_err);
    return AcceptStatus::Error;
  }

  const DWORD wait_err = GetLastError();
  CancelAndDrainOverlapped(pipe, connect);
  if (wait == WAIT_OBJECT_0) {
    return AcceptStatus::Stopped;
  }
  if (wait == WAIT_TIMEOUT) {
    return AcceptStatus::Timeout;
  }
  error = Win32Message("ConnectNamedPipe wait failed", wait_err);
  return AcceptStatus::Error;
}

[[nodiscard]] std::vector<std::byte> EncodeFrameBytes(
    std::uint32_t tag, std::span<const std::byte> body) {
  std::vector<std::byte> frame;
  frame.reserve(body.size() + kFrameTagBytes + sizeof(std::uint32_t));
  AppendUint32(frame, static_cast<std::uint32_t>(body.size() + kFrameTagBytes));
  AppendUint32(frame, tag);
  frame.insert(frame.end(), body.begin(), body.end());
  return frame;
}

[[nodiscard]] bool DecodeRequestBody(std::span<const std::byte> body,
                                     Request& out) {
  auto rem = body;
  const auto parsed_tag = ReadUint32(rem);
  if (!parsed_tag) {
    return false;
  }
  const std::uint32_t raw_tag = *parsed_tag;
  out = Request{};
  out.kind = static_cast<RequestKind>(raw_tag & ~kStructuredRequestFlag);
  if ((raw_tag & kStructuredRequestFlag) != 0u) {
    return DecodeStructuredBody(rem, out);
  }
  out.payload.assign(reinterpret_cast<const char*>(rem.data()), rem.size());
  return true;
}

[[nodiscard]] bool DecodeResponseBody(std::span<const std::byte> body,
                                      Response& out) {
  auto rem = body;
  const auto parsed_status = ReadUint32(rem);
  if (!parsed_status) {
    return false;
  }
  out.status = static_cast<std::int32_t>(*parsed_status);
  out.payload.assign(reinterpret_cast<const char*>(rem.data()), rem.size());
  return true;
}

}  // namespace

bool BuildPipeSddlForCurrentProcess(std::wstring& out_sddl,
                                    std::string& error) {
  error.clear();
  out_sddl.clear();

  HANDLE raw_token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
    error = Win32Message("OpenProcessToken failed", GetLastError());
    return false;
  }
  UniqueHandle token(raw_token);

  DWORD needed = 0;
  GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
  if (needed == 0) {
    error = Win32Message("GetTokenInformation(TokenUser) size probe failed",
                         GetLastError());
    return false;
  }
  std::vector<std::byte> user_buf(needed);
  if (!GetTokenInformation(token.get(), TokenUser, user_buf.data(), needed,
                           &needed)) {
    error =
        Win32Message("GetTokenInformation(TokenUser) failed", GetLastError());
    return false;
  }

  const auto* token_user = reinterpret_cast<const TOKEN_USER*>(user_buf.data());
  if (IsWellKnownSid(token_user->User.Sid, WinLocalSystemSid)) {
    out_sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    return true;
  }

  LPWSTR sid_string = nullptr;
  if (!ConvertSidToStringSidW(token_user->User.Sid, &sid_string) ||
      sid_string == nullptr) {
    error = Win32Message("ConvertSidToStringSidW failed", GetLastError());
    return false;
  }
  ScopedLocalBuffer owned_sid(sid_string);
  out_sddl =
      std::format(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})", sid_string);
  return true;
}

std::vector<std::byte> Encode(const Request& request) {
  if (!request.has_options) {
    const auto bytes = std::as_bytes(
        std::span(request.payload.data(), request.payload.size()));
    return EncodeFrameBytes(static_cast<std::uint32_t>(request.kind), bytes);
  }
  std::vector<std::byte> body;
  EncodeStructuredBody(request, body);
  return EncodeFrameBytes(
      static_cast<std::uint32_t>(request.kind) | kStructuredRequestFlag, body);
}

std::vector<std::byte> Encode(const Response& response) {
  const auto bytes = std::as_bytes(
      std::span(response.payload.data(), response.payload.size()));
  return EncodeFrameBytes(static_cast<std::uint32_t>(response.status), bytes);
}

bool Decode(std::span<const std::byte> frame, Request& out) {
  auto rem = frame;
  const auto length = ReadUint32(rem);
  if (!length || *length < kFrameTagBytes || rem.size() != *length) {
    return false;
  }
  return DecodeRequestBody(rem, out);
}

bool Decode(std::span<const std::byte> frame, Response& out) {
  auto rem = frame;
  const auto length = ReadUint32(rem);
  if (!length || *length < kFrameTagBytes || rem.size() != *length) {
    return false;
  }
  return DecodeResponseBody(rem, out);
}

PipeServer::~PipeServer() {
  Stop();
  std::scoped_lock lock(state_mutex_);
  stop_event_.reset();
  security_descriptor_.reset();
  sddl_.clear();
  pipe_name_.clear();
}

UniqueHandle PipeServer::CreateServerInstanceLocked(bool first_instance,
                                                    std::string& error) {
  const std::wstring full_name = kLocalPipePrefix + pipe_name_;
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = security_descriptor_.get();
  sa.bInheritHandle = FALSE;

  DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
  if (first_instance) {
    open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
  }
  constexpr DWORD kPipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                              PIPE_REJECT_REMOTE_CLIENTS;

  UniqueHandle pipe(CreateNamedPipeW(
      full_name.c_str(), open_mode, kPipeMode, PIPE_UNLIMITED_INSTANCES,
      kPipeBufferSize, kPipeBufferSize, connect_timeout_ms_, &sa));
  if (!pipe) {
    error = Win32Message("CreateNamedPipe failed", GetLastError());
  }
  return pipe;
}

bool PipeServer::Start(const std::wstring& pipe_name, std::string& error) {
  Stop();
  error.clear();
  const std::wstring normalized = NormalizeShortPipeName(pipe_name);
  if (normalized.empty()) {
    error = "pipe name cannot be empty";
    return false;
  }

  std::wstring sddl;
  if (!BuildPipeSddlForCurrentProcess(sddl, error)) {
    return false;
  }
  PSECURITY_DESCRIPTOR raw_sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &raw_sd, nullptr) ||
      raw_sd == nullptr) {
    error = Win32Message("ConvertStringSecurityDescriptorToSecurityDescriptorW "
                         "failed",
                         GetLastError());
    return false;
  }

  UniqueHandle new_stop_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!new_stop_event) {
    LocalFree(raw_sd);
    error = Win32Message("CreateEvent failed", GetLastError());
    return false;
  }

  std::scoped_lock lock(state_mutex_);
  standby_pipes_.clear();
  stop_requested_.store(false);
  pipe_name_ = normalized;
  sddl_ = std::move(sddl);
  security_descriptor_.reset(raw_sd);
  stop_event_ = std::move(new_stop_event);

  // Bind initial instance with FILE_FLAG_FIRST_PIPE_INSTANCE (enforcing
  // exclusive pipe-name ownership) and pre-create standby server instances so
  // sequential and concurrent clients connect on attempt 1 with 0
  // ERROR_FILE_NOT_FOUND windows.
  for (std::size_t idx = 0; idx < kStandbyInstanceCount; ++idx) {
    UniqueHandle instance = CreateServerInstanceLocked(idx == 0, error);
    if (!instance) {
      standby_pipes_.clear();
      stop_requested_.store(true);
      pipe_name_.clear();
      sddl_.clear();
      security_descriptor_.reset();
      stop_event_.reset();
      return false;
    }
    standby_pipes_.push_back(std::move(instance));
  }
  return true;
}

void PipeServer::Stop() {
  std::scoped_lock lock(state_mutex_);
  stop_requested_.store(true);
  if (stop_event_) {
    SetEvent(stop_event_.get());
  }
  standby_pipes_.clear();
}

bool PipeServer::ServeOne(const RequestHandler& handler, std::string& error) {
  error.clear();
  UniqueHandle pipe;
  HANDLE stop_ev = nullptr;
  DWORD connect_timeout = 60000;
  DWORD io_timeout = 15000;

  {
    std::scoped_lock lock(state_mutex_);
    if (stop_requested_.load() || pipe_name_.empty() || !stop_event_) {
      error = "pipe server is not running";
      return false;
    }
    stop_ev = stop_event_.get();
    connect_timeout = connect_timeout_ms_;
    io_timeout = io_timeout_ms_;
    if (WaitForSingleObject(stop_ev, 0) == WAIT_OBJECT_0) {
      return false;
    }
    if (!standby_pipes_.empty()) {
      pipe = std::move(standby_pipes_.front());
      standby_pipes_.pop_front();
    } else {
      pipe = CreateServerInstanceLocked(false, error);
      if (!pipe) {
        return false;
      }
    }
  }

  const AcceptStatus accepted =
      AcceptConnection(pipe.get(), stop_ev, connect_timeout, error);
  if (accepted == AcceptStatus::Stopped) {
    return false;
  }
  if (accepted == AcceptStatus::Timeout) {
    // CancelAndDrainOverlapped left `pipe` in LISTENING state at the head of
    // NPFS's ServerQueue; return it to the front of standby_pipes_ and return
    // immediately WITHOUT calling ReadFile!
    std::scoped_lock lock(state_mutex_);
    if (!stop_requested_.load()) {
      standby_pipes_.push_front(std::move(pipe));
    }
    error.clear();
    return !stop_requested_.load();
  }
  if (accepted == AcceptStatus::Error) {
    return false;
  }

  // Pre-create the next standby server HANDLE BEFORE serving/disconnecting/
  // closing `pipe` so `standby_pipes_` never runs dry.
  {
    std::scoped_lock lock(state_mutex_);
    if (!stop_requested_.load() &&
        WaitForSingleObject(stop_ev, 0) != WAIT_OBJECT_0) {
      std::string replenish_error;
      UniqueHandle next_standby =
          CreateServerInstanceLocked(false, replenish_error);
      if (next_standby) {
        standby_pipes_.push_back(std::move(next_standby));
      }
    }
  }

  if (accepted == AcceptStatus::ClientDisconnected) {
    DisconnectNamedPipe(pipe.get());
    error.clear();
    return !stop_requested_.load() &&
           WaitForSingleObject(stop_ev, 0) != WAIT_OBJECT_0;
  }

  bool wrote_response = false;
  std::uint32_t length = 0;
  if (ReadExactly(pipe.get(), stop_ev, io_timeout,
                  std::as_writable_bytes(std::span{&length, 1}), error)) {
    if (length < kFrameTagBytes || length > kMaxFrameBytes) {
      error = "invalid request frame length";
    } else {
      std::vector<std::byte> body(length);
      if (ReadExactly(pipe.get(), stop_ev, io_timeout,
                      std::span<std::byte>(body), error)) {
        Request request;
        Response response;
        if (!DecodeRequestBody(body, request)) {
          error = "truncated or malformed request frame";
        } else {
          if (handler) {
            handler(request, response);
          }
          std::vector<std::byte> frame = Encode(response);
          if (frame.size() > kMaxFrameBytes + sizeof(std::uint32_t)) {
            Response oversize;
            oversize.status = static_cast<std::int32_t>(0x80070057u);
            oversize.payload = "response frame exceeds 4 MiB IPC limit";
            frame = Encode(oversize);
          }
          if (WriteExactly(pipe.get(), stop_ev, io_timeout,
                           std::span<const std::byte>(frame), error)) {
            wrote_response = true;
          } else if (error.empty()) {
            error = "the response could not be written";
          }
        }
      }
    }
  }

  // Do not call blocking FlushFileBuffers (it ignores stop_event and wedges on
  // stalled readers). Only call DisconnectNamedPipe when no response was
  // buffered; otherwise closing `pipe` preserves buffered bytes for the client
  // to drain cleanly.
  if (!wrote_response) {
    DisconnectNamedPipe(pipe.get());
  }
  return !stop_requested_.load() &&
         WaitForSingleObject(stop_ev, 0) != WAIT_OBJECT_0;
}

PipeClient::~PipeClient() { Close(); }

bool PipeClient::Connect(const std::wstring& pipe_name, std::string& error) {
  Close();
  error.clear();
  const std::wstring short_name = NormalizeShortPipeName(pipe_name);
  if (short_name.empty()) {
    error = "pipe name cannot be empty";
    return false;
  }
  const std::wstring full_name = kLocalPipePrefix + short_name;
  for (int attempt = 0; attempt < kConnectAttempts; ++attempt) {
    pipe_.reset(CreateFileW(full_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                            nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                            nullptr));
    if (pipe_) {
      return true;
    }
    const DWORD failure = GetLastError();
    if (failure != ERROR_PIPE_BUSY) {
      error = Win32Message("could not open the service pipe", failure);
      return false;
    }
    WaitNamedPipeW(full_name.c_str(), kBusyWaitMs);
  }
  error = "the service pipe is busy";
  return false;
}

void PipeClient::Close() { pipe_.reset(); }

bool PipeClient::Exchange(const Request& request, Response& response,
                          std::string& error) {
  error.clear();
  if (!pipe_) {
    error = "pipe client is not connected";
    return false;
  }
  const std::vector<std::byte> frame = Encode(request);
  if (frame.size() > kMaxFrameBytes + sizeof(std::uint32_t)) {
    error = "request frame exceeds 4 MiB IPC limit";
    return false;
  }
  if (!WriteExactly(pipe_.get(), nullptr, io_timeout_ms_,
                    std::span<const std::byte>(frame), error)) {
    return false;
  }
  std::uint32_t length = 0;
  if (!ReadExactly(pipe_.get(), nullptr, io_timeout_ms_,
                   std::as_writable_bytes(std::span{&length, 1}), error)) {
    return false;
  }
  if (length < kFrameTagBytes || length > kMaxFrameBytes) {
    error = "invalid response frame length";
    return false;
  }
  std::vector<std::byte> body(length);
  if (!ReadExactly(pipe_.get(), nullptr, io_timeout_ms_,
                   std::span<std::byte>(body), error)) {
    return false;
  }
  if (!DecodeResponseBody(body, response)) {
    error = "truncated response frame";
    return false;
  }
  return true;
}

}  // namespace esptool::ipc
