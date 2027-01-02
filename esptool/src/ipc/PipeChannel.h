#pragma once

#include <Windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <vector>

#include "util/UniqueHandle.h"

namespace esptool::ipc {

inline constexpr std::uint32_t kStructuredRequestFlag = 0x80000000u;
inline constexpr std::size_t kMaxFrameBytes = 4 * 1024 * 1024;

// Request kinds exchanged between the standalone client and ProtectedService.
enum class RequestKind : std::uint32_t {
  Ping = 1,
  Status = 2,
  Exports = 3,
  Exercise = 4,
  Rules = 5,
  Connect = 6,
  PersistRules = 7,
  EnumRules = 8,
  RemoveRules = 9,
  Monitor = 10,
  Clients = 11,
  Queues = 12,
  OpenQueue = 13,
  Unregister = 14,
  Refs = 15,
  Query = 16,
  Collections = 17,
  Context = 18,
  Capabilities = 19,
  Trust = 20,
  CallOne = 21,
  MatchPattern = 22,
  EnableRule = 23,
  DisableRule = 24,
  DeleteRule = 25,
};

// Structured CLI parameters carried over the named-pipe wire protocol.
struct IpcRequestOptions {
  std::string guid;
  std::string collection_id;
  std::string mvi_guid;
  std::string client_name;
  std::string altitude;
  std::string kind;
  std::string pid;
  std::string tid;
  std::string path;
  std::string file_id;
  std::string volume;
  std::string stream;
  std::string object_name;
  std::string event_id;
  std::string properties;
  std::string supported;
  std::string event_filter;
  std::string pattern;
  std::string pattern_input;
  std::string rule_id;
  std::string remove_rule;
  std::string enable_rule;
  std::string disable_rule;
  std::string state_callback;
  std::string call_one_target;
  std::string context_key;
  std::string context_value;
  std::string context_value_type;
  std::string context_op;
  std::string context_transform;
  std::string context_lifetime;
  std::string queue_guid;
  std::vector<std::string> collection_add;
  std::vector<std::string> collection_remove;
  std::uint32_t duration_ms = 5000;
  std::uint32_t max_notifications = 10;
  std::uint32_t collection_type = 2;
  std::uint32_t collection_lifetime = 1;
  std::uint32_t collection_string_flags = 2;
  std::uint32_t max_workers = 0;
  std::uint32_t queue_buffers = 1;
  bool duration_set = false;
  bool max_notifications_set = false;
  bool collection_type_set = false;
  bool lifetime_set = false;
  bool collection_lifetime_set = false;
  bool collection_string_flags_set = false;
  bool no_pattern_match = false;
  bool case_sensitive = false;
  bool max_workers_set = false;
  bool queue_buffers_set = false;
  bool client_name_set = false;
  bool pattern_set = false;
  bool input_set = false;
  bool mvi_guid_requested = false;
  bool isolated = false;
  bool json = false;
  bool iocp = false;
  bool enforce_compat = false;
  bool add_or_replace = false;
  bool replace_all = false;
  bool fresh = false;
  bool all = false;
  bool all_client = false;
  bool connected = false;
  bool descriptor = false;
  bool clear_queue = false;
  bool ignore_case = false;
  bool from_notify = false;
  bool duplicate = false;
  bool require_all_properties = false;
  bool context_set = false;
  bool context_enum = false;
  bool context_remove = false;
  bool expect_zero = false;
  bool allow_zero = false;
  bool enum_ids = false;
  bool open_collection = false;
};

// One framed request.
struct Request {
  RequestKind kind = RequestKind::Ping;
  std::string payload;
  bool has_options = false;
  IpcRequestOptions options{};
};

// One framed response.
struct Response {
  std::int32_t status = 0;
  std::string payload;
};

// Called by the server to produce the response for one decoded request.
using RequestHandler = std::function<void(const Request&, Response&)>;

// Framing helpers. Every message is a 32-bit length followed by a 32-bit kind
// (with optional `kStructuredRequestFlag`) or status and payload, all LE.
[[nodiscard]] std::vector<std::byte> Encode(const Request& request);
[[nodiscard]] std::vector<std::byte> Encode(const Response& response);
[[nodiscard]] bool Decode(std::span<const std::byte> frame, Request& out);
[[nodiscard]] bool Decode(std::span<const std::byte> frame, Response& out);

// Builds the TokenUser-aware SDDL string:
// - SYSTEM: `D:P(A;;GA;;;SY)(A;;GA;;;BA)`
// - non-SYSTEM: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<TokenUserSid>)`
[[nodiscard]] bool BuildPipeSddlForCurrentProcess(std::wstring& out_sddl,
                                                  std::string& error);

// Hardened persistent overlapped named-pipe server.
// Binds the initial pipe instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`,
// `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`,
// and an explicit TokenUser-aware SDDL DACL, keeping pre-created standby pipe
// instances alive across requests so sequential and concurrent clients connect
// on attempt 1 with zero `ERROR_FILE_NOT_FOUND` windows.
class PipeServer {
 public:
  PipeServer() = default;
  ~PipeServer();
  PipeServer(const PipeServer&) = delete;
  PipeServer& operator=(const PipeServer&) = delete;
  PipeServer(PipeServer&&) = delete;
  PipeServer& operator=(PipeServer&&) = delete;

  void SetTimeouts(DWORD connect_timeout_ms, DWORD io_timeout_ms) noexcept {
    connect_timeout_ms_ = connect_timeout_ms;
    io_timeout_ms_ = io_timeout_ms;
  }

  [[nodiscard]] bool Start(const std::wstring& pipe_name, std::string& error);
  void Stop();

  [[nodiscard]] bool ServeOne(const RequestHandler& handler,
                              std::string& error);

  [[nodiscard]] bool IsRunning() const noexcept {
    std::scoped_lock lock(state_mutex_);
    return !stop_requested_.load() && !pipe_name_.empty();
  }
  [[nodiscard]] std::wstring Sddl() const {
    std::scoped_lock lock(state_mutex_);
    return sddl_;
  }
  [[nodiscard]] HANDLE StopEvent() const noexcept {
    std::scoped_lock lock(state_mutex_);
    return stop_event_.get();
  }

 private:
  static inline void FreeLocalMem(HLOCAL mem) noexcept { LocalFree(mem); }
  using UniqueLocalMem = UniqueCloser<HLOCAL, FreeLocalMem>;

  [[nodiscard]] UniqueHandle CreateServerInstanceLocked(bool first_instance,
                                                        std::string& error);

  mutable std::mutex state_mutex_;
  std::atomic<bool> stop_requested_{false};
  std::wstring pipe_name_;
  std::wstring sddl_;
  UniqueLocalMem security_descriptor_;
  UniqueHandle stop_event_;
  std::deque<UniqueHandle> standby_pipes_;
  DWORD connect_timeout_ms_ = 60000;
  DWORD io_timeout_ms_ = 15000;
};

// Named-pipe client.
class PipeClient {
 public:
  PipeClient() = default;
  ~PipeClient();
  PipeClient(const PipeClient&) = delete;
  PipeClient& operator=(const PipeClient&) = delete;
  PipeClient(PipeClient&&) = delete;
  PipeClient& operator=(PipeClient&&) = delete;

  void SetIoTimeout(DWORD io_timeout_ms) noexcept {
    io_timeout_ms_ = io_timeout_ms;
  }

  [[nodiscard]] bool Connect(const std::wstring& pipe_name, std::string& error);
  void Close();

  // Sends one request and waits for the response.
  [[nodiscard]] bool Exchange(const Request& request, Response& response,
                              std::string& error);

 private:
  UniqueHandle pipe_;
  DWORD io_timeout_ms_ = 15000;
};

}  // namespace esptool::ipc
