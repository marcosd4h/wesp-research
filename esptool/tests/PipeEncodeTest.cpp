#include <doctest.h>

#include "ipc/PipeChannel.h"
#include "ppl/TokenAttribute.h"
#include "util/UniqueHandle.h"

#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <latch>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using esptool::ipc::BuildPipeSddlForCurrentProcess;
using esptool::ipc::Decode;
using esptool::ipc::Encode;
using esptool::ipc::PipeClient;
using esptool::ipc::PipeServer;
using esptool::ipc::Request;
using esptool::ipc::RequestKind;
using esptool::ipc::Response;

namespace {

[[nodiscard]] std::uint32_t ReadLe32(const std::vector<std::byte>& frame,
                                     std::size_t offset) {
  return static_cast<std::uint32_t>(frame[offset]) |
         (static_cast<std::uint32_t>(frame[offset + 1]) << 8) |
         (static_cast<std::uint32_t>(frame[offset + 2]) << 16) |
         (static_cast<std::uint32_t>(frame[offset + 3]) << 24);
}

[[nodiscard]] bool Contains(const std::string& text, std::string_view needle) {
  return text.find(needle) != std::string::npos;
}

[[nodiscard]] std::wstring UniquePipeName(std::wstring_view tag) {
  static std::atomic<unsigned> counter{0};
  return std::wstring(L"esptool-ut-") + std::wstring(tag) + L"-" +
         std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(++counter);
}

}  // namespace

TEST_CASE("Encode request Ping with payload hi is a 10-byte frame") {
  Request request;
  request.kind = RequestKind::Ping;
  request.payload = "hi";
  const std::vector<std::byte> frame = Encode(request);
  REQUIRE(frame.size() == 10);
  CHECK(ReadLe32(frame, 0) == 6u);
  CHECK(ReadLe32(frame, 4) == static_cast<std::uint32_t>(RequestKind::Ping));
  CHECK(frame[8] == std::byte{'h'});
  CHECK(frame[9] == std::byte{'i'});

  Request decoded;
  REQUIRE(Decode(frame, decoded));
  CHECK(decoded.kind == RequestKind::Ping);
  CHECK(decoded.payload == "hi");
  CHECK_FALSE(decoded.has_options);
}

TEST_CASE("Encode request with empty payload uses length dword 4") {
  Request request;
  request.kind = RequestKind::Status;
  request.payload.clear();
  const std::vector<std::byte> frame = Encode(request);
  REQUIRE(frame.size() == 8);
  CHECK(ReadLe32(frame, 0) == 4u);
  CHECK(ReadLe32(frame, 4) == static_cast<std::uint32_t>(RequestKind::Status));
}

TEST_CASE("Encode and Decode round-trip structured IpcRequestOptions across all RequestKind opcodes") {
  constexpr RequestKind kAllKinds[] = {
      RequestKind::Ping,         RequestKind::Status,
      RequestKind::Exports,      RequestKind::Exercise,
      RequestKind::Rules,        RequestKind::Connect,
      RequestKind::PersistRules, RequestKind::EnumRules,
      RequestKind::RemoveRules,  RequestKind::Monitor,
      RequestKind::Clients,      RequestKind::Queues,
      RequestKind::OpenQueue,    RequestKind::Unregister,
      RequestKind::Refs,         RequestKind::Query,
      RequestKind::Collections,  RequestKind::Context,
      RequestKind::Capabilities, RequestKind::Trust,
      RequestKind::CallOne,      RequestKind::MatchPattern,
      RequestKind::EnableRule,   RequestKind::DisableRule,
      RequestKind::DeleteRule,
  };
  for (const RequestKind kind : kAllKinds) {
    Request req;
    req.kind = kind;
    req.payload = "<esptool/>";
    req.has_options = true;
    req.options.guid = "{4d564900-1111-2222-3333-444444444444}";
    req.options.rule_id = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
    req.options.duration_ms = 1234;
    req.options.duration_set = true;
    req.options.collection_lifetime = 3;
    req.options.lifetime_set = true;
    req.options.collection_lifetime_set = true;
    req.options.mvi_guid_requested = true;
    req.options.json = true;
    req.options.iocp = true;
    req.options.fresh = true;
    req.options.context_key = "1";
    req.options.context_value = "0x57455350";
    req.options.context_value_type = "binary";
    req.options.context_op = "modify";
    req.options.context_transform = "div";
    req.options.context_lifetime = "boot-session";
    req.options.context_remove = true;
    req.options.expect_zero = true;
    req.options.queue_guid = "{55667788-1122-3344-5566-778899aabbcc}";
    req.options.collection_add = {"-42", "hello"};
    req.options.collection_remove = {"old"};
    req.options.collection_string_flags = 1u;
    req.options.collection_string_flags_set = true;
    req.options.no_pattern_match = true;
    req.options.case_sensitive = true;
    req.options.max_workers = 4u;
    req.options.max_workers_set = true;
    req.options.queue_buffers = 8u;
    req.options.queue_buffers_set = true;
    req.options.require_all_properties = true;

    const std::vector<std::byte> wire = Encode(req);
    Request out;
    REQUIRE(Decode(wire, out));
    CHECK(out.kind == kind);
    CHECK(out.has_options);
    CHECK(out.payload == "<esptool/>");
    CHECK(out.options.guid == req.options.guid);
    CHECK(out.options.rule_id == req.options.rule_id);
    CHECK(out.options.duration_ms == 1234u);
    CHECK(out.options.duration_set);
    CHECK(out.options.collection_lifetime == 3u);
    CHECK(out.options.lifetime_set);
    CHECK(out.options.collection_lifetime_set);
    CHECK(out.options.mvi_guid_requested);
    CHECK(out.options.json);
    CHECK(out.options.iocp);
    CHECK(out.options.fresh);
    CHECK(out.options.context_key == "1");
    CHECK(out.options.context_value == "0x57455350");
    CHECK(out.options.context_value_type == "binary");
    CHECK(out.options.context_op == "modify");
    CHECK(out.options.context_transform == "div");
    CHECK(out.options.context_lifetime == "boot-session");
    CHECK(out.options.context_remove);
    CHECK(out.options.expect_zero);
    CHECK(out.options.queue_guid == req.options.queue_guid);
    CHECK(out.options.collection_add == req.options.collection_add);
    CHECK(out.options.collection_remove == req.options.collection_remove);
    CHECK(out.options.collection_string_flags == 1u);
    CHECK(out.options.collection_string_flags_set);
    CHECK(out.options.no_pattern_match);
    CHECK(out.options.case_sensitive);
    CHECK(out.options.max_workers == 4u);
    CHECK(out.options.max_workers_set);
    CHECK(out.options.queue_buffers == 8u);
    CHECK(out.options.queue_buffers_set);
    CHECK(out.options.require_all_properties);
  }
}

TEST_CASE("Encode response preserves a negative HRESULT-like status bit pattern") {
  Response response;
  response.status = static_cast<std::int32_t>(0x80004005u);
  response.payload = "err";
  const std::vector<std::byte> frame = Encode(response);
  REQUIRE(frame.size() == 11);
  CHECK(ReadLe32(frame, 0) == 7u);
  CHECK(ReadLe32(frame, 4) == 0x80004005u);

  Response decoded;
  REQUIRE(Decode(frame, decoded));
  CHECK(decoded.status == response.status);
  CHECK(decoded.payload == "err");
}

TEST_CASE("PipeServer Start enforces TokenUser-aware SDDL and FILE_FLAG_FIRST_PIPE_INSTANCE") {
  const std::wstring pipe_name = UniquePipeName(L"sddl-first");
  PipeServer server;
  std::string error;
  REQUIRE(server.Start(pipe_name, error));
  CHECK(server.IsRunning());

  const std::wstring sddl = server.Sddl();
  if (esptool::ppl::IsSystemAccount()) {
    CHECK(sddl == L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
  } else {
    CHECK(sddl.starts_with(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-"));
  }

  // Second server on the same pipe name MUST fail immediately due to FILE_FLAG_FIRST_PIPE_INSTANCE!
  PipeServer hijacker;
  std::string hijack_error;
  CHECK_FALSE(hijacker.Start(pipe_name, hijack_error));
  CHECK_FALSE(hijack_error.empty());

  server.Stop();
  CHECK_FALSE(server.IsRunning());
}

TEST_CASE("ServeOne without Start and after Stop reports server not running") {
  PipeServer server;
  std::string error;
  CHECK_FALSE(server.ServeOne({}, error));
  CHECK(Contains(error, "pipe server is not running"));

  REQUIRE(server.Start(UniquePipeName(L"stopped"), error));
  server.Stop();
  bool invoked = false;
  CHECK_FALSE(
      server.ServeOne([&](const Request&, Response&) { invoked = true; }, error));
  CHECK_FALSE(invoked);
  CHECK(Contains(error, "pipe server is not running"));
}

TEST_CASE("PipeClient Exchange without Connect and Connect to missing pipe fail cleanly") {
  PipeClient client;
  Request request;
  Response response;
  std::string error;
  CHECK_FALSE(client.Exchange(request, response, error));
  CHECK(Contains(error, "pipe client is not connected"));

  CHECK_FALSE(client.Connect(UniquePipeName(L"missing"), error));
  CHECK(Contains(error, "could not open the service pipe"));
}

TEST_CASE("PipeServer pre-created standby instances serve 20 sequential + 8 concurrent clients on attempt-1 CreateFileW without retries") {
  const std::wstring pipe_name = UniquePipeName(L"noretry");
  const std::wstring full_pipe = L"\\\\.\\pipe\\" + pipe_name;

  PipeServer server;
  std::string start_error;
  REQUIRE(server.Start(pipe_name, start_error));

  std::atomic<int> served_count{0};
  std::thread server_thread([&] {
    std::string serve_err;
    while (server.ServeOne(
        [&](const Request& req, Response& reply) {
          ++served_count;
          reply.status = 0;
          reply.payload = "ack:" + req.payload;
        },
        serve_err)) {
    }
  });
  struct ThreadGuard {
    PipeServer& srv;
    std::thread& th;
    ~ThreadGuard() {
      srv.Stop();
      if (th.joinable()) {
        th.join();
      }
    }
  } guard{server, server_thread};

  // 1. 20 sequential clients — zero client connection retry loops! Also probe raw CreateFileW on attempt 1!
  for (int i = 0; i < 20; ++i) {
    if (i == 0) {
      // Verify raw single-attempt CreateFileW succeeds immediately before server_thread may even schedule!
      esptool::UniqueHandle raw_h(CreateFileW(
          full_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
          OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
      REQUIRE(static_cast<bool>(raw_h));
      raw_h.reset();
    }

    PipeClient client;
    std::string err;
    REQUIRE(client.Connect(pipe_name, err));
    Request req;
    req.kind = RequestKind::Ping;
    req.payload = std::to_string(i);
    Response resp;
    REQUIRE(client.Exchange(req, resp, err));
    CHECK(resp.status == 0);
    CHECK(resp.payload == ("ack:" + std::to_string(i)));
  }

  // 2. 8 concurrent clients connecting at the exact same instant via std::latch — zero retries!
  constexpr int kConcurrent = 8;
  std::latch start_gun(kConcurrent);
  std::atomic<int> concurrent_ok{0};
  std::vector<std::thread> clients;
  clients.reserve(kConcurrent);
  for (int t = 0; t < kConcurrent; ++t) {
    clients.emplace_back([&, t] {
      start_gun.arrive_and_wait();
      // Single-shot CreateFileW check via PipeClient::Connect:
      PipeClient c;
      std::string err;
      if (!c.Connect(pipe_name, err)) {
        return;
      }
      Request req;
      req.kind = RequestKind::Status;
      req.payload = "c" + std::to_string(t);
      Response resp;
      if (c.Exchange(req, resp, err) && resp.status == 0 &&
          resp.payload == ("ack:c" + std::to_string(t))) {
        ++concurrent_ok;
      }
    });
  }
  for (std::thread& th : clients) {
    th.join();
  }
  CHECK(concurrent_ok.load() == kConcurrent);

  server.Stop();
  server_thread.join();
  CHECK(served_count.load() == 20 + kConcurrent);
}

TEST_CASE("PipeServer drains CancelIoEx + GetOverlappedResult on AcceptConnection WAIT_TIMEOUT and stalled ReadFile") {
  const std::wstring pipe_name = UniquePipeName(L"timeout-drain");
  PipeServer server;
  server.SetTimeouts(40, 40);
  std::string error;
  REQUIRE(server.Start(pipe_name, error));

  // 1. AcceptConnection WAIT_TIMEOUT returns true immediately without calling ReadFile or handler!
  bool handler_called = false;
  const bool after_accept_timeout = server.ServeOne(
      [&](const Request&, Response&) { handler_called = true; }, error);
  CHECK(after_accept_timeout);
  CHECK_FALSE(handler_called);
  CHECK(error.empty());

  // 2. Stalled client writes only 2 bytes of the 4-byte length prefix and hangs;
  //    TransferBounded cancels and drains OVERLAPPED cleanly, then subsequent healthy client succeeds!
  std::atomic<int> healthy_served{0};
  std::thread server_thread([&] {
    std::string serve_err;
    while (server.ServeOne(
        [&](const Request&, Response& r) {
          ++healthy_served;
          r.status = 0;
          r.payload = "recovered";
        },
        serve_err)) {
    }
  });
  struct ThreadGuard {
    PipeServer& srv;
    std::thread& th;
    ~ThreadGuard() {
      srv.Stop();
      if (th.joinable()) {
        th.join();
      }
    }
  } guard{server, server_thread};

  const std::wstring full_pipe = L"\\\\.\\pipe\\" + pipe_name;
  {
    esptool::UniqueHandle stalled(CreateFileW(
        full_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, 0, nullptr));
    REQUIRE(static_cast<bool>(stalled));
    const std::uint8_t partial[2] = {0x04, 0x00};
    DWORD written = 0;
    REQUIRE(WriteFile(stalled.get(), partial, sizeof(partial), &written,
                      nullptr) != FALSE);
    Sleep(100);  // Exceed 40ms io_timeout_ms so server cancels & drains ReadFile
  }
  CHECK(healthy_served.load() == 0);

  PipeClient healthy;
  std::string healthy_err;
  REQUIRE(healthy.Connect(pipe_name, healthy_err));
  Request req;
  req.kind = RequestKind::Ping;
  Response resp;
  REQUIRE(healthy.Exchange(req, resp, healthy_err));
  CHECK(resp.status == 0);
  CHECK(resp.payload == "recovered");
  CHECK(healthy_served.load() == 1);

  server.Stop();
  server_thread.join();
}

TEST_CASE("An unread response does not stall the pipe server and oversized frames fail before writing") {
  // PipeClient::Exchange rejects >4 MiB payload before writing.
  {
    const std::wstring pipe_name = UniquePipeName(L"oversize");
    PipeServer server;
    server.SetTimeouts(200, 200);
    std::string err;
    REQUIRE(server.Start(pipe_name, err));

    PipeClient client;
    REQUIRE(client.Connect(pipe_name, err));
    Request huge;
    huge.kind = RequestKind::Rules;
    huge.payload.assign(esptool::ipc::kMaxFrameBytes + 16, 'x');
    Response resp;
    CHECK_FALSE(client.Exchange(huge, resp, err));
    CHECK(Contains(err, "4 MiB"));
    server.Stop();
  }

  // Client sends valid request and NEVER reads response -> PipeServer
  // finishes ServeOne and stops promptly without hanging in FlushFileBuffers.
  {
    const std::wstring pipe_name = UniquePipeName(L"no-flush-hang");
    PipeServer server;
    server.SetTimeouts(100, 150);
    std::string err;
    REQUIRE(server.Start(pipe_name, err));

    std::atomic<int> served{0};
    std::thread server_thread([&] {
      std::string serve_err;
      while (server.ServeOne(
          [&](const Request&, Response& r) {
            ++served;
            r.status = 0;
            r.payload = "small-reply-client-never-reads";
          },
          serve_err)) {
      }
    });

    const std::wstring full_pipe = L"\\\\.\\pipe\\" + pipe_name;
    esptool::UniqueHandle silent_client(CreateFileW(
        full_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, 0, nullptr));
    REQUIRE(static_cast<bool>(silent_client));

    Request req;
    req.kind = RequestKind::Ping;
    req.payload = "ping";
    const std::vector<std::byte> frame = Encode(req);
    DWORD written = 0;
    REQUIRE(WriteFile(silent_client.get(), frame.data(),
                      static_cast<DWORD>(frame.size()), &written,
                      nullptr) != FALSE);

    // Wait briefly for server to process and write the reply while client stays
    // open and never reads it, then verify Stop() + join returns promptly.
    const ULONGLONG t0 = GetTickCount64();
    while (served.load() == 0 && (GetTickCount64() - t0) < 1000) {
      Sleep(10);
    }
    CHECK(served.load() == 1);

    const ULONGLONG stop_t0 = GetTickCount64();
    server.Stop();
    server_thread.join();
    const ULONGLONG stop_elapsed = GetTickCount64() - stop_t0;
    CHECK(stop_elapsed < 1500);
  }
}
