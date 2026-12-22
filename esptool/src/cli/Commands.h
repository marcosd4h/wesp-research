#pragma once

#include <functional>
#include <memory>
#include <string>

#include "cli/Options.h"
#include "esp/EspApi.h"
#include "process/SameImage.h"

namespace esptool::cli {

inline constexpr int kExitOk = 0;
inline constexpr int kExitRuntimeError = 1;
inline constexpr int kExitInvalidArgs = 2;

// Injectable host/process/FFI boundaries for CLI command dispatch.
// Default-constructed members route to production QueryProvisioningContext,
// process::LaunchWorker, and esp::EspApi::Load.
struct CommandEnvironment {
  using ProvisioningProbeFn = std::function<ProvisioningContext()>;
  using SameImageLaunchFn =
      std::function<process::LaunchOutcome(const Options&)>;
  using EspApiFactoryFn =
      std::function<std::unique_ptr<esp::EspApi>(const std::wstring&)>;
  using ProcessPrepareFn =
      std::function<int(const Options&, const TrustPlan&)>;
  using RequireTcbFn = std::function<int()>;
  using ServiceForegroundFn =
      std::function<int(const std::wstring& pipe_name,
                        const std::wstring& dll_path, bool provision)>;
  using ServiceForegroundTimedFn =
      std::function<int(const std::wstring& pipe_name,
                        const std::wstring& dll_path, bool provision,
                        std::uint32_t duration_ms)>;

  ProvisioningProbeFn provisioning_probe;
  SameImageLaunchFn launch_worker;
  EspApiFactoryFn esp_api_factory;
  ProcessPrepareFn prepare_process;
  RequireTcbFn require_tcb;
  ServiceForegroundFn service_foreground;
  ServiceForegroundTimedFn service_foreground_timed;
};

// Queries the active process token, PPL state, and code-integrity options.
[[nodiscard]] ProvisioningContext QueryProvisioningContext();

// Runs the requested command under the supplied environment. Returns the
// process exit code: 0 (`kExitOk`) on success, 1 (`kExitRuntimeError`) on a
// runtime failure, 2 (`kExitInvalidArgs`) on a usage or load error.
[[nodiscard]] int DispatchCommand(const Options& options,
                                  const CommandEnvironment& env = {});

// Convenience wrapper forwarding to DispatchCommand with default production
// environment hooks.
[[nodiscard]] int Dispatch(const Options& options);

}  // namespace esptool::cli
