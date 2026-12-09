Esptool Architecture and Implementation Reference

# System Overview and Architecture

The Windows Endpoint Security Platform (WESP, also designated ESP) is a kernel telemetry and policy enforcement subsystem in Windows 11. The primary reference build is Windows 11 Insider Preview Build `10.0.29712.1013` (`wesp.sys`, `wesp_elam.sys`, and `espclient.dll` file version `0.1.0.0`), alongside the October 2026 (`10D`) servicing baseline (`26200.9818` and `26300.9818`). WESP replaces synchronous minifilter user-mode callouts with user-space rule compilation and in-kernel Reduced Ordered Binary Decision Diagram (ROBDD) evaluation across three planes:

- **Control Plane**: Authenticates clients, manages registrations, and transfers compiled ROBDD rule batches, collections, and context-key updates from `espclient.dll` to `wesp.sys` over the Filter Manager communication port `\EspFilterPort`.
- **Data Plane**: Intercepts executive operations across Thread, Process, FileObject, Filesystem, Kernel Transaction Manager (KTM), Volume, Named Pipe, Mailslot, Registry, Object Manager, and Early-Boot Driver Load callbacks (`47` event types: `0 = NONE` plus `46` active sparse IDs). Rules with `ESP_RULE_ACTION_BLOCK` (`Action = 5`) or `ESP_EVENT_MODIFY` (`1..4`) execute directly inside kernel callbacks with zero user-mode round-trips.
- **Telemetry Plane**: Enqueues fixed notification headers and variable payloads into memory-budgeted kernel queues (`EspCreateEventQueue`) for asynchronous user-mode retrieval via callback (`EspConnectEventQueueWithCallback`) or I/O Completion Port (`EspConnectEventQueueWithIocp`). Calling `EspCompleteEventNotification` refunds per-queue nonpaged pool quota, and `EspFreeEventNotification` releases the user-mode buffer.

```mermaid
sequenceDiagram
    autonumber
    participant App as Monitored Application
    participant Kernel as wesp.sys (Data Plane)
    participant BDD as In-Kernel ROBDD Graph
    participant Queue as Kernel Event Queue
    participant Tool as esptool / espclient.dll

    Note over Tool,Kernel: Control Plane: Rule Compilation and Update
    Tool->>Kernel: EspCreateRule + EspUpdateRules (Compiled ROBDD Batch)
    Kernel->>BDD: Insert ROBDD Nodes and Arm Per-Event Callback Counters

    Note over App,Kernel: Data Plane: Synchronous In-Kernel Evaluation
    App->>Kernel: Executive Operation (Process, File, Registry, Handle, Volume)
    Kernel->>BDD: Non-Recursive ROBDD Evaluation
    alt Action = 5 (ESP_RULE_ACTION_BLOCK)
        BDD-->>Kernel: Match: Block Reason 1..5
        Kernel-->>App: Abort Operation (STATUS_NOT_FOUND / STATUS_ACCESS_DENIED)
    else Action = 1 or 2 (NOTIFY / NOTIFY_ON_COMPLETION)
        BDD-->>Kernel: Match: Capture Configured Object and Value Slots
        Kernel->>Queue: Enqueue Notification Envelope (Quota Charged)
        Kernel-->>App: Continue Executive Operation
    end

    Note over Queue,Tool: Telemetry Plane: Asynchronous Retrieval
    Queue-->>Tool: Callback or IOCP Notification Delivery
    Tool->>Kernel: EspCompleteEventNotification (Refund Queue Quota)
    Tool->>Tool: EspFreeEventNotification (Free User-Mode Buffer)
```

`esptool` is a standalone C++20 command-line linker, declarative XML rule compiler, notification decoder, and API verification harness for `espclient.dll`. It loads `espclient.dll` dynamically via `LoadLibraryExW` and resolves all `120` PE exports at runtime via `GetProcAddress`, requiring no static import library (`espclient.lib`). Whereas `MpRtp.dll` delay-imports `15` `espclient.dll` exports for named-pipe telemetry (`5000` and `2001`), `esptool` exercises all `120` PE exports, all `47` `EventSchema` entries (`19` `ESP_*_CONFIG` value and composite structures), all `16` object families (`143` official properties plus `16` `CONTEXT_KEY` macros), all `18` `ESP_COMPARISON_TYPE` encoders, native `Action = 5` (`BLOCK`) enforcement across all `33` block-capable events, all `4` `ESP_EVENT_MODIFY` types, all `46` typed `ESP_<EVENT>_PARAMETERS` decoders, and all `33` `ESP_VARIANT_TYPE` property accessors.

# Module Layout and Build Configuration

## Source Tree Organization

The `esptool/` directory separates CLI dispatch, WESP ABI tables, IPC transport, XML parsing, process protection, same-image worker launching, and host unit tests into discrete namespaces:

| Directory or Project | Primary Files | Responsibility |
|---|---|---|
| `esptool/src/` | `main.cpp` | `wmain` entry point, `ParseOptions`, `Log` setup, `UniqueComApartment` (`COINIT_MULTITHREADED`), and `DispatchCommand` call. |
| `esptool/src/cli/` | `Options.h/.cpp`, `Commands.h/.cpp` | Flag and positional parser, `TrustPlan` and retail MVI gate evaluators, `CommandEnvironment` dependency-injection seam, `34` direct CLI commands, `25` `ipc` client subcommands, and `--json` envelope output. |
| `esptool/src/esp/` | `EspExports.inc`, `EspApi.h/.cpp`, `EspCall.h`, `EspEventIds.h`, `EspEventConfigAbi.h`, `EspIoConfigAbi.h`, `EspEventSchema.h`, `EspFilterAbi.h`, `EspFilterSchema.h`, `EspFilterAttach.h`, `EspComparandEncode.h/.cpp`, `EspFilterBuild.cpp`, `EspRuleAbi.h`, `EspRuleInstall.cpp`, `EspNotifyAbi.h`, `EspNotifyDecode.h`, `EspNotifyFormat.h/.cpp`, `EspPropertyDecode.h/.cpp`, `EspRefAbi.h`, `EspRefs.cpp`, `EspNtPath.h/.cpp`, `EspSession.h/.cpp`, `EspExercise.h/.cpp`, `EspStatus.h/.cpp` | Dynamic `espclient.dll` loader (`120` PE exports, `kMaxArity = 5`), `47`-event `EventSchema`, `143`-property `PropertySchema`, `18`-comparand encoder, native `Action 1..9` and `EventModify 1..4` compiler, deterministic `46`-event notification decoder, `33`-variant property decoder, `21`-export reference/collection/context manager, and collision-free export exerciser. |
| `esptool/src/model/` | `RuleDocument.h`, `RuleParser.h/.cpp` | AST definitions and fail-closed `XmlLite` (`IXmlReader`) parser for `<esptool>` XML documents. |
| `esptool/src/ppl/` | `Protection.h/.cpp`, `TokenAttribute.h/.cpp`, `ProtectedService.h/.cpp`, `esp/PhntUser.h` | `PS_PROTECTION` AM-PPL checks, Code Integrity and Secure Boot queries, `.9818+` IFEO `WespPermissions` inspection and tagging, `WESP_CLAIMS_V1` token attribute stamping and bounds-checked decoding, and `ProtectedService` SCM/foreground host. |
| `esptool/src/ipc/` | `PipeChannel.h/.cpp` | Framed request/response codec (`25` `RequestKind` opcodes, `IpcRequestOptions` wire v2 with v1 decode backward compatibility), hardened byte-mode `PipeServer` (`12` standby instances, `TokenUser` SDDL DACL), and `PipeClient`. |
| `esptool/src/process/` | `SameImage.h/.cpp` | Win32 command-line tokenizer, pre-`--` worker flag splicer, deduplicated `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` builder, and `CreateProcessW` worker launcher. |
| `esptool/src/util/` | `JsonWriter.h`, `Log.h/.cpp`, `StrHelpers.h/.cpp`, `UniqueHandle.h`, `UniqueWin.h` | RFC 8259 JSON builder, thread-safe logger, UTF-8/UTF-16 and GUID helpers, and RAII Win32/SCM/Registry/COM wrappers. |
| `esptool/tests/` | `esptool_tests.vcxproj`, `main.cpp`, `TestSupport.h`, `32` `*Test.cpp` suites | Standalone `doctest` binary (`211` test cases, `14,619` assertions) verifying ABI structs, encoders, decoders, mocked CLI dispatch, `16`-thread IPC concurrency, and the `177`-file XML rule corpus. |

## Compiler and Linker Configuration

Both `esptool/esptool.vcxproj` and `esptool/tests/esptool_tests.vcxproj` target `x64` (`Debug|x64` and `Release|x64`) under Platform Toolset `v143`:

- **Language and Warnings**: ISO C++20 (`stdcpp20`), `/permissive-` (`ConformanceMode = true`), `/Zc:__cplusplus`, `/utf-8`, Warning Level 4 (`/W4`), and warnings-as-errors (`/WX`).
- **Hardening and Runtime**: `/SDL` (`SDLCheck = true`), Control Flow Guard (`/guard:cf`), and static CRT linkage (`MultiThreadedDebug` in `Debug`, `MultiThreaded` with `/GL`, `/Gy`, `/Oi`, `/OPT:ICF`, and `/OPT:REF` in `Release`).
- **System Link Libraries**: `xmllite.lib`, `shlwapi.lib`, `advapi32.lib`, `ole32.lib`, and `ntdll.lib` (`SubSystem = Console`). Unified output paths emit to `esptool\build\bin\<Configuration>\` and `esptool\build\obj\<ProjectName>\<Configuration>\`. Note: MSDN retail Artifact Signing and `.9818+` IFEO `WespPermissions` debug process tagging additionally require `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`) when producing signed executables; unsigned development builds omit `/INTEGRITYCHECK` so Windows loads unsigned binaries locally.

# Security Model, Provisioning, and Worker Hop

Connection admission on `\EspFilterPort` (`wesp.sys` `ID=3012`) evaluates token claims, process protection (`PS_PROTECTION`), Code Integrity state (`SystemCodeIntegrityInformation`), and client GUID prefixes.

## WESP_CLAIMS_V1 Token Security Attribute

Production connections inspect the `WESP://Permission` octet-string claim on the caller primary token (`TokenAttribute.h`, `TokenAttribute.cpp`). `SetWespPermission` stamps a `16`-byte `WespClaimsV1` (`WESP_CLAIMS_V1`) payload via `NtSetInformationToken(TokenSecurityAttributes)` using `TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING` and `Flags = 0x41` (`CLAIM_SECURITY_ATTRIBUTE_NON_INHERITABLE | CLAIM_SECURITY_ATTRIBUTE_SYSTEM`):

| Offset | Field | Type | Value Contract |
|---|---|---|---|
| `+0` | `version` | `uint32_t` | `1` (`kWespClaimsVersion1`). |
| `+4` | `permissions` | `uint32_t` | `1` (`restricted` / `monitoring`, Tier 1) or `2` (`full`, Tier 0). Any other value is rejected fail-closed. |
| `+8` | `debug_attributes` | `uint32_t` | `0` when stamped by `esptool`; preserved when read by `DecodeWespPermissionBlob`. |
| `+12` | `reserved` | `uint32_t` | `0`. |

`DecodeWespPermissionBlob` parses `NtQueryInformationToken(TokenSecurityAttributes)` buffers by walking `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` (`16` bytes), `TOKEN_SECURITY_ATTRIBUTE_V1` (`40` bytes), and `TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE` (`16` bytes) structure offsets with strict `[base, base + total_bytes]` range checks before reading `WespClaimsV1`. Because the decoder never scans raw buffer bytes for integer patterns, 64-bit user-mode heap pointers (`0x00000001'xxxxxxxx`) inside `TOKEN_SECURITY_ATTRIBUTE_V1` headers never trigger false `present == true` detections when `WESP://Permission` is absent.

## Antimalware PPL and Retail MVI ClientId Gate

`ProtectionState` (`Protection.h`, `Protection.cpp`) queries `NtQueryInformationProcess(ProcessProtectionInformation)` (information class `61`) and checks Antimalware Protected Process Light (AM-PPL) with the exact kernel mask:

```cpp
constexpr bool IsAntimalwarePpl(std::uint8_t level) noexcept {
  return (level & 0xF7u) == 0x31u;
}
```

Masking out the audit bit (`0x08`) admits both production `Antimalware-ProtectedLight` (`0x31`) and audit-mode AM-PPL (`0x39`), while rejecting `0x00`, `Antimalware-Protected` (`0x32`), and non-Antimalware signers (`STATUS_ACCESS_DENIED`, `0xC0000022`).

When test signing is inactive (`!ctx.test_signing`), `ValidateRetailMviGate` (`Options.cpp`) enforces the retail `wesp.sys` (`ID=3012`) invariant `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` across `--guid`, `--mvi-guid[=<guid>]`, `<client guid="..."/>` in `--rules`, and default generated GUIDs:

- Effective `Permissions == 2` (`full` / Tier 0) requires `ClientId.Data1 == 0x4D564900` (`'MVI\0'`), supplied via `--mvi-guid` (which generates a `CoCreateGuid` UUID with `Data1` set to `0x4D564900`), `--mvi-guid=<guid>`, `--guid`, or `<client guid="{4D564900-...}"/>`.
- Effective `Permissions != 2` (`restricted` / `monitoring` or unattributed) forbids `ClientId.Data1 == 0x4D564900`. `0x4D564900` is strictly a `ClientId.Data1` discriminator and is never written into `WESP://Permission`.

## Test-Signing Fallback and Conditional SeTcbPrivilege Gate

`QueryCodeIntegrity` queries `NtQuerySystemInformation(SystemCodeIntegrityInformation)` (information class `103`), reading `CODEINTEGRITY_OPTION_ENABLED` (`0x01`), `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`), and `HvciKmciEnabled` (`0x400`). When `testsigning` is active on a non-PPL process and neither `--force-provision`, `--no-auto-provision`, nor an explicit `--permission` is set, `EvaluateTrustPlan` selects automatic unprovisioned mode (`effective_no_provision = true`). If the caller token already carries a stale `WESP://Permission` claim under `testsigning` on a non-PPL process, `EvaluateTrustPlan` sets `clean_needed = true` so the worker clears the claim before connecting.

`PrepareThisProcess` and `HopToWorker` (`Commands.cpp`) gate `ppl::RequireSystemWithTcb` strictly on actual token security attribute mutation (`plan.clean_needed || plan.stamp_needed || options.clear_attribute`, plus `token set` and `token clear`). Invocations that require no token mutation (such as automatic unprovisioned test-signing runs, `--no-provision`, `--permission none`, `--no-elevate`, or tokens that already carry the exact target `WESP://Permission` value) execute directly under the active process token without requiring `NT AUTHORITY\SYSTEM` or `SeTcbPrivilege`.

## IFEO WespPermissions Inspection and Debug Tagging

`Protection.h` and `Protection.cpp` implement inspection and configuration for the October 2026 (`10D`, builds `26200.9818+` and `26300.9818+`) debug process-tagging registry interface at `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions`:

- **Target Validation**: `IsValidIfeoImageName` accepts only bare executable filenames (`1..255` characters, rejecting `\`, `/`, `:`, `.`, `..`, and embedded NULs).
- **Tag Mutation (`ApplyIfeoTag`)**: Accepts `<exe>:<1|2|restricted|monitoring|full|clear>` via standalone `ifeo-tag` or `--ifeo-tag` on `status` and `trust`. Setting `1` or `2` writes `WespPermissions` (`REG_DWORD`). Specifying `clear` deletes `WespPermissions` and removes the `<Exe>` subkey only when `RegQueryInfoKeyW` confirms zero remaining values and subkeys.
- **Build Compatibility Diagnostics (`OsVersionState::SupportsIfeoWespPermissions`)**: Reports `true` on `26200.9818+`, `26300.9818+`, and builds `> 29712` (noting runtime gates `SecureBoot=off`, `testsigning=on`, `/INTEGRITYCHECK` on the executable, and `HVCI=off`). On Canary Build `29712`, `CompatibilityNote()` explicitly reports that `29712` predates the `.9818` `PspReadWespPermissionsFromIFEO` kernel consumer and directs operators to `SYSTEM` + `SeTcbPrivilege` token stamping or `--no-provision` under `TESTSIGNING`.

## Same-Image Worker Hop and Handle Deduplication

When `TrustPlan::child_required` is `true` (token mutation required or `--force-hop` specified, and neither `--worker`, `--no-hop`, nor `--no-elevate` is set), `process::LaunchWorker` (`SameImage.cpp`) spawns a child `esptool.exe` process to isolate primary-token mutations:

- **Pre-`--` Worker Flag Splicing**: `TokenizeWin32CommandLine` and `BuildWorkerArguments` parse Win32 `2n` and `2n+1` backslash-before-quote rules, strip parent-only hop flags (`--force-hop`, prior `--worker-stage`), and splice `--worker-stage worker`, `--no-elevate`, and effective provisioning flags (`--no-provision`, `--clear-attribute`, `--no-auto-provision`, `--force-provision`) strictly before any unquoted `--` end-of-options marker. Post-`--` positional arguments are re-emitted verbatim.
- **Deduplicated `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`**: `CollectUniqueStdHandles` probes `STD_INPUT_HANDLE`, `STD_OUTPUT_HANDLE`, and `STD_ERROR_HANDLE` with `GetHandleInformation`, skips invalid or non-kernel pseudo-handles, enables `HANDLE_FLAG_INHERIT` on valid handles, and deduplicates identical `HANDLE` values. Redirected invocations such as `2>&1` (`hStdOutput == hStdError`) produce a deduplicated handle array so `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)` never fails with `ERROR_INVALID_PARAMETER` (`87`). In Session 0 contexts where restricted console handles reject inheritance, `LaunchWorker` retries with `inherit_stdio = false` (`bInheritHandles = FALSE`), never leaking unrelated parent handles.

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Operator / Automation
    participant Parent as esptool.exe (Parent)
    participant Worker as esptool.exe (--worker-stage worker)
    participant Driver as wesp.sys (\EspFilterPort)

    Caller->>Parent: esptool <command> [options] [-- literals]
    Parent->>Parent: ValidateUsageBeforeHop (Exit 2 on Bad Args/XML)
    Parent->>Parent: QueryProvisioningContext + EvaluateTrustPlan + ValidateRetailMviGate
    alt Token Mutation Needed OR --force-hop
        Parent->>Parent: Gate RequireSystemWithTcb Strictly on Token Mutation
        Parent->>Worker: CreateProcessW (Pre-'--' Spliced Flags + Deduplicated HANDLE_LIST)
        Worker->>Worker: PrepareThisProcess (SetWespPermission / DeleteWespPermission)
        Worker->>Driver: EspRegisterClient + EspConnectClient
        Driver-->>Worker: S_OK
        Worker-->>Parent: Exit Code (0 / 1 / 2)
        Parent-->>Caller: Propagate Exit Code
    else In-Process Execution (No Token Mutation Needed or --no-hop)
        Parent->>Driver: EspRegisterClient + EspConnectClient
        Driver-->>Parent: S_OK
        Parent-->>Caller: Exit Code (0 / 1 / 2)
    end
```

# CLI Dispatch, Exit Contract, and JSON Envelopes

## Process Exit Code Contract

Every `esptool` invocation (except `call-one --raw-exit`, which returns the raw 32-bit `HRESULT` for per-export child fault classification) terminates with one of three exit codes defined in `Commands.h`:

| Constant | Exit Code | Condition |
|---|---|---|
| `kExitOk` | `0` | Command succeeded (`--help` and `-h` also return `0`; `monitor` returns `0` only when `NotificationsReceived() >= 1`). |
| `kExitRuntimeError` | `1` | Runtime failure: privilege or token-mutation failure, `\EspFilterPort` registration or connection error, kernel rule refusal or partial install, zero-notification `monitor` timeout, IPC transport error, or SEH fault during `exercise`. |
| `kExitInvalidArgs` | `2` | Usage or load failure: unknown command or flag, conflicting flags (`--no-provision` with `--force-provision` or `--permission`; `--no-hop` with `--force-hop`), malformed GUID or `--state-callback` spec, retail MVI gate mismatch, missing or malformed `--rules` XML document, or `espclient.dll` load failure. |

`DispatchCommand` runs `ValidateUsageBeforeHop` before calling `QueryProvisioningContext` or `HopToWorker`, ensuring static argument and XML validation errors always exit `2` in the parent process without spawning a child worker.

## CommandEnvironment Dependency-Injection Seam

`cli::CommandEnvironment` (`src/cli/Commands.h`) decouples command dispatch from host process state, Win32 worker creation, and `espclient.dll` loading through six optional `std::function` hooks:

- `provisioning_probe`: Overrides `QueryProvisioningContext()` (`is_system`, `is_tcb`, `is_ppl`, `test_signing`, `attribute_present`, `attribute_permission`).
- `launch_worker`: Overrides `process::LaunchWorker(options)` for parent-to-worker hop verification.
- `esp_api_factory`: Supplies an in-memory `std::unique_ptr<esp::EspApi>` populated via `EspApi::BindExport` without calling `LoadLibraryExW`.
- `prepare_process`: Overrides `PrepareThisProcess(options, plan)`.
- `require_tcb`: Overrides `ppl::RequireSystemWithTcb`.
- `service_foreground`: Overrides `ppl::RunForeground(pipe_name, dll_path, provision)` so tests verify argument forwarding (such as `--pipe` and `--dll` on `service foreground`) without blocking in a listen loop.

When default-constructed (`cli::Dispatch(options)`), every unset hook routes to the production implementation.

## RFC 8259 JsonWriter Envelopes

Passing `--json` suppresses human-oriented `stdout` tables and emits a single RFC 8259 JSON object built by `JsonWriter` (`src/util/JsonWriter.h`):

```json
{
  "ok": true,
  "command": "status",
  "hresult": "0x00000000",
  "data": {}
}
```

`JsonWriter::AppendEscapedStringContent` escapes `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, and all remaining control bytes (`0x00..0x1F` as `\u00xx`), validates 2-byte, 3-byte, and 4-byte UTF-8 sequences per RFC 3629 (rejecting UTF-16 surrogates `0xED 0xA0..0xBF` and code points above `U+10FFFF`), and replaces ill-formed byte sequences with `\ufffd` (`U+FFFD`). Diagnostic log lines remain on `stderr` or the `--log <path>` UTF-8 file so `stdout` always parses under strict JSON decoders (`json.loads` and `ConvertFrom-Json`).

# Complete Command Reference

`esptool` exposes `34` direct CLI commands (`26` single-verb commands plus `ppl status`, `token status|set|clear`, and `service install|uninstall|run|foreground`) and `25` structured `ipc <subcmd>` opcodes (`59` total CLI command entry points). Both `--flag value` and `--flag=value` syntax are accepted on all valued options, and `--` terminates option parsing so subsequent tokens are recorded strictly as positional arguments.

## System Inspection and Offline Utilities

### exports

Lists the `121`-entry `EspApi` symbol catalog (`120` PE exports plus `_DllMainCRTStartup`, which is marked `is_pe_export = false`), resolves each PE export with `GetProcAddress`, and prints arity and resolution counts.

- Syntax: `esptool.exe exports [--dll <path>] [--json]`
- Worker Hop: No.
- APIs Invoked: `LoadLibraryExW`, `GetProcAddress`.
- Output Anatomy:
  ```text
  ------------------------------------------------------------
  export                                       arity  resolved
  _DllMainCRTStartup                           3      no
  EspAllocateEventNotification                 0      yes
  ...
  EspRegisterClient                            1      yes
  EspUpdateRules                               4      yes
  ------------------------------------------------------------
  resolved 120 of 120
  missing 0:
  ```

### status

Displays the loaded `espclient.dll` path, resolved PE export count (`120 of 120`), caller account (`SYSTEM` or `not-SYSTEM`), elevation, `SeTcbPrivilege` state, `PS_PROTECTION` level, `WESP://Permission` (`WespClaimsV1`) token state, Code Integrity options (`testsigning`, `ci`, `hvci`), Secure Boot state, and `.9818+` IFEO `WespPermissions` state plus OS build compatibility note. Accepts optional `--ifeo-tag <exe>:<1|2|clear>` before capturing the snapshot.

- Syntax: `esptool.exe status [--dll <path>] [--ifeo-tag <exe>:<1|2|clear>] [--json]`
- Worker Hop: No.
- Output Anatomy:
  ```text
  dll: C:\Windows\System32\espclient.dll
  resolved 120 of 120
  account: SYSTEM
  elevated: yes
  tcb: enabled
  protection: 0x00 (None, None, audit=0)
  attribute: absent (query 0xC0000225)
  codeintegrity: options=0x00000403 testsigning=on ci=on hvci=on
  secureboot: off
  ifeo-wesp: absent (image=esptool.exe)
  ifeo-note: build 29712.1013 predates .9818 IFEO WespPermissions kernel consumer (PspReadWespPermissionsFromIFEO) and HVCI (0x400) is active; use SYSTEM + SeTcbPrivilege token stamping or --no-provision under TESTSIGNING
  ```

### capabilities

Connects a client session and queries `EspGetEventCapabilities(Client, EventType, &Capabilities)` across all `46` active sparse event types (or a single event selected by numeric ID or symbolic name via `--event`), decoding capability bits `0x01` (`MONITOR`), `0x02` (`BLOCK`), `0x04` (`ALLOW`), `0x08` (`NOTIFY_ON_COMPLETION`), and `0x10` (`MODIFY`).

- Syntax: `esptool.exe capabilities [--event <id|name>] [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspRegisterClient`, `EspConnectClient`, `EspGetEventCapabilities`, `EspDisconnectClient`, `EspUnregisterClient`.
- Output Anatomy:
  ```text
  capability 1000 ProcessCreate                    0x03 MONITOR|BLOCK
  capability 2000 FoCreate                         0x1B MONITOR|BLOCK|NOTIFY_ON_COMPLETION|MODIFY
  capability 3007 FsQueryOpenFile                  0x19 MONITOR|NOTIFY_ON_COMPLETION|MODIFY
  capability 9000 BootLoadDriver                   0x07 MONITOR|BLOCK|ALLOW
  ```

### match-pattern

Evaluates `EspStringMatchesPattern` offline without opening an `\EspFilterPort` session. Initializes `16`-byte `ESP_UNICODE_STRING` inputs via `EspInitUnicodeString` while normalizing zero-length strings to `{0, 0, 0, nullptr}` and zeroing padding bytes `+2..+7` (avoiding `espclient.dll` `ID=1072` / `ID=238` `0x80070057` rejection on empty strings).

WESP pattern matching (`espclient.dll` `ID=238`) is case-sensitive by default and supports `*` (unbounded wildcard), `*{N}` (bounded `0..N` character wildcard), `?` (single-character wildcard), and `|` as a literal escape prefix (`|*`, `|?`, `||`), never regex alternation. Passing `--ignore-case` lowercases both pattern and input under `LOCALE_NAME_INVARIANT` via `LCMapStringEx` prior to evaluation.

- Syntax: `esptool.exe match-pattern --pattern <wesp_glob> --input <text> [--ignore-case] [--json]`
- Worker Hop: No.
- APIs Invoked: `EspInitUnicodeString`, `EspStringMatchesPattern`.
- Output Anatomy: `matched=true` or `matched=false`.

## Session, Client, and Queue Lifecycle

### connect

Registers a client identity (default random GUID, or explicit `--guid` / `--mvi-guid`, `--client-name`, `--altitude`), connects to `\EspFilterPort`, creates an asynchronous event queue, connects a notification callback, allocates and arms one notification buffer, and tears down cleanly in reverse order.

- Syntax: `esptool.exe connect [--client-name <name>] [--altitude <alt>] [--guid <guid>] [--mvi-guid[=<guid>]] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspRegisterClient`, `EspConnectClient`, `EspCreateEventQueue`, `EspConnectEventQueueWithCallback`, `EspAllocateEventNotification`, `EspArmEventNotification`, `EspDisconnectEventQueue`, `EspCloseEventQueue`, `EspFreeEventNotification`, `EspDisconnectClient`, `EspUnregisterClient`.

### clients

Enumerates registered client GUIDs via `EspEnumerateRegisteredClients` (default) or active connected clients only via `--connected` (`EspEnumerateConnectedClients`). When `--descriptor` or `--guid <guid>` is supplied, calls `EspQueryClientDescriptor` for each GUID and prints `name` and `altitude`, releasing returned buffers through `UniqueEspBuffer` (`EspFreeMemory`).

- Syntax: `esptool.exe clients [--connected] [--descriptor] [--guid <guid>] [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspEnumerateRegisteredClients`, `EspEnumerateConnectedClients`, `EspQueryClientDescriptor`, `EspFreeMemory`.
- Output Anatomy:
  ```text
  connected-clients 1
  client {391d246d-f7bc-dd43-894a-0ab429fa8dad} name="esptool-service" altitude="462180"
  ```

### queues

Enumerates event queue GUIDs via `EspEnumerateEventQueueIds` across queue lifetimes `1..3` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), or a single lifetime when `--lifetime <1..3>` is set. Passing `--guid <client-guid>` (or `--rules <xml>` containing `<client guid="..."/>`) reattaches via `ConnectExisting` without unregistering the client on disconnect. Passing `--clear-queue` opens each enumerated queue (or creates and clears a fresh queue when unattached) and invokes `EspClearEventQueue`.

- Syntax: `esptool.exe queues [--guid <client-guid>] [--queue-guid <guid>] [--lifetime <1..3>] [--clear-queue] [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspConnectClient`, `EspEnumerateEventQueueIds`, `EspOpenEventQueue`, `EspClearEventQueue`, `EspCloseEventQueue`, `EspFreeMemory`.

### open-queue

Opens an event queue by GUID via `EspOpenEventQueue`. When invoked with `<queue-guid>` or `--guid <client-guid>`, reattaches or connects a client session, opens the target queue (or discovers the first enumerated queue across lifetimes `1..3`), optionally runs `EspClearEventQueue` (`--clear-queue`), and closes the handle. Without arguments, runs a two-session verification probe creating a queue on session 1, reading its GUID via `EspGetEventQueueId`, and opening that GUID via `EspOpenEventQueue`.

- Syntax: `esptool.exe open-queue [<queue-guid>] [--queue-guid <guid>] [--guid <client-guid>] [--lifetime <1..3>] [--clear-queue] [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspCreateEventQueue`, `EspGetEventQueueId`, `EspEnumerateEventQueueIds`, `EspOpenEventQueue`, `EspClearEventQueue`, `EspCloseEventQueue`.

### unregister

Unregisters one client GUID (`--guid <guid>`) or all disconnected client registrations (`--all`) via `EspUnregisterClient`. Connected clients holding open port handles return `0x8007139F` (`ERROR_INVALID_STATE`) and remain active.

- Syntax: `esptool.exe unregister (--guid <guid> | --all) [--json]`
- Worker Hop: Eligible when token mutation is required.
- APIs Invoked: `EspEnumerateRegisteredClients`, `EspUnregisterClient`, `EspFreeMemory`.

## Rule Deployment and Telemetry Management

### rules

Parses an `<esptool>` XML document, connects (or reattaches when `--guid`, `--add-or-replace`, or `--replace-all` matches an existing client GUID), creates an event queue with escalated lifetime (`DocumentRequiredQueueLifetime`) when any rule requires a queue, compiles collections, filters, modifications, bindings, and context writes, and submits top-level rules via `EspCreateRule` and `EspUpdateRules`. Also supports direct rule-ID mutations without `--rules` when `--guid <client-guid>` is paired with `--remove-rule`, `--enable-rule`, or `--disable-rule`.

- Syntax: `esptool.exe rules --rules <path.xml> [--add-or-replace] [--replace-all] [--duration <ms>] [--max <count>] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--clear-queue] [--fresh] [--guid <guid>] [--json]`
- Key Options:
  - `--add-or-replace`: Submits rules with `ESP_RULE_UPDATE_TYPE_ADD_OR_REPLACE` (`UpdateType = 2`) instead of `ADD` (`1`) and skips the initial `EspRemoveAllRulesForClient` call.
  - `--replace-all`: Passes `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (`0x1`) on the first committed `EspUpdateRules` batch to atomically replace prior client rules.
  - `--duration <ms>`: Holds the session active for `<ms>` milliseconds, pumping notifications when queue-backed rules are present or sleeping while in-path `BLOCK` / `MODIFY` rules intercept operations.
  - `--iocp`: Pumps notifications via `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` and `GetQueuedCompletionStatus`.
  - `--queue-guid <guid>`, `--max-workers <n>`, `--queue-buffers <1..1024>`: Supply an explicit `ESP_EVENT_QUEUE_DESCRIPTOR.Id`, set `MaxWorkerThreadCount` (`0` = core count, `1` = serial callback delivery) on callback/IOCP connection, and pre-arm `1..1024` concurrent notification buffers (`EspSession::ArmNotifications`).
  - `--state-callback <mem[:rec]>`: Registers `EspSetEventQueueStateChangeCallback` with memory threshold `<mem>` (`0..100`) and recovery threshold `<rec>` (`< mem`; defaults to `mem / 2`).
  - `--fresh`: Unregisters leftover disconnected clients (including clients with persisted rules when `--fresh` is explicit) before connecting.
  - `--enforce-compat`: Deprecated backward-compatible no-op flag; unpatched `espclient.dll` natively supports `Action = 5` (`BLOCK`) with `EventModify.Type = 0`.

### persist-rules

Installs an `<esptool>` XML document with persisted rule lifetime (`ESP_RULE_LIFETIME_PERSISTED = 3`, preserving explicit `PERSISTED_EARLY_BOOT = 4` rules), verifies effective Tier 0 (`full`) capability up front, creates a `PERSISTED` (`Lifetime = 3`) event queue when any rule requires notifications, suppresses `EspUnregisterClient` on disconnect so rules and client state survive process exit, and verifies installed counts via `EspEnumerateRuleIds` across lifetimes `3` and `4`.

- Syntax: `esptool.exe persist-rules --rules <path.xml> [--add-or-replace] [--replace-all] [--fresh] [--guid <guid>] [--json]`
- Worker Hop: Eligible when token mutation is required.

### enum-rules

Enumerates rule GUIDs and counts for a connected or reattached (`--guid <client-guid>`) client via `EspEnumerateAllRulesForClient` and per-lifetime `EspEnumerateRuleIds` across lifetimes `1..4` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`, `4 = PERSISTED_EARLY_BOOT`), or a single lifetime when `--lifetime <1..4>` is specified.

- Syntax: `esptool.exe enum-rules [--guid <client-guid>] [--lifetime <1..4>] [--json]`
- Worker Hop: Eligible when token mutation is required.

### remove-rules

Removes rules for a connected or reattached (`--guid <client-guid>`) client: calls `EspRemoveAllRulesForClient` by default (or `--all-client`), calls `EspRemoveRulesForClient(Client, Lifetime)` when `--lifetime <1..4>` is specified, or removes specific comma-separated rule GUIDs via `EspUpdateRules` (`UpdateType = 3`, `ESP_RULE_UPDATE_TYPE_REMOVE`) when `--rule-id <guid[,...]>` or `--remove-rule <guid[,...]>` is passed.

- Syntax: `esptool.exe remove-rules [--guid <client-guid>] [--lifetime <1..4>] [--all-client] [--rule-id <guid[,...]>] [--json]`
- Worker Hop: Eligible when token mutation is required.

### enable-rule, disable-rule, and delete-rule

Reattach to an existing client (`--guid <client-guid>`, preserving client registration on disconnect) and submit `24`-byte `RuleUpdateEntry` arrays containing `16`-byte rule GUIDs at offset `+8` to `EspUpdateRules`:

- `esptool.exe enable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_ENABLE` (`UpdateType = 4`), clearing `ESP_RULE_FLAGS_DISABLED` (`0x1`) on installed rules.
- `esptool.exe disable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_DISABLE` (`UpdateType = 5`), suspending evaluation of installed rules without removing them.
- `esptool.exe delete-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_REMOVE` (`UpdateType = 3`), deleting individual rules by GUID without tearing down sibling rules.

### monitor

Installs an `<esptool>` XML document, pumps notifications via callback (`EspConnectEventQueueWithCallback`) or IOCP (`--iocp`, `EspConnectEventQueueWithIocp`) until `--duration <ms>` (`5000` default) elapses or `--max <count>` (`10` default) notifications arrive, executes any attached `<query>` recipes via `QueryFromNotification`, completes and rearms notifications, and exits `0` only if `received >= 1` (`1` on timeout with zero events).

- Syntax: `esptool.exe monitor --rules <path.xml> [--duration <ms>] [--max <count>] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--fresh] [--json]`
- Output Anatomy:
  ```text
  [INFO ] monitor: rules installed, pumping
  [INFO ] notification 1 id=14 ver=1 action=1 flags=0x0 event=1000(ProcessCreate) pid=4812 tid=5104 name=\Device\HarddiskVolume4\Windows\System32\notepad.exe
    param[OriginalCommandLine]: "C:\Windows\System32\notepad.exe"
    prop[Process:6] (Pid, role=target_process, type=UINT32): 4812 (0x12CC)
    prop[Process:20] (ImageFileNtPath, role=target_process, type=UNICODE_STRING): \Device\HarddiskVolume4\Windows\System32\notepad.exe
    prop[Process:1] (CommandLine, role=target_process, type=UNICODE_STRING): "C:\Windows\System32\notepad.exe"
    prop[Process:2] (CreateTime, role=target_process, type=FILETIME): 2026-11-29T19:14:02.4182910Z (134089172424182910)
  [INFO ] notification pump received 1
  received 1 notifications
  ```

## Object References, Property Queries, Collections, and Context Keys

WESP exposes `21` object reference and view exports plus `15` property-query exports. `esptool` wraps reference handles in RAII `ObjectReference` wrappers (`EspSession.h`, `EspRefAbi.h`, `EspRefs.cpp`), unwraps `ESP_EVENT_OBJECT` views via `EspGetEventObjectFromReference`, inspects `14` `EspEventObjectType` codes (`1..14`) and `64`-bit object IDs, and decodes all `33` `ESP_VARIANT_TYPE` layouts (`EspPropertyDecode.h`).

```mermaid
sequenceDiagram
    autonumber
    actor Tool as esptool refs / query
    participant Client as espclient.dll
    participant Port as \EspFilterPort
    participant Kernel as wesp.sys (Object Subsystem)

    Tool->>Client: EspRegisterClient + EspConnectClient
    Tool->>Client: EspCreateProcessReference / EspCreateFileReferenceByPath / EspCreateFileStreamReferenceById
    Client->>Port: FilterSendMessage (Create Reference)
    Port->>Kernel: Pin Executive Object and Mint Reference Handle
    Kernel-->>Client: Opaque ObjectReference Handle
    Client-->>Tool: ObjectReference (RAII EspCloseEventObjectReference)

    Tool->>Client: EspGetEventObjectFromReference(ReferenceHandle)
    Client-->>Tool: ESP_EVENT_OBJECT View + EspGetEventObjectType (1..14) + EspGetEventObjectId

    opt Property, Support, Duplicate, or Context Operations
        Tool->>Client: EspIs*PropertySupported / EspQuery*Properties / EspDuplicateEventObjectReference
        Client->>Port: FilterSendMessage (Query Properties / Set or Enum Context Keys)
        Port->>Kernel: Serialize 16B ESP_PROPERTY Headers + Trailing Data Slab
        Kernel-->>Client: Populated Buffer
        Client-->>Tool: EspPropertyDecode (33 ESP_VARIANT_TYPE Layouts) + UniqueEspBuffer
    end

    Tool->>Client: EspCloseEventObjectReference + EspDisconnectClient
```

### refs

Creates an `ESP_EVENT_OBJECT_REFERENCE` from natural keys or a live notification, unwraps its `ESP_EVENT_OBJECT` view, and optionally duplicates the reference, probes property support, queries properties, or exercises object context keys.

- **Syntax**: `esptool.exe refs <kind> [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--file-id <hex32> --volume <guid>] [--stream <name>] [--name <desktop>] [--event-id <id>] [--properties <list>] [--supported <all|list>] [--duplicate] [--context-set] [--context-remove] [--context-enum] [--context-key <id>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>] [--from-notify [--rules <path>]]`
- **Worker Hop**: Yes.
- **Supported Kinds**:
  - **Standalone Constructor Kinds (`14` kinds across `16` `EspCreate*Reference*` exports)**: `process` (`EspCreateProcessReference`), `thread` (`EspCreateThreadReference`), `process-token` and `token` (`EspCreateProcessTokenReference`), `thread-token` (`EspCreateThreadTokenReference`), `file` (`EspCreateFileReferenceByPath` or `EspCreateFileReferenceById`), `stream` / `filestream` (`EspCreateFileStreamReferenceByPath` or `EspCreateFileStreamReferenceById`), `registry` / `registry-key` (`EspCreateRegistryKeyReference`), `volume` (`EspCreateVolumeReference`), `disk` (`EspCreateDiskReference`), `desktop` (`EspCreateDesktopReference`), `pipe` (`EspCreatePipeReference`), `mailslot` (`EspCreateMailslotReference`), and `event` (`EspCreateEventObjectReferenceById` with `--event-id`, or `--from-notify` via `EspCreateEventObjectReference`).
  - **Notification-Scoped Kinds (`--from-notify`)**: `fileobject` (`TypeCode = 4`), `registry-key-object` (`TypeCode = 9`), and `ktm` (`TypeCode = 11`) do not expose standalone `EspCreate*Reference` exports and are minted directly from a live notification payload via `EspCreateEventObjectReference` (`QueryFromNotification`).
- **Path, File-ID, and Build `29712` Contracts**:
  - `MakePathDescriptor` (`EspRefAbi.h`) builds the `24`-byte `PathDescriptorRaw` (`+0 kind`, `+8 ESP_UNICODE_STRING`) and selects `kind = 2` (`NT`) for `\Device\...`, `\Registry\...`, `\??\...`, and `\DosDevices\...` paths, or `kind = 1` (`DOS`) otherwise. `$nt:` prefixes expand Win32 drive paths to `\Device\HarddiskVolumeN\...` before descriptor construction.
  - Pipe and mailslot references require DOS device paths (`\\.\pipe\...` and `\\.\mailslot\...`); NT device spellings return `0x8007007B` (`ERROR_INVALID_NAME`). Registry references accept both `HKLM\...` DOS hive paths and `\Registry\Machine\...` NT paths.
  - `--file-id <hex32> --volume <guid>` constructs a `24`-byte `FileIdDescriptorRaw` with `kind = 2` (`ExtendedFileIdType`, `128`-bit `FILE_ID_128` at `+8`). `CreateFileStreamIdReference` validates `!IsZeroFileId128(file_id)` before calling `EspCreateFileStreamReferenceById` (`arity = 5`) because `espclient.dll` (`ID=1089`) omits the zero-ID guard present in `EspCreateFileReferenceById` (`ID=1084`).
  - On Build `29712`, `wesp.sys` (`ID=2118`) routes `EspCreateDiskReference` through `EspFltGetVolumeFromName` plus `FltGetDiskDeviceObject`. Passing `\\.\PhysicalDrive0` or `\Device\Harddisk0\DR0` fails with a diagnostic hint on `stderr` advising a mounted volume path (`C:` or `\Device\HarddiskVolume4`).
- **Additional Operations**:
  - `--duplicate` calls `EspDuplicateEventObjectReference` and verifies matching `EspGetEventObjectType` and `EspGetEventObjectId`.
  - `--context-set` and `--context-enum` call `EspSetEventObjectContextKey` (`40`-byte `EspContextKeyUpdateRaw`) and `EspEnumerateAllEventObjectContextKeys` (`32`-byte `EspContextKeyInfoRaw`, released via `UniqueEspBuffer`).
- **Output Anatomy**:
  ```text
  ref created kind=process
  event-object-type 2
  event-object-id 1730
  prop[Process:6] (Pid, type=UINT32): 4812 (0x12cc)
  prop[Process:20] (ImageFileNtPath, type=UNICODE_STRING): \Device\HarddiskVolume4\esptool.exe
  ok   EspRegisterClient                        0x00000000 S_OK
  ok   EspConnectClient                         0x00000000 S_OK
  ok   EspCreateProcessReference                0x00000000 S_OK
  ok   EspGetEventObjectFromReference           0x00000000 S_OK
  ok   EspGetEventObjectType                    0x00000000 S_OK
  ok   EspGetEventObjectId                      0x00000000 S_OK
  ok   EspQueryProcessProperties                0x00000000 S_OK
  ```

### query

Executes live property queries (`EspQuery*Properties`) and property capability probes (`EspIs*PropertySupported`) across all `16` WESP object families.

- **Syntax**: `esptool.exe query [--kind <family>] [--properties <id|name|context:k,...>] [--supported <all|id|name,...>] [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--volume <guid>] [--name <desktop>] [--guid <client-guid>] [--from-notify [--rules <path>]]`
- **Worker Hop**: Yes.
- **Execution Modes**:
  - **Count-`0` Export Sweep (No `--kind`)**: Invokes all `15` `EspQuery*Properties` exports with zero property count to verify export linkage and session dispatch.
  - **Targeted Family Query (`--kind <family>`)**: Accepts all `16` canonical families (`client`, `desktop`, `disk`, `event`, `fileobject`, `file`, `filestream`, `ktm`, `mailslot`, `pipe`, `process`, `registry-key-object`, `registry`, `thread`, `token`, and `volume`).
  - **Property Specifiers (`--properties`)**: Accepts numeric IDs (`6,20`), symbolic schema names (`Id,ImageFileNtPath`), and correlation keys (`context:1`, encoded as `key | 0x80000000` via `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY`). Returned buffers are wrapped in `UniqueEspBuffer` (`EspFreeMemory`) and formatted through `EspPropertyDecode` across all `33` `ESP_VARIANT_TYPE` codes.
  - **Capability Probe (`--supported`)**: Passing `--supported all` iterates every schema property ID defined for `<family>` in `EspFilterSchema.h` (`EspIs*PropertySupported`, including `EspIsEventPropertySupported` without requiring a live reference handle).

### collections

Creates, populates, opens, enumerates, and removes in-kernel value sets referenced by ROBDD collection comparands.

- **Syntax**: `esptool.exe collections [--type <1|2|3>] [--collection-lifetime <1|2|3>] [--collection-id <guid>] [--collection-string-flags <0..3>] [--no-pattern-match] [--case-sensitive] [--collection-add <val>]... [--collection-remove <val>]... [--replace-all] [--enum-ids [--all-client]] [--open] [--guid <client-guid>]`
- **Worker Hop**: Yes.
- **ABI Contract (`28`-Byte `EspCollectionDescriptorRaw`)**:
  - `+0..+15`: `CollectionId` (`GUID`, zero-initialized to request kernel GUID generation or populated explicitly via `--collection-id`).
  - `+16`: `CollectionType` (`1 = INTEGER` signed `INT64`, `2 = STRING`, `3 = BINARY`).
  - `+20`: `Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`; honored on creation as well as `EspEnumerateCollectionIds`).
  - `+24`: `StringFlags` (`0x1 = CASE_SENSITIVE` via `--case-sensitive`, `0x2 = SUPPORT_PATTERN_MATCH` cleared via `--no-pattern-match`, or explicit `--collection-string-flags <0..3>`; `0` required when `CollectionType != 2`).
- **APIs Invoked**: `EspCreateCollection`, `EspOpenCollection`, `EspCloseCollection`, `EspGetCollectionId`, `EspGetCollectionType`, `EspUpdateCollection` (`24`-byte `ESP_COLLECTION_UPDATE_ENTRY` with `1 = ADD`, `2 = REMOVE`, optional `ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING = 0x1` via `--replace-all`; repeatable `--collection-add` and `--collection-remove` support signed `INT64`, UTF-16 strings, and hex/IP binary entries), `EspEnumerateCollectionEntries`, and `EspEnumerateCollectionIds`. Passing `--guid <client-guid>` reattaches via `ConnectExisting` to inspect, reopen, or mutate collections across process invocations.

### context

Sets, modifies, removes, and enumerates client-scoped correlation context keys on an active or reattached WESP client session.

- **Syntax**: `esptool.exe context [--guid <client-guid>] [--context-set] [--context-remove] [--context-enum] [--context-key <0..0x7FFFFFFF>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>]`
- **Worker Hop**: Yes.
- **ABI Contract**: Writes `40`-byte `EspContextKeyUpdateRaw` records (`+0 key_id`, `+4 lifetime`, `+8 operation` `1..5`, `+12 flags = 0`, `+16 numeric_modify_op` `0..9`, `+20 value_kind` `0..4`, `+24 value` `16`-byte `EspContextKeyValueRaw`) via `EspSetClientContextKey`, supporting `UINT64`, `UNICODE_STRING`, and `BINARY` payloads plus all `9` numeric `modify` transforms (`div`/`mod` reject `0` fail-closed), and decodes `32`-byte `EspContextKeyInfoRaw` arrays (`+0 key_id`, `+4 lifetime`, `+8 value_type`, `+16 value`) returned by `EspEnumerateAllClientContextKeys` (`UniqueEspBuffer`). When no explicit `--context-*` mutation flag is passed, runs the default set + enumerate smoke sequence.

## Diagnostic Sweeps and Raw Execution

### exercise

Sweeps all `120` PE exports in `espclient.dll` (`121` `EspExports.inc` rows including non-PE `_DllMainCRTStartup`) with ABI-classified probe inputs and `__try`/`__except` SEH protection (`EspExercise.cpp`).

- **Syntax**: `esptool.exe exercise [--isolated]`
- **Worker Hop**: Yes.
- **Execution Modes**:
  - **In-Process (Default)**: Connects one `EspSession` and invokes each resolved export sequentially in the current process. Unarmed notification allocations (`EspAllocateEventNotification`) zero internal pointer slot `+88` before `EspFreeEventNotification` so `espclient.dll` (`ID=1184` / `ID=1434`) does not fault on uninitialized heap memory, `EspInitUnicodeString` receives `(PCWSTR, ESP_UNICODE_STRING*)`, `EspStringMatchesPattern` receives valid `const ESP_UNICODE_STRING*` inputs, and every probe handle, buffer, and IOCP handle is closed before returning.
  - **Per-Export Child Isolation (`--isolated`)**: `RunIsolated()` skips opening a parent `EspSession` so the parent process holds zero `\EspFilterPort` registrations while spawning `120` `call-one --raw-exit --no-hop` child processes, eliminating altitude and session collisions (`faulted 0`).
- **Output Anatomy**:
  ```text
  export                                       arity  resolved   invoked      result     detail
  _DllMainCRTStartup                           3      missing    skipped      0x00000000 S_OK
  EspAllocateEventNotification                 0      resolved   invoked      0x00000000 S_OK
  ...
  total 121, resolved 120, invoked 120, ok 32, failed 88, faulted 0
  ```

### call-one

Invokes a single `espclient.dll` export by exact symbol name using the same ABI-classified probe harness as `exercise`.

- **Syntax**: `esptool.exe call-one <export_name> [--raw-exit]`
- **Worker Hop**: Yes.
- **Exit Code Contract**: Under standard CLI invocation, `call-one` obeys the global `0`/`1`/`2` contract (`0` when the export resolves and returns without SEH fault, `1` on missing export or fault, `2` on missing export name). Passing `--raw-exit` returns the raw `32`-bit `HRESULT` exit code directly for `exercise --isolated` parent-child harvesting.

## Trust, Privilege, and IFEO Utilities

### trust

Inspects host Code Integrity, Secure Boot, `PS_PROTECTION`, `WESP://Permission` token claims, and `.9818+` IFEO `WespPermissions` state, optionally applies an `--ifeo-tag` mutation, and verifies live `EspRegisterClient` + `EspConnectClient` admission (`--mvi-guid`).

- **Syntax**: `esptool.exe trust [--mvi-guid[=<guid>]] [--ifeo-tag <exe>:<1|2|clear>] [--permission <1|2|full|restricted|none>]`
- **Worker Hop**: Yes.

### ppl

Queries `NtQueryInformationProcess(ProcessProtectionInformation)` on the current process.

- **Syntax**: `esptool.exe ppl status`
- **Worker Hop**: No. Reports raw `PS_PROTECTION` level byte (`0x31` = `ProtectedLight/Antimalware`, `0x39` = `Antimalware` with audit bit `0x08`), type, signer, audit flag, and `IsAntimalwareLight()` (`(level & 0xF7) == 0x31`).

### token

Inspects or mutates the `WESP://Permission` security attribute (`16`-byte `WespClaimsV1`) on the current primary token.

- **Syntax**:
  - `esptool.exe token status` (read-only; runs unprivileged without `SYSTEM` or `SeTcbPrivilege`).
  - `esptool.exe token set [--permission <full|restricted|monitoring|1|2>]` (requires `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege`).
  - `esptool.exe token clear` (removes `WESP://Permission`; requires `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege`).

### provision

Verifies `NT AUTHORITY\SYSTEM` identity and `SeTcbPrivilege`, stamps `WESP://Permission` (`1` or `2`) onto the current token, and emits post-stamp claim diagnostics.

- **Syntax**: `esptool.exe provision [--permission <full|restricted|1|2>]`
- **Worker Hop**: Yes (promotes to `SYSTEM` via `services.exe` / `winlogon.exe` token duplication when elevated as Administrator).

### ifeo-tag

Configures or removes the `.9818+` (`26200.9818` / `26300.9818`) `WespPermissions` `REG_DWORD` value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>`.

- **Syntax**: `esptool.exe ifeo-tag <exe>:<1|2|clear>` (or `--ifeo-tag <exe>:<1|2|clear>`)
- **Worker Hop**: No (requires Registry write access to `Image File Execution Options`). Emits a compatibility note on Build `29712`, where `wesp.sys` ignores the IFEO key during `EspConnectClient`.

## Windows Service and Named-Pipe IPC Infrastructure

`ProtectedService` (`ProtectedService.h`, `ProtectedService.cpp`) and `PipeServer` / `PipeClient` (`PipeChannel.h`, `PipeChannel.cpp`) provide a persistent `NT AUTHORITY\SYSTEM` service host and an authenticated named-pipe RPC channel (`\\.\pipe\<name>`, default `esptool`).

```mermaid
sequenceDiagram
    autonumber
    actor Client as esptool ipc <subcmd>
    participant Pipe as \\.\pipe\esptool (12 Standby Instances)
    participant Server as PipeServer (TokenUser SDDL DACL)
    participant Service as ProtectedService (session_mutex_)
    participant Kernel as espclient.dll / wesp.sys

    Service->>Server: Start(pipe_name): Create Instance 0 (FIRST_PIPE_INSTANCE) + 11 Standby Instances
    Service->>Kernel: Background connect_thread: Connect() + CreateQueue() under session_mutex_
    Client->>Pipe: CreateFileW (Byte Mode, Zero ERROR_FILE_NOT_FOUND Window)
    Server->>Server: Pop Front Instance, Replenish Standby Pool to 12
    Client->>Server: Framed Request (Len + (RequestKind | 0x80000000) + Wire v2 Options + Payload)
    Server->>Service: HandleServiceRequest(Request)
    Service->>Kernel: Lock session_mutex_ and Dispatch Operation
    Kernel-->>Service: Result + Captured Output
    Service-->>Server: Framed Response (Len + int32 Status + Payload)
    Server-->>Client: Overlapped WriteFile + FlushFileBuffers
    Client->>Client: Render Plain Text or --json Envelope
```

### Hardened PipeServer Architecture

`PipeServer` eliminates named-pipe race windows, remote SMB exposure, DACL lockouts under foreground elevation, and dangling stack `OVERLAPPED` hazards:

- **Instance Zero Ownership and Remote Rejection**: Instance `0` is created with `FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE` and pipe mode `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS` (`64 KiB` inbound and outbound buffers, `kMaxFrameBytes = 4 MiB`). If another process already owns the pipe name, `Start()` fails closed immediately.
- **`TokenUser`-Aware SDDL DACL (`BuildPipeSddlForCurrentProcess`)**: Queries `OpenProcessToken` + `GetTokenInformation(TokenUser)`. When running as `NT AUTHORITY\SYSTEM` (`S-1-5-18`), the DACL is `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. When running in `service foreground` under a non-`SYSTEM` interactive user, `(A;;GA;;;<TokenUserSid>)` is appended so same-user `ipc` clients connect without `ERROR_ACCESS_DENIED`.
- **`12`-Instance FIFO Standby Pool**: `Start()` pre-creates `kStandbyPipeInstances = 12` listening handles in `standby_pipes_`. On each `ServeOne()` iteration, the server pops the front handle, replenishes `standby_pipes_` back to `12` before serving the client, and pushes timed-out listening instances back to the front of `standby_pipes_` without calling `ReadFile` on an unconnected pipe.
- **Safe Overlapped Cancellation (`CancelAndDrainOverlapped`)**: Every timeout or stop wakeup on `ConnectNamedPipe`, `ReadFile`, or `WriteFile` executes `CancelIoEx(pipe, &overlapped)` followed by a blocking `GetOverlappedResult(pipe, &overlapped, &transferred, TRUE)` drain before the stack frame unwinds.

### ProtectedService Lifecycle and Concurrency

- **`session_mutex_` Ownership**: `ServiceRuntime` serializes the background startup `connect_thread` (`EspSession::Connect` plus pre-created `EspSession::CreateQueue()`), per-request `HandleServiceRequest` callbacks, and main-thread shutdown (`Disconnect()`). `connect_thread.join()` completes before `session_.Disconnect()` runs on the main service thread.
- **`service` Subcommands (`4` commands)**:
  - `esptool.exe service install [--service <name>] [--pipe <name>] [--dll <path>]`: Registers a `SERVICE_WIN32_OWN_PROCESS` demand-start service under `LocalSystem` executing `esptool.exe service run --service <name> --pipe <name>`.
  - `esptool.exe service uninstall [--service <name>]`: Sends `SERVICE_CONTROL_STOP` when active and polls `QueryServiceStatusEx` every `100 ms` (up to `15,000 ms`) until `dwCurrentState == SERVICE_STOPPED` before calling `DeleteService`, preventing `ERROR_SERVICE_MARKED_FOR_DELETE` races on subsequent installs.
  - `esptool.exe service run [--service <name>] [--pipe <name>] [--dll <path>]`: SCM dispatcher entry point (`StartServiceCtrlDispatcherW`).
  - `esptool.exe service foreground [--pipe <name>] [--dll <path>] [--duration <ms>]`: Runs the identical `PipeServer` and `ServiceRuntime` handler in a foreground console (`Ctrl+C` or `--duration` bounded), forwarding `options.pipe_name` and `options.dll_path` directly to `ppl::RunForeground`.

### ipc

Transmits structured requests to `ProtectedService` over `\\.\pipe\<name>`. Wire v2 frames set `kStructuredRequestFlag` (`0x80000000`) on the `32`-bit `RequestKind` field, followed by wire version `2` (while `Decode` remains backward-compatible with wire version `1`), two `32`-bit boolean-flag bitmasks (`28` v1 flags plus `5` v2 flags: `collection_string_flags_set`, `no_pattern_match`, `case_sensitive`, `max_workers_set`, `queue_buffers_set`), `7` `uint32_t` numeric parameters (v1 `4` plus `collection_string_flags`, `max_workers`, `queue_buffers`), `29` length-prefixed string options (v1 `25` plus `context_value_type`, `context_op`, `context_transform`, `queue_guid`), `2` repeatable string vectors (`collection_add`, `collection_remove`), and the request payload (such as raw XML text for `rules`, `persist-rules`, and `monitor`). Both `Usage()` and `RunIpc` list all `25` subcommands (`enable-rule`, `disable-rule`, and `delete-rule` included).

- **Syntax**: `esptool.exe ipc <subcmd> [positional-arg] [options]`
- **Worker Hop**: No (`ipc` executes directly in the caller token and delegates privileged work to the service).
- **Complete `25`-Opcode `RequestKind` Catalog**:

| Code | Subcommand | Positional / Primary Flags | Service Execution Summary |
|---|---|---|---|
| `1` | `ipc ping` | None | Returns `"pong"` liveness response without locking WESP state. |
| `2` | `ipc status` | None | Reports service PID, `espclient.dll` path, `PS_PROTECTION`, `WESP://Permission`, IFEO state, and session connection state. |
| `3` | `ipc exports` | None | Lists resolved and missing exports in the service `EspApi` instance. |
| `4` | `ipc exercise` | `[--isolated]` | Runs the `120`-export sweep inside the service context. |
| `5` | `ipc rules` | `[<rules.xml>] [--rules <path>] [--add-or-replace] [--replace-all]` | Reads local XML file on the client, transmits XML payload over the pipe, and installs rules on the service session. |
| `6` | `ipc connect` | `[--guid <g>] [--client-name <n>] [--altitude <a>]` | Connects or reconnects the service `EspSession`, creates an event queue, and arms one notification. |
| `7` | `ipc persist-rules` | `[<rules.xml>] [--rules <path>]` | Installs transmitted XML rules with `ESP_RULE_LIFETIME_PERSISTED` (`3`). |
| `8` | `ipc enum-rules` | `[--guid <g>] [--lifetime <1..4>] [--all-client]` | Enumerates rule GUIDs via `EspEnumerateRuleIds`. |
| `9` | `ipc remove-rules` | `[--guid <g>] [--rule-id <id>] [--lifetime <1..4>] [--all-client]` | Removes targeted or lifetime-scoped rules on the service session. |
| `10` | `ipc monitor` | `[<rules.xml>] [--rules <path>] [--duration <ms>] [--max <n>] [--iocp]` | Installs transmitted XML rules, pumps notifications in the service, and returns decoded telemetry. |
| `11` | `ipc clients` | `[--connected] [--descriptor]` | Enumerates registered or connected WESP client GUIDs and optional descriptors. |
| `12` | `ipc queues` | `[--guid <g>] [--clear-queue]` | Enumerates event queue GUIDs and optionally invokes `EspClearEventQueue`. |
| `13` | `ipc open-queue` | `[<queue-guid>] [--guid <client-guid>]` | Opens an existing event queue via `EspOpenEventQueue` and reports `EspGetEventQueueId`. |
| `14` | `ipc unregister` | `[--guid <g>] [--all]` | Unregisters one client GUID or purges all disconnected clients. |
| `15` | `ipc refs` | `<kind> [natural-key-flags] [--properties <list>] [--duplicate]` | Creates an object reference in the service context and returns decoded view/property output. |
| `16` | `ipc query` | `[--kind <family>] [--properties <list>] [--supported <list>]` | Runs count-`0` sweep or targeted family property/capability queries in the service. |
| `17` | `ipc collections` | `[--type <1..3>] [--collection-lifetime <1..3>] [--enum-ids] [--open]` | Creates, updates, opens, or enumerates collections in the service session. |
| `18` | `ipc context` | `[--guid <g>] [--context-set] [--context-enum]` | Sets and enumerates client context keys in the service session. |
| `19` | `ipc capabilities` | `[--event <id\|name>]` | Queries `EspGetEventCapabilities` across `46` active events or a single event. |
| `20` | `ipc trust` | `[--mvi-guid[=<g>]]` | Evaluates service trust state and live client connection admission. |
| `21` | `ipc call-one` | `<export_name>` | Invokes a single `espclient.dll` export inside the service process. |
| `22` | `ipc match-pattern` | `--pattern <glob> --input <text> [--ignore-case]` | Evaluates `EspStringMatchesPattern` inside the service process. |
| `23` | `ipc enable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_ENABLE` (`4`) for the specified rule GUIDs. |
| `24` | `ipc disable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_DISABLE` (`5`) for the specified rule GUIDs. |
| `25` | `ipc delete-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_REMOVE` (`3`) for the specified rule GUIDs. |

# Dynamic Export Linker and 120-Export ABI Surface

`EspExports.inc`, `EspApi.h`, `EspApi.cpp`, and `EspCall.h` bind `espclient.dll` dynamically at runtime via `LoadLibraryExW` and `GetProcAddress`.

## Export Catalog Breakdown

`EspExports.inc` declares `121` rows: `120` `ESP_EXPORT` PE symbols (`is_pe_export = true`) across `10` subsystem categories plus `1` `ESP_NON_PE_EXPORT` entry (`_DllMainCRTStartup`, `arity = 3`, `is_pe_export = false`):

| Category | Count | Exports in `EspExports.inc` | Arity Range |
|---|---|---|---|
| Client Registration and Session | `7` | `EspRegisterClient`, `EspUnregisterClient`, `EspConnectClient`, `EspDisconnectClient`, `EspEnumerateRegisteredClients`, `EspEnumerateConnectedClients`, `EspQueryClientDescriptor` | `1..2` |
| Event and Property Capability Probes | `17` | `EspGetEventCapabilities` plus `16` `EspIs<Family>PropertySupported` exports (`Client`, `Desktop`, `Disk`, `Event`, `File`, `FileObject`, `FileStream`, `KtmTransaction`, `Mailslot`, `Pipe`, `Process`, `RegistryKey`, `RegistryKeyObject`, `Thread`, `Token`, `Volume`) | `3` |
| Event Queues and Notifications | `15` | `EspCreateEventQueue`, `EspOpenEventQueue`, `EspCloseEventQueue`, `EspClearEventQueue`, `EspGetEventQueueId`, `EspEnumerateEventQueueIds`, `EspConnectEventQueueWithCallback`, `EspConnectEventQueueWithIocp` (`3`), `EspDisconnectEventQueue`, `EspSetEventQueueStateChangeCallback` (`5`), `EspRemoveEventQueueStateChangeCallback`, `EspAllocateEventNotification` (`0`), `EspArmEventNotification`, `EspCompleteEventNotification`, `EspFreeEventNotification` | `0..5` |
| Rule Lifecycle and Enumeration | `8` | `EspCreateRule`, `EspCloseRule`, `EspGetRuleId`, `EspUpdateRules`, `EspEnumerateRuleIds`, `EspEnumerateAllRulesForClient`, `EspRemoveRulesForClient`, `EspRemoveAllRulesForClient` | `1..4` |
| Filter Constructors and Combinators | `22` | `EspCreateFilter` (`FFI 3`), `16` `EspCreate<Domain>Filter` exports (`ctors 1..16`), `EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `EspCreateNotFilter`, `EspCloseFilter` | `1..4` |
| Collections | `8` | `EspCreateCollection`, `EspOpenCollection`, `EspCloseCollection`, `EspGetCollectionId`, `EspGetCollectionType`, `EspUpdateCollection`, `EspEnumerateCollectionEntries`, `EspEnumerateCollectionIds` | `1..4` |
| Context Keys | `4` | `EspSetClientContextKey`, `EspEnumerateAllClientContextKeys`, `EspSetEventObjectContextKey`, `EspEnumerateAllEventObjectContextKeys` | `2..3` |
| Object References and Views | `21` | `16` `EspCreate*Reference*` constructors (`EspCreateFileStreamReferenceById` has `arity = 5`), `EspDuplicateEventObjectReference`, `EspCloseEventObjectReference`, `EspGetEventObjectFromReference`, `EspGetEventObjectType`, `EspGetEventObjectId` | `1..5` |
| Property Queries | `15` | `EspQueryClientProperties`, `EspQueryProcessProperties`, `EspQueryThreadProperties`, `EspQueryTokenProperties`, `EspQueryFileProperties`, `EspQueryFileObjectProperties`, `EspQueryFileStreamProperties`, `EspQueryVolumeProperties`, `EspQueryDiskProperties`, `EspQueryRegistryKeyProperties`, `EspQueryRegistryKeyObjectProperties`, `EspQueryDesktopProperties`, `EspQueryKtmTransactionProperties`, `EspQueryPipeProperties`, `EspQueryMailslotProperties` | `4` |
| Memory and String Utilities | `3` | `EspFreeMemory`, `EspInitUnicodeString`, `EspStringMatchesPattern` | `1..3` |

Category sum: `7 + 17 + 15 + 8 + 22 + 8 + 4 + 21 + 15 + 3 = 120` PE exports (`Event` properties are retrieved through `<query kind="event">` in `ESP_EVENT_NOTIFICATION_DATA_V1.event_query` rather than a standalone `EspQuery*Properties` export).

## x64 Thunk Dispatch and Void Return Normalization

`EspApi::Invoke` validates `args.size() == entry->arity` (`kMaxArity = 5`) and dispatches through `RawExportFn5`:

- **Register and Stack Slot Zeroing**: Arguments `0..3` pass in `RCX`, `RDX`, `R8`, and `R9`. Argument `4` passes at `[rsp+28h]`. When `entry->arity < 5`, `InvokeRawExport` passes `0` in all unused parameter slots including `[rsp+28h]`, preventing `5`-parameter exports or internal wrapper frames from reading uninitialized caller stack data.
- **SEH Isolation**: Every raw export call executes inside a Win32 `__try` / `__except (EXCEPTION_EXECUTE_HANDLER)` block that records `faulted = true` and `exception_code = GetExceptionCode()` without crashing the host process.
- **`void` Return Normalization**: `EspFreeMemory` (`arity = 1`) and `EspFreeEventNotification` (`arity = 1`) have C return type `void` (`returns_void = true` in `EspExports.inc`). `EspApi::Invoke` normalizes their return value to `0` (`S_OK`) so residual `RAX` contents left by heap deallocation routines are never misinterpreted as `HRESULT` failures.

# Declarative XML Rule Engine, Schemas, and Comparand Encoders

`esptool` compiles declarative `<esptool>` XML documents (`model/RuleDocument.h`, `model/RuleParser.cpp`) into WESP filter handles, collections, event configuration blobs, and `RuleDescriptor` structures. Full XML syntax and attribute tables appear in `rules/README.md`.

## Document Structure, MTA Parsing, and Altitude Retry

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
  <client name="esptool-example" altitude="385000"/>

  <collections>
    <collection name="blocked-binaries" type="string" lifetime="client">
      <entry>$nt:C:\Windows\Temp\blocked_target.exe</entry>
    </collection>
  </collections>

  <rules>
    <rule name="block-execution" event="ProcessCreate" eventType="1000"
          lifetime="client" action="block" blockReason="not_found">
      <filter type="process" scope="target" property="20" comparand="4"
              op="in" collection="blocked-binaries"/>
      <query kind="process" scope="target" properties="6,20,1,2"/>
    </rule>
  </rules>
</esptool>
```

- **COM Apartment and `XmlLite` Limits**: `main.cpp` initializes COM with `COINIT_MULTITHREADED` (`UniqueComApartment`, MTA) so background worker and notification threads share a uniform apartment model. `RuleParser` streams XML through `IXmlReader` (`xmllite.lib`), enforcing a `64 MiB` maximum file size, a `16`-level maximum filter nesting depth, and fail-closed rejection on unknown event names, unknown property names, or unrecognized XML attributes.
- **Client Registration and `32`-Step Altitude Arbitration**: `<client>` configures `name` (default `esptool`, `1..256` UTF-16 code units), decimal `altitude` (default `385000`), and optional `guid` (random `CoCreateGuid` when omitted, or `{4D564900-...}` with `--mvi-guid`). When `EspRegisterClient` returns `0x800700B7` (`ERROR_ALREADY_EXISTS`), `EspSession` retries up to `32` times (`kAltitudeCollisionTries = 32`), incrementing the decimal altitude by `10` per attempt (`kAltitudeCollisionStep = 10`).

## EventSchema and ESP_*_CONFIG Structures

`EspEventSchema.h`, `EspEventConfigAbi.h`, and `EspIoConfigAbi.h` define `kEventSchemas` across all `47` sparse event IDs (`0 = NONE` plus `46` active events). Each active rule embeds:

- **Top-Level `RuleDescriptor` Slots (`+40..+1071`, `16` Fallback Object Slots)**: `EventConfig` (`+40`, `64`B, carrying the per-event `EventTypeConfig` pointer at `+96`), `ClientConfig` (`+104`, `56`B), `CurrentThreadConfig` (`+160`, `520`B, including `TokenConfig` at `+224`, `OwningProcessConfig` at `+288`, `OwningProcess.Token` at `+352`, `OwningProcess.ImageFile` at `+416..+608`, and `OwningProcess.ParentProcessConfig*` at `+672`), and `CurrentProcessConfig` (`+680`, `392`B, including `TokenConfig` at `+744`, `ImageFile` `FileStream`/`File`/`Volume`/`Disk` at `+808..+1000`, and `ParentProcessConfig*` at `+1064`).
- **Per-Event `FoIoConfigBlob` (`0..1,864` Bytes)**: Sized per event in `kEventSchemas` (maximum `1,864` bytes on `3002` `FsSetFileInformation`) and populated with `14` domain object configuration blocks (`64`-byte `ESP_<DOMAIN>_CONFIG` base headers with `Flags` at `+0`, `Filter` at `+8`, `ContextKeyCount`/`Ptr` at `+16`/`+24`, `IncludeInNotification` at `+32`, `Bindings` at `+36`/`+40`, and `PropertyIdsCount`/`Ptr` at `+48`/`+56`) plus `19` value and composite configuration structures:
  - **`14` Standalone `FFI 3` Value Configs (`ValueConfigKind`)**: `ESP_INTEGER_CONFIG` (`16`B), `ESP_BOOL_CONFIG` (`16`B), `ESP_STRING_CONFIG` (`24`B), `ESP_BINARY_CONFIG` (`24`B), `ESP_PATH_CONFIG` (`24`B, `+20 Format` `1 = DOS, 2 = NT`), `ESP_BYTE_RANGE_CONFIG` (`24`B, supporting standalone `lengthKey` binding), `ESP_SID_CONFIG` (`24`B), `ESP_SECURITY_DESCRIPTOR_CONFIG` (`24`B), `ESP_MEMORY_ADDRESS_BASIC_CONFIG` (`24`B), `ESP_NETWORK_IP_ADDRESS_CONFIG` (`8`B), `ESP_NETWORK_PORT_CONFIG` (`8`B), `ESP_EA_LIST_CONFIG` (`16`B), `ESP_ECP_LIST_CONFIG` (`24`B, carrying `ESP_ECP_DESCRIPTOR_CONFIG[]` entries via `<include-value field="EcpList" ecpGuid="..." includeEcpContext="true|false"/>`), and `ESP_REG_DATA_CONFIG` (`24`B).
  - **`5` Composite Event Configs**: `ESP_ECP_DESCRIPTOR_CONFIG` (`24`B), `ESP_REG_VALUE_QUERY_CONFIG` (`64`B, supporting standalone `OldData`/`NewData`/`Data` `IncludeInNotification`), `ESP_REMOTE_CLIENT_CONFIG` (`88`B, supporting standalone `RemoteClient` `IncludeInNotification`), `ESP_ACCESS_STATE_CONFIG` (`152`B, exposing all `5` value fields plus `SubjectToken` at `scope="subject"` on `2000`, `2001`, `5000`, `6000`), and `ESP_IO_OPERATION_CONFIG` (`1,384`B, exposing all `5` base value slots `IoFlags`, `IrpFlags`, `OperationFlags`, `RequestorModeIsKernelMode`, `IoPriorityHint` across all `18` I/O events).
- **Object `Flags` and `ESP_PROCESS_CONFIG` Parent-Chain Ancestry (`scope="parent"` / `"ancestors"`)**:
  - `IsValidDomainObjectFlags` validates `skipIfAbsent="true"` (`0x01`), `objectFlags`, and `processFlags` fail-closed: `SKIP_IF_OBJECT_ABSENT (0x01)` is admitted on the `7` MSDN-supported object configs (`Thread`, `Process`, `Token`, `FileStream`, `FileObject`, `Disk`, `KtmTransaction`); non-zero flags are rejected on `File`, `Volume`, `RegistryKey`, `RegistryKeyObject`, `Desktop`, `Pipe`, and `Mailslot`.
  - `ESP_PROCESS_CONFIG` admits flags `0x00..0x1F` (`0x01 = SKIP_IF_OBJECT_ABSENT`, `0x02 = INCLUDE_EVENT_OBJECT_PARENT_CHAIN`, `0x04 = QUERY_PROPERTIES_PARENT_CHAIN`, `0x08 = FILTER_MATCH_ANY_PARENT`, `0x10 = FILTER_MATCH_ALL_PARENTS`; `0x08` and `0x10` are mutually exclusive — verified empirically against live `wesp.sys` Build `10.0.29712.1013`, confirming exact parity with MSDN `esptypes.h`).
  - `AttachParentChainProcessFilter` allocates `1..8` nested `EspProcessConfigRaw` nodes (`parentDepth="1..8"`, default `1`), chains `+384 parent_process_config`, attaches the filter at `node[depth - 1]`, defaults `scope="ancestors"` to `0x08` (`FILTER_MATCH_ANY_PARENT`), supports `SlotTarget::Descriptor` (`RuleDescriptor +680` `CurrentProcessConfig` and `+288` `CurrentThread.OwningProcess`), atomically applies union tags (`+0 = 2` on `8000`/`8001`) before mutating child flags, supports qualified parent scopes (`actor-parent`, `actor-thread-parent`, `requestor-parent`, `source-parent`, `target-process-parent`, `lock-owner-parent`, `creator-parent`, `target-parent`, plus `-ancestors`), propagates parent `<query>`/`<bind-property>`/`<context-write>` (including nested `token`/`image_file`) and `PropagateProcessPtrInclusions`, and clears `parent_process_configs_` on `EspSession::Disconnect()`.
- **`VolumeMount` (`4000`) `TargetFileObject` Invariant**: On `4000` (`VolumeMount`), `kCfgFileObjectIncludeOffset` (`+960`) remains `0` because `IRP_MJ_VOLUME_MOUNT` passes no `TargetFileObject` (`wesp.sys` rejects non-zero `TargetFileObject` include/filter fields on `4000`).

## Multi-Slot Filter Routing and Combinator Left-Folding

`AttachFilterToDescriptor` (`EspFilterAttach.h`) and `BuildAndAttachRuleConfig` (`EspFilterBuild.cpp`) enforce fail-closed filter compilation:

- **Fail-Closed Slot Attachment**: `[[nodiscard]] EspResult AttachFilterToDescriptor` returns `kInvalidArg` (`0x80070057`) whenever an object `<filter kind="..." scope="...">` or value `<filter field="...">` cannot map to a legal slot on the target `event_type`; silent no-op attachment is prohibited.
- **Multi-Slot vs Same-Slot `<filter>` Siblings**: A `<rule>` can declare multiple `<filter>` children. Siblings resolving to distinct `ObjectSlotSpec` or `ValueSlotSpec` offsets attach independently to their respective `FoIoConfigBlob` or `RuleDescriptor` slots (enabling simultaneous actor-process, target-file, and standalone value predicates in one rule). Siblings resolving to the same slot combine automatically via `EspCreateAndFilter`.
- **Homogeneous Combinator Trees and `3+`-Child RAII Folding**: `ValidateHomogeneousFilterCtor` verifies that `<and>`, `<or>`, `<xor>`, and `<not>` subtrees bind to a single constructor/slot before invoking `espclient.dll` combinator exports (`ID=1016` rejects cross-domain handles). Combinator nodes with `3` or more children left-fold binary `EspCreateAndFilter`, `EspCreateOrFilter`, or `EspCreateXorFilter` calls under RAII `UniqueFilterHandle` ownership (`EspCloseFilter`), preventing handle leaks on mid-tree errors.

## PropertySchema and Official Property Catalog

`EspFilterSchema.h` catalogs `17` filter constructors (`ctor 0` = `EspCreateFilter` for standalone `FFI 3` value slots, plus `ctors 1..16` = `EspCreate<Domain>Filter`) and `143` official properties (`142` filterable) plus `16` correlation macros:

| Ctor | FFI | Family (`kind`) | Export | Property IDs | Tier and Filter Notes |
|---|---|---|---|---|---|
| `0` | `3` | Standalone value (`field`) | `EspCreateFilter` (`FFI 3`) | Per-event `ValueSlotSpec` | Comparands `2..18` (`Comparand 14 = PATH` is exclusive to `FFI 3`). |
| `1` | `2` | `client` | `EspCreateClientFilter` | `1` (`IS_CONNECTED`) | Tier 1 + `ESP_CLIENT_PROPERTY_ID_CONTEXT_KEY(k)`. |
| `2` | `14` | `desktop` | `EspCreateDesktopFilter` | `1` (`NAME`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `3` | `10` | `disk` | `EspCreateDiskFilter` | `1..13` | Tier 1 + `CONTEXT_KEY(k)`. |
| `4` | `3` | `event` | `EspCreateEventFilter` | `1..3` (`PREVIOUS_MODE_IS_KERNEL_MODE`, `NTSTATUS`, `EVENT_TIME`) | `Event:2` (`NTSTATUS`) is completion-only (`Action 2` or `RuleFlags 0x2`). |
| `5` | `6` | `file` | `EspCreateFileFilter` | `1..18` | Tier 1 + `CONTEXT_KEY(k)`. |
| `6` | `7` | `fileobject` | `EspCreateFileObjectFilter` | `1..28` | Tier 1 + `CONTEXT_KEY(k)`. |
| `7` | `8` | `filestream` | `EspCreateFileStreamFilter` | `1..4` | Tier 1 + `CONTEXT_KEY(k)`. |
| `8` | `11` | `registry` | `EspCreateRegistryKeyFilter` | `1..4` | Tier 1 + `CONTEXT_KEY(k)`. |
| `9` | `12` | `registry-key-object` | `EspCreateRegistryKeyObjectFilter` | `1..2` | Tier 1 + `CONTEXT_KEY(k)`. |
| `10` | `5` | `process` | `EspCreateProcessFilter` | `1..23` (`1 = COMMAND_LINE`, `2 = CREATE_TIME`, `6 = PID`, `13 = SESSION_ID`, `20 = IMAGE_FILE_NT_PATH`) | `Process:1..21` Tier 1; `Process:22..23` (`IS_WESP_CLIENT`, `IS_WESP_CLIENT_SELF`) Tier 0. |
| `11` | `4` | `thread` | `EspCreateThreadFilter` | `1..11` (`1 = TID`, `2 = CREATE_TIME`, `3 = IS_SYSTEM_THREAD`, `4 = IS_ATTACHED_TO_HOST_SILO`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `12` | `18` | `token` | `EspCreateTokenFilter` | `1..12` | `Token:1` (`DEFAULT_DACL`) is query-only (`EspCreateTokenFilter` returns `0x80004001` `E_NOTIMPL`; `EspFilterSchema` fails closed with `kNotImplemented`). `Token:2..12` filterable. |
| `13` | `9` | `volume` | `EspCreateVolumeFilter` | `1..16` | Tier 1 + `CONTEXT_KEY(k)`. |
| `14` | `16` | `pipe` | `EspCreatePipeFilter` | `1..2` (`NT_PATH`, `DOS_PATH`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `15` | `17` | `mailslot` | `EspCreateMailslotFilter` | `1..2` (`NT_PATH`, `DOS_PATH`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `16` | `15` | `ktm` | `EspCreateKtmTransactionFilter` | `1..3` (`TRANSACTION_ID`, `STATE`, `OUTCOME`) | Tier 1 + `CONTEXT_KEY(k)`. |

Every family `1..16` also supports `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`key | 0x80000000u`), which requires Tier 0 (`Permissions == 2` or unattributed test-signing).

## 18 ESP_COMPARISON_TYPE Encoders and Path Expansion

`EspComparandEncode.h` and `EspComparandEncode.cpp` encode all `18` `ESP_COMPARISON_TYPE` structures (`1..18`; `0` is rejected):

| Code | `ESP_COMPARISON_TYPE` | Size | Wire Layout and Encoding Contract |
|---|---|---|---|
| `1` | `CONTEXT_KEY` | `64`B | `+0 ComparisonType` (`1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER`, `4 = STRING`, `5 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON` (`56`B), `ESP_STRING_COMPARISON` (`32`B), or `ESP_BINARY_COMPARISON` (`48`B). Empty-value inference resolves collection type when `collection="..."` is specified. |
| `2` | `BOOL` | `16`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 SourceType` (`1 = RAW`, `2 = BINDING_KEY`), `+8` union `{ BOOL Value; UINT64 BindingKey; }` (`8`B). |
| `3` | `INTEGER` | `56`B | `+0 ComparisonType` (`1..11`: `1..6` `==`, `!=`, `<`, `<=`, `>`, `>=`; `7 = ARE_ALL_FLAGS_SET`, `8 = ARE_ALL_FLAGS_CLEAR`, `9 = IS_ANY_FLAG_SET`, `10 = IS_ANY_FLAG_CLEAR`, `11 = IS_IN_COLLECTION`), `+8` `16`B `LhsTransformList` (`ESP_NUMERICAL_TRANSFORM_TYPE` `1..9`: `ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`, `MODULO`, `BITWISE_AND`, `BITWISE_OR`, `BITWISE_XOR`, `BITWISE_NOT`), `+24` `ESP_COLLECTION` (for `11`, signed `INT64` collection) or `32`B `ESP_INTEGER_VALUE_SOURCE` (`SourceType`, `RhsTransformList`, `Raw`/`BindingKey`). |
| `4` | `STRING` | `32`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`), `+8` `ESP_COLLECTION` or `24`B `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, `+12 BOOL CaseSensitive` (`4`B), `+16 ESP_UNICODE_STRING` or `BindingKey`). XML `op="contains"` wraps the value in `*<escaped>*` after `EscapeWespPatternLiteral` (`|` escape for `|`, `*`, and `?`). |
| `5` | `STRING_LIST` | `40`B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8` embedded `32`B `ESP_STRING_COMPARISON` (supporting raw strings, binding keys, and string `ESP_COLLECTION` handles across all `4` string operators). |
| `6` | `BINARY` | `48`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`), `+4 LhsOffset`, `+8 LhsLength`, `+16` binary `ESP_COLLECTION` (`CollectionType = 3`) or `32`B `ESP_BINARY_VALUE_SOURCE` (`SourceType`, `RhsOffset`, `RhsLength`, `ESP_BUFFER` / `BindingKey`). |
| `7` | `EA_LIST` | `104`B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 EaName` (`48`B `ESP_BINARY_COMPARISON`), `+56 EaValue` (`48`B `ESP_BINARY_COMPARISON`). Sub-predicate XML attributes (`eaNameOp`, `eaNameLhsOffset`, `eaValueOp`, `eaValueCollection`, etc.) expose non-`EQUALS` ops, slices, collections, and binding keys. |
| `8` | `ECP_LIST` | `120`B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 Ecp` (`48`B `ESP_BINARY_COMPARISON`), `+56 IsFromUserMode` (`16`B `ESP_BOOL_COMPARISON`), `+72 Contents` (`48`B `ESP_BINARY_COMPARISON`). Sub-predicate XML attributes (`ecpGuid*`, `ecpIsFromUserMode*`, `ecpContents*`) expose non-`EQUALS` ops, binary slices, collections, and binding keys. |
| `9` | `BYTE_RANGE` | `24`B | `+0 ComparisonType` (`1 = SUBSET`, `2 = INTERSECTING`, `3 = DISJOINT`), `+8 Offset`, `+16 Length` (`> 0`). |
| `10` | `REG_DATA` | `64`B | `+0 ComparisonType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON`, `ESP_STRING_COMPARISON`, or `ESP_BINARY_COMPARISON`. |
| `11` | `SID` | `16`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 Format` (`1 = BINDING_KEY`, `2 = RAW`, `3 = SDDL`), `+8` `SID*` / `PCWSTR` / `BindingKey`. |
| `12` | `TOKEN_GROUPS` | `80`B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 SidComparison` (`16`B `ESP_SID_COMPARISON`), `+24 AttributesComparison` (`56`B `ESP_INTEGER_COMPARISON`). Sub-predicate XML attributes (`tokenSid*`, `tokenAttributes*`) expose non-`EQUALS` ops, transforms, collections, and binding keys. |
| `13` | `TOKEN_PRIVILEGES` | `112`B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 LuidComparison` (`48`B `ESP_BINARY_COMPARISON` over `8`B `LUID` via `LookupPrivilegeValueW`), `+56 AttributesComparison` (`56`B `ESP_INTEGER_COMPARISON`). Sub-predicate XML attributes (`tokenLuid*`, `tokenAttributes*`) expose non-`EQUALS` ops, transforms, collections, and binding keys. |
| `14` | `PATH` | `40`B | Exclusive to `FFI 3` (`EspCreateFilter` on `ESP_PATH_CONFIG` value slots; rejected on `ctors 1..16` with `E_INVALIDARG`). Carries `+0 ESP_PATH_FORMAT` (`1 = DOS`, `2 = NT`) and `+8 ESP_STRING_COMPARISON` (`32`B). |
| `15` | `NETWORK_IP_ADDRESS` | `56`B | `+0 ComparisonType` (`1 = INCLUDES`, `2 = IN_RANGE` span or CIDR subnet, `3 = IS_IN_COLLECTION`), IPv4 (`4`B) or IPv6 (`16`B) address or binary IP `ESP_COLLECTION` (`CollectionType = 3`). |
| `16` | `NETWORK_PORT` | `16`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IN_RANGE`, `4 = IS_IN_COLLECTION`), `16`-bit host-order port scalar, inclusive range, or integer port `ESP_COLLECTION` (`CollectionType = 1`). |
| `17` | `MEMORY_ADDRESS_BASIC` | `448`B | `8` inline `56`B `ESP_INTEGER_COMPARISON` slots (`BaseAddress`, `AllocationBase`, `AllocationProtect`, `PartitionId` at `+168`, `RegionSize`, `State`, `Protect`, `Type`), with full `mbi<Field>*` sub-predicate ops, transforms, collections, and binding keys. |
| `18` | `SECURITY_DESCRIPTOR` | `80`B | `+0 Owner` (`16`B `ESP_SID_COMPARISON`), `+16 PrimaryGroup` (`16`B `ESP_SID_COMPARISON`), `+32 Raw` (`48`B `ESP_BINARY_COMPARISON`, hex or SDDL via `ConvertStringSecurityDescriptorToSecurityDescriptorW`); no separate DACL/SACL comparison fields exist in the WESP SDK. Sub-predicate XML attributes (`sdOwner*`, `sdGroup*`, `sdRaw*`) expose non-`EQUALS` ops, slices, collections, and binding keys. |

Path prefix macros in `<entry>` and `<filter value="...">` expand deterministic kernel spellings before encoding:

- **`$nt:<win32-path>`**: `ExpandWin32ToNtDevice` (`EspNtPath.cpp`) queries `QueryDosDeviceW` on the drive letter to produce `\Device\HarddiskVolumeN\...`.
- **`$reg:<hive-path>`**: `ExpandRegistryPath` (`EspNtPath.cpp`) maps `HKLM\` to `\REGISTRY\MACHINE\`, `HKU\` to `\REGISTRY\USER\`, `HKCR\` to `\REGISTRY\MACHINE\SOFTWARE\Classes\`, `HKCC\` to `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Hardware Profiles\Current\`, and `HKCU\` to `\REGISTRY\USER\<CurrentProcessTokenUserSid>\`.

# Rule Descriptor ABI, Native Enforcement, Rule Updates, and EventModify

## Binary RuleDescriptor Layout

`EspRuleInstall.cpp` compiles each `RuleSpec` into the `1,152`-byte C++ `RuleDescriptor` structure (`1,128`-byte FFI base plus `24` trailing bytes in `tail`, `EspRuleAbi.h`) and passes it to `EspCreateRule`:

| Offset | Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `id` | `16`B | Rule `GUID` (`CoCreateGuid` when omitted in XML). |
| `+16` | `opaque16` (`OrderGroup`) | `8`B | Rule evaluation priority group (`kRuleOrderKey = 100`). |
| `+24` | `lifetime` | `4`B | `ESP_RULE_LIFETIME`: `1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`, `4 = PERSISTED_EARLY_BOOT`. |
| `+28` | `flags` | `4`B | `ESP_RULE_FLAGS`: `0x0 = NONE`, `0x1 = DISABLED`, `0x2 = NOTIFY_ON_COMPLETION`. |
| `+32` | `event_type` | `4`B | Sparse `ESP_EVENT_TYPE` (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`). |
| `+36` | `config` | `1,052`B | `4`B alignment pad (`+36..+39`) + `1,048`B `RuleConfig` (`+40 EventConfig`, `+104 ClientConfig`, `+160 CurrentThreadConfig`, `+680 CurrentProcessConfig`, `+1072 ExtensionsCount = 0`, `+1080 Extensions = nullptr`). |
| `+1088` | `event_modify_count` (`EventModify.Type`) | `4`B | `ESP_EVENT_MODIFY_TYPE` (`0 = NONE`, `1 = OB_CREATE_HANDLE`, `2 = OB_DUPLICATE_HANDLE`, `3 = FO_CREATE`, `4 = FS_QUERY_OPEN_FILE`). Must be `0` for pure `Action = 5` (`BLOCK`) rules. |
| `+1092` | `event_modify_size` (`EventModify.DataSize`) | `4`B | `0` for `Type = 0`; `16` for `Types 1..3`; `4` for `Type = 4`. |
| `+1096` | `event_modify_ptr` (`EventModify.Data`) | `8`B | `nullptr` for `Type = 0`; pointer to `EspAccessMaskModificationListRaw` (`1..3`) or `EspFsQueryOpenModifyRaw` (`4`). |
| `+1104` | `action_selector` (`Action`) | `4`B | `ESP_RULE_ACTION` (`1..9`; `0` is rejected). |
| `+1108` | `pad1108` | `4`B | Alignment padding. |
| `+1112` | `event_queue` (Action union primary) | `8`B | `ESP_EVENT_QUEUE` handle for `Actions 1, 2, 6`; `uint32_t Block.Reason` (`1..5`) for `Action 5`; `uint32_t SubruleCount` for `Action 7`. |
| `+1120` | `tail` (Action union secondary) | `32`B | Optional `ESP_EVENT_QUEUE` (`Block.AsyncEventQueue`) at `+1120` for `Action 5` when `notify="true"`; `ESP_RULE* Subrules` array pointer at `+1120` for `Action 7`. |

When `EspUpdateRules` executes, `espclient.dll` (`RuleBddBuilder`) lowers attached filter handles into canonical `32`-byte ROBDD nodes deduplicated by an FNV-1a hash-consing table, packs comparands into arena storage, and sends a Kind `0` message over `\EspFilterPort` to `wesp.sys`.

## Native ESP_RULE_ACTION Catalog and Unpatched BLOCK Enforcement

`esptool` supports all `9` `ESP_RULE_ACTION` selectors (`1..9`) natively against unmodified `espclient.dll`:

| Action | Official Name | XML `action` Spelling | Queue / Tail Contract |
|---|---|---|---|
| `1` | `ESP_RULE_ACTION_NOTIFY` | `notify` | Requires `ESP_EVENT_QUEUE` at `+1112`. |
| `2` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `notifyOnCompletion` | Requires `ESP_EVENT_QUEUE` at `+1112` and a paired pre-operation rule on the same event with `RuleFlags = 0x2` (`notifyOnCompletion="true"`). Enables completion-only fields such as `Event:2` (`NtStatus`). |
| `3` | `ESP_RULE_ACTION_NO_NOTIFY` | `noNotify` | Zero queue handle; terminates matching without emitting telemetry. |
| `4` | `ESP_RULE_ACTION_IGNORE` | `ignore`, `suppress` | Zero queue handle; suppresses telemetry for matching benign activity. |
| `5` | `ESP_RULE_ACTION_BLOCK` | `block`, `deny` | `EventModify.Type = 0` (`+1088`), `Block.Reason` (`1..5`) at `+1112`, optional `Block.AsyncEventQueue` at `+1120` when `notify="true"`. |
| `6` | `ESP_RULE_ACTION_ALLOW` | `allow` | Explicit allow decision; optional `Allow.AsyncEventQueue` at `+1112` when `notify="true"`. |
| `7` | `ESP_RULE_ACTION_MATCH_SUBRULES` | `matchSubrules` | Parent rule stores `SubruleCount` at `+1112` and `ESP_RULE*` array at `+1120`. Only parent rules are submitted in `EspUpdateRules` (`ID=1146` rejects standalone child submission). |
| `8` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `continueRule` | Evaluates side effects (such as context-key bindings) and continues matching subsequent top-level rules. |
| `9` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `continueSubrule` | Valid inside `Action 7` child subrules; continues matching subsequent sibling subrules. |

### Unpatched Action = 5 BLOCK and Removal of EspEnforceCompat

In unmodified `espclient.dll`, `EventModify::from_ffi` immediately succeeds and returns when `EventModify.Type` (`+1088`) is `0`, regardless of `EventType`. Setting `Action = 5` (`ESP_RULE_ACTION_BLOCK`) with `EventModify.Type = 0` compiles and installs natively across all `33` block-capable WESP events (`caps_mask & 0x02`) with zero binary patching:

- **Runtime Block Events (`32` events, `Block.Reason 1..3`)**: `1 = VIRUS_INFECTED` (`STATUS_VIRUS_INFECTED`), `2 = ACCESS_DENIED` (`STATUS_ACCESS_DENIED`), and `3 = NOT_FOUND` (`STATUS_NOT_FOUND` / Win32 `0x80070490` `ERROR_NOT_FOUND`). `espclient.dll` maps `1..5` to wire indices `0..4`; `wesp.sys` accepts wire indices `0..2` (`Reasons 1..3`) on the `32` runtime block events.
- **Early-Boot Driver Block (`9000` `BootLoadDriver`, `Block.Reason 4..5`)**: Requires `Lifetime = 4` (`ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT`), Tier 0 (`Permissions == 2`), and `Block.Reason` `4 = BAD_IMAGE` or `5 = BAD_IMAGE_BOOT_CRITICAL` (wire indices `3..4`).
- **Build `29712` Callback Coverage Note**: All `33` events with `caps_mask & 0x02` (`1000`, `2000..2003`, `3000..3006`, `3008`, `4000`, `4002`, `5000`, `6000`, `7000..7014`, and `9000`) accept `Action = 5` installation via `EspCreateRule` + `EspUpdateRules` (`S_OK`). On Build `29712`, `5000` (`PipeCreate`), `6000` (`MailslotCreate`), `7000` (`RegCreateKey`), and `7001` (`RegOpenKey`) install cleanly in the rule table, whereas their kernel callback paths do not apply pre-operation status veto in that build.
- **Deprecated `--enforce-compat` Flag**: The legacy `EspEnforceCompat` binary patcher (`src/esp/EspEnforceCompat.*`) has been removed from the codebase. `--enforce-compat` is accepted by `Options.cpp` solely as a deprecated no-op flag for CLI script compatibility and performs zero memory modification on `espclient.dll`.

## ESP_RULE_UPDATE_TYPE and ESP_EVENT_MODIFY

### Rule Update Operations (`24`-Byte `RuleUpdateEntry`)

`EspUpdateRules(client, flags, count, entries)` accepts `flags = 0x0` or `0x1` (`ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING`, `--replace-all`) and an array of `24`-byte `RuleUpdateEntry` structures (`+0 uint32_t UpdateType`, `+4 pad`, `+8` union of `ESP_RULE` handle or `16`-byte `RuleId` `GUID`):

- **`1` (`ADD`)** and **`2` (`ADD_OR_REPLACE`, `--add-or-replace`)**: Read `ESP_RULE` handle at `+8`.
- **`3` (`REMOVE`, `delete-rule` / `--remove-rule`)**, **`4` (`ENABLE`, `enable-rule` / `--enable-rule`)**, and **`5` (`DISABLE`, `disable-rule` / `--disable-rule`)**: Read `16`-byte `RuleId` `GUID` inline at `+8..+23` without constructing a new `ESP_RULE` descriptor.

### In-Place Event Modification (`ESP_EVENT_MODIFY 1..4`)

Four events expose `caps_mask & 0x10` (`Modify`) for in-place kernel parameter mutation alongside rule actions:

| `EventModify.Type` | Target Event | `DataSize` | Payload Structure and Validation Contract |
|---|---|---|---|
| `1` | `8000` (`ObCreateHandle`) | `16`B | `EspAccessMaskModificationListRaw` (`+0 count`, `+8 items*`) pointing to `8`-byte `EspAccessMaskModificationRaw` entries (`+0 uint32_t access_to_set`, `+4 uint32_t access_to_clear`). Requires `(access_to_set & access_to_clear) == 0`; kernel applies `mask = (mask \| access_to_set) & ~access_to_clear`. |
| `2` | `8001` (`ObDuplicateHandle`) | `16`B | Same `16`B `EspAccessMaskModificationListRaw` and `8`B `{access_to_set, access_to_clear}` contract as Type `1`. |
| `3` | `2000` (`FoCreate`) | `16`B | Same `16`B `EspAccessMaskModificationListRaw` and `8`B `{access_to_set, access_to_clear}` contract for `DesiredAccess` rewriting during `IRP_MJ_CREATE`. |
| `4` | `3007` (`FsQueryOpenFile`) | `4`B | `EspFsQueryOpenModifyRaw` (`+0 uint32_t should_veto_binding`, `0` or `1`) to veto fast-I/O `QueryOpen` and force full `IRP_MJ_CREATE` evaluation. |

# Asynchronous Telemetry, Deterministic Notification Decoding, and Property Accessors

The telemetry plane delivers memory-budgeted event envelopes from `wesp.sys` through `espclient.dll` to user-mode listeners (`EspNotifyAbi.h`, `EspNotifyDecode.h`, `EspNotifyFormat.cpp`, `EspPropertyDecode.h`, `EspSession.cpp`).

```mermaid
sequenceDiagram
    autonumber
    participant App as Monitored Thread
    participant Kernel as wesp.sys (Callback)
    participant Queue as Kernel Event Queue
    participant DLL as espclient.dll
    participant Tool as esptool (EspSession / EspNotifyDecode)

    Tool->>DLL: EspCreateEventQueue (32B EventQueueDescriptor)
    Tool->>DLL: EspAllocateEventNotification (Zero-Arity, Tracked in owned_notifications_)
    Tool->>DLL: EspConnectEventQueueWithCallback or EspConnectEventQueueWithIocp (3 Args)
    App->>Kernel: Executive Operation Matches Action 1, 2, 5 (notify=true), or 6 (notify=true)
    Kernel->>Queue: Enqueue Envelope + Variable Parameter Slab (Charge Queue Quota)
    Queue-->>DLL: Overlapped Port Retrieval + Pointer Fixup Relocation
    DLL-->>Tool: Deliver 32B ESP_EVENT_NOTIFICATION (+0 EventQueueId, +24 NotificationData)
    Tool->>Tool: Decode 168B DATA_V1 + 46 ESP_<EVENT>_PARAMETERS + 14 ESP_<OBJECT>_INFO
    Tool->>Tool: Decode Properties via 33-Variant EspPropertyDecode
    Tool->>DLL: EspCompleteEventNotification (Refund Kernel Pool Quota)
    Note over Tool,DLL: Shutdown Order: TeardownQueueGracefully() Before FreeOwnedNotifications()
    Tool->>DLL: EspCloseEventQueue + Drain In-Flight Callbacks/IOCP
    Tool->>DLL: EspFreeEventNotification(packet) for Each Owned Packet
```

## Deterministic Notification Envelope Layout

Once `espclient.dll` (`EspRsInitNotification`) relocates internal offsets into user-mode virtual addresses, `DecodeNotification` (`EspNotifyDecode.h`) walks fixed C ABI structures without heuristic scanning:

### `32`-Byte `ESP_EVENT_NOTIFICATION` (`EspEventNotificationRaw`)

| Offset | Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `event_queue_id` | `16`B | `GUID` of the delivering `ESP_EVENT_QUEUE` (reading `+0` as `GUID` eliminates the legacy misalignment that misread `event_queue_id.data1` as `kind=3277015211`). |
| `+16` | `version` | `4`B | `ESP_EVENT_NOTIFICATION_VERSION_1` (`1`). |
| `+20` | `reserved` | `4`B | Alignment padding. |
| `+24` | `notification_data` | `8`B | Pointer to `168`-byte `ESP_EVENT_NOTIFICATION_DATA_V1` (`nullptr` when `notification_flags` signals queue disconnect without data). |

### `168`-Byte `ESP_EVENT_NOTIFICATION_DATA_V1` (`EspNotificationDataV1Raw`)

| Offset | Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `event_id` | `8`B | Monotonic `64`-bit kernel event identifier. |
| `+8` | `rule_id` | `16`B | Matching `ESP_RULE` `GUID`. |
| `+24` | `rule_action` | `4`B | Triggered `ESP_RULE_ACTION` (`1`, `2`, `5`, or `6`). |
| `+28` | `notification_flags` | `4`B | `ESP_EVENT_NOTIFICATION_FLAGS` (`0x0 = NONE`, `0x1 = DISCONNECTED`). |
| `+32` | `current_thread` | `40`B | Inline `EspThreadInfoRaw` (`+0` `24`B `ESP_EVENT_OBJECT_INFO`, `+24` `token_info*`, `+32` `owning_process_info*`). |
| `+72` | `current_process` | `48`B | Inline `EspProcessInfoRaw` (`+0` `24`B `ESP_EVENT_OBJECT_INFO`, `+24` `token_info*`, `+32` `image_file_info*`, `+40` `parent_process_info*`). |
| `+120` | `event_type` | `4`B | Sparse `ESP_EVENT_TYPE` (`1..9000`). |
| `+124` | `reserved` | `4`B | Alignment padding. |
| `+128` | `client_query` | `16`B | `EspPropertyQueryRaw` (`+0 count`, `+8 const EspPropertyRaw*`) for `<query kind="client">`. |
| `+144` | `event_query` | `16`B | `EspPropertyQueryRaw` for `<query kind="event">` (such as completion `Event:2` `NtStatus`). |
| `+160` | `event_parameters` | `8`B | Pointer to the event-specific `ESP_<EVENT>_PARAMETERS` structure (`46` typed layouts, `24` to `184` bytes). |

### `46` Event Parameter Layouts and `14` Object Info Structures

`EspNotifyAbi.h` defines typed `ESP_<EVENT>_PARAMETERS` structures for all `46` active sparse events (`24`B on `ThreadStart` / `ThreadTerminate` / `KtmTransaction*` / `VolumeDismount` up to `184`B on `FoCreate`) and all `14` `ESP_<OBJECT>_INFO` structures (`Thread`, `Process`, `Token`, `FileObject` with `target_object_type` `1 = FILE_STREAM` / `2 = VOLUME` / `3 = PIPE` / `4 = MAILSLOT`, `FileStream`, `File`, `Volume`, `Disk`, `RegistryKeyObject`, `RegistryKey`, `Desktop`, `KtmTransaction`, `Pipe`, and `Mailslot`). `DecodeEventParameters` (`EspNotifyDecode.h`) decodes every event parameter field — including `AccessState` (`Flags`, `RemainingDesiredAccess`, `PreviouslyGrantedAccess`, `OriginalGrantedAccess`, `SecurityDescriptor`, `SubjectToken`), `ProcessLoadImage.ImageBaseBasic` (all `8` fields), `FoCreate`/`FoOpen`/`PipeCreate`/`MailslotCreate` (`FileAttributes`, `ShareAccess`, `AllocationSize`, `CreateOptions`, `EcpList` entries, `RemoteClient.{ShareName, UserSid, IpAddress, Port}`), `FoWrite.WriteBuffer`, `FsSetFileInformation.InformationBufferSize`/`InformationBuffer`, `FsSetFileSecurity`/`RegCreateKey`/`RegSetKeySecurity` `SecurityDescriptor`, `FsFsctlFile`/`VolumeFsctl` `InputBuffer`, `FsSetEa` per-entry `ESP_EA_DESCRIPTOR`, `RegCreateKey`/`RegOpenKey` `Wow64Flags`/`Attributes`, `RegSetValueKey`/`RegDeleteValueKey` `OldData`/`NewData`/`Data` bytes, and `BootLoadDriver` `ImageHash`/`CertificateThumbprint`. `EspNotifyFormat.{h,cpp}` provides both text and structured JSON formatters (`FormatNotificationKeysJson`, `FormatQueueNotificationJson`). Every pointer dereference is guarded by `IsCommittedReadable` (`VirtualQuery` committed-page check plus SEH probe in `EspMemoryView.h`), self-relative `SECURITY_DESCRIPTOR` blobs are structurally validated and copied into bounded local memory before Win32 conversion (`FormatSecurityDescriptorSafe`), and `parent_process_info` chains are bounded by `kMaxProcessAncestryDepth = 64`.

## EspPropertyDecode Variant Accessors

`EspPropertyDecode.h` and `EspPropertyDecode.cpp` implement all `33` `EspGetProperty*` accessors (`ESP_VARIANT_TYPE` `0..32`) over `16`-byte `ESP_PROPERTY` records (`+0 uint32_t property_id`, `+4 uint32_t type`, `+8 uint64_t raw_value`):

- **Inline Scalars (`raw_value` at `+8`)**:
  - `0` (`ERROR`): `4`-byte `HRESULT`. When a non-error accessor encounters `type == 0`, `CheckScalarProperty` propagates the per-property `HRESULT` directly.
  - `2` (`BOOL`): `4`-byte Win32 `BOOL` at `+8..+11` (not `1`-byte `bool`).
  - `3` (`UINT8`) and `14` (`SIGNING_LEVEL`): `1`-byte scalar at `+8`.
  - `4` (`UINT16`): `2`-byte scalar at `+8..+9`.
  - `5` (`UINT32`), `7` (`INT32`), `9` (`NTSTATUS`), `22` (`IMPERSONATION_LEVEL`), and `25..32` (`TOKEN_TYPE`, `TOKEN_ELEVATION_TYPE`, `TRANSACTION_OUTCOME`, `TRANSACTION_STATE`, `STORAGE_BUS_TYPE`, `DEVICE_TYPE`, `SUBSYSTEM_INFORMATION_TYPE`, `FO_TARGET_OBJECT_TYPE`): `4`-byte scalars at `+8..+11`, formatted with human-readable enum labels (including `StorageBusType` and `DeviceType`) alongside decimal/hex values.
  - `6` (`UINT64`) and `13` (`USN`): `8`-byte scalars at `+8..+15`.
- **Value Copy and Slice Accessors (`28` `T*` Accessors Total Including Scalars)**:
  - `1` (`CONTEXT_KEY_INFO` `32`B), `10` (`FILETIME` `8`B), `11` (`MEMORY_ADDRESS_BASIC` `48`B, formatting all `8` fields including `AllocationProtect` and `PartitionId` in text and JSON), `12` (`FILE_ID_128` `16`B), `15` (`EA_LIST` `16`B), `17` (`BUFFER` `16`B), `18` (`STRING_LIST` `16`B), and `19` (`GUID` `16`B) validate target readability and copy fixed headers into `T*`.
  - `8` (`UNICODE_STRING` `16`B): `ReadUnicodeStringText` slices `Buffer` using the exact counted length `Length / sizeof(wchar_t)` (`byte_length / 2`) without assuming NUL termination.
- **Security Pointer Accessors (`5` `T**` Accessors)**:
  - `16` (`SECURITY_DESCRIPTOR`), `20` (`ACL`), `21` (`SID`), `23` (`TOKEN_PRIVILEGES`), and `24` (`TOKEN_GROUPS`) return `const T**` into the property buffer. `EspGetPropertyAcl` (`20`) permits `raw_value == 0` (`*out = nullptr`, `S_OK`) because objects with a `NULL` DACL emit a valid null `ACL*` payload. `TokenPrivileges` and `TokenGroups` format up to `256` entries and emit explicit `total_count`/`shown`/`truncated` metadata when truncated.

## Event Queue Delivery, Buffer Ownership, and Teardown Order

- **Delivery Modes and State Callbacks**:
  - **Callback Mode (Default)**: `EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, CallbackContext)` (`4` arguments; `--max-workers <n>`, `0` = core count, `1` = serial) delivers `ESP_EVENT_NOTIFICATION*` packets asynchronously on `espclient.dll` worker threads across `1..1024` pre-armed buffers (`--queue-buffers <n>`).
  - **IOCP Mode (`--iocp`)**: Binds the queue via `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` (`3` arguments; WESP creates and returns the Win32 completion port handle wrapped in `UniqueHandle`), dequeuing packets with `GetQueuedCompletionStatus` (`ESP_IOCP_COMPLETION_KEY_NOTIFICATION = 0`, `ESP_IOCP_COMPLETION_KEY_TEARDOWN = 1`).
  - **Buffered Disconnect Flag vs Disconnect Sentinel (`ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED = 0x1`)**: Per MSDN (`wesp-event-notifications.md`), `0x1` marks events that occurred while the event queue was disconnected (such as early-boot events or events buffered between `EspUpdateRules` and `EspConnectEventQueue*`). `EmitCompleteAndRearm` delivers, formats, completes (`EspCompleteEventNotification`), and re-arms real buffered events (`EventType != 0` with `Flags & 0x1`), and stops the pump cleanly without incrementing `NotificationsReceived()`, completing, or re-arming only on disconnect sentinels (`EventType == 0` with `Flags & 0x1`).
  - **Queue State-Change Callback (`--state-callback <m[:r]>`)**: Invokes the `5`-argument `EspSetEventQueueStateChangeCallback` export to register memory-pressure (`m%`) and recovery (`r%`) watermark notifications.
- **RAII Buffer Ownership (`UniqueEspBuffer`)**: Every heap slab returned by `EspQuery*Properties`, `EspQueryClientDescriptor`, `EspEnumerate*`, `EspEnumerateCollectionEntries`, and `EspEnumerate*ContextKeys` is owned by `UniqueEspBuffer` (`EspFreeMemory` deleter).
- **Reversed Queue-Before-Notification Teardown**: `EspSession` tracks all allocated packets in `owned_notifications_`. During `Disconnect()`, `TeardownQueueGracefully()` closes the `ESP_EVENT_QUEUE` handle and drains any in-flight callback or `kNotificationFlagDisconnected` (`0x1`) delivery before `FreeOwnedNotifications()` invokes `EspFreeEventNotification`, preventing use-after-free races during session shutdown.

# Unit Test Suite and Live Smoke Verification

## Host Unit Tests (`esptool_tests.exe`)

`esptool/tests/esptool_tests.vcxproj` compiles `32` `doctest` suites (`211` test cases, `14,619` assertions) executing offline without requiring `wesp.sys` or elevation:

- **ABI Layout and Schema Suites**: Static and runtime verification across `EspEventConfigAbi`, `EspEventSchema` (`47` events, `33` block-capable events, `18`-event `IoOperationConfig` base value slots, `AccessState` + `SubjectToken`, nested domain slots, `FoIoConfigBlob` bounds, `ESP_PROCESS_CONFIG` parent-chain flags `0x08 = ANY` / `0x10 = ALL`), `EspFilterSchema` (`16` families, `143` properties, `Token:1` `kNotImplemented`), `EspComparandEncode` (`18` comparison structures, composite sub-predicate attributes, numeric transforms `1..9`, `EscapeWespPatternLiteral`, `$nt:` and `$reg:` expansion), `EspRuleAbi` (`RuleDescriptor`, `RuleUpdateEntry`, `EventModify` `1..4`), `EspNotifyAbi` / `EspNotifyDecode` (`32`B + `168`B + `46` parameter structs + bounded `SECURITY_DESCRIPTOR` validation + `DISCONNECTED` sentinel + cycle/bounds guards), `EspPropertyDecode` (`33` variants, signed `INT64` collections, `256`-entry token metadata), and `EspRefAbi` (`PathDescriptorRaw`, `FileIdDescriptorRaw`, `EspCollectionDescriptorRaw`, `EspContextKeyUpdateRaw`, Volume/Desktop ref factories).
- **CLI, Trust, Process, JSON, and IPC Suites**: `Options` parsing (all `84` table flags plus repeatable `--collection-add`/`--collection-remove`) and `ValidateUsageBeforeHop` (`0`/`1`/`2` exit codes), `TrustPlan` and `ValidateRetailMviGate` matrices, bounds-checked `DecodeWespPermissionBlob` rejection of truncated/malformed claims, `SameImage` `2>&1` handle-list deduplication and pre-`--` flag splicing, `JsonWriter` UTF-8 validation (`\ufffd` replacement), mocked `CommandEnvironment` command dispatch, `16`-thread `PipeServer` concurrent RPC stress (`64` parallel requests, `0` connection errors, IPC wire v2 + v1 backward compatibility), and full `RuleParser` AST compilation + SHA-256 verification across all `177` XML files in `rules/`.

## Live Kernel Smoke Harness (`Run-EsptoolSmoke.ps1`)

`smoke/rules.manifest.json` indexes `177` declarative XML rule documents spanning `monitor`, `deny` (`Action = 5` `BLOCK`, including `disposition="virus"`), `allow` (`Action = 6`), `modify` (`EventModify 1..4`), `completion` (`Action = 2` + `RuleFlags 0x2`), `subrules` (`Action = 7..9`), `comparands` (`1..18` + composite sub-predicate operators/slices/transforms), parent-chain ancestry walks (`scope="parent"` / `"ancestors"` + `parentFlags`/`parentDepth`), `<bind-property>` + `bindingKey`, `<include-value>` (`EcpList`, `RemoteClient`, `RegValueQuery`), `skipIfAbsent` / `objectFlags`, `IoOperationConfig` base slots, `AccessState` + `SubjectToken`, signed `INT64` and literal `STRING` collections, context-key transforms, and `persist` lifecycles. `smoke/Run-EsptoolSmoke.ps1` drives live end-to-end verification on provisioned Windows 11 WESP hosts:

- **`-DenyOnly` Gate (`118` Assertions)**: Exercises native unpatched `Action = 5` (`BLOCK`, `EventModify.Type = 0`) installation and live pre-operation denial across all `33` block-capable events (`ProcessCreate`, `FoCreate` including `disposition="virus"` -> `0x800700E1`, `FoOpen`, `FoRead`, `FoWrite`, filesystem, combined DLL load and pre-opened handle `SEC_IMAGE` / `SEC_IMAGE_NO_EXECUTE` section creation, `VolumeFsctl`, registry, and early-boot `9000` `BootLoadDriver`) plus all `4` `ESP_EVENT_MODIFY` types (`118 / 118 PASS`, `FAIL = 0`, `deny_event_coverage = 33/33`, `event_modify_coverage = 4/4`).
- **Full End-to-End Suite (`556` Assertions)**: Exercises all `59` CLI and `ipc` commands (`34` direct + `25` `ipc`), all `97` CLI option forms (`82` prior + all `15` new context/collection/queue flags, `option_coverage = 97/97`), all `17` filter constructors (`FFI 3` + `ctors 1..16`), all `21` object reference and view exports via dedicated live `refs` and `monitor` cases, all `46` active event schemas, `exercise` and `exercise --isolated` (`120` resolved/invoked, `0` faults), `ProtectedService` foreground and SCM `ipc` parity, and all `177` manifest XML rules (`xml_leaf_coverage = 177/177`, `556 / 556 PASS`, `FAIL = 0`).

# Diagnostic Status Codes and 47-Event Reference Matrix

## Diagnostic Status Codes

| Status Code | Symbolic Name | Root Cause | Resolution |
|---|---|---|---|
| `0x00000000` | `S_OK` | Operation succeeded. | None. |
| `0x80070057` | `E_INVALIDARG` | Out-of-range action, lifetime, comparand, unmapped event slot, `Comparand 14` (`PATH`) passed to `ctors 1..16`, overlapping `access_to_set & access_to_clear`, or standalone subrule passed to `EspUpdateRules`. | Match the event and property against `EspEventSchema.h` and `EspFilterSchema.h`. |
| `0x80004001` | `E_NOTIMPL` | Filter creation requested on query-only property `Token:1` (`DEFAULT_DACL`). | Query `Token:1` via `refs` / `query` or `<query kind="token">`; use `Token:2..12` in `<filter>`. |
| `0x80004003` | `E_POINTER` | Null output pointer or unreadable/null property payload (`EspPropertyDecode`). | Verify non-null output buffer and readable notification slab. |
| `0x80070005` | `E_ACCESSDENIED` | Missing `SYSTEM` / `SeTcbPrivilege` during token mutation, retail `!testsigning` MVI/permission mismatch (`ID=3012`), or Tier-0 feature (`9000`, `Process:22..23`, `CONTEXT_KEY`, `Lifetime 3..4`) under Tier-1 session. | Run elevated for `SYSTEM` worker hop; pair `Permissions == 2` (AM-PPL) with `--mvi-guid` on retail hosts. |
| `0x80070490` | `ERROR_NOT_FOUND` | Expected Win32 status when an operation matches an active `Action = 5` (`BLOCK`) rule configured with `Block.Reason = 3` (`NOT_FOUND`). | Confirm the blocked target matched the active rule predicate. |
| `0x8007007B` | `ERROR_INVALID_NAME` | NT device path (`\Device\NamedPipe\...`) passed to `EspCreatePipeReference` or `EspCreateMailslotReference`, or physical drive path passed to `EspCreateDiskReference` on Build `29712`. | Use DOS `\\.\pipe\...` / `\\.\mailslot\...` paths for pipes/mailslots and mounted volume paths (`C:`) for `refs disk`. |
| `0x8007007E` | `ERROR_MOD_NOT_FOUND` | `espclient.dll` not present in the loader search path. | Pass `--dll <path>` pointing to `espclient.dll`. |
| `0x800700B7` | `ERROR_ALREADY_EXISTS` | Filter Manager altitude collision during `EspRegisterClient`, or duplicate rule ID on `UpdateType = 1` (`ADD`). | `EspSession` retries `+10` altitude up to `32` steps automatically; use `--add-or-replace` (`UpdateType = 2`) when replacing existing rule IDs. |
| `0x8007139F` | `ERROR_INVALID_STATE` | `EspUnregisterClient` called on a currently connected client GUID. | Disconnect the active session before unregistering the client GUID. |
| `0x800703E5` | `ERROR_IO_PENDING` | Expected asynchronous status while an overlapped queue or pipe operation is pending. | Await callback, IOCP completion, or `GetOverlappedResult`. |

## Complete 47-Event Schema Matrix

Capability mask bits reported by `EspGetEventCapabilities` and `EspEventSchema.h`: `0x01 = MONITOR`, `0x02 = BLOCK` (`33` events), `0x04 = ALLOW` (`9000` in `.rdata`), `0x08 = NOTIFY_ON_COMPLETION` (`35` events), and `0x10 = MODIFY` (`4` runtime types: `2000`, `3007`, `8000`, `8001`; also set on `7000`, `7001` in `.rdata`).

| Dense | Sparse | Official Symbolic Name | Blob Size | Caps | Block | Modify | Lifecycle and Notes |
|---|---|---|---|---|---|---|---|
| `0` | `0` | `ESP_EVENT_TYPE_NONE` | `0`B | `0x00` | No | `0` | Sentinel non-event entry (`kEventSchemas[0]`). |
| `1` | `1` | `ESP_EVENT_TYPE_THREAD_CREATE` | `536`B | `0x01` | No | `0` | Notify only (`Thread`, `Token`, `OwningProcess`, value slots). |
| `2` | `2` | `ESP_EVENT_TYPE_THREAD_START` | `520`B | `0x01` | No | `0` | Notify only. |
| `3` | `3` | `ESP_EVENT_TYPE_THREAD_TERMINATE` | `520`B | `0x01` | No | `0` | Notify only. |
| `4` | `1000` | `ESP_EVENT_TYPE_PROCESS_CREATE` | `1,328`B | `0x03` | Yes (`1..3`) | `0` | Native `Action = 5` block via `PS_CREATE_NOTIFY_INFO.CreationStatus`. |
| `5` | `1001` | `ESP_EVENT_TYPE_PROCESS_TERMINATE` | `392`B | `0x01` | No | `0` | Notify only. |
| `6` | `1002` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE` | `880`B | `0x01` | No | `0` | Notify only. |
| `7` | `2000` | `ESP_EVENT_TYPE_FO_CREATE` | `1,760`B | `0x1B` | Yes (`1..3`) | `3` (`16`B) | Pre/post notify, native `Action = 5` block, `AccessMask` modify. |
| `8` | `2001` | `ESP_EVENT_TYPE_FO_OPEN` | `1,728`B | `0x03` | Yes (`1..3`) | `0` | Includes `Pipe` (`tag=3`) and `Mailslot` (`tag=4`) `FileObject` union targets; native block via `FltCancelFileOpen`. |
| `9` | `2002` | `ESP_EVENT_TYPE_FO_READ` | `1,408`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `10` | `2003` | `ESP_EVENT_TYPE_FO_WRITE` | `1,448`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `11` | `2004` | `ESP_EVENT_TYPE_FO_CLEANUP` | `1,384`B | `0x09` | No | `0` | Pre/post notify (`IRP_MJ_CLEANUP`). |
| `12` | `3000` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION` | `1,432`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `13` | `3001` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION` | `1,400`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `14` | `3002` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION` | `1,864`B | `0x0B` | Yes (`1..3`) | `0` | Maximum `FoIoConfigBlob` (`1,864`B); includes `parent` `FileObject` hierarchy. |
| `15` | `3003` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY` | `1,424`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `16` | `3004` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` | `1,424`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `17` | `3005` | `ESP_EVENT_TYPE_FS_FSCTL_FILE` | `1,440`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `18` | `3006` | `ESP_EVENT_TYPE_FS_SET_EA` | `1,400`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `19` | `3007` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE` | `1,416`B | `0x19` | No | `4` (`4`B) | Pre/post notify + `should_veto_binding` fast-I/O veto (`Modify = 4`). |
| `20` | `3008` | `ESP_EVENT_TYPE_FS_LOCK_FILE` | `1,848`B | `0x0B` | Yes (`1..3`) | `0` | Includes `lock-owner` `Process`/`Token` slots + native block. |
| `21` | `3009` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE` | `1,832`B | `0x09` | No | `0` | Pre/post notify + `lock-owner` `Process`/`Token` slots. |
| `22` | `3010` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT` | `64`B | `0x01` | No | `0` | Notify only (`Ktm` slot at `+0`). |
| `23` | `3011` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK` | `64`B | `0x01` | No | `0` | Notify only (`Ktm` slot at `+0`). |
| `24` | `4000` | `ESP_EVENT_TYPE_VOLUME_MOUNT` | `1,528`B | `0x0B` | Yes (`1..3`) | `0` | Omits `TargetFileObject` (`+960` stays `0`); native `Action = 5` block. |
| `25` | `4001` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT` | `128`B | `0x01` | No | `0` | Notify only (`Volume` + `Disk` slots). |
| `26` | `4002` | `ESP_EVENT_TYPE_VOLUME_FSCTL` | `1,568`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `27` | `5000` | `ESP_EVENT_TYPE_PIPE_CREATE` | `1,680`B | `0x0B` | Yes (`1..3`) | `0` | `Action = 5` installs (`S_OK`); Build `29712` callback omits pre-op deny veto. |
| `28` | `6000` | `ESP_EVENT_TYPE_MAILSLOT_CREATE` | `1,648`B | `0x0B` | Yes (`1..3`) | `0` | `Action = 5` installs (`S_OK`); Build `29712` callback omits pre-op deny veto. |
| `29` | `7000` | `ESP_EVENT_TYPE_REG_CREATE_KEY` | `384`B | `0x1B` | Yes (`1..3`) | `0` | Optional early-boot (`Lifetime 4`); `Action = 5` installs (`S_OK`, no `29712` pre-op veto). |
| `30` | `7001` | `ESP_EVENT_TYPE_REG_OPEN_KEY` | `336`B | `0x1B` | Yes (`1..3`) | `0` | Optional early-boot (`Lifetime 4`); `Action = 5` installs (`S_OK`, no `29712` pre-op veto). |
| `31` | `7002` | `ESP_EVENT_TYPE_REG_DELETE_KEY` | `192`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `32` | `7003` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY` | `344`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `33` | `7004` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY` | `280`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `34` | `7005` | `ESP_EVENT_TYPE_REG_RENAME_KEY` | `216`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `35` | `7006` | `ESP_EVENT_TYPE_REG_REPLACE_KEY` | `240`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `36` | `7007` | `ESP_EVENT_TYPE_REG_RESTORE_KEY` | `600`B | `0x0B` | Yes (`1..3`) | `0` | Includes `HiveFileObject` union (`+320 = 1`) + native `Action = 5` block. |
| `37` | `7008` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY` | `232`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `38` | `7009` | `ESP_EVENT_TYPE_REG_QUERY_KEY` | `208`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `39` | `7010` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY` | `232`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `40` | `7011` | `ESP_EVENT_TYPE_REG_SAVE_KEY` | `600`B | `0x0B` | Yes (`1..3`) | `0` | Includes `HiveFileObject` union (`+320 = 1`) + native `Action = 5` block. |
| `41` | `7012` | `ESP_EVENT_TYPE_REG_LOAD_KEY` | `320`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `42` | `7013` | `ESP_EVENT_TYPE_REG_ENUM_KEY` | `224`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `43` | `7014` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY` | `224`B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `44` | `8000` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE` | `576`B | `0x19` | No | `1` (`16`B) | Target union (`1=Thread`, `2=Process`, `10=Desktop`) + `AccessMask` modify (`Type 1`). |
| `45` | `8001` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE` | `1,360`B | `0x19` | No | `2` (`16`B) | Source/Target Process + Target union + `AccessMask` modify (`Type 2`). |
| `46` | `9000` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` | `224`B | `0x07` | Yes (`4..5`) | `0` | Mandatory `Lifetime = 4` (`PERSISTED_EARLY_BOOT`) and Tier 0 (`Permissions == 2`); `11` value slots. |
