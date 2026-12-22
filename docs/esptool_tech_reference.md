# Esptool Architecture and Implementation Reference

## System Overview and Architecture

The Windows Endpoint Security Platform (WESP, also designated ESP) is a kernel telemetry and policy enforcement subsystem in Windows 11. This reference targets Windows 11 Insider Preview Build `10.0.29712.1013` (`wesp.sys`, `wesp_elam.sys`, and `espclient.dll` file version `0.1.0.160494635`, fixed `VS_FIXEDFILEINFO` `0.1.0.0`). WESP replaces synchronous minifilter user-mode callouts with user-space rule compilation and in-kernel Reduced Ordered Binary Decision Diagram (ROBDD) evaluation across three planes:

- **Control Plane**: Authenticates clients, manages registrations, and transfers compiled ROBDD rule batches, collections, and context-key updates from `espclient.dll` to `wesp.sys` over the Filter Manager communication port `\EspFilterPort`.
- **Data Plane**: Intercepts executive operations across Thread, Process, FileObject, Filesystem, Kernel Transaction Manager (KTM), Volume, Named Pipe, Mailslot, Registry, Object Manager, and Early-Boot Driver Load callbacks (47 event types: `0 = NONE` plus 46 active sparse IDs). Rules with `ESP_RULE_ACTION_BLOCK` (`Action = 5`) or `ESP_EVENT_MODIFY` (`1..4`) execute directly inside kernel callbacks without user-mode round-trips.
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

`esptool` is a standalone C++20 command-line linker, declarative XML rule compiler, notification decoder, and API verification harness for `espclient.dll`. It loads `espclient.dll` dynamically via `LoadLibraryExW` and resolves all 120 PE exports at runtime via `GetProcAddress`, requiring no static import library (`espclient.lib`). It covers the full `espclient.dll` ABI surface: all 47 event schemas (including 19 `ESP_*_CONFIG` value and composite structures), 16 object families (143 properties plus 16 `CONTEXT_KEY` macros), 18 `ESP_COMPARISON_TYPE` encoders, native `Action = 5` (`BLOCK`) enforcement across 33 block-capable events, all 4 `ESP_EVENT_MODIFY` types, 46 typed `ESP_<EVENT>_PARAMETERS` decoders, and 33 `ESP_VARIANT_TYPE` property accessors.

## Module Layout and Build Configuration

### Source Tree Organization

The `esptool/` directory separates CLI dispatch, WESP ABI tables, IPC transport, XML parsing, process protection, same-image worker launching, and host unit tests into discrete namespaces:

| Directory or Project | Primary Files | Responsibility |
|---|---|---|
| `esptool/src/` | `main.cpp` | `wmain` entry point, `ParseOptions`, `Log` setup, `UniqueComApartment` (`COINIT_MULTITHREADED`), and `DispatchCommand` call. |
| `esptool/src/cli/` | `Options.h/.cpp`, `Commands.h/.cpp` | Flag and positional parser, `TrustPlan` and retail MVI gate evaluators, `CommandEnvironment` dependency-injection seam, 34 direct CLI commands, 25 `ipc` client subcommands, and `--json` envelope output. |
| `esptool/src/esp/` | `EspExports.inc`, `EspApi.h/.cpp`, `EspCall.h`, `EspCatalog.h`, `EspCore.h`, `EspTypes.h`, `EspMemoryView.h`, `PhntUser.h`, `EspEventIds.h`, `EspEventConfigAbi.h`, `EspIoConfigAbi.h`, `EspEventSchema.h`, `EspFilterAbi.h`, `EspFilterSchema.h`, `EspFilterAttach.h`, `EspComparandEncode.h/.cpp`, `EspFilterBuild.cpp`, `EspRuleAbi.h`, `EspRuleInstall.cpp`, `EspNotifyAbi.h`, `EspNotifyDecode.h`, `EspNotifyFormat.h/.cpp`, `EspPropertyDecode.h/.cpp`, `EspRefAbi.h`, `EspRefs.cpp`, `EspNtPath.h/.cpp`, `EspSession.h/.cpp`, `EspExercise.h/.cpp`, `EspStatus.h/.cpp` | Dynamic `espclient.dll` loader (120 PE exports, maximum arity 5), 47-event `EventSchema`, 143-property `PropertySchema`, 18-comparand encoder, native `Action 1..9` and `EventModify 1..4` compiler, 46-event notification decoder, 33-variant property decoder, 21-export reference/collection/context manager, and collision-free export exerciser. |
| `esptool/src/model/` | `RuleDocument.h`, `RuleParser.h/.cpp` | AST definitions and `XmlLite` (`IXmlReader`) parser for `<esptool>` XML documents with structural, numeric, and symbolic validation. |
| `esptool/src/ppl/` | `Protection.h/.cpp`, `TokenAttribute.h/.cpp`, `ProtectedService.h/.cpp` | `PS_PROTECTION` AM-PPL checks, Code Integrity and Secure Boot queries, `.9818+` IFEO `WespPermissions` inspection and tagging, `WESP_CLAIMS_V1` token attribute stamping and bounds-checked decoding, and `ProtectedService` SCM/foreground host. |
| `esptool/src/ipc/` | `PipeChannel.h/.cpp` | Framed request/response codec (25 `RequestKind` opcodes, structured wire v2 options with v1 decode backward compatibility), hardened byte-mode `PipeServer` (12 standby instances, `TokenUser` SDDL DACL), and `PipeClient`. |
| `esptool/src/process/` | `SameImage.h/.cpp` | Win32 command-line tokenizer, pre-`--` worker flag splicer, deduplicated `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` builder, and `CreateProcessW` worker launcher. |
| `esptool/src/util/` | `JsonWriter.h`, `Log.h/.cpp`, `StrHelpers.h/.cpp`, `UniqueHandle.h`, `UniqueWin.h` | RFC 8259 JSON builder, thread-safe logger, UTF-8/UTF-16 and GUID helpers, and RAII Win32/SCM/Registry/COM wrappers. |
| `esptool/third_party/doctest/` | `doctest.h` | Single-header `doctest` unit-testing framework compiled into `esptool_tests.exe`. |
| `esptool/tests/` | `esptool_tests.vcxproj`, `main.cpp`, `TestSupport.h`, 32 `*Test.cpp` suites | Standalone `doctest` binary (230 test cases, 16,348 assertions) testing ABI structs, encoders, decoders, mocked CLI dispatch, 16-thread IPC concurrency, and the 177-file XML rule corpus. |

### Compiler and Linker Configuration

Both `esptool/esptool.vcxproj` and `esptool/tests/esptool_tests.vcxproj` target `x64` (`Debug|x64` and `Release|x64`) under Platform Toolset `v143`:

- **Language and Warnings**: ISO C++20 (`stdcpp20`), `/permissive-` (`ConformanceMode = true`), `/Zc:__cplusplus`, `/utf-8`, Warning Level 4 (`/W4`), and warnings-as-errors (`/WX`).
- **Hardening and Runtime**: `/SDL` (`SDLCheck = true`), Control Flow Guard (`/guard:cf`), and static CRT linkage (`MultiThreadedDebug` in `Debug`; `MultiThreaded` with `/GL`, `/Gy`, `/Oi`, `/OPT:ICF`, and `/OPT:REF` in `Release`). Retail Artifact Signing and `.9818+` IFEO `WespPermissions` debug process tagging additionally require `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`); unsigned development builds omit `/INTEGRITYCHECK` so Windows loads unsigned binaries locally.
- **System Link Libraries**: `xmllite.lib`, `shlwapi.lib`, `advapi32.lib`, `ole32.lib`, and `ntdll.lib` (`SubSystem = Console`).
- **Build Output Directories**: Unified paths emit binaries to `esptool\build\bin\<Configuration>\` and intermediates to `esptool\build\obj\<ProjectName>\<Configuration>\`.

## Security Model, Provisioning, and Worker Hop

Connection admission on `\EspFilterPort` (`wesp.sys` `ClientManager::handle_connect_request`) evaluates token claims, process protection (`PS_PROTECTION`), Code Integrity state (`SystemCodeIntegrityInformation`), and client GUID prefixes.

### WESP_CLAIMS_V1 Token Security Attribute

Production connections inspect the `WESP://Permission` octet-string claim on the caller primary token (`TokenAttribute.h`, `TokenAttribute.cpp`). `SetWespPermission` stamps a 16-byte `WESP_CLAIMS_V1` payload via `NtSetInformationToken(TokenSecurityAttributes)` using `TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING` and `Flags = 0x41` (`CLAIM_SECURITY_ATTRIBUTE_NON_INHERITABLE | CLAIM_SECURITY_ATTRIBUTE_SYSTEM`):

| Offset | Field | Type | Value Contract |
|---|---|---|---|
| `+0` | `Version` | `uint32_t` | `1` (claims format version 1). |
| `+4` | `Permissions` | `uint32_t` | `1` (`restricted` / `monitoring`, Tier 1) or `2` (`full`, Tier 0). Any other value is rejected. |
| `+8` | `DebugAttributes` | `uint32_t` | `0` when stamped by `esptool`; preserved when read by `DecodeWespPermissionBlob`. |
| `+12` | `Reserved` | `uint32_t` | `0`. |

`DecodeWespPermissionBlob` parses `NtQueryInformationToken(TokenSecurityAttributes)` buffers by walking the typed `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` (16 bytes), `TOKEN_SECURITY_ATTRIBUTE_V1` (40 bytes), and `TOKEN_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE` (16 bytes) headers with bounds checks before reading `WESP_CLAIMS_V1`, avoiding heuristic buffer scans.

### Antimalware PPL and Retail MVI ClientId Gate

`QueryCurrentProcess` (`Protection.h`, `Protection.cpp`) queries `NtQueryInformationProcess(ProcessProtectionInformation)` (information class `61`), and `IsAntimalwarePpl` checks Antimalware Protected Process Light (AM-PPL) with the exact kernel mask `(level & 0xF7) == 0x31`. Masking out the audit bit (`0x08`) admits both production `Antimalware-ProtectedLight` (`0x31`) and audit-mode AM-PPL (`0x39`), while rejecting `0x00`, `Antimalware-Protected` (`0x32`), and non-Antimalware signers (`STATUS_ACCESS_DENIED`, `0xC0000022`).

When test signing is inactive, `ValidateRetailMviGate` (`Options.cpp`) enforces the retail `wesp.sys` (`ClientManager::handle_connect_request`) invariant `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` across `--guid`, `--mvi-guid[=<guid>]`, `<client guid="..."/>` in `--rules`, and default generated GUIDs:

- Effective `Permissions == 2` (`full` / Tier 0) requires `ClientId.Data1 == 0x4D564900` (`'MVI\0'`), supplied via `--mvi-guid` (which generates a `CoCreateGuid` UUID with `Data1` set to `0x4D564900`), `--mvi-guid=<guid>`, `--guid`, or `<client guid="{4D564900-...}"/>`.
- Effective `Permissions != 2` (`restricted` / `monitoring` or unattributed) forbids `ClientId.Data1 == 0x4D564900`. The `0x4D564900` prefix acts only as a `ClientId.Data1` discriminator and is not written into `WESP://Permission`.

### Test-Signing Fallback and Conditional SeTcbPrivilege Gate

`QueryCodeIntegrity` queries `NtQuerySystemInformation(SystemCodeIntegrityInformation)` (information class `103`), reading `CODEINTEGRITY_OPTION_ENABLED` (`0x01`), `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`), and `HvciKmciEnabled` (`0x400`). When `testsigning` is active on a non-PPL process and neither `--force-provision`, `--no-auto-provision`, nor an explicit `--permission` is set, `EvaluateTrustPlan` selects automatic unprovisioned mode. If the caller token already carries a stale `WESP://Permission` claim under `testsigning` on a non-PPL process, `EvaluateTrustPlan` schedules claim removal so the worker clears the claim before connecting.

`PrepareThisProcess` and `HopToWorker` (`Commands.cpp`) gate `ppl::RequireSystemWithTcb` on actual token security attribute mutation (clearing a stale claim, stamping a requested claim, `--clear-attribute`, `token set`, or `token clear`). Invocations that require no token mutation (automatic unprovisioned test-signing runs, `--no-provision`, `--permission none`, `--no-elevate`, or tokens that already carry the exact target `WESP://Permission` value) execute directly under the active process token without requiring `NT AUTHORITY\SYSTEM` or `SeTcbPrivilege`.

### IFEO WespPermissions Inspection and Debug Tagging

`Protection.h` and `Protection.cpp` implement inspection and configuration for the October 2026 (`10D`, builds `26200.9818+` and `26300.9818+`) debug process-tagging registry interface at `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions`:

- **Target Validation**: `IsValidIfeoImageName` accepts only bare executable filenames (1..255 characters, rejecting `\`, `/`, `:`, `.`, `..`, and embedded NULs).
- **Tag Mutation (`ApplyIfeoTag`)**: Accepts `<exe>:<1|2|restricted|monitoring|full|clear>` via standalone `ifeo-tag` or `--ifeo-tag` on `status` and `trust`. Setting `1` or `2` writes `WespPermissions` (`REG_DWORD`). Specifying `clear` deletes `WespPermissions` and removes the `<Exe>` subkey only when `RegQueryInfoKeyW` reports no remaining values or subkeys.
- **Build Compatibility Diagnostics (`OsVersionState::SupportsIfeoWespPermissions`)**: Reports `true` on `26200.9818+`, `26300.9818+`, and builds `> 29712` (noting runtime gates `SecureBoot=off`, `testsigning=on`, `/INTEGRITYCHECK` on the executable, and `HVCI=off`). On Canary Build `29712`, `CompatibilityNote()` reports that `29712` predates the `.9818` `PspReadWespPermissionsFromIFEO` kernel consumer and directs operators to `SYSTEM` + `SeTcbPrivilege` token stamping or `--no-provision` under `TESTSIGNING`.

### Same-Image Worker Hop and Handle Deduplication

When the evaluated trust plan requires a child worker (token mutation required or `--force-hop` specified, and neither `--worker`, `--no-hop`, nor `--no-elevate` is set), `process::LaunchWorker` (`SameImage.cpp`) spawns a child `esptool.exe` process to isolate primary-token mutations:

- **Pre-`--` Worker Flag Splicing**: `TokenizeWin32CommandLine` and `SpliceWorkerCommandLine` parse raw Win32 command lines using standard `2n` and `2n+1` backslash-before-quote rules (preserving exact quoting on post-`--` tokens), while `BuildWorkerArguments` operates on tokenized CLI arguments. Both paths strip prior worker/hop flags (`--worker`, `--no-elevate`, `--force-hop`, `--worker-stage`) and insert `--worker-stage worker`, `--no-elevate`, and effective provisioning flags (`--no-provision`, `--clear-attribute`, `--no-auto-provision`, `--force-provision`) before any unquoted `--` end-of-options marker, re-emitting post-`--` positional arguments verbatim.
- **Deduplicated `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`**: `CollectUniqueStdHandles` probes `STD_INPUT_HANDLE`, `STD_OUTPUT_HANDLE`, and `STD_ERROR_HANDLE` with `GetHandleInformation`, skips invalid or non-kernel pseudo-handles, enables `HANDLE_FLAG_INHERIT` on valid handles, and deduplicates identical `HANDLE` values. Redirected invocations such as `2>&1` (where stdout and stderr share one handle) therefore avoid `ERROR_INVALID_PARAMETER` (`87`) from `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)`. In Session 0 contexts where restricted console handles reject inheritance, `LaunchWorker` retries with `bInheritHandles = FALSE` so unrelated parent handles are not inherited.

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
        Parent->>Parent: RequireSystemWithTcb (When Mutating Token)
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

## CLI Dispatch, Exit Contract, and JSON Envelopes

### Process Exit Code Contract

Every `esptool` invocation (except `call-one --raw-exit`, which returns the raw 32-bit `HRESULT` for per-export child fault classification) terminates with one of three exit codes defined in `Commands.h`:

| Meaning | Exit Code | Condition |
|---|---|---|
| Success | `0` | Command succeeded (`--help` and `-h` also return `0`; `monitor` returns `0` when at least one notification arrives by default, when no notifications arrive under `--expect-zero`, or unconditionally after a clean pump under `--allow-zero`). |
| Runtime Error | `1` | Runtime failure: privilege or token-mutation failure, `\EspFilterPort` registration or connection error, kernel rule refusal or partial install, `monitor` notification expectation mismatch (no events by default, or any event under `--expect-zero`), IPC transport error, failing `HRESULT` on `call-one`, or SEH fault during `exercise`. |
| Invalid Arguments / Load Error | `2` | Usage or load failure: unknown command or flag, invalid boolean `--flag=<value>` (only `true`, `1`, `false`, or `0` accepted), mutually exclusive flag combinations, malformed GUID or `--state-callback` spec, retail MVI gate mismatch, missing or malformed `--rules` XML document, unknown export name on `call-one` or `ipc call-one`, or `espclient.dll` load failure. |

The parser rejects five mutually exclusive flag combinations with exit `2`: `--no-provision` with `--force-provision` or `--permission`; `--force-provision` with `--permission none`; `--no-hop` with `--force-hop`; `--expect-zero` with `--allow-zero`; and `--context-set` with `--context-remove`.

`DispatchCommand` runs `ValidateUsageBeforeHop` before calling `QueryProvisioningContext` or `HopToWorker`, ensuring static argument and XML validation errors always exit `2` in the parent process without spawning a child worker.

### CommandEnvironment Dependency-Injection Seam

`cli::CommandEnvironment` (`src/cli/Commands.h`) decouples command dispatch from host process state, Win32 worker creation, and `espclient.dll` loading through seven optional `std::function` hooks (default-constructed members route to production implementations via `cli::Dispatch`):

| Hook | Production Target | Purpose |
|---|---|---|
| `provisioning_probe` | `QueryProvisioningContext()` | Supplies synthetic `SYSTEM`, `SeTcbPrivilege`, AM-PPL, Code Integrity test-signing, and `WESP://Permission` snapshots. |
| `launch_worker` | `process::LaunchWorker` | Intercepts parent-to-worker hops for offline dispatch tests. |
| `esp_api_factory` | `esp::EspApi::Load` | Supplies an in-memory `esp::EspApi` populated via `EspApi::BindExport` without calling `LoadLibraryExW`. |
| `prepare_process` | `PrepareThisProcess` | Overrides token-claim stamping and clearing. |
| `require_tcb` | `ppl::RequireSystemWithTcb` | Overrides the `SYSTEM` + `SeTcbPrivilege` gate during offline tests. |
| `service_foreground` / `service_foreground_timed` | `ppl::RunForeground` (3-arg and 4-arg overloads) | Overrides untimed and `--duration <ms>`-timed foreground service loops to test pipe-name, DLL-path, provisioning, and timeout forwarding without blocking. |

### RFC 8259 JsonWriter Envelopes

Passing `--json` suppresses human-oriented `stdout` tables and emits a single RFC 8259 JSON object built by `JsonWriter` (`src/util/JsonWriter.h`):

```json
{
  "ok": true,
  "command": "status",
  "hresult": "0x00000000",
  "data": {}
}
```

`JsonWriter::AppendEscapedStringContent` escapes `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, and all remaining control bytes (`0x00..0x1F` as `\u00xx`). It validates 2-byte, 3-byte, and 4-byte UTF-8 sequences per RFC 3629 (rejecting UTF-16 surrogates `0xED 0xA0..0xBF` and code points above `U+10FFFF`) and replaces ill-formed byte sequences with `\ufffd` (`U+FFFD`). Diagnostic log lines remain on `stderr` or the `--log <path>` UTF-8 file so `stdout` parses under strict JSON decoders (`json.loads` and `ConvertFrom-Json`).

Exit `2` errors (option parse failures, usage errors, invalid `--level` or unreadable `--log`, bad `--dll` loads, missing or malformed `--rules` files, and unknown exports) as well as runtime privilege and IPC pipe errors emit RFC 8259 error envelopes (`"ok": false` with `"error"` inside `"data"`, plus `"usage"` when no command is specified). Passing `--help --json` emits an `"ok": true` envelope (`"command": "help"`) containing the CLI help text under `data.usage` and exits `0`.

## Complete Command Reference

`esptool` exposes 34 direct CLI commands (26 single-verb commands plus `ppl status`, `token status|set|clear`, and `service install|uninstall|run|foreground`) and 25 structured `ipc <subcmd>` opcodes (59 total CLI entry points). Both `--flag value` and `--flag=value` syntax are accepted on all valued options, boolean flags accept bare `--flag` (`true`) or `--flag=true|1|false|0` (rejecting any other value with exit `2`), and `--` terminates option parsing so subsequent tokens are recorded as positional arguments.

### System Inspection and Offline Utilities

#### exports

Lists the 121-entry `EspApi` symbol catalog (120 PE exports plus `_DllMainCRTStartup`, marked as a non-PE entry), resolves each PE export with `GetProcAddress`, and prints arity and resolution counts.

- **Syntax**: `esptool.exe exports [--dll <path>] [--json]`
- **Worker Hop**: No.
- **APIs Invoked**: `LoadLibraryExW`, `GetProcAddress`.
- **Output Anatomy**:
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

#### status

Displays the loaded `espclient.dll` path, resolved PE export count (120 of 120), caller account (`SYSTEM` or `not-SYSTEM`), elevation, `SeTcbPrivilege` state, `PS_PROTECTION` level, `WESP://Permission` (`WESP_CLAIMS_V1`) token state, Code Integrity options (`testsigning`, `ci`, `hvci`), Secure Boot state, and IFEO `WespPermissions` state plus OS build compatibility note. Accepts optional `--ifeo-tag <exe>:<1|2|clear>` before capturing the snapshot.

- **Syntax**: `esptool.exe status [--dll <path>] [--ifeo-tag <exe>:<1|2|clear>] [--json]`
- **Worker Hop**: No.
- **Output Anatomy**:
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

#### capabilities

Connects a client session and queries `EspGetEventCapabilities(Client, EventType, &Capabilities)` across all 46 active sparse event types (or a single event selected by numeric ID or symbolic name via `--event`), decoding capability bits `0x01` (`MONITOR`), `0x02` (`BLOCK`), `0x04` (`ALLOW`), `0x08` (`NOTIFY_ON_COMPLETION`), and `0x10` (`MODIFY`).

- **Syntax**: `esptool.exe capabilities [--event <id|name>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspRegisterClient`, `EspConnectClient`, `EspGetEventCapabilities`, `EspDisconnectClient`, `EspUnregisterClient`.
- **Output Anatomy**:
  ```text
  capability 1000 ProcessCreate                    0x03 MONITOR|BLOCK
  capability 2000 FoCreate                         0x1B MONITOR|BLOCK|NOTIFY_ON_COMPLETION|MODIFY
  capability 3007 FsQueryOpenFile                  0x19 MONITOR|NOTIFY_ON_COMPLETION|MODIFY
  capability 9000 BootLoadDriver                   0x07 MONITOR|BLOCK|ALLOW
  ```

#### match-pattern

Evaluates `EspStringMatchesPattern` offline without opening an `\EspFilterPort` session. Initializes 16-byte `ESP_UNICODE_STRING` inputs via `EspInitUnicodeString` while normalizing zero-length strings to `{0, 0, 0, nullptr}` and zeroing padding bytes `+2..+7` (avoiding `EspStringMatchesPattern` / `EspRsStringMatchesPattern` `0x80070057` rejection on empty strings).

WESP pattern matching (`EspRsStringMatchesPattern` in `espclient.dll`) is case-sensitive by default and supports `*` (unbounded wildcard), `*{N}` (bounded path-separator wildcard matching substrings crossing at most `N` [`0..65535`] path separators `\` or `/`), `?` (single-character wildcard), and `|` as a literal escape prefix (`|*`, `|?`, `||`), not regex alternation. Passing `--ignore-case` lowercases both pattern and input under `LOCALE_NAME_INVARIANT` via `LCMapStringEx` prior to evaluation.

- **Syntax**: `esptool.exe match-pattern --pattern <wesp_glob> --input <text> [--ignore-case] [--json]`
- **Worker Hop**: No.
- **APIs Invoked**: `EspInitUnicodeString`, `EspStringMatchesPattern`.
- **Output Anatomy**: `matched=true` or `matched=false`.

### Session, Client, and Queue Lifecycle

#### connect

Registers a client identity (default random GUID, or explicit `--guid` / `--mvi-guid`, `--client-name`, `--altitude`), connects to `\EspFilterPort`, creates an asynchronous event queue, connects a notification callback, allocates and arms one notification buffer, and tears down cleanly in reverse order.

- **Syntax**: `esptool.exe connect [--client-name <name>] [--altitude <alt>] [--guid <guid>] [--mvi-guid[=<guid>]] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspRegisterClient`, `EspConnectClient`, `EspCreateEventQueue`, `EspConnectEventQueueWithCallback`, `EspAllocateEventNotification`, `EspArmEventNotification`, `EspDisconnectEventQueue`, `EspCloseEventQueue`, `EspFreeEventNotification`, `EspDisconnectClient`, `EspUnregisterClient`.

#### clients

Enumerates registered client GUIDs via `EspEnumerateRegisteredClients` (default) or active connected clients only via `--connected` (`EspEnumerateConnectedClients`). When `--descriptor` or `--guid <guid>` is supplied, calls `EspQueryClientDescriptor` for each GUID and prints `name` and `altitude`, releasing returned buffers through `UniqueEspBuffer` (`EspFreeMemory`).

- **Syntax**: `esptool.exe clients [--connected] [--descriptor] [--guid <guid>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspEnumerateRegisteredClients`, `EspEnumerateConnectedClients`, `EspQueryClientDescriptor`, `EspFreeMemory`.
- **Output Anatomy**:
  ```text
  connected-clients 1
  client {391d246d-f7bc-dd43-894a-0ab429fa8dad} name="esptool-service" altitude="462180"
  ```

#### queues

Enumerates event queue GUIDs via `EspEnumerateEventQueueIds` across queue lifetimes `1..3` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), or a single lifetime when `--lifetime <1..3>` is set. Passing `--guid <client-guid>` (or `--rules <xml>` containing `<client guid="..."/>`) reattaches via `ConnectExisting` without unregistering the client on disconnect. Passing `--clear-queue` opens each enumerated queue (or creates and clears a fresh queue when unattached) and invokes `EspClearEventQueue`.

- **Syntax**: `esptool.exe queues [--guid <client-guid>] [--queue-guid <guid>] [--lifetime <1..3>] [--clear-queue] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspConnectClient`, `EspEnumerateEventQueueIds`, `EspOpenEventQueue`, `EspClearEventQueue`, `EspCloseEventQueue`, `EspFreeMemory`.

#### open-queue

Opens an event queue by GUID via `EspOpenEventQueue`. When invoked with `<queue-guid>` or `--guid <client-guid>`, reattaches or connects a client session, opens the target queue (or discovers the first enumerated queue across lifetimes `1..3`), optionally runs `EspClearEventQueue` (`--clear-queue`), and closes the handle. Without arguments, runs a two-session probe that creates a queue on session 1, reads its GUID via `EspGetEventQueueId`, and opens that GUID via `EspOpenEventQueue`.

- **Syntax**: `esptool.exe open-queue [<queue-guid>] [--queue-guid <guid>] [--guid <client-guid>] [--lifetime <1..3>] [--clear-queue] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspCreateEventQueue`, `EspGetEventQueueId`, `EspEnumerateEventQueueIds`, `EspOpenEventQueue`, `EspClearEventQueue`, `EspCloseEventQueue`.

#### unregister

Unregisters one client GUID (`--guid <guid>`) or all disconnected client registrations (`--all`) via `EspUnregisterClient`. Connected clients holding open port handles return `0x8007139F` (`ERROR_INVALID_STATE`) and remain active.

- **Syntax**: `esptool.exe unregister (--guid <guid> | --all) [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **APIs Invoked**: `EspEnumerateRegisteredClients`, `EspUnregisterClient`, `EspFreeMemory`.

### Rule Deployment and Telemetry Management

#### rules

Parses an `<esptool>` XML document, opens or reattaches a client session, ensures an event queue with escalated lifetime (`DocumentRequiredQueueLifetime`) when any rule requires telemetry, compiles collections, filters, modifications, bindings, and context writes, and submits top-level rules via `EspCreateRule` and `EspUpdateRules`.

When `--guid`, `--add-or-replace`, or `--replace-all` matches an existing client GUID, `esptool` reattaches instead of registering a new client. If both `--guid` and `--queue-guid` are supplied on reattach, `esptool` tries `EspOpenEventQueue` first to reuse an existing persisted or boot queue and falls back to `EspCreateEventQueue` only on `ERROR_NOT_FOUND` (`0x80070490`). Direct rule-ID mutations also work without `--rules` when `--guid <client-guid>` is paired with `--remove-rule`, `--enable-rule`, or `--disable-rule`.

- **Syntax**: `esptool.exe rules --rules <path.xml> [--add-or-replace] [--replace-all] [--duration <ms>] [--max <count>] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--clear-queue] [--fresh] [--guid <guid>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **Key Options**:
  - `--add-or-replace`: Submits rules with `ESP_RULE_UPDATE_TYPE_ADD_OR_REPLACE` (`UpdateType = 2`) instead of `ADD` (`1`) and skips the initial `EspRemoveAllRulesForClient` call.
  - `--replace-all`: Passes `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (`0x1`) on the first committed `EspUpdateRules` batch to atomically replace prior client rules.
  - `--duration <ms>`: Holds the session active for `<ms>` milliseconds, pumping notifications when queue-backed rules are present or sleeping while in-path `BLOCK` / `MODIFY` rules intercept operations.
  - `--iocp`: Pumps notifications via `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` and `GetQueuedCompletionStatus`.
  - `--queue-guid <guid>`, `--max-workers <n>`, `--queue-buffers <1..1024>`: Supply an explicit `ESP_EVENT_QUEUE_DESCRIPTOR.Id`, set `MaxWorkerThreadCount` (`0` = core count, `1` = serial callback delivery) on callback/IOCP connection, and pre-arm `1..1024` concurrent notification buffers (`EspSession::ArmNotifications`).
  - `--state-callback <mem[:rec]>`: Registers `EspSetEventQueueStateChangeCallback` with memory threshold `<mem>` (`1..99`) and recovery threshold `<rec>` (`1..98` with `<rec> < <mem>`; single-value shorthand requires `2..99` and defaults to `mem / 2`), matching `wesp.sys` Connect Opcode `6` validation bounds.
  - `--fresh`: Unregisters leftover disconnected clients (including clients with persisted rules when `--fresh` is explicit) before connecting.
  - `--enforce-compat` / `--bypass-eventtype`: Deprecated compatibility no-op flags; stock `espclient.dll` natively supports `Action = 5` (`BLOCK`) with `EventModify.Type = 0`.

#### persist-rules

Installs an `<esptool>` XML document with persisted rule lifetime (`ESP_RULE_LIFETIME_PERSISTED = 3`, preserving explicit `PERSISTED_EARLY_BOOT = 4` rules). It checks effective Tier 0 (`full`) capability up front, creates a `PERSISTED` (`Lifetime = 3`) event queue when any rule requires notifications, suppresses `EspUnregisterClient` on disconnect so rules and client state survive process exit, and confirms installed counts via `EspEnumerateRuleIds` across lifetimes `3` and `4`.

- **Syntax**: `esptool.exe persist-rules --rules <path.xml> [--add-or-replace] [--replace-all] [--fresh] [--guid <guid>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.

#### enum-rules

Enumerates top-level rule GUIDs and counts for a connected or reattached (`--guid <client-guid>`) client via `EspEnumerateAllRulesForClient` (which returns a flat array of top-level rule GUIDs, excluding child subrules) and per-lifetime `EspEnumerateRuleIds` across lifetimes `1..4` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`, `4 = PERSISTED_EARLY_BOOT`), or a single lifetime when `--lifetime <1..4>` is specified.

- **Syntax**: `esptool.exe enum-rules [--guid <client-guid>] [--lifetime <1..4>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.

#### remove-rules

Removes rules for a connected or reattached (`--guid <client-guid>`) client: calls `EspRemoveAllRulesForClient` by default (or `--all-client`), calls `EspRemoveRulesForClient(Client, Lifetime)` when `--lifetime <1..4>` is specified, or removes specific comma-separated rule GUIDs via `EspUpdateRules` (`UpdateType = 3`, `ESP_RULE_UPDATE_TYPE_REMOVE`) when `--rule-id <guid[,...]>` or `--remove-rule <guid[,...]>` is passed.

- **Syntax**: `esptool.exe remove-rules [--guid <client-guid>] [--lifetime <1..4>] [--all-client] [--rule-id <guid[,...]>] [--json]`
- **Worker Hop**: Eligible when token mutation is required.

#### enable-rule, disable-rule, and delete-rule

Reattach to an existing client (`--guid <client-guid>`, preserving client registration on disconnect) and submit 24-byte `ESP_RULE_UPDATE_ENTRY` arrays containing 16-byte rule GUIDs at offset `+8` to `EspUpdateRules`.

- **Syntax**:
  - `esptool.exe enable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_ENABLE` (`UpdateType = 4`), clearing `ESP_RULE_FLAGS_DISABLED` (`0x1`) on installed rules.
  - `esptool.exe disable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_DISABLE` (`UpdateType = 5`), suspending evaluation of installed rules without removing them.
  - `esptool.exe delete-rule --guid <client-guid> --rule-id <guid[,...]> [--json]`: Submits `ESP_RULE_UPDATE_TYPE_REMOVE` (`UpdateType = 3`), deleting individual rules by GUID without tearing down sibling rules.
- **Worker Hop**: Eligible when token mutation is required.

#### monitor

Installs an `<esptool>` XML document (reusing the same `--guid` + `--queue-guid` queue-reattach behavior as `rules`) and pumps notifications via callback (`EspConnectEventQueueWithCallback`) or IOCP (`--iocp`, `EspConnectEventQueueWithIocp`) until `--duration <ms>` (default 5000) elapses or `--max <count>` (default 10) notifications arrive.

For each event, `monitor` executes any attached `<query>` recipes via `QueryFromNotification`, completes and rearms the notification buffer, and reports per-rule hit tallies (`rule-hits` in plain text, `by_rule` in `--json`). By default, `monitor` exits `0` when at least one notification arrives and `1` on timeout with no events; `--expect-zero` inverts this condition, while `--allow-zero` exits `0` regardless of notification count (the two flags are mutually exclusive).

- **Syntax**: `esptool.exe monitor --rules <path.xml> [--guid <guid>] [--duration <ms>] [--max <count>] [--expect-zero | --allow-zero] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--fresh] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **Output Anatomy**:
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
  rule-hits {70200001-0000-4000-8000-000000000001} name="proc-create-monitor" event=1000 hits=1
  ```

### Object References, Property Queries, Collections, and Context Keys

WESP exposes 21 object reference and view exports plus 15 property-query exports. `esptool` wraps reference handles in RAII `ObjectReference` wrappers (`EspSession.h`, `EspRefAbi.h`, `EspRefs.cpp`), unwraps `ESP_EVENT_OBJECT` views via `EspGetEventObjectFromReference`, inspects 14 `EspEventObjectType` codes (`1..14`) and 64-bit object IDs, and decodes all 33 `ESP_VARIANT_TYPE` layouts (`EspPropertyDecode.h`).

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

#### refs

Creates an `ESP_EVENT_OBJECT_REFERENCE` from natural keys or a live notification, unwraps its `ESP_EVENT_OBJECT` view, and optionally duplicates the reference, probes property support, queries properties, or exercises object context keys.

- **Syntax**: `esptool.exe refs <kind> [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--file-id <hex32> --volume <guid>] [--stream <name>] [--name <desktop>] [--event-id <id>] [--properties <list>] [--supported <all|list>] [--duplicate] [--context-set] [--context-remove] [--context-enum] [--context-key <id>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>] [--from-notify [--rules <path>]]`
- **Worker Hop**: Eligible when token mutation is required.

Standalone constructor kinds cover 13 kinds across 15 standalone `EspCreate*Reference*` exports (the 16th constructor, `EspCreateEventObjectReference`, promotes live notification views via `--from-notify`):

| Standalone Kind | `EspCreate*Reference*` Export(s) |
|---|---|
| `process` | `EspCreateProcessReference` |
| `thread` | `EspCreateThreadReference` |
| `process-token` / `token` | `EspCreateProcessTokenReference` |
| `thread-token` (`token --tid`) | `EspCreateThreadTokenReference` |
| `file` | `EspCreateFileReferenceByPath`, `EspCreateFileReferenceById` |
| `stream` / `filestream` | `EspCreateFileStreamReferenceByPath`, `EspCreateFileStreamReferenceById` |
| `registry` / `registry-key` | `EspCreateRegistryKeyReference` |
| `volume` | `EspCreateVolumeReference` |
| `disk` | `EspCreateDiskReference` |
| `desktop` | `EspCreateDesktopReference` |
| `pipe` | `EspCreatePipeReference` |
| `mailslot` | `EspCreateMailslotReference` |
| `event` | `EspCreateEventObjectReferenceById` (`--event-id`) |

Notification-scoped kinds (`fileobject` [`TypeCode = 4`], `registry-key-object` [`TypeCode = 9`], and `ktm` [`TypeCode = 11`]) do not expose standalone `EspCreate*Reference*` exports; `--from-notify` promotes their embedded `ESP_EVENT_OBJECT` views (or any live notification object view) directly from a notification payload via `EspCreateEventObjectReference` in `QueryFromNotification`.

Path, file-ID, and build-specific contracts:

- **Path Descriptors and Prefix Expansion**: `MakePathDescriptor` (`EspRefAbi.h`) builds the 24-byte `ESP_FILE_PATH_DESCRIPTOR` (`+0 Type`, `+8 Path` `ESP_UNICODE_STRING`), selecting `Type = 2` (`NT`) for `\Device\...`, `\Registry\...`, `\??\...`, and `\DosDevices\...` paths and `Type = 1` (`DOS`) otherwise. Both `refs` and `query` expand `$nt:` and `$reg:` prefixes via `ExpandFilterValue` before descriptor construction (see [Path Prefix Expansion](#path-prefix-expansion)).
- **Pipe and Mailslot Paths**: Pipe and mailslot references accept both DOS (`Type = 1`, `\\.\pipe\...`, `\\.\mailslot\...`) and NT (`Type = 2`, `\Device\NamedPipe\...`, `\Device\Mailslot\...`) paths. `Esp::EnsureNtPath` passes `Type = 2` paths through unchanged and converts `Type = 1` paths via `RtlDosPathNameToNtPathName_U_WithStatus`, returning `0x8007007B` (`ERROR_INVALID_NAME`) on invalid DOS-to-NT syntax under `Type = 1`, while `wesp.sys`'s pipe stream lookup (`EspFltLookupPipeStreamId`) accepts both `\device\namedpipe\` and `\??\pipe\`.
- **Registry and Desktop Paths**: Registry references accept `HKLM\...` and `HKU\...` DOS hive paths (other DOS prefixes such as `HKCU`, `HKCR`, or `HKEY_LOCAL_MACHINE` fail in `Esp::EnsureNtRegistryPath` with `0x800700A1`) as well as `\Registry\Machine\...` NT paths. Desktop references accept bare names such as `Default` (`S_OK`) and reject window-station-qualified spellings such as `WinSta0\Default` (`0x800700A1`).
- **File-ID References**: `--file-id <hex32> --volume <guid>` constructs a 24-byte `FILE_ID_DESCRIPTOR` (`dwSize = 24`, `Type = 2` `ExtendedFileIdType`, 128-bit `FILE_ID_128` at `+8`). `CreateStreamByIdReference` (`EspRefs.cpp`) validates `dwSize == 24`, `Type == 2`, and a non-null `VolumeGuid` before calling `EspCreateFileStreamReferenceById` because `espclient.dll` omits the early `E_INVALIDARG` check present in `EspCreateFileReferenceById` when `Type != 2` and would otherwise transmit 16 zero bytes.
- **Disk Lookup Across Builds `29712` and `29728.1002`**: On Build `10.0.29712`, `wesp.sys` (`EventObjectManager::get_event_object_by_key`) routes `EspCreateDiskReference` through `EspFltGetVolumeFromName` and `FltGetDiskDeviceObject`. Passing a raw physical drive path such as `\Device\Harddisk0\DR0` therefore fails with `STATUS_FLT_VOLUME_NOT_FOUND` (`0x80070015` `ERROR_NOT_READY`), and `esptool` prints a diagnostic hint on `stderr` advising a mounted volume path (`C:` or `\Device\HarddiskVolume4`). On Build `10.0.29728.1002`, `EspCreateDiskReference` accepts both mounted volume paths and raw physical drive paths (`\\.\PhysicalDrive0` and `\Device\Harddisk0\DR0`, returning `S_OK`).
- **Additional Operations**: `--duplicate` calls `EspDuplicateEventObjectReference` and closes the duplicated handle via `EspCloseEventObjectReference`; `--context-set` and `--context-enum` call `EspSetEventObjectContextKey` (40-byte `ESP_CONTEXT_KEY_UPDATE`) and `EspEnumerateAllEventObjectContextKeys` (32-byte `ESP_CONTEXT_KEY_INFO`, released via `UniqueEspBuffer`).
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

#### query

Executes live property queries (`EspQuery*Properties`) and property capability probes (`EspIs*PropertySupported`) across all 16 WESP object families.

- **Syntax**: `esptool.exe query [--kind <family>] [--properties <id|name|context:k,...>] [--supported <all|id|name,...>] [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--file-id <hex32>] [--volume <guid>] [--stream <name>] [--name <desktop>] [--event-id <id>] [--guid <client-guid>] [--duplicate] [--context-*] [--from-notify [--rules <path>]] [--json]`
- **Worker Hop**: Eligible when token mutation is required.
- **Execution Modes**:
  - **Count-`0` Export Sweep (No `--kind`)**: Invokes all 15 `EspQuery*Properties` exports with a count of `0` to test export linkage and session dispatch.
  - **Targeted Family Query (`--kind <family>`)**: Accepts all 16 canonical families (`client`, `desktop`, `disk`, `event`, `fileobject`, `file`, `filestream`, `ktm`, `mailslot`, `pipe`, `process`, `registry-key-object`, `registry`, `thread`, `token`, and `volume`). Passing `--kind client --guid <client-guid>` reattaches to the target registered client via `ConnectExisting` (preserving registration on disconnect) before invoking `EspQueryClientProperties` or `EspIsClientPropertySupported`.
  - **Property Specifiers (`--properties`)**: Accepts numeric IDs (`6,20`), symbolic schema names and aliases (see [PropertySchema and Official Property Catalog](#propertyschema-and-official-property-catalog)), and correlation keys (`context:1`, encoded by setting bit 31 [`0x80000000`] via `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY`). Returned buffers are wrapped in `UniqueEspBuffer` (`EspFreeMemory`) and formatted through `EspPropertyDecode` across all 33 `ESP_VARIANT_TYPE` codes.
  - **Capability Probe (`--supported`)**: Passing `--supported all` (or any `--supported <list>` without `--properties`, `--duplicate`, or context-key flags) iterates schema property IDs defined for `<family>` in `EspFilterSchema.h` and invokes `EspIs*PropertySupported` directly on the session without requiring a live object reference handle across all 16 families (including `event`, `fileobject`, `registry-key-object`, and `ktm`).

#### collections

Creates, populates, opens, enumerates, and removes in-kernel value sets referenced by ROBDD collection comparands.

- **Syntax**: `esptool.exe collections [--type <1|2|3>] [--collection-lifetime <1|2|3>] [--collection-id <guid>] [--collection-string-flags <0..3>] [--no-pattern-match] [--case-sensitive] [--collection-add <val>]... [--collection-remove <val>]... [--replace-all] [--enum-ids [--all-client]] [--open] [--guid <client-guid>]`
- **Worker Hop**: Eligible when token mutation is required.
- **ABI Contract (28-Byte `ESP_COLLECTION_DESCRIPTOR`)**:
  - `+0..+15`: `CollectionId` (`GUID`, zero-initialized to request kernel GUID generation or populated explicitly via `--collection-id`).
  - `+16`: `CollectionType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`).
  - `+20`: `Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`; honored on creation and `EspEnumerateCollectionIds`).
  - `+24`: `StringFlags` (`0x1 = CASE_SENSITIVE` via `--case-sensitive`, `0x2 = SUPPORT_PATTERN_MATCH` cleared via `--no-pattern-match`, or explicit `--collection-string-flags <0..3>`; `EspRsSendCreateCollection` zeroes `StringFlags` when `CollectionType != 2`, and `esptool` passes `0` for non-string collections).
  - For `CollectionType = 1`, `wesp.sys` `IntegerCollection` stores and compares unsigned `UINT64` values, `collections --type 1 --json` serializes enumerated entries as unsigned `UINT64` JSON numbers, and integer inputs follow the unsigned/two's-complement parsing rules in [18 ESP_COMPARISON_TYPE Encoders and Path Expansion](#18-esp_comparison_type-encoders-and-path-expansion).
- **Key Options and Update ABI**: `EspUpdateCollection` submits 24-byte `ESP_COLLECTION_UPDATE_ENTRY` records (`1 = ADD`, `2 = REMOVE`) with optional `ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING = 0x1` (`--replace-all`). Repeatable `--collection-add` and `--collection-remove` flags accept integer, UTF-16 string, and hex/IP binary entries. Passing `--guid <client-guid>` reattaches via `ConnectExisting` to inspect, reopen, or mutate collections across invocations.
- **APIs Invoked**: `EspCreateCollection`, `EspOpenCollection`, `EspCloseCollection`, `EspGetCollectionId`, `EspGetCollectionType`, `EspUpdateCollection`, `EspEnumerateCollectionEntries`, `EspEnumerateCollectionIds`.

#### context

Sets, modifies, removes, and enumerates client-scoped correlation context keys on an active or reattached WESP client session.

- **Syntax**: `esptool.exe context [--guid <client-guid>] [--context-set] [--context-remove] [--context-enum] [--context-key <0..0x7FFFFFFF>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>]`
- **Worker Hop**: Eligible when token mutation is required.
- **ABI Contract**: `EspSetClientContextKey` submits 40-byte `ESP_CONTEXT_KEY_UPDATE` records (`+0 Key`, `+4 Lifetime`, `+8 Operation` `1..5`, `+12 Flags = 0`, `+16 NumericModifyOp` `0..9`, `+20 ValueType` `0..4`, `+24 Value` 16-byte `ESP_CONTEXT_KEY_VALUE`), supporting `UINT64`, `UNICODE_STRING`, and `BINARY` payloads plus all 9 numeric `modify` transforms (`div` and `mod` reject `0`). `EspEnumerateAllClientContextKeys` returns 32-byte `ESP_CONTEXT_KEY_INFO` arrays (`+0 Key`, `+4 Lifetime`, `+8 ValueType`, `+16 Value`) owned by `UniqueEspBuffer`. When no explicit `--context-*` mutation flag is passed, `context` runs the default set-and-enumerate sequence.

### Diagnostic Sweeps and Raw Execution

#### exercise

Sweeps all 120 PE exports in `espclient.dll` (121 `EspExports.inc` rows including non-PE `_DllMainCRTStartup`) with ABI-classified probe inputs and `__try`/`__except` SEH protection (`EspExercise.cpp`).

- **Syntax**: `esptool.exe exercise [--isolated]`
- **Worker Hop**: Eligible when token mutation is required.
- **Execution Modes**:
  - **In-Process (Default)**: Connects one `EspSession`, invokes each resolved export sequentially with valid ABI probe inputs (such as `(PCWSTR, ESP_UNICODE_STRING*)` for `EspInitUnicodeString` and valid `const ESP_UNICODE_STRING*` values for `EspStringMatchesPattern`), and closes every probe handle, buffer, and IOCP handle before returning. Before releasing unarmed `0x1010`-byte notification buffers from `EspAllocateEventNotification` via `EspFreeEventNotification`, `esptool` defensively zeroes internal pointer slot `+88` (even though stock `espclient.dll` already zero-initializes it).
  - **Per-Export Child Isolation (`--isolated`)**: `RunIsolated()` skips opening a parent `EspSession` so the parent process holds no `\EspFilterPort` registrations while spawning 120 `--worker ... --raw-exit call-one <name>` child processes, avoiding altitude and session collisions.
- **Output Anatomy**:
  ```text
  export                                       arity  resolved   invoked      result     detail
  _DllMainCRTStartup                           3      unresolved not-invoked  0x00000000 S_OK
  EspAllocateEventNotification                 0      resolved   invoked      0x00000000 S_OK
  ...
  total 121, resolved 120, invoked 120, ok 32, failed 88, faulted 0
  ```

#### call-one

Invokes a single `espclient.dll` export by exact symbol name using the same ABI-classified probe harness as `exercise`.

- **Syntax**: `esptool.exe call-one <export_name> [--raw-exit]`
- **Worker Hop**: Eligible when token mutation is required.
- **Exit Code Contract**: Under standard CLI invocation, `call-one` follows the global `0`/`1`/`2` contract (`0` when the export resolves, executes without an SEH fault, and returns a succeeding `HRESULT`; `1` on an SEH fault or failing `HRESULT`; `2` on a missing or unknown export name). Passing `--raw-exit` (also accepted by `ipc call-one`) returns the raw 32-bit `HRESULT` exit code directly for `exercise --isolated` parent-child harvesting.

### Trust, Privilege, and IFEO Utilities

#### trust

Inspects host Code Integrity, Secure Boot, `PS_PROTECTION`, `WESP://Permission` token claims, and IFEO `WespPermissions` state, optionally applies an `--ifeo-tag` mutation, and tests live `EspRegisterClient` + `EspConnectClient` admission (`--mvi-guid`).

- **Syntax**: `esptool.exe trust [--mvi-guid[=<guid>]] [--ifeo-tag <exe>:<1|2|clear>] [--permission <1|2|full|restricted|none>]`
- **Worker Hop**: Eligible when token mutation is required.

#### ppl

Queries `NtQueryInformationProcess(ProcessProtectionInformation)` on the current process and reports the raw `PS_PROTECTION` level byte (`0x31` = `ProtectedLight/Antimalware`, `0x39` = `Antimalware` with audit bit `0x08`), type, signer, audit flag, and `IsAntimalwareLight()` (`(level & 0xF7) == 0x31`).

- **Syntax**: `esptool.exe ppl status`
- **Worker Hop**: No.

#### token

Inspects or mutates the `WESP://Permission` security attribute (16-byte `WESP_CLAIMS_V1`) on the current primary token.

- **Syntax**:
  - `esptool.exe token status` (read-only; runs unprivileged without `SYSTEM` or `SeTcbPrivilege`).
  - `esptool.exe token set [--permission <full|restricted|monitoring|1|2>]` (requires `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege`).
  - `esptool.exe token clear` (removes `WESP://Permission`; requires `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege`).
- **Worker Hop**: No (`token set` and `token clear` mutate the caller's primary token directly).

#### provision

Verifies `NT AUTHORITY\SYSTEM` identity and `SeTcbPrivilege` (`RequireSystemWithTcb`), stamps `WESP://Permission` (`1` or `2`) onto the active process token, and emits post-stamp claim diagnostics.

- **Syntax**: `esptool.exe provision [--permission <full|restricted|1|2>]`
- **Worker Hop**: Eligible (runs inside a child worker by default to isolate token mutation unless `--no-hop` is passed).

#### ifeo-tag

Configures or removes the `.9818+` IFEO `WespPermissions` `REG_DWORD` value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>` (see [IFEO WespPermissions Inspection and Debug Tagging](#ifeo-wesppermissions-inspection-and-debug-tagging) for build compatibility notes).

- **Syntax**: `esptool.exe ifeo-tag <exe>:<1|2|clear>` (or `--ifeo-tag <exe>:<1|2|clear>`)
- **Worker Hop**: No (requires Registry write access to `Image File Execution Options`).

### Windows Service and Named-Pipe IPC Infrastructure

`ProtectedService` (`ProtectedService.h`, `ProtectedService.cpp`) and `PipeServer` / `PipeClient` (`PipeChannel.h`, `PipeChannel.cpp`) provide a persistent `NT AUTHORITY\SYSTEM` service host and an authenticated named-pipe RPC channel (`\\.\pipe\<name>`, default `esptool`).

```mermaid
sequenceDiagram
    autonumber
    actor Client as esptool ipc <subcmd>
    participant Pipe as \\.\pipe\esptool (12 Standby Instances)
    participant Server as PipeServer (TokenUser SDDL DACL)
    participant Service as ProtectedService (Session Mutex)
    participant Kernel as espclient.dll / wesp.sys

    Service->>Server: Start(PipeName): Create Instance 0 (FIRST_PIPE_INSTANCE) + 11 Standby Instances
    Service->>Kernel: Background Connect Thread: Connect() + CreateQueue() under Session Mutex
    Client->>Pipe: CreateFileW (Byte Mode)
    Server->>Server: Pop Front Instance, Replenish Standby Pool to 12
    Client->>Server: Framed Request (Len + (RequestKind | 0x80000000) + Header + Payload + Wire v2 Options)
    Server->>Service: HandleServiceRequest(Request)
    Service->>Kernel: Acquire Session Mutex and Dispatch Operation
    Kernel-->>Service: Result + Captured Output
    Service-->>Server: Framed Response (Len + int32 Status + Payload)
    Server-->>Client: Overlapped WriteFile + FlushFileBuffers
    Client->>Client: Render Plain Text or --json Envelope
```

#### Hardened PipeServer Architecture

`PipeServer` eliminates named-pipe race windows, remote SMB exposure, DACL lockouts under foreground elevation, and dangling stack `OVERLAPPED` hazards:

- **Instance Zero Ownership and Remote Rejection**: Instance `0` is created with `FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE` and pipe mode `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS` (64 KiB inbound and outbound buffers, 4 MiB maximum frame size). If another process already owns the pipe name, `Start()` fails immediately.
- **`TokenUser`-Aware SDDL DACL (`BuildPipeSddlForCurrentProcess`)**: Queries `OpenProcessToken` + `GetTokenInformation(TokenUser)`. When running as `NT AUTHORITY\SYSTEM` (`S-1-5-18`), the DACL is `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. When running in `service foreground` under a non-`SYSTEM` interactive user, `(A;;GA;;;<TokenUserSid>)` is appended so same-user `ipc` clients connect without `ERROR_ACCESS_DENIED`.
- **12-Instance FIFO Standby Pool**: `Start()` pre-creates 12 listening handles in its FIFO standby pipe pool. On each `ServeOne()` iteration, the server pops the front handle, replenishes the standby pool back to 12 before serving the client, and pushes timed-out listening instances back to the front of the pool without calling `ReadFile` on an unconnected pipe.
- **Safe Overlapped Cancellation (`CancelAndDrainOverlapped`)**: Every timeout or stop wakeup on `ConnectNamedPipe`, `ReadFile`, or `WriteFile` executes `CancelIoEx(pipe, &overlapped)` followed by a blocking `GetOverlappedResult(pipe, &overlapped, &transferred, TRUE)` drain before the stack frame unwinds.

#### ProtectedService Lifecycle and Concurrency

`ProtectedService` serializes the background startup connection thread (`EspSession::Connect` plus pre-created `EspSession::CreateQueue()`), per-request `HandleServiceRequest` callbacks, and main-thread shutdown (`Disconnect()`) under a single session mutex. Both the optional foreground duration-timer thread and the startup connection thread are joined before `Disconnect()` runs on the main service thread. Service stop requests signal an internal stop event wired into single-pump waits (`PumpNotifications` and `PumpNotificationsIocp`), interrupting active `ipc monitor` (and timed `ipc rules`, `ipc refs --from-notify`, and `ipc query --from-notify`) callback and `--iocp` waits promptly.

The 4 `service` subcommands manage and run the host:

- `esptool.exe service install [--service <name>] [--pipe <name>] [--dll <path>] [--no-provision]`: Registers a `SERVICE_WIN32_OWN_PROCESS` demand-start service under `LocalSystem` whose `ImagePath` (built by `BuildServiceBinaryPathName`) invokes `<esptool.exe> service run --service <name> --pipe <name> [--dll <path>] --log "<exe>.log" [--no-provision]`.
- `esptool.exe service uninstall [--service <name>]`: Sends `SERVICE_CONTROL_STOP` when active and polls `QueryServiceStatusEx` every 100 ms (up to 15,000 ms) until the service reaches `SERVICE_STOPPED` before calling `DeleteService`, preventing `ERROR_SERVICE_MARKED_FOR_DELETE` races on subsequent installs.
- `esptool.exe service run [--service <name>] [--pipe <name>] [--dll <path>]`: SCM dispatcher entry point (`StartServiceCtrlDispatcherW`).
- `esptool.exe service foreground [--pipe <name>] [--dll <path>] [--duration <ms>]`: Runs the same `PipeServer` and `ProtectedService` handler in a foreground console, forwarding the pipe name, DLL path, provisioning flag, and optional `--duration <ms>` timeout to `ppl::RunForeground`. When `--duration` is set, a background timer thread invokes `RequestStop()` upon timeout; a console control handler (`SetConsoleCtrlHandler`) also triggers clean shutdown on `Ctrl+C`, `Ctrl+Break`, console close, and system shutdown events.

#### ipc

Transmits structured requests to `ProtectedService` over `\\.\pipe\<name>`. `PipeClient` enforces the 4 MiB maximum frame size before writing and scales its pipe I/O timeout per command: 15,000 ms default, 180,000 ms for `ipc exercise`, and `clamp(duration_ms + 15,000, 15,000, 3,600,000) ms` for duration-bounded `monitor`, `rules`, `persist-rules`, `query`, `refs`, and `connect` requests.

Wire v2 frames set bit 31 (`0x80000000`) on the 32-bit `RequestKind` field and carry wire version `2`, while `DecodeStructuredBody` remains backward-compatible with wire version `1`:

| Frame Section | Field | Wire Encoding and Contents |
|---|---|---|
| Header | `RequestKind` | `uint32_t` with bit 31 (`0x80000000`) set to mark a structured frame. |
| Header | `WireVersion` | `uint32_t` (`2`; `DecodeStructuredBody` also decodes `1`). |
| v1 Base | Boolean Flags (31 flags) | First `uint32_t` bitmask covering 31 v1 boolean options. |
| v1 Base | Numeric Parameters (4 fields) | Four `uint32_t` values: duration, max notifications, collection type, and collection lifetime. |
| v1 Base | Request Payload | Length-prefixed string emitted first among all string fields (for example, raw XML text for `rules`, `persist-rules`, and `monitor`). |
| v1 Base | String Options (28 fields) | 28 length-prefixed v1 option strings. |
| v2 Tail | Boolean Flags (5 flags) | Second `uint32_t` bitmask (36 boolean flags total): collection string-flag presence, no-pattern-match, case-sensitive, max-workers presence, and queue-buffers presence. |
| v2 Tail | Numeric Parameters (3 fields) | Three `uint32_t` values (7 numeric parameters total): collection string flags, max workers, and queue buffers. |
| v2 Tail | String Options (4 fields) | 4 length-prefixed strings (32 option strings / 33 strings total including payload): context value type, context op, context transform, and queue GUID. |
| v2 Tail | String Vectors (2 vectors) | 2 length-prefixed string vectors for repeatable collection additions and removals. |

- **Syntax**: `esptool.exe ipc <subcmd> [positional-arg] [options]`
- **Worker Hop**: No (`ipc` executes directly under the caller token and delegates privileged work to the service).
- **Complete 25-Opcode `RequestKind` Catalog**:

| Code | Subcommand | Positional / Primary Flags | Service Execution Summary |
|---|---|---|---|
| `1` | `ipc ping` | None | Acquires the service session mutex, checks `espclient.dll` and session readiness, and returns `"pong"`. |
| `2` | `ipc status` | None | Reports service PID, loaded `espclient.dll` path, `PS_PROTECTION`, `WESP://Permission`, IFEO state, and session connection state. |
| `3` | `ipc exports` | None | Reports resolved and total PE export summary counts (`resolved X of Y`) in the service `EspApi` instance. |
| `4` | `ipc exercise` | `[--isolated]` | Runs the 120-export sweep inside the service context against an isolated disposable sub-session so probing does not mutate the persistent service session. |
| `5` | `ipc rules` | `[<rules.xml>] [--rules <path>] [--add-or-replace] [--replace-all] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Reads the local XML file on the client, transmits the XML payload over the pipe, and installs rules on the service session honoring queue and state-callback options. |
| `6` | `ipc connect` | `[--guid <g>] [--client-name <n>] [--altitude <a>] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>]` | Connects or reconnects a service `EspSession`, creates an event queue (honoring `--queue-guid`, `--max-workers`, and `--queue-buffers`), and arms notification buffers. |
| `7` | `ipc persist-rules` | `[<rules.xml>] [--rules <path>] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Installs transmitted XML rules with `ESP_RULE_LIFETIME_PERSISTED` (`3`). |
| `8` | `ipc enum-rules` | `[--guid <g>] [--lifetime <1..4>] [--all-client]` | Enumerates rule GUIDs via `EspEnumerateRuleIds`. |
| `9` | `ipc remove-rules` | `[--guid <g>] [--rule-id <id>] [--lifetime <1..4>] [--all-client]` | Removes targeted or lifetime-scoped rules on the service session. |
| `10` | `ipc monitor` | `[<rules.xml>] [--rules <path>] [--guid <g>] [--duration <ms>] [--max <n>] [--expect-zero \| --allow-zero] [--iocp] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Installs transmitted XML rules (with `EspOpenEventQueue` fallback when reattaching `--guid` + `--queue-guid`), runs a single stop-event-aware notification pump across callback and `--iocp` modes, and returns summary notification counts, installed rule IDs, and per-rule hit tallies (`by_rule` in `--json`). |
| `11` | `ipc clients` | `[--connected] [--descriptor]` | Enumerates registered or connected WESP client GUIDs and optional descriptors. |
| `12` | `ipc queues` | `[--guid <g>] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--clear-queue]` | Enumerates event queue GUIDs and optionally invokes `EspClearEventQueue`. |
| `13` | `ipc open-queue` | `[<queue-guid>] [--queue-guid <g>] [--guid <client-guid>] [--max-workers <n>] [--queue-buffers <n>]` | Opens an existing event queue via `EspOpenEventQueue` and reports `EspGetEventQueueId`. |
| `14` | `ipc unregister` | `[--guid <g>] [--all]` | Unregisters one client GUID or purges all disconnected clients (`--all` skips the service's own active client GUID). |
| `15` | `ipc refs` | `<kind> [natural-key-flags] [--guid <g>] [--properties <list>] [--duplicate] [--context-*] [--from-notify [--rules <path>]]` | Creates an object reference (or captures one from a live notification via `--from-notify`) in the service context and returns decoded view, property, and custom context-key output. |
| `16` | `ipc query` | `[--kind <family>] [--guid <g>] [--properties <list>] [--supported <all\|list>] [--context-*] [--from-notify [--rules <path>]]` | Runs count-`0` sweep, targeted family property/capability/context queries, or `--from-notify` notification-scoped queries in the service. |
| `17` | `ipc collections` | `[--type <1..3>] [--collection-lifetime <1..3>] [--collection-string-flags <0..3>] [--no-pattern-match] [--case-sensitive] [--collection-add <v>] [--collection-remove <v>] [--replace-all] [--enum-ids] [--open]` | Creates, updates, opens, or enumerates collections in the service session, supporting string flags and entry mutations. |
| `18` | `ipc context` | `[--guid <g>] [--context-set] [--context-remove] [--context-enum] [--context-key <id>] [--context-value <val>] [--context-value-type <t>] [--context-op <op>] [--context-transform <tf>] [--context-lifetime <l>]` | Sets, modifies, removes, and enumerates client context keys in the service session across all value types and numeric transforms. |
| `19` | `ipc capabilities` | `[--event <id\|name>]` | Queries `EspGetEventCapabilities` across 46 active events or a single event. |
| `20` | `ipc trust` | `[--mvi-guid[=<g>]]` | Evaluates service trust state and live client connection admission. |
| `21` | `ipc call-one` | `<export_name> [--raw-exit]` | Invokes a single `espclient.dll` export inside the service process against an isolated disposable sub-session; unknown export names exit `2` (unless `--raw-exit` is passed to return the raw `HRESULT`). |
| `22` | `ipc match-pattern` | `--pattern <glob> --input <text> [--ignore-case]` | Evaluates `EspStringMatchesPattern` inside the service process. |
| `23` | `ipc enable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_ENABLE` (`4`) for the specified rule GUIDs (`--json` emits `data.enabled`). |
| `24` | `ipc disable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_DISABLE` (`5`) for the specified rule GUIDs (`--json` emits `data.disabled`). |
| `25` | `ipc delete-rule` | `--rule-id <guid> [--guid <client-guid>]` | Submits `ESP_RULE_UPDATE_TYPE_REMOVE` (`3`) for the specified rule GUIDs (`--json` emits `data.removed`). |

## Dynamic Export Linker and 120-Export ABI Surface

`EspExports.inc`, `EspApi.h`, `EspApi.cpp`, and `EspCall.h` bind `espclient.dll` dynamically at runtime via `LoadLibraryExW` and `GetProcAddress`.

### Export Catalog Breakdown

`EspExports.inc` declares 121 rows: 120 `ESP_EXPORT` PE symbols across 10 subsystem categories plus 1 `ESP_NON_PE_EXPORT` entry (`_DllMainCRTStartup`, arity `3`, excluded from PE resolution):

| Category | Count | Exports in `EspExports.inc` | Arity Range |
|---|---|---|---|
| Client Registration and Session | 7 | `EspRegisterClient`, `EspUnregisterClient`, `EspConnectClient`, `EspDisconnectClient`, `EspEnumerateRegisteredClients`, `EspEnumerateConnectedClients`, `EspQueryClientDescriptor` | `1..2` |
| Event and Property Capability Probes | 17 | `EspGetEventCapabilities` plus 16 `EspIs<Family>PropertySupported` exports (`Client`, `Desktop`, `Disk`, `Event`, `File`, `FileObject`, `FileStream`, `KtmTransaction`, `Mailslot`, `Pipe`, `Process`, `RegistryKey`, `RegistryKeyObject`, `Thread`, `Token`, `Volume`) | `3` |
| Event Queues and Notifications | 15 | `EspCreateEventQueue`, `EspOpenEventQueue`, `EspCloseEventQueue`, `EspClearEventQueue`, `EspGetEventQueueId`, `EspEnumerateEventQueueIds`, `EspConnectEventQueueWithCallback`, `EspConnectEventQueueWithIocp`, `EspDisconnectEventQueue`, `EspSetEventQueueStateChangeCallback`, `EspRemoveEventQueueStateChangeCallback`, `EspAllocateEventNotification`, `EspArmEventNotification`, `EspCompleteEventNotification`, `EspFreeEventNotification` | `0..5` |
| Rule Lifecycle and Enumeration | 8 | `EspCreateRule`, `EspCloseRule`, `EspGetRuleId`, `EspUpdateRules`, `EspEnumerateRuleIds`, `EspEnumerateAllRulesForClient`, `EspRemoveRulesForClient`, `EspRemoveAllRulesForClient` | `1..4` |
| Filter Constructors and Combinators | 22 | `EspCreateFilter` (`FFI 3`), 16 `EspCreate<Domain>Filter` exports (`ctors 1..16`), `EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `EspCreateNotFilter`, `EspCloseFilter` | `1..4` |
| Collections | 8 | `EspCreateCollection`, `EspOpenCollection`, `EspCloseCollection`, `EspGetCollectionId`, `EspGetCollectionType`, `EspUpdateCollection`, `EspEnumerateCollectionEntries`, `EspEnumerateCollectionIds` | `1..4` |
| Context Keys | 4 | `EspSetClientContextKey`, `EspEnumerateAllClientContextKeys`, `EspSetEventObjectContextKey`, `EspEnumerateAllEventObjectContextKeys` | `2..3` |
| Object References and Views | 21 | 16 `EspCreate*Reference*` constructors, `EspDuplicateEventObjectReference`, `EspCloseEventObjectReference`, `EspGetEventObjectFromReference`, `EspGetEventObjectType`, `EspGetEventObjectId` | `1..5` |
| Property Queries | 15 | `EspQueryClientProperties`, `EspQueryProcessProperties`, `EspQueryThreadProperties`, `EspQueryTokenProperties`, `EspQueryFileProperties`, `EspQueryFileObjectProperties`, `EspQueryFileStreamProperties`, `EspQueryVolumeProperties`, `EspQueryDiskProperties`, `EspQueryRegistryKeyProperties`, `EspQueryRegistryKeyObjectProperties`, `EspQueryDesktopProperties`, `EspQueryKtmTransactionProperties`, `EspQueryPipeProperties`, `EspQueryMailslotProperties` | `4` |
| Memory and String Utilities | 3 | `EspFreeMemory`, `EspInitUnicodeString`, `EspStringMatchesPattern` | `1..3` |
| **Total** | **120** | All PE exports (`_DllMainCRTStartup` excluded as non-PE) | `0..5` |

Boundary arities across the catalog are `0` (`EspAllocateEventNotification`) and `5` (`EspSetEventQueueStateChangeCallback` and `EspCreateFileStreamReferenceById`). `Event` properties are retrieved through `<query kind="event">` in `ESP_EVENT_NOTIFICATION_DATA_V1.EventQuery` rather than a standalone `EspQuery*Properties` export.

### x64 Direct Dispatch and Void Return Normalization

`EspApi::Invoke` (`EspApi.cpp`) casts the resolved export address directly to a 5-argument x64 function pointer and passes a fixed 5-slot `uintptr_t` argument array without an intermediate wrapper thunk. Callers zero-initialize all unused slots when an export's arity is below 5 so all five x64 argument positions carry defined values regardless of arity.

- **SEH Isolation**: Every raw export call executes inside a Win32 `__try` / `__except (EXCEPTION_EXECUTE_HANDLER)` block that catches structured exceptions without crashing the host process and returns the sign-extended `GetExceptionCode()` directly to the caller.
- **`void` Return Normalization**: `EspApi::Invoke` identifies the two `void`-returning exports (`EspFreeMemory` and `EspFreeEventNotification`, both arity `1`) by symbol name and normalizes their non-faulting return value to `0` (`S_OK`) so undefined volatile return values left by heap deallocation routines are not misinterpreted as `HRESULT` failures.

## Declarative XML Rule Engine, Schemas, and Comparand Encoders

`esptool` compiles declarative `<esptool>` XML documents (`model/RuleDocument.h`, `model/RuleParser.cpp`) into WESP filter handles, collections, event configuration blobs, and `ESP_RULE_DESCRIPTOR` structures. Full XML syntax and attribute tables appear in `rules/README.md`.

### Document Structure, MTA Parsing, and Altitude Retry

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
  <client name="esptool-example" altitude="385000"/>

  <collections>
    <collection name="blocked-binaries" type="string" lifetime="client-session">
      <entry>$nt:C:\Windows\Temp\blocked_target.exe</entry>
    </collection>
  </collections>

  <rules>
    <rule name="block-execution" event="ProcessCreate" eventType="1000"
          lifetime="client-session" action="block" blockReason="not_found">
      <filter type="process" scope="target" property="20" comparand="4"
              op="in" collection="blocked-binaries"/>
      <query kind="process" scope="target" properties="6,20,1,2"/>
    </rule>
  </rules>
</esptool>
```

- **COM Apartment and `XmlLite` Limits**: `main.cpp` initializes COM with `COINIT_MULTITHREADED` (`UniqueComApartment`, MTA) so background worker and notification threads share a uniform apartment model. `RuleParser` streams XML through `IXmlReader` (`xmllite.lib`), enforcing a 64 MiB maximum file size and a 16-level maximum filter nesting depth, and rejecting unknown event names (when numeric `eventType` is omitted), unknown property names, unknown XML elements, and unrecognized XML attributes.
- **Client Registration and 32-Step Altitude Arbitration**: `<client>` configures `name` (default `esptool`, 1..256 UTF-16 code units), decimal `altitude` (default `385000`), and optional `guid` (random `CoCreateGuid` when omitted, or `{4D564900-...}` with `--mvi-guid`). When `EspRegisterClient` returns `0x800700B7` (`ERROR_ALREADY_EXISTS`), `EspSession` retries up to 32 times, incrementing the decimal altitude by `10` per attempt.

### EventSchema and ESP_*_CONFIG Structures

`EspEventSchema.h`, `EspEventConfigAbi.h`, and `EspIoConfigAbi.h` define the 47-entry event schema table across all 47 sparse event IDs (`0 = NONE` plus 46 active events). Each active rule embeds top-level descriptor slots and a per-event configuration blob:

- **Top-Level `ESP_RULE_DESCRIPTOR` Slots (`+40..+1071`, 16 Fallback Object Slots)**:
  - `EventConfig` (`+40`, 64B, carrying the per-event `EventTypeConfig` pointer at `+96`).
  - `ClientConfig` (`+104`, 56B).
  - `CurrentThreadConfig` (`+160`, 520B, including `TokenConfig` at `+224`, `OwningProcessConfig` at `+288`, `OwningProcess.Token` at `+352`, `OwningProcess.ImageFile` at `+416..+608`, and `OwningProcess.ParentProcessConfig*` at `+672`).
  - `CurrentProcessConfig` (`+680`, 392B, including `TokenConfig` at `+744`, `ImageFile` `FileStream`/`File`/`Volume`/`Disk` at `+808..+1000`, and `ParentProcessConfig*` at `+1064`).
- **Per-Event Configuration Blob (0..1,864 Bytes)**: Sized per event in the event schema table (maximum 1,864 bytes on `3002` `FsSetFileInformation`) and populated with 14 domain object configuration blocks plus 19 value and composite configuration structures. Each domain object block starts with a 64-byte `ESP_<DOMAIN>_CONFIG` base header: `Flags` (`+0`), `Filter` (`+8`), `ContextKeyCount`/`Ptr` (`+16`/`+24`), `IncludeInNotification` (`+32`), `Bindings` (`+36`/`+40`), and `PropertyIdsCount`/`Ptr` (`+48`/`+56`).
- **14 Standalone `FFI 3` Value Configs**:

| Structure | Size | Notes |
|---|---|---|
| `ESP_INTEGER_CONFIG`, `ESP_BOOL_CONFIG`, `ESP_EA_LIST_CONFIG` | 16B | Scalar and EA-list value slots. |
| `ESP_NETWORK_IP_ADDRESS_CONFIG`, `ESP_NETWORK_PORT_CONFIG` | 8B | Network address and port value slots. |
| `ESP_STRING_CONFIG`, `ESP_BINARY_CONFIG`, `ESP_SID_CONFIG`, `ESP_SECURITY_DESCRIPTOR_CONFIG`, `ESP_MEMORY_ADDRESS_BASIC_CONFIG`, `ESP_REG_DATA_CONFIG` | 24B | Standard string, binary, security, memory, and registry-data value slots. |
| `ESP_PATH_CONFIG` | 24B | `+20 Format` (`1 = DOS`, `2 = NT`). |
| `ESP_BYTE_RANGE_CONFIG` | 24B | Supports standalone `lengthKey` binding. |
| `ESP_ECP_LIST_CONFIG` | 24B | Carries `ESP_ECP_DESCRIPTOR_CONFIG[]` entries via `<include-value field="EcpList" ecpGuid="..." includeEcpContext="true\|false"/>`. |

- **5 Composite Event Configs**:
  - `ESP_ECP_DESCRIPTOR_CONFIG` (24B).
  - `ESP_REG_VALUE_QUERY_CONFIG` (64B): Supports standalone `OldData`/`NewData`/`Data` `IncludeInNotification`.
  - `ESP_REMOTE_CLIENT_CONFIG` (88B): Supports standalone `RemoteClient` `IncludeInNotification`.
  - `ESP_ACCESS_STATE_CONFIG` (152B): Exposes all 5 value fields plus `SubjectToken` at `scope="subject"` on `2000`, `2001`, `5000`, and `6000`.
  - `ESP_IO_OPERATION_CONFIG` (1,384B): Present across all 19 I/O events (`2000..2004`, `3000..3009`, `4000`, `4002`, `5000`, `6000`). Exposes 5 base value slots (`IoFlags`, `IrpFlags`, `OperationFlags`, `RequestorModeIsKernelMode`, `IoPriorityHint`) plus nested `requestor-thread-process` (`process` `@144`, `token` `@208`), `requestor-thread-image` (`filestream..disk` `@272..@464`), and `requestor-image` (`filestream..disk` `@664..@856`). On the 17 non-pipe/mailslot I/O events, it also exposes `fileobject-volume` (`volume` `@1064`, `disk` `@1128`, union tag `2` at `+1056`).
- **24 Canonical `ObjectSlotSpec` Scopes**: `EspEventSchema.h` defines 24 canonical event-slot scopes across the 47 event schemas, spanning `target*`, `source*`, `creator*`, `requestor*`, `lock-owner*`, `owning-process`, `process-image`, `parent`, `result`, `subject`, `file-ktm`, and `fileobject-volume` (see [Scope Routing and Top-Level Fallback Slots](../rules/README.md#scope-routing-and-top-level-fallback-slots) for the complete alphabetical list and per-event slot mappings).
- **Object `Flags` and `ESP_PROCESS_CONFIG` Parent-Chain Ancestry (`scope="parent"` / `"ancestors"`)**:
  - `IsValidDomainObjectFlags` enforces per-domain `Flags` bounds for `skipIfAbsent="true"` (`0x01`), `objectFlags`, and `processFlags`. Seven domain configs accept `SKIP_IF_OBJECT_ABSENT` (`0x01`): `Thread`, `Process`, `Token`, `FileStream`, `FileObject`, `Disk`, and `KtmTransaction`; the remaining seven (`File`, `Volume`, `RegistryKey`, `RegistryKeyObject`, `Desktop`, `Pipe`, and `Mailslot`) require `Flags == 0`.
  - `ESP_PROCESS_CONFIG` accepts bitmask values `0x00..0x1F`: `0x01` (`SKIP_IF_OBJECT_ABSENT`), `0x02` (`INCLUDE_EVENT_OBJECT_PARENT_CHAIN`), `0x04` (`QUERY_PROPERTIES_PARENT_CHAIN`), `0x08` (`FILTER_MATCH_ANY_PARENT`), and `0x10` (`FILTER_MATCH_ALL_PARENTS`, mutually exclusive with `0x08`).
  - `AttachParentChainProcessFilter` allocates 1..8 nested `ESP_PROCESS_CONFIG` nodes (`parentDepth="1..8"`, default `1`), chains each node's `ParentProcessConfig` pointer at offset `+384`, attaches the filter to the terminal depth node, and defaults `scope="ancestors"` to `0x08` (`FILTER_MATCH_ANY_PARENT`). It supports top-level descriptor slots (`ESP_RULE_DESCRIPTOR` `+680` `CurrentProcessConfig` and `+288` `CurrentThread.OwningProcess`) as well as qualified parent scopes (`actor-parent`, `actor-thread-parent`, `requestor-parent`, `source-parent`, `target-process-parent`, `lock-owner-parent`, `creator-parent`, `target-parent`, and their `-ancestors` variants). Union tags (`+0 = 2` on `8000`/`8001`) are applied before child-flag mutation, and parent `<query>`, `<bind-property>`, `<context-write>` (including nested token and image-file slots), and inclusion flags (via `PropagateProcessPtrInclusions`) propagate down the chain. All allocated parent-chain nodes are released during `EspSession::Disconnect()`.
- **`VolumeMount` (`4000`) `TargetFileObject` Invariant**: On `4000` (`VolumeMount`), `ESP_IO_OPERATION_CONFIG.TargetFileObjectConfig.IncludeInNotification` (`+960`) must remain `0` because `EspFsVolumePreMount` passes a null `TargetFileObject` pointer; `wesp.sys` `Rule::build` accepts a non-zero `TargetFileObject` configuration, but runtime filter evaluation always yields `NotPresent` and setting `+960` non-zero aborts notification construction (`RelatedObjectCollection`).

### Multi-Slot Filter Routing and Combinator Left-Folding

`AttachFilterToDescriptor` and `BuildAndAttachRuleConfig` (`EspRuleInstall.cpp`) validate every filter-to-slot mapping before submitting rules:

- **Slot Attachment Validation**: `AttachFilterToDescriptor` returns `E_INVALIDARG` (`0x80070057`) whenever an object `<filter kind="..." scope="...">` or value `<filter field="...">` cannot map to a legal slot on the target `ESP_EVENT_TYPE`; silent no-op attachment is prohibited.
- **Multi-Slot vs Same-Slot `<filter>` Siblings**: A `<rule>` can declare multiple `<filter>` children. Siblings resolving to distinct object or value slot offsets attach independently to their respective per-event configuration blob or `ESP_RULE_DESCRIPTOR` slots (enabling simultaneous actor-process, target-file, and standalone value predicates in one rule). Siblings resolving to the same slot combine automatically via `EspCreateAndFilter`.
- **Homogeneous Combinator Trees and 3+-Child RAII Folding**: `ValidateHomogeneousFilterCtor` checks that `<and>`, `<or>`, `<xor>`, and `<not>` subtrees bind to a single constructor and slot before invoking `espclient.dll` combinator exports (`EspCreateAndFilter`, `EspCreateOrFilter`, and `EspCreateXorFilter` via `Filter::new_composite` reject cross-domain handles). Combinator nodes with 3 or more children left-fold binary `EspCreateAndFilter`, `EspCreateOrFilter`, or `EspCreateXorFilter` calls under RAII `UniqueFilterHandle` ownership (`EspCloseFilter`), preventing handle leaks on mid-tree errors.

### PropertySchema and Official Property Catalog

`EspFilterSchema.h` catalogs 17 filter constructors (`ctor 0` = `EspCreateFilter` for standalone `FFI 3` value slots, plus `ctors 1..16` = `EspCreate<Domain>Filter`), separating public `Esp::FilterType` numbers from `espclient.dll` internal Rust FFI filter kinds via `EspFilterTypeToFfiCode` (`{1->3, 3->1, 6->7, 7->8, 8->6}` applied by `Esp::Details::CreateFilterInternal`), along with 143 official properties (142 filterable) and 16 correlation macros:

| Ctor | Public `FilterType` | Rust FFI | Family (`kind`) | Export | Property IDs | Tier and Filter Notes |
|---|---|---|---|---|---|---|
| `0` | `1` | `3` | Standalone value (`field`) | `EspCreateFilter` (`FFI 3`) | Per-event value slots | Comparands `2..18` (`Comparand 14 = PATH` is exclusive to `FFI 3`). |
| `1` | `2` | `2` | `client` | `EspCreateClientFilter` | `1` (`IS_CONNECTED`) | Tier 1 + `ESP_CLIENT_PROPERTY_ID_CONTEXT_KEY(k)`. |
| `2` | `14` | `14` | `desktop` | `EspCreateDesktopFilter` | `1` (`NAME`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `3` | `10` | `10` | `disk` | `EspCreateDiskFilter` | `1..13` | Tier 1 + `CONTEXT_KEY(k)`. |
| `4` | `3` | `1` | `event` | `EspCreateEventFilter` | `1..3` (`PREVIOUS_MODE_IS_KERNEL_MODE`, `NTSTATUS`, `EVENT_TIME`) | `Event:2` (`NTSTATUS`) is completion-only (`Action 2` or `RuleFlags 0x2`). |
| `5` | `6` | `7` | `file` | `EspCreateFileFilter` | `1..18` | Tier 1 + `CONTEXT_KEY(k)`. |
| `6` | `7` | `8` | `fileobject` | `EspCreateFileObjectFilter` | `1..28` | Tier 1 + `CONTEXT_KEY(k)`. |
| `7` | `8` | `6` | `filestream` | `EspCreateFileStreamFilter` | `1..4` | Tier 1 + `CONTEXT_KEY(k)`. |
| `8` | `11` | `11` | `registry` | `EspCreateRegistryKeyFilter` | `1..4` | Tier 1 + `CONTEXT_KEY(k)`. |
| `9` | `12` | `12` | `registry-key-object` | `EspCreateRegistryKeyObjectFilter` | `1..2` | Tier 1 + `CONTEXT_KEY(k)`. |
| `10` | `5` | `5` | `process` | `EspCreateProcessFilter` | `1..23` (`1 = COMMAND_LINE`, `2 = CREATE_TIME`, `6 = PID` [aliases `Pid`, `Id`, `ProcessId`], `13 = SESSION_ID`, `20 = IMAGE_FILE_NT_PATH`) | `Process:1..21` Tier 1; `Process:22..23` (`IS_WESP_CLIENT`, `IS_WESP_CLIENT_SELF`) Tier 0. |
| `11` | `4` | `4` | `thread` | `EspCreateThreadFilter` | `1..11` (`1 = TID` [aliases `Tid`, `Id`, `ThreadId`], `2 = CREATE_TIME`, `3 = IS_SYSTEM_THREAD`, `4 = IS_ATTACHED_TO_HOST_SILO`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `12` | `18` | `18` | `token` | `EspCreateTokenFilter` | `1..12` | `Token:1` (`DEFAULT_DACL`) is query-only (`EspCreateTokenFilter` returns `0x80004001` `E_NOTIMPL`; `EspFilterSchema` rejects it with `E_NOTIMPL`). `Token:2..12` filterable. |
| `13` | `9` | `9` | `volume` | `EspCreateVolumeFilter` | `1..16` | Tier 1 + `CONTEXT_KEY(k)`. |
| `14` | `16` | `16` | `pipe` | `EspCreatePipeFilter` | `1..2` (`NT_PATH`, `DOS_PATH`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `15` | `17` | `17` | `mailslot` | `EspCreateMailslotFilter` | `1..2` (`NT_PATH`, `DOS_PATH`) | Tier 1 + `CONTEXT_KEY(k)`. |
| `16` | `15` | `15` | `ktm` | `EspCreateKtmTransactionFilter` | `1..3` (`TRANSACTION_ID`, `STATE`, `OUTCOME`) | Tier 1 + `CONTEXT_KEY(k)`. |

Every family `1..16` also supports `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (setting bit 31 [`0x80000000`] on a 31-bit key `0..0x7FFFFFFF`), which requires Tier 0 (`Permissions == 2` or unattributed test-signing).

### 18 ESP_COMPARISON_TYPE Encoders and Path Expansion

`EspComparandEncode.h` and `EspComparandEncode.cpp` encode all 18 `ESP_COMPARISON_TYPE` structures (`1..18`; `0` is rejected):

| Code | `ESP_COMPARISON_TYPE` | Size | Wire Layout and Encoding Contract |
|---|---|---|---|
| `1` | `CONTEXT_KEY` | 64B | `+0 ComparisonType` (`1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER`, `4 = STRING`, `5 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON` (56B), `ESP_STRING_COMPARISON` (32B), or `ESP_BINARY_COMPARISON` (48B). Empty-value inference resolves collection type when `collection="..."` is specified. |
| `2` | `BOOL` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 SourceType` (`1 = RAW`, `2 = BINDING_KEY`), `+8` union `{ BOOL Value; UINT64 BindingKey; }` (8B). |
| `3` | `INTEGER` | 56B | `+0 ComparisonType` (`1..11`: `1..6` `==`, `!=`, `<`, `<=`, `>`, `>=`; `7 = ARE_ALL_FLAGS_SET`, `8 = ARE_ALL_FLAGS_CLEAR`, `9 = IS_ANY_FLAG_SET`, `10 = IS_ANY_FLAG_CLEAR`, `11 = IS_IN_COLLECTION`), `+8` 16B `LhsTransformList` (`ESP_NUMERICAL_TRANSFORM_TYPE` `1..9`: `ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`, `MODULO`, `BITWISE_AND`, `BITWISE_OR`, `BITWISE_XOR`, `BITWISE_NOT`), `+24` union of `ESP_COLLECTION` (for `11`, unsigned `UINT64` collection) or 32B `ESP_INTEGER_VALUE_SOURCE` (`SourceType`, `RhsTransformList`, `Raw`/`BindingKey`). |
| `4` | `STRING` | 32B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`), `+8` `ESP_COLLECTION` or 24B `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, `+12 BOOL CaseSensitive` [4B], `+16 ESP_UNICODE_STRING` or `BindingKey`). XML `op="contains"` wraps the value in `*<escaped>*` after `EscapeWespPatternLiteral` (`\|` escape for `\|`, `*`, and `?`). |
| `5` | `STRING_LIST` | 40B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8` embedded 32B `ESP_STRING_COMPARISON` (supporting raw strings, binding keys, and string `ESP_COLLECTION` handles across all 4 string operators). |
| `6` | `BINARY` | 48B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`), `+4 LhsOffset`, `+8 LhsLength`, `+16` binary `ESP_COLLECTION` (`CollectionType = 3`) or 32B `ESP_BINARY_VALUE_SOURCE` (`SourceType`, `RhsOffset`, `RhsLength`, `ESP_BUFFER` / `BindingKey`). See binary literal decoding below. |
| `7` | `EA_LIST` | 104B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 EaName` (48B `ESP_BINARY_COMPARISON`), `+56 EaValue` (48B `ESP_BINARY_COMPARISON`). Sub-predicate XML attributes (`eaNameOp`, `eaNameLhsOffset`, `eaValueOp`, `eaValueCollection`, etc.) expose non-`EQUALS` ops, slices, collections, and binding keys. |
| `8` | `ECP_LIST` | 120B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 Ecp` (48B `ESP_BINARY_COMPARISON`), `+56 IsFromUserMode` (16B `ESP_BOOL_COMPARISON`), `+72 Contents` (48B `ESP_BINARY_COMPARISON`). Sub-predicate XML attributes (`ecpGuid*`, `ecpIsFromUserMode*`, `ecpContents*`) expose non-`EQUALS` ops, binary slices, collections, and binding keys. |
| `9` | `BYTE_RANGE` | 24B | `+0 ComparisonType` (`1 = SUBSET`, `2 = INTERSECTING`, `3 = DISJOINT`), `+8 Offset`, `+16 Length` (`Length > 0` and non-overflow bounds are enforced by `esptool` and `wesp.sys`; `espclient.dll` `ComparisonFilterDescriptor::try_from_bytes` copies `Offset` and `Length` verbatim). |
| `10` | `REG_DATA` | 64B | `+0 ComparisonType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON`, `ESP_STRING_COMPARISON`, or `ESP_BINARY_COMPARISON`. |
| `11` | `SID` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 Format` (`1 = BINDING_KEY`, `2 = RAW`, `3 = SDDL`), `+8` `SID*` / `PCWSTR` / `BindingKey`. |
| `12` | `TOKEN_GROUPS` | 80B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 SidComparison` (16B `ESP_SID_COMPARISON`), `+24 AttributesComparison` (56B `ESP_INTEGER_COMPARISON`). Sub-predicate XML attributes (`tokenSid*`, `tokenAttributes*`) expose non-`EQUALS` ops, transforms, collections, and binding keys. |
| `13` | `TOKEN_PRIVILEGES` | 112B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 LuidComparison` (48B `ESP_BINARY_COMPARISON` over 8B `LUID` via `LookupPrivilegeValueW`), `+56 AttributesComparison` (56B `ESP_INTEGER_COMPARISON`). Sub-predicate XML attributes (`tokenLuid*`, `tokenAttributes*`) expose non-`EQUALS` ops, transforms, collections, and binding keys. |
| `14` | `PATH` | 40B | Exclusive to `FFI 3` (`EspCreateFilter` on `ESP_PATH_CONFIG` value slots; rejected on `ctors 1..16` with `E_INVALIDARG`). Carries `+0 ESP_PATH_FORMAT` (`1 = DOS`, `2 = NT`) and `+8 ESP_STRING_COMPARISON` (32B). |
| `15` | `NETWORK_IP_ADDRESS` | 56B | `+0 ComparisonType` (`1 = INCLUDES`, `2 = IN_RANGE` span or CIDR subnet, `3 = IS_IN_COLLECTION`), IPv4 (4B) or IPv6 (16B) address or binary IP `ESP_COLLECTION` (`CollectionType = 3`). |
| `16` | `NETWORK_PORT` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IN_RANGE`, `4 = IS_IN_COLLECTION`), 16-bit host-order port scalar, inclusive range, or integer port `ESP_COLLECTION` (`CollectionType = 1`). |
| `17` | `MEMORY_ADDRESS_BASIC` | 448B | 8 inline 56B `ESP_INTEGER_COMPARISON` slots (`BaseAddress`, `AllocationBase`, `AllocationProtect`, `PartitionId` at `+168`, `RegionSize`, `State`, `Protect`, `Type`), with full `mbi<Field>*` sub-predicate ops, transforms, collections, and binding keys. |
| `18` | `SECURITY_DESCRIPTOR` | 80B | `+0 Owner` (16B `ESP_SID_COMPARISON`), `+16 PrimaryGroup` (16B `ESP_SID_COMPARISON`), `+32 Raw` (48B `ESP_BINARY_COMPARISON`, hex or SDDL via `ConvertStringSecurityDescriptorToSecurityDescriptorW`); no separate DACL/SACL comparison fields exist in the WESP SDK. Sub-predicate XML attributes (`sdOwner*`, `sdGroup*`, `sdRaw*`) expose non-`EQUALS` ops, slices, collections, and binding keys. |

**Binary Literal Decoding (`ParseBinaryText`)**: Explicit `guid:<value>` prefixes and canonical hyphenated or braced GUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` or `{...}`) encode in mixed-endian Windows `GUID` byte order (`Data1..3` little-endian). Bare 32-hex strings without hyphens and `0x...` hex literals decode as sequential raw bytes, while `ascii:` encodes literal ASCII bytes.

**Unsigned 64-Bit Integer and Negative-Literal Parsing**: `wesp.sys` (`evaluate_numeric_op` and `IntegerCollection`) performs unsigned 64-bit arithmetic and comparisons. `esptool` accepts `0..UINT64_MAX`, an optional leading `+`, and signed two's-complement negative inputs for equality/bitmask operators and integer collections, while rejecting negative literals on ordered comparisons (`lt`, `le`, `gt`, `ge`, ops `3..6`).

#### Path Prefix Expansion

Path prefix macros in XML `<entry>` / `<filter value="...">` and CLI `--path` arguments on `refs` and `query` expand to native NT kernel paths before encoding (`EspNtPath.cpp`):

| Macro / Input Prefix | Kernel Expansion (`ExpandWin32ToNtDevice` / `ExpandRegistryPath`) |
|---|---|
| `$nt:\\?\UNC\...`, `$nt:\\server\share...` | `\Device\Mup\...` |
| `$nt:\\.\pipe\...`, `$nt:\\?\pipe\...` | `\Device\NamedPipe\...` |
| `$nt:\\.\mailslot\...`, `$nt:\\?\mailslot\...` | `\Device\Mailslot\...` |
| `$nt:\\?\X:\...`, `$nt:X:\...` | `\Device\HarddiskVolumeN\...` (strips `\\?\`, resolves volume and on-disk casing) |
| `$reg:HKLM\...` | `\Registry\Machine\...` |
| `$reg:HKU\...` | `\Registry\User\...` |
| `$reg:HKCR\...` | `\Registry\Machine\Software\Classes\...` |
| `$reg:HKCC\...` | `\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current\...` |
| `$reg:HKCU\...` | `\Registry\User\<CurrentProcessTokenUserSid>\...` |

For literal drive targets, `ExpandWin32ToNtDevice` opens existing paths via `CreateFileW` (`NtQueryInformationFile` and `GetFinalPathNameByHandleW`), resolves the drive prefix via `QueryDosDeviceW` (falling back to the final NT path prefix), and walks path components with `FindFirstFileW` to produce `\Device\HarddiskVolumeN\...` with on-disk casing. When the input contains WESP wildcard or escape characters (`*`, `?`, or `|`), `ExpandWin32ToNtDevice` bypasses `CreateFileW` and skips `FindFirstFileW` probing from the first wildcard segment onward so pattern tokens remain verbatim.

## Rule Descriptor ABI, Native Enforcement, Rule Updates, and EventModify

### Binary ESP_RULE_DESCRIPTOR Layout

`EspRuleInstall.cpp` compiles each rule specification into the 1,128-byte `ESP_RULE_DESCRIPTOR` ABI structure (`EspRuleAbi.h` zero-initializes 1,152 bytes) and passes it to `EspCreateRule`:

| Offset | Official Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `RuleId` | 16B | Rule `GUID` (`CoCreateGuid` when omitted in XML). |
| `+16` | `OrderGroup` | 8B | Rule evaluation priority group (default `100`). |
| `+24` | `Lifetime` | 4B | `ESP_RULE_LIFETIME`: `1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`, `4 = PERSISTED_EARLY_BOOT`. |
| `+28` | `RuleFlags` | 4B | `ESP_RULE_FLAGS`: `0x0 = NONE`, `0x1 = DISABLED`, `0x2 = NOTIFY_ON_COMPLETION`. |
| `+32` | `EventType` | 4B | Sparse `ESP_EVENT_TYPE` (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`). |
| `+36` | `RuleConfig` (with 4B pad) | 1,052B | 4B alignment pad (`+36..+39`) + 1,048B `RuleConfig` (`+40 EventConfig`, `+104 ClientConfig`, `+160 CurrentThreadConfig`, `+680 CurrentProcessConfig`, `+1072 ExtensionsCount = 0`, `+1080 Extensions = nullptr`). |
| `+1088` | `EventModify.Type` | 4B | `ESP_EVENT_MODIFY_TYPE` (`0 = NONE`, `1 = OB_CREATE_HANDLE`, `2 = OB_DUPLICATE_HANDLE`, `3 = FO_CREATE`, `4 = FS_QUERY_OPEN_FILE`). Must be `0` for pure `Action = 5` (`BLOCK`) rules. |
| `+1092` | `EventModify.DataSize` | 4B | `0` for `Type = 0`; `16` for `Types 1..3`; `4` for `Type = 4`. |
| `+1096` | `EventModify.Data` | 8B | `nullptr` for `Type = 0`; pointer to `ESP_ACCESS_MASK_MODIFICATION_LIST` (`1..3`) or `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`4`). |
| `+1104` | `Action` | 4B | `ESP_RULE_ACTION` (`1..9`; `0` is rejected). |
| `+1108` | Alignment pad | 4B | Zero-filled alignment padding. |
| `+1112` | `u` (Action union primary) | 8B | `ESP_EVENT_QUEUE` handle for `Actions 1, 2, 6`; `uint32_t Block.Reason` (`1..5`) for `Action 5`; `uint32_t SubrulesCount` for `Action 7`. |
| `+1120` | `u` (Action union secondary) | 8B (32B tail buffer) | Optional `ESP_EVENT_QUEUE` (`Block.AsyncEventQueue`) at `+1120` for `Action 5` when `notify="true"`; `ESP_RULE* Subrules` array pointer at `+1120` for `Action 7`. |

When `EspUpdateRules` executes, `espclient.dll` (`RuleBddBuilder`) lowers attached filter handles into canonical 32-byte ROBDD nodes deduplicated by an FNV-1a hash-consing table, packs comparands into arena storage, and sends a Kind `0` message over `\EspFilterPort` to `wesp.sys`.

### ESP_RULE_ACTION Catalog and Native BLOCK Enforcement

`esptool` supports all 9 `ESP_RULE_ACTION` selectors (`1..9`) against stock `espclient.dll`:

| Action | Official Name | XML `action` Spelling | Queue / Tail Contract |
|---|---|---|---|
| `1` | `ESP_RULE_ACTION_NOTIFY` | `notify` | Requires `ESP_EVENT_QUEUE` at `+1112`. |
| `2` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `notifyOnCompletion` | Requires `ESP_EVENT_QUEUE` at `+1112` and a paired pre-operation rule on the same event with `RuleFlags = 0x2` (`notifyOnCompletion="true"`). Enables completion-only fields such as `Event:2` (`NtStatus`). |
| `3` | `ESP_RULE_ACTION_NO_NOTIFY` | `noNotify` | Null queue handle; terminates matching without emitting telemetry. |
| `4` | `ESP_RULE_ACTION_IGNORE` | `ignore`, `suppress` | Null queue handle; suppresses telemetry for matching benign activity. |
| `5` | `ESP_RULE_ACTION_BLOCK` | `block`, `deny` | `EventModify.Type = 0` (`+1088`), `Block.Reason` (`1..5`) at `+1112`, optional `Block.AsyncEventQueue` at `+1120` when `notify="true"`. |
| `6` | `ESP_RULE_ACTION_ALLOW` | `allow` | Explicit allow decision; optional `Allow.AsyncEventQueue` at `+1112` when `notify="true"`. |
| `7` | `ESP_RULE_ACTION_MATCH_SUBRULES` | `matchSubrules` | Parent rule stores `SubrulesCount` at `+1112` and `ESP_RULE*` array at `+1120`. Only parent rules are submitted in `EspUpdateRules` (`EspRsSendUpdateRules` automatically serializes referenced subrules and rejects standalone child submission). |
| `8` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `continueRule` | Evaluates side effects (such as context-key bindings) and continues matching subsequent top-level rules. |
| `9` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `continueSubrule` | Valid inside `Action 7` child subrules; continues matching subsequent sibling subrules. |

#### Native Action = 5 (BLOCK) Enforcement

In stock `espclient.dll`, `EventModify::from_ffi` returns success immediately when `EventModify.Type` (`+1088`) is `0`, regardless of `EventType`. Setting `Action = 5` (`ESP_RULE_ACTION_BLOCK`) with `EventModify.Type = 0` therefore compiles and installs natively across all 33 block-capable WESP events (capability bit `0x02`, `ESP_EVENT_CAPABILITY_BLOCK`):

- **Runtime Block Events (32 events, `Block.Reason 1..3`)**: `1 = VIRUS_INFECTED` (`STATUS_VIRUS_INFECTED`), `2 = ACCESS_DENIED` (`STATUS_ACCESS_DENIED`), and `3 = NOT_FOUND` (`STATUS_NOT_FOUND` / Win32 `0x80070490` `ERROR_NOT_FOUND`). `espclient.dll` maps `1..5` to wire indices `0..4`; `wesp.sys` accepts wire indices `0..2` (`Reasons 1..3`) on the 32 runtime block events. Two filesystem callbacks apply status overrides: `EspFltPreAcquireSectionSync` (`3000` `FsCreateFileSection`) discards the disposition status and unconditionally returns `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`), and `EspFltPreMountVolume` (`4000` `VolumeMount`) overrides to `STATUS_UNRECOGNIZED_VOLUME` (`0xC000014F`) when `SL_ALLOW_RAW_MOUNT` (`0x01`) is set.
- **Early-Boot Driver Block (`9000` `BootLoadDriver`, `Block.Reason 4..5`)**: Requires `Lifetime = 4` (`ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT`), Tier 0 (`Permissions == 2`), and `Block.Reason` `4 = BAD_IMAGE` or `5 = BAD_IMAGE_BOOT_CRITICAL` (wire indices `3..4`).
- **Build `29712` Callback Enforcement**: All 33 events with capability bit `0x02` (`1000`, `2000..2003`, `3000..3006`, `3008`, `4000`, `4002`, `5000`, `6000`, `7000..7014`, and `9000`) accept `Action = 5` installation via `EspCreateRule` + `EspUpdateRules` (`S_OK`). On Build `29712`, `7000` (`RegCreateKey`) and `7001` (`RegOpenKey`) enforce pre-operation `BLOCK` vetoes inside `cm::callback::registry_callback`, returning the disposition `NTSTATUS` directly to Configuration Manager. For `5000` (`PipeCreate`) and `6000` (`MailslotCreate`), the driver synchronizes in pre-create and enforces `BLOCK` in post-create (`EspFltPipePostCreate` and `EspFltMailslotPostCreate`) via `FltCancelFileOpen` when `FltSupportsStreamContexts != 0`.
- **Deprecated Compatibility Flags**: `--enforce-compat` and `--bypass-eventtype` are retained as deprecated CLI compatibility no-ops (see [`rules`](#rules)).

### ESP_RULE_UPDATE_TYPE and ESP_EVENT_MODIFY

#### Rule Update Operations (24-Byte `ESP_RULE_UPDATE_ENTRY`)

`EspUpdateRules(client, flags, count, entries)` accepts `flags = 0x0` or `0x1` (`ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING`, `--replace-all`) and an array of 24-byte `ESP_RULE_UPDATE_ENTRY` structures (`+0 uint32_t UpdateType`, `+4 pad`, `+8` union of `ESP_RULE` handle or 16-byte `RuleId` `GUID`):

- **`1` (`ADD`)** and **`2` (`ADD_OR_REPLACE`, `--add-or-replace`)**: Read an `ESP_RULE` handle at `+8`.
- **`3` (`REMOVE`, `delete-rule` / `--remove-rule`)**, **`4` (`ENABLE`, `enable-rule` / `--enable-rule`)**, and **`5` (`DISABLE`, `disable-rule` / `--disable-rule`)**: Read the 16-byte `RuleId` `GUID` inline at `+8..+23` without constructing a new `ESP_RULE` descriptor. In `wesp.sys` (`ClientRules::update_rules` and `ClientRuleCollection::update_rules_persisted`), `REMOVE` (`3`) on an absent `RuleId` is a silent `S_OK` (`STATUS_SUCCESS`) no-op, while `ENABLE` (`4`) and `DISABLE` (`5`) on an absent `RuleId` return `0x80070490` (`STATUS_NOT_FOUND`). Targeting a non-top-level child subrule returns `0x8007139F` (`ERROR_INVALID_STATE`, from `0xC000A003`) for `ENABLE`/`DISABLE` and `0x80070005` (`E_ACCESSDENIED`) for `REMOVE`.

#### In-Place Event Modification (`ESP_EVENT_MODIFY 1..4`)

Six events set capability bit `0x10` (`ESP_EVENT_CAPABILITY_MODIFY`) in the `wesp.sys` static read-only capability table (`2000`, `3007`, `7000`, `7001`, `8000`, `8001`), of which four (`2000`, `3007`, `8000`, `8001`) implement in-place kernel `ESP_EVENT_MODIFY` payloads alongside rule actions. In `wesp.sys` `Rule::build`, all four non-zero `EventModify` types (`1..4`) require Tier 0 (`Full`) permission:

| `EventModify.Type` | Target Event | `DataSize` | Payload Structure and Validation Contract |
|---|---|---|---|
| `1` | `8000` (`ObCreateHandle`) | 16B | `ESP_ACCESS_MASK_MODIFICATION_LIST` (`+0 Count`, `+8 Items*`) pointing to 8-byte `ESP_ACCESS_MASK_MODIFICATION` entries (`+0 UINT32 AccessToSet`, `+4 UINT32 AccessToClear`). `esptool` requires `(AccessToSet & AccessToClear) == 0`; neither `espclient.dll` (`AccessMaskModificationList::from_ffi`) nor `wesp.sys` rejects overlapping bits, and the kernel evaluates `mask = (mask \| AccessToSet) & ~AccessToClear` (clearing overlapping bits). |
| `2` | `8001` (`ObDuplicateHandle`) | 16B | Same 16B `ESP_ACCESS_MASK_MODIFICATION_LIST` and 8B `{AccessToSet, AccessToClear}` contract as Type `1`. |
| `3` | `2000` (`FoCreate`) | 16B | Same 16B `ESP_ACCESS_MASK_MODIFICATION_LIST` and 8B `{AccessToSet, AccessToClear}` contract for `DesiredAccess` rewriting during `IRP_MJ_CREATE`. |
| `4` | `3007` (`FsQueryOpenFile`) | 4B | `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`+0 BOOL ShouldVetoBinding`). `esptool` validates boolean XML input; `espclient.dll` (`EventModify::from_ffi`) coerces any non-zero `UINT32` via `!= 0`. See veto path below. |

**`Type 4` (`3007` `FsQueryOpenFile`) Veto Behavior**: When `ShouldVetoBinding` is set, `wesp.sys` `EspFltPreQueryOpen` acknowledges `ECP_TYPE_VETO_BINDING` via `FltAcknowledgeEcp` and returns internal verdict `7`, which `fltmgr::callback::pre_query_open_callback` translates to `FLT_PREOP_DISALLOW_FSFILTER_IO` (`6`). This vetoes `bindflt.sys` bind-link resolution during `IRP_MJ_NETWORK_QUERY_OPEN` without failing the subsequent fallback `IRP_MJ_CREATE`. Separately, `Action = 5` (`BLOCK`) is rejected at rule-install time because `3007` does not set capability bit `0x02`.

## Asynchronous Telemetry, Notification Decoding, and Property Accessors

The telemetry plane delivers memory-budgeted event envelopes from `wesp.sys` through `espclient.dll` to user-mode listeners (`EspNotifyAbi.h`, `EspNotifyDecode.h`, `EspNotifyFormat.cpp`, `EspPropertyDecode.h`, `EspSession.cpp`).

```mermaid
sequenceDiagram
    autonumber
    participant App as Monitored Thread
    participant Kernel as wesp.sys (Callback)
    participant Queue as Kernel Event Queue
    participant DLL as espclient.dll
    participant Tool as esptool (EspSession / EspNotifyDecode)

    Tool->>DLL: EspCreateEventQueue (32B ESP_EVENT_QUEUE_DESCRIPTOR)
    Tool->>DLL: EspAllocateEventNotification (Tracked by EspSession)
    Tool->>DLL: EspConnectEventQueueWithCallback or EspConnectEventQueueWithIocp
    Tool->>DLL: EspArmEventNotification(Queue, Notification) (Post Overlapped FilterGetMessage)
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

### Notification Envelope Layout

Once `espclient.dll` (`EspRsInitNotification`) relocates internal offsets into user-mode virtual addresses, `DecodeEventNotification` (`EspNotifyDecode.h`) walks fixed C ABI structures without heuristic scanning:

#### 32-Byte `ESP_EVENT_NOTIFICATION`

| Offset | Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `EventQueueId` | 16B | `GUID` of the delivering `ESP_EVENT_QUEUE`. |
| `+16` | `Version` | 4B | `ESP_EVENT_NOTIFICATION_VERSION_1` (`1`). |
| `+20` | `Reserved` | 4B | Alignment padding. |
| `+24` | `NotificationData` | 8B | Pointer to 168-byte `ESP_EVENT_NOTIFICATION_DATA_V1` (`nullptr` if payload retrieval via `Esp::EventQueue::GetPayloadBuffer` or pointer relocation via `EspRsInitNotification` fails in `Esp::EventQueue::NotificationCallback`; queue-disconnect sentinels deliver a non-null `ESP_EVENT_NOTIFICATION_DATA_V1` with `EventType == 0` and `NotificationFlags & 0x1` at `+28`). |

#### 168-Byte `ESP_EVENT_NOTIFICATION_DATA_V1`

| Offset | Field | Size | ABI Contract |
|---|---|---|---|
| `+0` | `EventId` | 8B | Monotonic 64-bit kernel event identifier. |
| `+8` | `RuleId` | 16B | Matching `ESP_RULE` `GUID`. |
| `+24` | `RuleAction` | 4B | Triggered `ESP_RULE_ACTION` (`1`, `2`, `5`, or `6`). |
| `+28` | `NotificationFlags` | 4B | `ESP_EVENT_NOTIFICATION_FLAGS` (`0x0 = NONE`, `0x1 = DISCONNECTED`). |
| `+32` | `CurrentThread` | 40B | Inline `ESP_THREAD_INFO` (`+0` 24B `ESP_EVENT_OBJECT_INFO`, `+24` `TokenInfo*`, `+32` `OwningProcessInfo*`). |
| `+72` | `CurrentProcess` | 48B | Inline `ESP_PROCESS_INFO` (`+0` 24B `ESP_EVENT_OBJECT_INFO`, `+24` `TokenInfo*`, `+32` `ImageFileInfo*`, `+40` `ParentProcessInfo*`). |
| `+120` | `EventType` | 4B | Sparse `ESP_EVENT_TYPE` (`1..9000`). |
| `+124` | `Reserved` | 4B | Alignment padding. |
| `+128` | `ClientQuery` | 16B | `ESP_PROPERTY_QUERY` (`+0 Count`, `+8 const ESP_PROPERTY*`) for `<query kind="client">`. |
| `+144` | `EventQuery` | 16B | `ESP_PROPERTY_QUERY` for `<query kind="event">` (such as completion `Event:2` `NtStatus`). |
| `+160` | `EventParameters` | 8B | Pointer to the event-specific `ESP_<EVENT>_PARAMETERS` structure (46 typed layouts, 24 to 184 bytes). |

#### 46 Event Parameter Layouts and 14 Object Info Structures

`EspNotifyAbi.h` defines typed `ESP_<EVENT>_PARAMETERS` structures for all 46 active sparse events, ranging from 24B (`KtmTransactionCommit`, `KtmTransactionRollback`), 32B (`VolumeDismount`), and 40B (`ThreadStart`, `ThreadTerminate`) up to 184B (`FoCreate`). It also defines all 14 `ESP_<OBJECT>_INFO` structures: `Thread`, `Process`, `Token`, `FileObject` (`TargetObjectType`: `1 = FILE_STREAM`, `2 = VOLUME`, `3 = PIPE`, `4 = MAILSLOT`), `FileStream`, `File`, `Volume`, `Disk`, `RegistryKeyObject`, `RegistryKey`, `Desktop`, `KtmTransaction`, `Pipe`, and `Mailslot`.

`DecodeEventParameters` (`EspNotifyDecode.h`) decodes all event parameter families:

- **Access State and Process Image**: `AccessState` (`Flags`, `RemainingDesiredAccess`, `PreviouslyGrantedAccess`, `OriginalGrantedAccess`, `SecurityDescriptor`, `SubjectToken`) and `ProcessLoadImage.ImageBaseBasic` (all 8 fields).
- **Create, Open, and I/O Payloads**: `FoCreate`, `FoOpen`, `PipeCreate`, and `MailslotCreate` (`FileAttributes`, `ShareAccess`, `AllocationSize`, `CreateOptions`, `EcpList` entries, `RemoteClient.{ShareName, UserSid, IpAddress, Port}`), `FoWrite.WriteBuffer`, `FsSetFileInformation` (`InformationBufferSize`, `InformationBuffer`), `FsFsctlFile` and `VolumeFsctl` `InputBuffer`, and `FsSetEa` per-entry `ESP_EA_DESCRIPTOR`.
- **Security, Registry, and Early-Boot Payloads**: `SecurityDescriptor` on `FsSetFileSecurity`, `RegCreateKey`, and `RegSetKeySecurity`; `Wow64Flags` and `Attributes` on `RegCreateKey` and `RegOpenKey`; `OldData`, `NewData`, and `Data` bytes on `RegSetValueKey` and `RegDeleteValueKey`; and `ImageHash` / `CertificateThumbprint` on `BootLoadDriver`.

`EspNotifyFormat.{h,cpp}` provides both text and structured JSON formatters (`FormatNotificationKeysJson`, `FormatQueueNotificationJson`). Before dereferencing any pointer in a notification slab, `IsReadableMemoryRange` (`EspSession.cpp`) checks page commit and readability via `VirtualQuery`, `FormatSecurityDescriptorSafe` validates and copies self-relative `SECURITY_DESCRIPTOR` blobs into bounded local buffers prior to Win32 conversion, and `ParentProcessInfo` chains are bounded to 64 levels.

### EspPropertyDecode Variant Accessors

`EspPropertyDecode.h` and `EspPropertyDecode.cpp` implement all 33 `EspGetProperty*` accessors (`ESP_VARIANT_TYPE` `0..32`) over 16-byte `ESP_PROPERTY` records (`+0 UINT32 PropertyId`, `+4 UINT32 Type`, `+8 UINT64 Value`):

- **Inline Scalars (20 Variants Inline at `+8`)**:
  - `0` (`ERROR`): 4-byte `HRESULT`. When a non-error accessor encounters `Type == 0`, `CheckScalarProperty` propagates the per-property `HRESULT` directly.
  - `2` (`BOOL`): 4-byte Win32 `BOOL` at `+8..+11`.
  - `3` (`UINT8`) and `14` (`SIGNING_LEVEL`): 1-byte scalar at `+8`.
  - `4` (`UINT16`): 2-byte scalar at `+8..+9`.
  - `5` (`UINT32`), `7` (`INT32`), `9` (`NTSTATUS`), `22` (`IMPERSONATION_LEVEL`), and `25..32` (`TOKEN_TYPE`, `TOKEN_ELEVATION_TYPE`, `TRANSACTION_OUTCOME`, `TRANSACTION_STATE`, `STORAGE_BUS_TYPE`, `DEVICE_TYPE`, `SUBSYSTEM_INFORMATION_TYPE`, `FO_TARGET_OBJECT_TYPE`): 4-byte scalars at `+8..+11`, formatted with human-readable enum labels (including `StorageBusType` and `DeviceType`) alongside decimal/hex values.
  - `6` (`UINT64`), `10` (`FILETIME`), and `13` (`USN`): 8-byte inline scalars at `+8..+15` (stored directly rather than pointer-backed).
- **Pointer-Backed Value Accessors (8 Variants)**:
  - `1` (`CONTEXT_KEY_INFO` 32B), `11` (`MEMORY_ADDRESS_BASIC` 48B, formatting all 8 fields including `AllocationProtect` and `PartitionId` in text and JSON), `12` (`FILE_ID_128` 16B), `15` (`EA_LIST` 16B), `17` (`BUFFER` 16B), `18` (`STRING_LIST` 16B), and `19` (`GUID` 16B) validate target readability and copy fixed headers into `T*`.
  - `8` (`UNICODE_STRING` 16B): `DecodeCountedUnicodeString` slices `Buffer` using the exact counted length (`Length / sizeof(wchar_t)`) without assuming NUL termination.
- **Security Pointer Accessors (5 `T**` Accessors)**:
  - `16` (`SECURITY_DESCRIPTOR`), `20` (`ACL`), `21` (`SID`), `23` (`TOKEN_PRIVILEGES`), and `24` (`TOKEN_GROUPS`) return `const T**` into the property buffer. `EspGetPropertyAcl` (`20`) permits a null pointer payload (`0`, outputting `nullptr` with `S_OK`) because objects with a `NULL` DACL emit a valid null `ACL*` payload. `TokenPrivileges` and `TokenGroups` format up to 256 entries and emit explicit total, shown, and truncation metadata when truncated.

### Event Queue Delivery, Buffer Ownership, and Teardown Order

- **Callback Mode (Default)**: `EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, CallbackContext)` (4 arguments; `--max-workers <n>`, `0` = core count, `1` = serial) delivers `ESP_EVENT_NOTIFICATION*` packets asynchronously on `espclient.dll` worker threads across 1..1024 pre-armed buffers (`--queue-buffers <n>`).
- **IOCP Mode (`--iocp`)**: Binds the queue via `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` (3 arguments; WESP creates and returns the Win32 completion port handle wrapped in `UniqueHandle`), dequeuing packets with `GetQueuedCompletionStatus` (`ESP_IOCP_COMPLETION_KEY_NOTIFICATION = 0`, `ESP_IOCP_COMPLETION_KEY_TEARDOWN = 1`).
- **Buffered Disconnect Flag vs Disconnect Sentinel (`ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED = 0x1`)**: Per the WESP event notification specification, `0x1` marks events that occurred while the event queue was disconnected (such as early-boot events or events buffered between `EspUpdateRules` and `EspConnectEventQueue*`). `EmitCompleteAndRearm` delivers, formats, completes (`EspCompleteEventNotification`), and re-arms real buffered events (`EventType != 0` with `Flags & 0x1`). When a disconnect sentinel arrives (`EventType == 0` with `Flags & 0x1`), it stops the pump cleanly without incrementing `NotificationsReceived()`, completing, or re-arming.
- **Queue State-Change Callback (`--state-callback <m[:r]>`)**: Invokes `EspSetEventQueueStateChangeCallback` (5 arguments) to register memory-pressure (`1..99%`) and recovery (`1..98%`, less than the memory threshold) watermark notifications. `Esp::EventQueue::StateChangeCallback` invokes the user callback with signature `(UINT32 State, PVOID ReservedOrNull, PVOID Context)`, passing `NULL` as argument 2.
- **RAII Buffer Ownership (`UniqueEspBuffer`)**: Every heap slab returned by `EspQuery*Properties`, `EspQueryClientDescriptor`, `EspEnumerate*`, `EspEnumerateCollectionEntries`, and `EspEnumerate*ContextKeys` is owned by `UniqueEspBuffer` (`EspFreeMemory` deleter).
- **Reversed Queue-Before-Notification Teardown**: `EspSession` tracks all allocated notification packets internally. During `Disconnect()`, `TeardownQueueGracefully()` closes the `ESP_EVENT_QUEUE` handle and drains any in-flight callback or `ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED` (`0x1`) delivery before `FreeOwnedNotifications()` invokes `EspFreeEventNotification`, preventing use-after-free races during session shutdown.

## Unit Test Suite and Live Smoke Verification

### Host Unit Tests (`esptool_tests.exe`)

`esptool/tests/esptool_tests.vcxproj` compiles 32 `doctest` suites (230 test cases, 16,348 assertions) executing offline without requiring `wesp.sys` or elevation:

| Suite Group | Components Covered | Key Scope |
|---|---|---|
| Event, Filter, and Comparand ABI | `EspEventConfigAbi`, `EspEventSchema`, `EspFilterSchema`, `EspComparandEncode` | 47-event and 19-event `IoOperationConfig` schemas; 16 families, 143 properties, and `EspFilterTypeToFfiCode` permutation; 18 comparands, numeric transforms `1..9`, pattern escaping, and path expansion. |
| Rule, Notification, Property, and Ref ABI | `EspRuleAbi`, `EspNotifyAbi`, `EspNotifyDecode`, `EspPropertyDecode`, `EspRefAbi` | Rule descriptor, update-entry, and `EventModify 1..4` layouts; notification headers, 46 parameter structs, and `DISCONNECTED` sentinel handling; 33 property variants and reference/collection/context ABIs. |
| CLI, Trust, Process, and JSON | `Options`, `Commands`, `TrustPlan`, `TokenAttribute`, `SameImage`, `JsonWriter` | All 89 parsed CLI tokens, boolean/`--state-callback` parsing, and `0`/`1`/`2` exit codes; `TrustPlan`, `ValidateRetailMviGate`, and token-claim decoding; worker handle-list splicing, `JsonWriter` UTF-8 envelopes, and mocked `CommandEnvironment` dispatch. |
| IPC Concurrency and XML Corpus | `PipeChannel`, `ProtectedService`, `RuleParser` | 16-thread `PipeServer` concurrency (64 parallel RPCs) and wire v2/v1 compatibility; `ProtectedService` stop-event cancellation, `--from-notify`, and isolated sub-sessions; `RuleParser` compilation and SHA-256 verification across all 177 XML files. |

Key invariants verified by each suite group:

- **Event, Filter, and Comparand ABI**: Validates all 47 events (including 33 block-capable events), 19-event `IoOperationConfig` base and nested slots, `AccessState` + `SubjectToken`, per-event blob bounds, and `ESP_PROCESS_CONFIG` flags (`0x08` / `0x10`). Filter and comparand tests cover `Process:6` and `Thread:1` aliases, `Token:1` `E_NOTIMPL`, composite sub-predicates, unsigned `UINT64` / two's-complement integer parsing, `EscapeWespPatternLiteral`, and `$nt:` / `$reg:` path expansion.
- **Rule, Notification, Property, and Ref ABI**: Verifies `ESP_RULE_DESCRIPTOR`, `ESP_RULE_UPDATE_ENTRY`, 32B + 168B + 46 parameter structs, bounded `SECURITY_DESCRIPTOR` validation, cycle/bounds guards, and the `StateChangeCallback` ABI. Decoder and reference tests cover unsigned `UINT64` collection JSON serialization, 256-entry token truncation metadata, `ESP_FILE_PATH_DESCRIPTOR`, `FILE_ID_DESCRIPTOR`, `ESP_COLLECTION_DESCRIPTOR`, `ESP_CONTEXT_KEY_UPDATE`, and Volume/Desktop/Stream-by-ID reference factories.
- **CLI, Trust, Process, and JSON**: Exercises all 89 parsed CLI tokens (84 table-driven flags plus 5 specially parsed tokens: `--`, `--mvi-guid`, `--collection-add`, `--collection-remove`, and `--worker`), strict `--flag=true|1|false|0` parsing, `--state-callback` `1..99` validation, `service foreground --duration` forwarding, and `ValidateUsageBeforeHop`. Trust and process tests verify `DecodeWespPermissionBlob` rejection of malformed claims, plus `SameImage` `2>&1` handle-list deduplication and pre-`--` splicing. JSON and dispatch tests cover `JsonWriter` UTF-8 validation (`\ufffd` replacement), `--json` error/`--help` envelopes, and mocked `CommandEnvironment` paths (`query --supported all`, `query --kind client --guid`, and `monitor --guid --queue-guid` fallback).
- **IPC Concurrency and XML Corpus**: Exercises end-to-end `ProtectedService` wire v2 option handling and wire v1 backward compatibility, single-pump stop-event cancellation, `ipc refs`/`query --from-notify`, `ipc unregister --all` self-skip, isolated `ipc exercise`/`call-one` sub-sessions, PID/DLL reporting, and timed foreground auto-stop. Corpus tests verify `RuleParser` AST compilation and SHA-256 checksums across all 177 XML files in `rules/`.

### Live Kernel Smoke Harness (`Run-EsptoolSmoke.ps1`)

`smoke/rules.manifest.json` indexes 177 declarative XML rule documents spanning monitor, deny (including `disposition="virus"`), allow, modify, completion, subrule, and persisted lifecycles. Across those documents, the corpus exercises all 18 comparands and composite sub-predicates, parent-chain ancestry walks, `<bind-property>` / `bindingKey`, `<include-value>` (`EcpList`, `RemoteClient`, `RegValueQuery`), `skipIfAbsent` / `objectFlags`, `IoOperationConfig` base slots, `AccessState` + `SubjectToken`, 64-bit integer and literal string collections, and context-key transforms.

`smoke/Run-EsptoolSmoke.ps1` runs live end-to-end tests on provisioned Windows 11 WESP hosts in two modes:

- **`-DenyOnly` Gate (118 Assertions)**: Exercises native `Action = 5` (`BLOCK`, `EventModify.Type = 0`) installation and live pre-operation denial across all 33 block-capable events and all 4 `ESP_EVENT_MODIFY` types. Coverage includes `ProcessCreate`, `FoCreate` (including `disposition="virus"` -> `0x800700E1`), `FoOpen`, `FoRead`, `FoWrite`, filesystem callbacks, combined DLL load and pre-opened handle `SEC_IMAGE` / `SEC_IMAGE_NO_EXECUTE` section creation, `VolumeFsctl`, registry callbacks, and early-boot `9000` (`BootLoadDriver`).
- **Full End-to-End Suite (556 Assertions)**: Exercises all 59 CLI and `ipc` commands (34 direct + 25 `ipc`), all 97 tracked CLI option forms, all 17 filter constructors (`FFI 3` + `ctors 1..16`), and all 21 object reference and view exports via live `refs` and `monitor` cases. It also covers all 46 active event schemas, `exercise` and `exercise --isolated` across all 120 resolved exports, `ProtectedService` foreground and SCM `ipc` modes, and all 177 manifest XML rules. The 97 tracked smoke option forms consist of 88 plain tokens (87 of the 89 parser tokens plus the unknown-option negative probe `--helpfulness`) and 9 explicit `--flag=value` variants; the remaining 2 parser tokens (`--expect-zero` and `--allow-zero`) are covered by the host unit-test suite.

## Diagnostic Status Codes and 47-Event Reference Matrix

### Diagnostic Status Codes

| Status Code | Symbolic Name | Root Cause | Resolution |
|---|---|---|---|
| `0x00000000` | `S_OK` | Operation succeeded. | None. |
| `0x80070057` | `E_INVALIDARG` | Out-of-range action, lifetime, comparand, unmapped event slot, `Comparand 14` (`PATH`) passed to `ctors 1..16`, overlapping `AccessToSet` and `AccessToClear` bits (rejected by `esptool`), or standalone subrule passed to `EspUpdateRules`. | Match the event and property against `EspEventSchema.h` and `EspFilterSchema.h`. |
| `0x80004001` | `E_NOTIMPL` | Filter creation requested on query-only property `Token:1` (`DEFAULT_DACL`). | Query `Token:1` via `refs` / `query` or `<query kind="token">`; use `Token:2..12` in `<filter>`. |
| `0x80004003` | `E_POINTER` | Null output pointer or unreadable/null property payload (`EspPropertyDecode`). | Ensure a non-null output buffer and readable notification slab. |
| `0x80070005` | `E_ACCESSDENIED` | Missing `SYSTEM` / `SeTcbPrivilege` during token mutation, retail `!testsigning` MVI/permission mismatch (`ClientManager::handle_connect_request`), Tier-0-only feature (`9000`, `Process:22..23`, `CONTEXT_KEY`, `Lifetime 2..4` [`BOOT_SESSION`, `PERSISTED`, `PERSISTED_EARLY_BOOT`], `EventModify 1..4`) under a Tier-1 session, or `ESP_RULE_UPDATE_TYPE_REMOVE` (`3`) targeting a child subrule GUID. | Run elevated for `SYSTEM` worker hop; pair `Permissions == 2` (AM-PPL) with `--mvi-guid` on retail hosts; remove child subrules by removing their parent rule. |
| `0x80070490` | `ERROR_NOT_FOUND` | Expected Win32 status when an operation matches an active `Action = 5` (`BLOCK`) rule configured with `Block.Reason = 3` (`NOT_FOUND`), or when `EspUpdateRules` `ENABLE` (`4`) / `DISABLE` (`5`) targets an absent rule GUID. | Confirm the blocked target matched the active rule predicate, or confirm the target rule GUID is currently installed. |
| `0x80070015` | `ERROR_NOT_READY` | Raw physical drive path (such as `\Device\Harddisk0\DR0`) passed to `EspCreateDiskReference` on Build `29712` (`STATUS_FLT_VOLUME_NOT_FOUND` from `EspFltGetVolumeFromName`). | Pass a mounted volume path (`C:` or `\Device\HarddiskVolume4`) to `refs disk` on Build `29712`. |
| `0x8007007B` | `ERROR_INVALID_NAME` | Invalid DOS-to-NT path syntax passed under `Type = 1` (`DOS`) to `Esp::EnsureNtPath`. | Supply a valid DOS (`Type = 1`) or NT (`Type = 2`) path matching the descriptor type. |
| `0x8007007E` | `ERROR_MOD_NOT_FOUND` | `espclient.dll` not present in the loader search path. | Pass `--dll <path>` pointing to `espclient.dll`. |
| `0x800700B7` | `ERROR_ALREADY_EXISTS` | Filter Manager altitude collision during `EspRegisterClient`, or duplicate rule ID on `UpdateType = 1` (`ADD`). | `EspSession` retries `+10` altitude up to 32 steps automatically; use `--add-or-replace` (`UpdateType = 2`) when replacing existing rule IDs. |
| `0x8007139F` | `ERROR_INVALID_STATE` | `EspUnregisterClient` called on a currently connected client GUID, or `EspUpdateRules` `ENABLE` (`4`) / `DISABLE` (`5`) targeting a non-top-level child subrule GUID (from kernel `0xC000A003`). | Disconnect the active session before unregistering the client GUID; enable or disable only top-level rule GUIDs. |
| `0x800703E5` | `ERROR_IO_PENDING` | Expected asynchronous status while an overlapped queue or pipe operation is pending. | Await callback, IOCP completion, or `GetOverlappedResult`. |

### Complete 47-Event Schema Matrix

Capability mask bits reported by `EspGetEventCapabilities` and `EspEventSchema.h`: `0x01 = MONITOR`, `0x02 = BLOCK` (33 events), `0x04 = ALLOW` (`9000` in the `wesp.sys` static read-only capability table), `0x08 = NOTIFY_ON_COMPLETION` (35 events), and `0x10 = MODIFY` (4 runtime types: `2000`, `3007`, `8000`, `8001`; also set on `7000`, `7001` in the static capability table). For full kernel status-override and callback details, see [Native Action = 5 (BLOCK) Enforcement](#native-action--5-block-enforcement) and [In-Place Event Modification (`ESP_EVENT_MODIFY 1..4`)](#in-place-event-modification-esp_event_modify-14).

| Dense | Sparse | Official Symbolic Name | Blob Size | Caps | Block | Modify | Lifecycle and Notes |
|---|---|---|---|---|---|---|---|
| `0` | `0` | `ESP_EVENT_TYPE_NONE` | 0B | `0x00` | No | `0` | Sentinel non-event entry (index `0` in the event schema table). |
| `1` | `1` | `ESP_EVENT_TYPE_THREAD_CREATE` | 536B | `0x01` | No | `0` | Notify only (`Thread`, `Token`, `OwningProcess`, value slots). |
| `2` | `2` | `ESP_EVENT_TYPE_THREAD_START` | 520B | `0x01` | No | `0` | Notify only. |
| `3` | `3` | `ESP_EVENT_TYPE_THREAD_TERMINATE` | 520B | `0x01` | No | `0` | Notify only. |
| `4` | `1000` | `ESP_EVENT_TYPE_PROCESS_CREATE` | 1,328B | `0x03` | Yes (`1..3`) | `0` | Native `Action = 5` block via `PS_CREATE_NOTIFY_INFO.CreationStatus`. |
| `5` | `1001` | `ESP_EVENT_TYPE_PROCESS_TERMINATE` | 392B | `0x01` | No | `0` | Notify only. |
| `6` | `1002` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE` | 880B | `0x01` | No | `0` | Notify only. |
| `7` | `2000` | `ESP_EVENT_TYPE_FO_CREATE` | 1,760B | `0x1B` | Yes (`1..3`) | `3` (16B) | Pre/post notify, native `Action = 5` block, `AccessMask` modify. |
| `8` | `2001` | `ESP_EVENT_TYPE_FO_OPEN` | 1,728B | `0x03` | Yes (`1..3`) | `0` | Includes `Pipe` (`tag=3`) and `Mailslot` (`tag=4`) `FileObject` union targets; native block via `FltCancelFileOpen`. |
| `9` | `2002` | `ESP_EVENT_TYPE_FO_READ` | 1,408B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `10` | `2003` | `ESP_EVENT_TYPE_FO_WRITE` | 1,448B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `11` | `2004` | `ESP_EVENT_TYPE_FO_CLEANUP` | 1,384B | `0x09` | No | `0` | Pre/post notify (`IRP_MJ_CLEANUP`). |
| `12` | `3000` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION` | 1,432B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block (returns `STATUS_INSUFFICIENT_RESOURCES` `0xC000009A`). |
| `13` | `3001` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION` | 1,400B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `14` | `3002` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION` | 1,864B | `0x0B` | Yes (`1..3`) | `0` | Maximum per-event configuration blob (1,864B); includes `parent` `FileObject` hierarchy. |
| `15` | `3003` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY` | 1,424B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `16` | `3004` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` | 1,424B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `17` | `3005` | `ESP_EVENT_TYPE_FS_FSCTL_FILE` | 1,440B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `18` | `3006` | `ESP_EVENT_TYPE_FS_SET_EA` | 1,400B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `19` | `3007` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE` | 1,416B | `0x19` | No | `4` (4B) | Pre/post notify + `ShouldVetoBinding` (`Modify = 4`, `ECP_TYPE_VETO_BINDING` / `FLT_PREOP_DISALLOW_FSFILTER_IO`); `Action = 5` rejected (`0x02` clear). |
| `20` | `3008` | `ESP_EVENT_TYPE_FS_LOCK_FILE` | 1,848B | `0x0B` | Yes (`1..3`) | `0` | Includes `lock-owner` `Process`/`Token` slots + native block. |
| `21` | `3009` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE` | 1,832B | `0x09` | No | `0` | Pre/post notify + `lock-owner` `Process`/`Token` slots. |
| `22` | `3010` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT` | 64B | `0x01` | No | `0` | Notify only (`Ktm` slot at `+0`). |
| `23` | `3011` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK` | 64B | `0x01` | No | `0` | Notify only (`Ktm` slot at `+0`). |
| `24` | `4000` | `ESP_EVENT_TYPE_VOLUME_MOUNT` | 1,528B | `0x0B` | Yes (`1..3`) | `0` | Omits `TargetFileObject` (`+960 = 0`); native `Action = 5` block (overrides to `STATUS_UNRECOGNIZED_VOLUME` `0xC000014F` under `SL_ALLOW_RAW_MOUNT`). |
| `25` | `4001` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT` | 128B | `0x01` | No | `0` | Notify only (`Volume` + `Disk` slots; dispatched in `EspFsInstanceTeardownComplete`). |
| `26` | `4002` | `ESP_EVENT_TYPE_VOLUME_FSCTL` | 1,568B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify + native `Action = 5` block. |
| `27` | `5000` | `ESP_EVENT_TYPE_PIPE_CREATE` | 1,680B | `0x0B` | Yes (`1..3`) | `0` | Pre-create sync; post-create `Action = 5` block via `FltCancelFileOpen` (`FltSupportsStreamContexts != 0`). |
| `28` | `6000` | `ESP_EVENT_TYPE_MAILSLOT_CREATE` | 1,648B | `0x0B` | Yes (`1..3`) | `0` | Pre-create sync; post-create `Action = 5` block via `FltCancelFileOpen` (`FltSupportsStreamContexts != 0`). |
| `29` | `7000` | `ESP_EVENT_TYPE_REG_CREATE_KEY` | 384B | `0x1B` | Yes (`1..3`) | `0` | Optional early-boot (`Lifetime 4`); pre-op `Action = 5` veto in `cm::callback::registry_callback`. |
| `30` | `7001` | `ESP_EVENT_TYPE_REG_OPEN_KEY` | 336B | `0x1B` | Yes (`1..3`) | `0` | Optional early-boot (`Lifetime 4`); pre-op `Action = 5` veto in `cm::callback::registry_callback`. |
| `31` | `7002` | `ESP_EVENT_TYPE_REG_DELETE_KEY` | 192B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `32` | `7003` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY` | 344B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `33` | `7004` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY` | 280B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `34` | `7005` | `ESP_EVENT_TYPE_REG_RENAME_KEY` | 216B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `35` | `7006` | `ESP_EVENT_TYPE_REG_REPLACE_KEY` | 240B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `36` | `7007` | `ESP_EVENT_TYPE_REG_RESTORE_KEY` | 600B | `0x0B` | Yes (`1..3`) | `0` | Includes `HiveFileObject` union (`+320 = 1`) + native `Action = 5` block. |
| `37` | `7008` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY` | 232B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `38` | `7009` | `ESP_EVENT_TYPE_REG_QUERY_KEY` | 208B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `39` | `7010` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY` | 232B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `40` | `7011` | `ESP_EVENT_TYPE_REG_SAVE_KEY` | 600B | `0x0B` | Yes (`1..3`) | `0` | Includes `HiveFileObject` union (`+320 = 1`) + native `Action = 5` block. |
| `41` | `7012` | `ESP_EVENT_TYPE_REG_LOAD_KEY` | 320B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `42` | `7013` | `ESP_EVENT_TYPE_REG_ENUM_KEY` | 224B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `43` | `7014` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY` | 224B | `0x0B` | Yes (`1..3`) | `0` | Pre/post notify, optional early-boot, native `Action = 5` block. |
| `44` | `8000` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE` | 576B | `0x19` | No | `1` (16B) | Target union (`1=Thread`, `2=Process`, `10=Desktop`) + `AccessMask` modify (`Type 1`). |
| `45` | `8001` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE` | 1,360B | `0x19` | No | `2` (16B) | Source/Target Process + Target union + `AccessMask` modify (`Type 2`). |
| `46` | `9000` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` | 224B | `0x07` | Yes (`4..5`) | `0` | Mandatory `Lifetime = 4` (`PERSISTED_EARLY_BOOT`) and Tier 0 (`Permissions == 2`); 11 value slots. |
