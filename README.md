Windows Endpoint Security Platform (WESP) Research and esptool Harness

This repository documents the Windows Endpoint Security Platform (`WESP`), introduced in Windows 11 `25H2` and `26H2` (`26200.9818` and `26300.9818`) and Windows 11 Insider Preview builds, alongside `esptool`, a standalone C++20 user-mode client, XML rule compiler, and live verification harness. The reference analysis synthesizes Microsoft's `49`-file official WESP SDK specification (`espclient.h` and `esptypes.h`) with static and dynamic reverse engineering of Windows 11 Insider Preview Build `10.0.29712.1013` (`wesp.sys`, `espclient.dll`, and `wesp_elam.sys`, file version `0.1.0.160494635`, raw `0.1.0.0`).

The WESP stack spans three operating system binaries:

- `wesp.sys`: Boot-start filesystem minifilter driver (altitude `329500`), executive callback router across Process Manager, Object Manager, Configuration Manager, Filter Manager, and Kernel Transaction Manager, `\EspFilterPort` control endpoint (`29` `ClientRequest` wire tags `0..28`), `PersistedStore` registry store, and in-kernel Reduced Ordered Binary Decision Diagram (`ROBDD`) evaluation engine.
- `espclient.dll`: User-mode client library exposing `120` PE exports (`arity 0..5`, or `155` SDK items including `33` header-only inline `EspGetProperty*` accessors and `2` callback typedefs) that compile rules and filter predicates into serialized wire graphs.
- `wesp_elam.sys`: Early Launch Antimalware (`ELAM`) boot-driver sensor and `\WespElamQueue` early-boot telemetry staging module.

The `esptool` harness links `espclient.dll` dynamically at runtime and compiles declarative XML rules across all `47` `EventSchema` entries (`46` active events plus `ESP_EVENT_TYPE_NONE`). The repository ships with `32` `doctest` host unit test suites (`200` test cases), `151` declarative XML rule documents indexed in `smoke/rules.manifest.json`, and an automated PowerShell guest verification suite.

# Documentation Index

Detailed specifications, reverse-engineering analysis, XML schemas, and test runner workflows are split across four dedicated reference documents:

- [WESP Reverse-Engineered Architecture and Official SDK Reference](docs/wesp_re_tech_reference.md): Kernel driver internals (`wesp.sys`), `espclient.dll` FFI serialization, `wesp_elam.sys` early-boot staging, `\EspFilterPort` wire tags `0..28`, `ROBDD` evaluation, `ESP_RULE_DESCRIPTOR` (`1,128` bytes), `47` `ESP_<EVENT>_CONFIG` and `46` `ESP_<EVENT>_PARAMETERS` layouts, `16` object families, `143` official properties, `18` `ESP_COMPARISON_TYPE` structures, and the Official MSDN versus Build `29712` comparison matrix.
- [Esptool Architecture and Implementation Reference](docs/esptool_tech_reference.md): C++20 module design, runtime export binder (`120` PE exports), `34` CLI commands and `25` `ipc` opcodes, `0`, `1`, and `2` exit code contract, conditional `SeTcbPrivilege` worker hopping, `WESP_CLAIMS_V1`, `0x4D564900` MVI, and IFEO `WespPermissions` diagnostics, hardened `PipeServer` and `ProtectedService` concurrency, and RFC 8259 `--json` output envelopes.
- [Esptool Declarative XML Rule Specification and Property Catalog](rules/README.md): XML rule grammar, symbolic and numeric attributes, `16`-family and `143`-property `ESP_<FAMILY>_PROPERTY_ID_*` catalog plus `16` `context:<key>` (`0x80000000`) macros, `47`-event `EventConfig` attachment slots, homogeneous N-ary combinators versus multi-slot `<filter>` siblings, native `Action = 5` (`BLOCK`), `ESP_EVENT_MODIFY` `1..4`, `18` `ESP_COMPARISON_TYPE` operators, `|` wildcard escape syntax, and the `151`-rule corpus.
- [Esptool Automated Guest Smoke Suite Reference](smoke/README.md): Execution guide for `Run-EsptoolSmoke.ps1`, `Invoke-EsptoolDenyMatrix.ps1`, `Invoke-EsptoolXmlCoverage.ps1`, `Invoke-EsptoolGapCases.ps1`, safe kernel event triggers, negative-control filter validation, and [smoke/rules.manifest.json](smoke/rules.manifest.json).

# WESP Architecture Overview

Traditional Windows endpoint security agents pair a kernel minifilter driver with a user-mode daemon over `FltSendMessage` and `FilterReplyMessage`, suspending application threads on synchronous I/O paths while user space computes an authorization verdict. Synchronous user-mode round-trips add I/O latency, risk deadlocks on paging paths, and couple system stability to user-mode daemon responsiveness.

WESP replaces synchronous user-mode authorization callouts with pre-compiled in-kernel decision graphs and decoupled asynchronous notification queues across three planes:

- **Control Plane**: Authenticates clients over `\EspFilterPort`, validates capability tiers (`Tier 0` Full versus `Tier 1` Restricted), manages client registrations and lifetimes (`1..4`), maintains dynamic collections and context keys, and installs compiled rule graphs into `wesp.sys`.
- **Data Plane**: Intercepts pre-operation and post-operation callbacks across Process Manager, Thread Manager, Object Manager (`ObRegisterCallbacks`), Configuration Manager (`CmRegisterCallbackEx`), Filter Manager (`FltRegisterFilter`), Volume Manager, Named Pipe and Mailslot filesystems, Kernel Transaction Manager, and boot-driver load paths (`46` active `ESP_EVENT_TYPE` IDs). Enforcing rules (`ESP_RULE_ACTION_BLOCK = 5`) return pre-operation completion verdicts directly in kernel mode (`FLT_PREOP_COMPLETE` or `PS_CREATE_NOTIFY_INFO.CreationStatus`) without waiting on user space. Inline modification rules (`ESP_EVENT_MODIFY` `1..4`) rewrite handle access masks or veto fast-I/O query-open bindings in place.
- **Telemetry Plane**: Enqueues `ESP_EVENT_NOTIFICATION_DATA_V1` envelopes into memory-budgeted kernel event queues for observation rules (`NOTIFY = 1`, `NOTIFY_ON_COMPLETION = 2`, and optional `AsyncEventQueue` attachments on `BLOCK = 5` and `ALLOW = 6`). User-mode listeners drain notifications asynchronously via completion callbacks (`EspConnectEventQueueWithCallback`) or I/O completion ports (`EspConnectEventQueueWithIocp`). Calling `EspCompleteEventNotification` releases queue memory quota rather than replying to a blocked kernel thread.

## esptool Implementation Coverage

| Subsystem Surface | Finalized `esptool` Coverage |
| --- | --- |
| `espclient.dll` PE exports | All `120` PE exports (`arity 0..5`) dynamically resolved via `LoadLibraryExW` and `GetProcAddress` (`_DllMainCRTStartup` tracked separately via `ESP_NON_PE_EXPORT` so `PeExportCount() == 120`), exercised in-process (`exercise`), isolated per-process (`exercise --isolated`), and individually (`call-one <name>`). |
| Event schema and value configs | `47`-entry `EventSchema` (`46` active sparse `ESP_EVENT_TYPE` IDs plus `0 = ESP_EVENT_TYPE_NONE`), all `46` per-event `ESP_<EVENT>_CONFIG` blobs (`64` to `1,864` bytes, with `4000` `VolumeMount` keeping `+960` unset because `TargetFileObject` is absent), and all `19` `ESP_*_CONFIG` value and composite sub-structures (`+0 Filter`, `+8 BindingKey`, `+16 IncludeInNotification`). |
| Native `BLOCK` enforcement | Native unpatched `Action = 5` (`ESP_RULE_ACTION_BLOCK`, `EventModify.Type = 0`, `u.Block.Reason = 1..5`, optional `u.Block.AsyncEventQueue` at `+1120`) across all `33` block-capable events (`32` runtime `0x02` events plus `9000` `BootLoadDriver`) with zero binary patching of `espclient.dll`. The `--enforce-compat` option is retained solely as a deprecated no-op flag. |
| Rule actions, flags, lifetimes, updates | All `9` `ESP_RULE_ACTION` selectors (`1 = NOTIFY`, `2 = NOTIFY_ON_COMPLETION` paired with pre-operation `RuleFlags 0x2`, `3 = NO_NOTIFY`, `4 = IGNORE`, `5 = BLOCK`, `6 = ALLOW` with optional `+1112` queue, `7 = MATCH_SUBRULES` with parent-only `u.MatchSubrules` submission, `8 = CONTINUE_MATCHING_NEXT_RULE`, `9 = CONTINUE_MATCHING_NEXT_SUBRULE`), `RuleFlags` (`0x1 = DISABLED`, `0x2 = NOTIFY_ON_COMPLETION`), `ESP_RULE_LIFETIME` (`1..4`), and all `5` `ESP_RULE_UPDATE_TYPE` operations (`1 = ADD`, `2 = ADD_OR_REPLACE`, `3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE`) plus `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (`0x1`). |
| Inline event modifications | All `4` `ESP_EVENT_MODIFY` kinds: `1 = OB_CREATE_HANDLE` (`8000`), `2 = OB_DUPLICATE_HANDLE` (`8001`), and `3 = FO_CREATE` (`2000`) with `8`-byte `ESP_ACCESS_MASK_MODIFICATION { AccessToSet, AccessToClear }` (`(AccessToSet & AccessToClear) == 0`), plus `4 = FS_QUERY_OPEN_FILE` (`3007`) with `4`-byte `ESP_FS_QUERY_OPEN_FILE_MODIFY { ShouldVetoBinding }`. |
| Object families, properties, references | All `16` object families (`143` official `ESP_<FAMILY>_PROPERTY_ID_*` properties: `142` filterable, `Token:1 = DEFAULT_DACL` query-only with filter `E_NOTIMPL`, `Process:1..21` Tier 1-allowed, `Process:22..23` Tier 0-only) plus `16` `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`key | 0x80000000`) macros (`context:<key>`), `21` object-reference exports with automatic `ESP_PATH_FORMAT` (`1 = DOS`, `2 = NT`) detection, `28`-byte `ESP_COLLECTION_DESCRIPTOR` (`+24 StringFlags`), and `40`-byte `ESP_CONTEXT_KEY_UPDATE` (`op 1..5`). |
| Filter comparands and combinators | All `18` `ESP_COMPARISON_TYPE` encoders (`1..18`: `CONTEXT_KEY`, `BOOL`, `INTEGER`, `STRING` with `+12 CaseSensitive` and `|` wildcard escape, `STRING_LIST`, `BINARY`, `EA_LIST`, `ECP_LIST`, `BYTE_RANGE`, `REG_DATA`, `SID`, `TOKEN_GROUPS`, `TOKEN_PRIVILEGES`, `PATH`, `NETWORK_IP_ADDRESS`, `NETWORK_PORT`, `448`-byte `MEMORY_ADDRESS_BASIC` with `+168 PartitionId`, `SECURITY_DESCRIPTOR`), `ESP_NUMERICAL_TRANSFORM` (`1..9`), homogeneous N-ary `<and>`, `<or>`, `<xor>`, and `<not>` combinators, and multi-slot `<filter>` routing. |
| Notification and property decoders | Deterministic `32`-byte `ESP_EVENT_NOTIFICATION` (`GUID EventQueueId` at `+0`, `ESP_EVENT_NOTIFICATION_DATA_V1*` at `+24`), `168`-byte `ESP_EVENT_NOTIFICATION_DATA_V1`, all `46` typed `ESP_<EVENT>_PARAMETERS` decoders (`24` to `184` bytes), and `33`-variant `EspPropertyDecode` (`0..32`, including `4`-byte `BOOL` at `DataType = 2`, `1`-byte `UINT8` and `SIGNING_LEVEL`, `28` `T*` accessors including `32`-byte `ESP_CONTEXT_KEY_INFO`, and `5` `T**` security descriptors, SIDs, ACLs, and privileges). |
| Named-pipe IPC, service, and JSON | Hardened overlapped byte-mode `PipeServer` (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`, TokenUser-aware SDDL DACL, standby pipe instances preventing `ERROR_FILE_NOT_FOUND` races), mutex-synchronized `ProtectedService` (`service install|uninstall|run|foreground` honoring `--pipe`), `COINIT_MULTITHREADED` (`MTA`), `34` CLI commands, `25` `ipc` opcodes, and RFC 8259 `--json` output. |

# Repository Layout

| Path | Contents |
| --- | --- |
| `docs/` | Technical reference manuals: [docs/wesp_re_tech_reference.md](docs/wesp_re_tech_reference.md) (kernel, DLL, ELAM, and official SDK architecture) and [docs/esptool_tech_reference.md](docs/esptool_tech_reference.md) (`esptool` C++20 implementation and CLI reference). |
| `esptool/` | C++20 source tree (`src/`), `32` `doctest` host unit test suites (`tests/`, `200` test cases), bundled `doctest` header (`third_party/doctest/`), `esptool.sln`, `esptool.vcxproj`, and `tests/esptool_tests.vcxproj`. |
| `rules/` | Corpus of `151` declarative XML rule documents covering events, filters, combinators, collections, context keys, native `BLOCK` dispositions, and `ESP_EVENT_MODIFY` mutations, documented in [rules/README.md](rules/README.md). |
| `smoke/` | PowerShell guest verification harness (`Run-EsptoolSmoke.ps1`, `Invoke-EsptoolDenyMatrix.ps1`, `Invoke-EsptoolXmlCoverage.ps1`, `Invoke-EsptoolGapCases.ps1`, `Trigger-*.ps1`), SHA-256 corpus index ([smoke/rules.manifest.json](smoke/rules.manifest.json), `151` rules), and [smoke/README.md](smoke/README.md). |

# Building and Unit Testing

## MSBuild Compilation

Both `esptool.vcxproj` and `tests\esptool_tests.vcxproj` target `x64` Windows (`PlatformToolset = v143`, `WindowsTargetPlatformVersion = 10.0`) and share a unified output layout rooted at `esptool\build\`. Build the complete solution (both `esptool.exe` and `esptool_tests.exe`) in `Debug|x64` and `Release|x64`:

```powershell
msbuild esptool\esptool.sln /t:Rebuild /p:Configuration=Debug /p:Platform=x64
msbuild esptool\esptool.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64
```

Build either project standalone when compiling only the CLI binary or only the host test binary:

```powershell
msbuild esptool\esptool.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64
msbuild esptool\tests\esptool_tests.vcxproj /t:Rebuild /p:Configuration=Debug /p:Platform=x64
msbuild esptool\tests\esptool_tests.vcxproj /t:Rebuild /p:Configuration=Release /p:Platform=x64
```

Verified project settings in `esptool\esptool.vcxproj` and `esptool\tests\esptool_tests.vcxproj`:

- **Platform and Configurations**: `Debug|x64` and `Release|x64`.
- **Language and Compiler Flags**: ISO C++20 (`/std:c++20`), `/permissive-`, `/Zc:__cplusplus`, `/utf-8`, `/W4`, `/WX` (warnings as errors), `/sdl`, `/MP`, and Control Flow Guard (`/guard:cf`).
- **CRT Linkage**: Static CRT (`MultiThreaded` `/MT` in `Release|x64` and `MultiThreadedDebug` `/MTd` in `Debug|x64`) so `esptool.exe` runs on clean guest images without redistributable runtime DLLs.
- **Link Libraries**: `xmllite.lib`, `shlwapi.lib`, `advapi32.lib`, `ole32.lib`, and `ntdll.lib` (`espclient.dll` is loaded dynamically via `LoadLibraryExW` with no import library dependency).
- **Output Artifacts**:
  - `esptool\build\bin\Debug\esptool.exe` and `esptool\build\bin\Debug\esptool_tests.exe`
  - `esptool\build\bin\Release\esptool.exe` and `esptool\build\bin\Release\esptool_tests.exe`
  - Intermediate objects under `esptool\build\obj\<ProjectName>\<Configuration>\`

## Host Unit Tests

`esptool_tests.exe` embeds `32` `doctest` unit test suites (`200` test cases) exercising ABI struct sizes and field offsets, `47`-event `EventSchema` and `19` `ESP_*_CONFIG` layouts, all `18` `ESP_COMPARISON_TYPE` encoders, all `33` `ESP_VARIANT_TYPE` property decoders, XML rule parsing and `151`-file `rules.manifest.json` SHA-256 parity, `WESP_CLAIMS_V1` token attribute parsing, `SameImage` handle deduplication and argument quoting, mocked `Commands` CLI dispatch, and `16`-thread `ProtectedService` named-pipe concurrency. The test binary runs offline on any x64 Windows host without requiring `wesp.sys` or `espclient.dll`:

```powershell
esptool\build\bin\Debug\esptool_tests.exe
esptool\build\bin\Release\esptool_tests.exe
```

# Onboarding, Authorization Tiers, and Target Setup

## Capability Tiers and `WESP_CLAIMS_V1`

`wesp.sys` (`ID=3005`, `ID=3012`) enforces a two-tier capability model governed by the `16`-byte `WESP_CLAIMS_V1` security attribute named `WESP://Permission` (`CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE` `{ UINT32 Version = 1, UINT32 Permissions, UINT32 DebugAttributes, UINT32 Reserved = 0 }`, kernel claim flags `0x41` = `NON_INHERITABLE | SYSTEM`) and Antimalware Protected Process Light (`AM-PPL`, `(PsProtection & 0xF7) == 0x31`):

- **Tier 0 (`Permissions = 2`, Full)**: Permits any decimal client altitude (`1..256` characters), all `9` `ESP_RULE_ACTION` values (including `BLOCK = 5` and `ALLOW = 6`), all `4` `ESP_EVENT_MODIFY` types (including `FO_CREATE = 3`), persisted rule lifetimes (`3` and `4`), all `17` object-reference creation exports, context-key writes and enumerations, all `143` standard properties (including `Process:22 = IS_WESP_CLIENT` and `Process:23 = IS_WESP_CLIENT_SELF`), and all `16` `0x80000000` `CONTEXT_KEY` macros.
- **Tier 1 (`Permissions = 1`, Restricted or Monitoring)**: Restricts `EspRegisterClient` altitude to decimal `320000..329998`, permits non-blocking rule actions (`1..4`, `7..9`) and `ESP_EVENT_MODIFY` types `0..2` and `4` (rejecting `BLOCK = 5`, `ALLOW = 6`, `FO_CREATE = 3` modify, persisted rules, object-reference creation, and context keys), and allows `141` of `143` standard properties (including all `Process:1..21` properties such as `Process:20 = IMAGE_FILE_NT_PATH`, rejecting only `Process:22`, `Process:23`, and `0x80000000` context-key IDs).

## Official Oct 2026 (`10D`, `.9818`) vs Insider Build `29712` Prerequisites

| Onboarding Dimension | Official Oct 2026 (`10D`, `.9818+`: `25H2 26200.9818` and `26H2 26300.9818`) | Windows 11 Insider Preview Build `10.0.29712.1013` |
| --- | --- | --- |
| Retail production (`!testsigning`) | Requires Azure **Artifact Signing** Public Trust embedded signature (`Windows endpoint security platform` profile EKU OID in Windows CI policy `{60fd87f8-4593-44a0-91b0-2e0da022f248}`) plus `/INTEGRITYCHECK` (`0x0080`) on the main executable. `Tier 0` (`Permissions = 2`) requires `AM-PPL` (`0x31`) and `ClientId.Data1 == 0x4D564900`. | Enforces identical retail `wesp.sys` `ID=3012` invariant `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` and `AM-PPL` check when `!testsigning`. The CLI validates `--mvi-guid` and `<client guid="{4D564900-...}"/>` via `ValidateRetailMviGate` before connecting. |
| IFEO debug process tagging | Supported natively by the kernel (`PspReadWespPermissionsFromIFEO`). Setting `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`, via `esptool ifeo-tag <exe>:<1|2|clear>`) stamps `WESP_CLAIMS_V1` (`DebugAttributes = 1`) at process creation when Secure Boot is off, `testsigning` is on, HVCI is off, and `/INTEGRITYCHECK` is set. | Predates `PspReadWespPermissionsFromIFEO` in `ntoskrnl.exe` and `ci.dll` (and HVCI `0x400` is commonly active alongside `testsigning`). `esptool status` and `esptool trust` report the IFEO registry value alongside an explicit kernel-support compatibility note. |
| Lab `TESTSIGNING` execution | Supports IFEO `WespPermissions` tagging (`DebugAttributes = 1`) or `SYSTEM` + `SeTcbPrivilege` token stamping. | Under `TESTSIGNING` (`CodeIntegrityOptions & 0x02`), `wesp.sys` `ID=3012` bypasses both the `0x4D564900` `ClientId.Data1` gate and `AM-PPL`. An unattributed process (`--no-provision`, selected automatically by `esptool` on non-PPL `TESTSIGNING` hosts) connects at `Tier 0` (`Full`), while `SYSTEM` + `SeTcbPrivilege` token stamping (`--permission 1|2` or `token set`) selects `Tier 1` or `Tier 0` explicitly. |

## Preparing a Lab Virtual Machine

To run live WESP workflows on a Windows 11 `25H2`, `26H2`, or Insider Preview (`10.0.29712+`) virtual machine without a retail Artifact Signing certificate:

- Disable Secure Boot in the virtual machine firmware settings, enable test signing from an elevated command prompt, and reboot:
  ```cmd
  bcdedit /set {current} testsigning on
  shutdown /r /t 0
  ```
- Confirm `testsigning Yes` after reboot and verify that `wesp.sys` is loaded and attached at minifilter altitude `329500`:
  ```cmd
  bcdedit /enum {current}
  fltmc load wesp
  fltmc filters
  ```
- On `.9818+` builds with HVCI disabled and `/INTEGRITYCHECK` linked, optional IFEO debug tagging can be configured with `esptool.exe ifeo-tag esptool.exe:2` (or `:1` for `Tier 1`, `:clear` to remove).

# CLI Command and IPC Reference

`esptool` implements `34` direct CLI commands and `25` named-pipe `ipc <subcmd>` opcodes (`59` command entrypoints), returning `0` on success, `1` on runtime or WESP API failure, and `2` on invalid CLI arguments or malformed XML rules (validated in `ValidateUsageBeforeHop` before any child worker hop). Passing `--json` emits a single RFC 8259 JSON envelope (`ok`, `command`, `hresult`, `data`, `steps`) to `stdout`.

| Category | CLI Commands (`34` Total) | Purpose |
| --- | --- | --- |
| Library, trust, and capabilities | `exports`, `status`, `trust`, `capabilities`, `match-pattern`, `ppl status`, `token status`, `token set`, `token clear`, `provision`, `ifeo-tag` | Resolve `120` PE exports, inspect DLL path, `PS_PROTECTION`, `WESP_CLAIMS_V1` `WESP://Permission`, Code Integrity (`testsigning`, `hvci`), Secure Boot, and IFEO `WespPermissions`, query `EspGetEventCapabilities` across `46` events, evaluate `EspStringMatchesPattern` offline, and stamp or clear token claims and IFEO tags. |
| Client, queue, and rule lifecycle | `connect`, `rules`, `persist-rules`, `enum-rules`, `remove-rules`, `enable-rule`, `disable-rule`, `delete-rule`, `monitor`, `clients`, `queues`, `open-queue`, `unregister` | Register or reattach (`--guid`, `--mvi-guid`) and enumerate (`--connected`, `--descriptor`) clients, manage event queues (`--clear-queue`, `--iocp`, `--state-callback <m[:r]>`), compile and install XML rule batches (`UpdateType 1 = ADD`, `2 = ADD_OR_REPLACE`, `0x1 = --replace-all`), mutate installed rule GUIDs (`3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE`), and pump decoded notifications. |
| Objects, properties, collections, context | `query`, `refs <kind>`, `collections`, `context` | Mint references across `21` reference exports (`process`, `process-token`, `thread`, `thread-token`, `file`, `filestream`, `registry`, `volume`, `disk`, `pipe`, `mailslot`, `desktop`, `event`, `--from-notify`, `--duplicate`), query `143` properties plus `context:<key>` and `--supported`, manage `INTEGER`, `STRING`, and `BINARY` collections (`1..3`), and update or enumerate `40`-byte client and object context keys (`op 1..5`). |
| Export exerciser, SCM service, and IPC | `exercise`, `call-one <name>`, `service install`, `service uninstall`, `service run`, `service foreground` | Sweep all `120` PE exports in-process or per-process (`--isolated`), invoke one named export, or host a persistent mutex-guarded `EspSession` inside `ProtectedService` over `\\.\pipe\<name>`. |

The `esptool.exe ipc <subcmd> [args]` client dispatches `25` framed `RequestKind` opcodes (`1..25`) over `\\.\pipe\esptool` (or `--pipe <name>`): `ping`, `status`, `exports`, `exercise`, `rules`, `connect`, `persist-rules`, `enum-rules`, `remove-rules`, `monitor`, `clients`, `queues`, `open-queue`, `unregister`, `refs`, `query`, `collections`, `context`, `capabilities`, `trust`, `call-one`, `match-pattern`, `enable-rule`, `disable-rule`, and `delete-rule` (`ipc rules`, `ipc persist-rules`, and `ipc monitor` accept either `--rules <path>` or a positional `<path>`).

# Live Research Workflows

Run the workflows below from an elevated PowerShell prompt in the `github\` directory (with `esptool\build\bin\Release\esptool.exe` built). On non-PPL `TESTSIGNING` systems, `esptool` automatically selects unattributed `--no-provision` mode (`Tier 0` Full) and executes directly in the current process without requiring `SYSTEM` + `SeTcbPrivilege` unless token claim mutation (`--permission 1|2`, `--force-provision`, or cleanup of a pre-existing `WESP://Permission` claim) is requested.

## Sanity Check: DLL Exports, Trust State, and Event Capabilities

Inspect resolved `espclient.dll` exports, token, Code Integrity, and IFEO trust posture, and per-event capability bitmasks:

```powershell
esptool\build\bin\Release\esptool.exe status
esptool\build\bin\Release\esptool.exe exports
esptool\build\bin\Release\esptool.exe capabilities --event ProcessCreate
```

Representative `status` output on Windows 11 Insider Preview Build `10.0.29712.1013` (`TESTSIGNING` and `HVCI` active):

```text
dll: C:\Windows\System32\espclient.dll
resolved 120 of 120
account: not-SYSTEM
elevated: yes
tcb: absent
protection: 0x00 (None, None, audit=0)
attribute: absent (query 0x00000000)
codeintegrity: options=0x00283707 testsigning=on ci=on hvci=on
secureboot: off
ifeo-wesp: absent (image=esptool.exe)
ifeo-note: build 29712.1013 predates .9818 IFEO WespPermissions kernel consumer (PspReadWespPermissionsFromIFEO) and HVCI (0x400) is active; use SYSTEM + SeTcbPrivilege token stamping or --no-provision under TESTSIGNING
```

## Live and Filtered Process Creation Monitoring

Capture process creation notifications (`ProcessCreate`, `1000`) across the system or filter specifically on `Process:20` (`ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH`, `comparand="1"` default string equality). Note that `Process:1` is `COMMAND_LINE`, whereas `Process:20` is the NT device image path:

```powershell
esptool\build\bin\Release\esptool.exe monitor --rules rules\monitor_process_create.xml --duration 10000 --max 5
esptool\build\bin\Release\esptool.exe monitor --rules rules\filter_process_create_process_ntpath.xml --duration 15000 --max 5
```

Rule specification (`rules\filter_process_create_process_ntpath.xml`):

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
  <client name="esptool-filt-ntpath" altitude="410000"/>
  <rules>
    <rule name="proc-nt-cmd" event="ProcessCreate" eventType="1000"
          lifetime="transient" action="1">
      <filter type="10" comparand="1" property="20"
              value="$nt:C:\Windows\System32\cmd.exe"/>
    </rule>
  </rules>
</esptool>
```

Triggering `cmd.exe /c echo test` in a second console while ignoring non-matching launches (`notepad.exe`) decodes the `32`-byte `ESP_EVENT_NOTIFICATION` header (`GUID EventQueueId` at `+0`), `168`-byte `ESP_EVENT_NOTIFICATION_DATA_V1`, `152`-byte `ESP_PROCESS_CREATE_PARAMETERS`, and `33`-variant `ESP_PROPERTY` entries:

```text
[INFO ] auto-provision: test-signing active on non-PPL process; automatic --no-provision selected
[INFO ] monitor: rules installed, pumping
[INFO ] notification 1 id=1 ver=1 action=1 flags=0x0 event=1000(ProcessCreate) pid=5124 tid=4280 name=\Device\HarddiskVolume3\Windows\System32\cmd.exe
  param[OriginalCommandLine]: "C:\Windows\System32\cmd.exe" /c echo test
  prop[Process:6] (ProcessId, role=target_process, type=UINT32): 5124 (0x1404)
  prop[Process:20] (ImageFileNtPath, role=target_process, type=UNICODE_STRING): \Device\HarddiskVolume3\Windows\System32\cmd.exe
  prop[Process:1] (CommandLine, role=target_process, type=UNICODE_STRING): "C:\Windows\System32\cmd.exe" /c echo test
  prop[Process:2] (CreateTime, role=target_process, type=FILETIME): 2026-11-29T19:20:04.1184205Z (134405400041184205)
received 1 notifications
```

Supply `--iocp` to pump notifications via `3`-argument `EspConnectEventQueueWithIocp` instead of `EspConnectEventQueueWithCallback`, or `--state-callback 80:50` to register `EspSetEventQueueStateChangeCallback` memory and recovery thresholds. The `monitor` command exits `0` when at least one notification is received and `1` on timeout (`0` notifications).

## Native Unpatched `BLOCK` Enforcement and Inline `ESP_EVENT_MODIFY`

`espclient.dll` compiles `Action = 5` (`ESP_RULE_ACTION_BLOCK`) natively with zero binary patching across all `33` block-capable events (`32` runtime events with `ESP_EVENT_CAPABILITY_BLOCK = 0x02` plus `9000` `BootLoadDriver`) whenever `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`). Both file creation (`FoCreate`, `2000`) and process creation (`ProcessCreate`, `1000`) block natively without `--enforce-compat`:

```powershell
esptool\build\bin\Release\esptool.exe rules --rules rules\deny_file_create.xml --duration 15000
esptool\build\bin\Release\esptool.exe rules --rules rules\deny_process_create.xml --duration 15000
```

Rule specification (`rules\deny_process_create.xml`):

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
  <client name="esptool-deny-proc" altitude="820330"/>
  <rules>
    <rule name="deny-process-create" event="ProcessCreate" eventType="1000"
          lifetime="transient" action="block" disposition="access_denied">
      <filter type="10" comparand="1" property="20"
              value="$nt:C:\tools\esptool-deny\proc_target.exe"/>
    </rule>
  </rules>
</esptool>
```

Supported `ESP_BLOCK_REASON` (`disposition`) values at `ESP_RULE_DESCRIPTOR + 1112`:

- `disposition="virus"` (`1 = ESP_BLOCK_REASON_VIRUS_INFECTED`): Returns `STATUS_VIRUS_INFECTED` (`0xC0000906`).
- `disposition="access_denied"` (`2 = ESP_BLOCK_REASON_ACCESS_DENIED`): Returns `STATUS_ACCESS_DENIED` (`0xC0000022`, Win32 `ERROR_ACCESS_DENIED`).
- `disposition="not_found"` (`3 = ESP_BLOCK_REASON_NOT_FOUND`, default for runtime `BLOCK`): Returns `STATUS_NOT_FOUND` (`0xC0000225`, Win32 `ERROR_NOT_FOUND`).
- `disposition="bad_image"` (`4 = ESP_BLOCK_REASON_BAD_IMAGE`) and `disposition="bad_image_boot_critical"` (`5 = ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL`): Valid exclusively on `9000` (`BootLoadDriver`).

Adding `notify="true"` to an `action="block"` (or `action="allow"`) rule attaches an `AsyncEventQueue` at `+1120` (or `+1112` for `ALLOW`) so blocked operations also emit asynchronous telemetry. For non-blocking inline mutations (`ESP_EVENT_MODIFY` `1..4`), `<modify type="ob-create|ob-duplicate|fo-create" accessToSet="..." accessToClear="..."/>` applies `8`-byte `ESP_ACCESS_MASK_MODIFICATION` masks on events `8000`, `8001`, and `2000` (`rules\enforce_fo_create_empty_rewrite.xml`), while `<modify type="fs-query-open" shouldVetoBinding="true"/>` applies `ESP_FS_QUERY_OPEN_FILE_MODIFY` on event `3007`.

## Object References, Property Queries, Collections, and Context Keys

Mint live kernel object references (auto-detecting DOS versus NT path formats), query typed properties and `context:<key>` slots, and manage in-kernel collections and `40`-byte `ESP_CONTEXT_KEY_UPDATE` state:

```powershell
esptool\build\bin\Release\esptool.exe refs process --pid self --properties 6,20,1,13 --context-set --context-enum
esptool\build\bin\Release\esptool.exe refs file --path C:\Windows\System32\ntdll.dll --properties 1,6 --duplicate
esptool\build\bin\Release\esptool.exe refs registry --path HKLM\Software --properties 1,2
esptool\build\bin\Release\esptool.exe query --kind process --properties 6,20,1,13 --supported all
esptool\build\bin\Release\esptool.exe collections --type 2 --collection-lifetime 1 --enum-ids
esptool\build\bin\Release\esptool.exe match-pattern --pattern "*|*\cmd.exe" --input "C:\Windows\System32\cmd.exe" --ignore-case
```

## Persisted Rules, Incremental `EspUpdateRules`, and `ProtectedService` IPC

Install persisted rules (`lifetime="persisted"`, `3`), inspect connected and registered client descriptors, toggle individual rule GUIDs via `UpdateType 3..5` (`REMOVE`, `ENABLE`, `DISABLE`), and tear down registrations:

```powershell
esptool\build\bin\Release\esptool.exe persist-rules --rules rules\persist_process_create_empty_deny.xml
esptool\build\bin\Release\esptool.exe clients --descriptor
esptool\build\bin\Release\esptool.exe enum-rules --guid "{client-guid}" --lifetime 3
esptool\build\bin\Release\esptool.exe disable-rule --guid "{client-guid}" --rule-id "{70200001-0000-4000-8000-000000000001}"
esptool\build\bin\Release\esptool.exe enable-rule --guid "{client-guid}" --rule-id "{70200001-0000-4000-8000-000000000001}"
esptool\build\bin\Release\esptool.exe delete-rule --guid "{client-guid}" --rule-id "{70200001-0000-4000-8000-000000000001}"
esptool\build\bin\Release\esptool.exe unregister --all
```

Run the persistent named-pipe host in foreground or as a Windows SCM service and dispatch structured RFC 8259 `--json` requests over `\\.\pipe\esptool`:

```powershell
Start-Process esptool\build\bin\Release\esptool.exe -ArgumentList 'service foreground --pipe esptool --no-provision' -WindowStyle Hidden
esptool\build\bin\Release\esptool.exe ipc status --pipe esptool --json
esptool\build\bin\Release\esptool.exe ipc capabilities --pipe esptool --event FoCreate --json
```

# Automated Guest Verification

The PowerShell suite under `smoke/` validates `esptool.exe` end-to-end on a test-signed Windows 11 Insider Preview (`10.0.29712+`) virtual machine (`109 / 109 PASS` under `-DenyOnly` and `514 / 514 PASS` across the full suite), covering all `34` CLI commands, `25` `ipc` opcodes, `82` CLI option forms, `120` PE exports, `46` active event types, `33` native `BLOCK` events, `4` `ESP_EVENT_MODIFY` types, `21` object-reference exports, `17` filter constructors (`0..16`), and all `151` XML rule documents recorded in [smoke/rules.manifest.json](smoke/rules.manifest.json):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
  -Exe esptool\build\bin\Release\esptool.exe -RulesDir rules -OutDir smoke\results -DenyOnly

powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
  -Exe esptool\build\bin\Release\esptool.exe -RulesDir rules -OutDir smoke\results
```

See [smoke/README.md](smoke/README.md) for prerequisite privilege setup, isolated `HKLM\esptool_pend_tmp_<pid>` and virtual-disk stimulus cleanup guarantees, and `summary.tsv` and `coverage.json` output schemas.
