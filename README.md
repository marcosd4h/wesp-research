# Windows Endpoint Security Platform (WESP) Research and esptool Harness

This repository documents the Windows Endpoint Security Platform (WESP), introduced in Windows 11 25H2 and 26H2 (`26200.9818` and `26300.9818`) and Windows 11 Insider Preview builds, alongside `esptool`, a standalone C++20 user-mode client, XML rule compiler, and live verification harness. The reference analysis synthesizes the official Microsoft WESP SDK specification (`espclient.h` and `esptypes.h`) with static and dynamic reverse engineering of Windows 11 Insider Preview Build `10.0.29712.1013` (`wesp.sys`, `espclient.dll`, and `wesp_elam.sys`, file version `0.1.0.160494635`, fixed file version `0.1.0.0`).

The WESP stack spans three operating system binaries:

- `wesp.sys`: Boot-start filesystem minifilter driver (altitude `329500`), executive callback router across Process Manager, Object Manager, Configuration Manager, Filter Manager, and Kernel Transaction Manager, `\EspFilterPort` control endpoint (29 `ClientRequest` wire tags `0..28`), `PersistedStore` registry store, and in-kernel Reduced Ordered Binary Decision Diagram (ROBDD) evaluation engine.
- `espclient.dll`: User-mode client library (120 PE exports plus 33 header-only inline `EspGetProperty*` accessors and 2 callback typedefs in the SDK headers) that serializes rules, filter graphs, and client requests for `wesp.sys`.
- `wesp_elam.sys`: Early Launch Antimalware (ELAM) boot-driver policy evaluator and `\WespElamQueue` early-boot telemetry staging module.

The `esptool` harness loads `espclient.dll` dynamically at runtime and compiles declarative XML rules across all 47 `EventSchema` entries (46 active events plus `ESP_EVENT_TYPE_NONE`). The repository ships with 32 `doctest` host unit test suites (230 test cases, 16,348 assertions), 177 declarative XML rule documents indexed in [smoke/rules.manifest.json](smoke/rules.manifest.json), and an automated PowerShell guest verification suite.

## Documentation Index

Detailed specifications, reverse-engineering analysis, XML schemas, and test workflows are split across four reference documents:

- [WESP Reverse-Engineered Architecture and Official SDK Reference](docs/wesp_re_tech_reference.md): Kernel internals of `wesp.sys`, `espclient.dll` FFI serialization, `wesp_elam.sys` early-boot staging, the `\EspFilterPort` wire protocol, ROBDD rule evaluation, binary struct layouts, property and comparison catalogs, and the official SDK versus Build `29712` comparison matrix.
- [Esptool Architecture and Implementation Reference](docs/esptool_tech_reference.md): C++20 module architecture, dynamic export binder, CLI and named-pipe IPC command contracts, exit-code rules, privilege and token-claim handling (`WESP_CLAIMS_V1`, Microsoft Virus Initiative client GUIDs, and IFEO `WespPermissions` diagnostics), `PipeServer` and `ProtectedService` concurrency, and `--json` output envelopes.
- [Esptool Declarative XML Rule Specification and Property Catalog](rules/README.md): XML rule grammar, symbolic and numeric attributes, per-event `EventConfig` attachment slots, homogeneous N-ary combinators versus multi-slot `<filter>` siblings, enforcement actions and inline event modifications, property and comparison catalogs, wildcard escaping, and the rule corpus index.
- [Esptool Automated Guest Smoke Suite Reference](smoke/README.md): Guest execution guide for `Run-EsptoolSmoke.ps1` and its sub-suites (`Invoke-EsptoolDenyMatrix.ps1`, `Invoke-EsptoolXmlCoverage.ps1`, `Invoke-EsptoolGapCases.ps1`), kernel stimulus triggers, negative-control filter checks, and [smoke/rules.manifest.json](smoke/rules.manifest.json).

## WESP Architecture Overview

Traditional Windows endpoint security agents pair a kernel minifilter driver with a user-mode daemon over `FltSendMessage` and `FilterReplyMessage`, suspending application threads on synchronous I/O paths while user space computes an authorization verdict. Synchronous user-mode round-trips add I/O latency, risk deadlocks on paging paths, and couple system stability to user-mode daemon responsiveness.

WESP replaces synchronous user-mode authorization callouts with pre-compiled in-kernel decision graphs and decoupled asynchronous notification queues across three planes:

- **Control Plane**: Authenticates clients over `\EspFilterPort`, enforces capability tiers (Tier 0 Full versus Tier 1 Restricted), manages client registrations and lifetimes (`1..4`), maintains dynamic collections and context keys, and installs compiled rule graphs into `wesp.sys`.
- **Data Plane**: Intercepts pre-operation and post-operation callbacks across Process Manager, Thread Manager, Object Manager (`ObRegisterCallbacks`), Configuration Manager (`CmRegisterCallbackEx`), Filter Manager (`FltRegisterFilter`), Volume Manager, Named Pipe and Mailslot filesystems, Kernel Transaction Manager, and boot-driver load paths (46 active `ESP_EVENT_TYPE` IDs). Blocking rules (`ESP_RULE_ACTION_BLOCK = 5`) return pre-operation completion verdicts directly in kernel mode (`FLT_PREOP_COMPLETE` or `PS_CREATE_NOTIFY_INFO.CreationStatus`) without waiting on user space. Inline modification rules (`ESP_EVENT_MODIFY` `1..4`) rewrite handle access masks or veto fast-I/O query-open bindings in place.
- **Telemetry Plane**: Enqueues `ESP_EVENT_NOTIFICATION_DATA_V1` envelopes into memory-budgeted kernel event queues for observation rules (`NOTIFY = 1`, `NOTIFY_ON_COMPLETION = 2`, and optional `AsyncEventQueue` attachments on `BLOCK = 5` and `ALLOW = 6`). User-mode listeners drain notifications asynchronously via completion callbacks (`EspConnectEventQueueWithCallback`) or I/O completion ports (`EspConnectEventQueueWithIocp`). Calling `EspCompleteEventNotification` releases queue memory quota rather than replying to a blocked kernel thread.

### esptool Implementation Coverage

Exact byte offsets, wire encodings, and build-specific struct quirks are documented in [docs/wesp_re_tech_reference.md](docs/wesp_re_tech_reference.md) and [docs/esptool_tech_reference.md](docs/esptool_tech_reference.md).

| Subsystem Surface | `esptool` Coverage |
| --- | --- |
| `espclient.dll` PE exports | Dynamically resolves all 120 PE exports via `LoadLibraryExW` and `GetProcAddress`, with in-process (`exercise`), per-process (`exercise --isolated`), and single-export (`call-one <name>`) invocation modes. |
| Event schema and value configs | Supports all 47 `EventSchema` entries (46 active sparse `ESP_EVENT_TYPE` IDs plus `0 = ESP_EVENT_TYPE_NONE`), all 46 per-event `ESP_<EVENT>_CONFIG` structures, and all 19 `ESP_*_CONFIG` value and composite sub-structures. |
| `BLOCK` enforcement | Compiles `Action = 5` (`ESP_RULE_ACTION_BLOCK`, `EventModify.Type = 0`, `u.Block.Reason = 1..5`, optional `AsyncEventQueue`) across all 33 block-capable events (32 runtime `0x02` events plus `9000` `BootLoadDriver`). |
| Rule actions, flags, lifetimes, updates | Covers all 9 `ESP_RULE_ACTION` selectors `1..9`, `RuleFlags` `0x1`/`0x2`, all 4 `ESP_RULE_LIFETIME` values `1..4`, and all 5 `ESP_RULE_UPDATE_TYPE` operations `1..5` plus `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (`0x1`); see [rules/README.md](rules/README.md) for the full enum catalog. |
| Inline event modifications | Supports all 4 `ESP_EVENT_MODIFY` kinds: `1 = OB_CREATE_HANDLE` (`8000`), `2 = OB_DUPLICATE_HANDLE` (`8001`), and `3 = FO_CREATE` (`2000`) via `ESP_ACCESS_MASK_MODIFICATION` (`AccessToSet`, `AccessToClear` with non-overlapping masks), plus `4 = FS_QUERY_OPEN_FILE` (`3007`) via `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`ShouldVetoBinding`). |
| Object families, properties, references | Covers all 16 object families (143 standard properties plus 16 `context:<key>` / `0x80000000` macros), all 21 object-reference and view exports (16 `EspCreate*Reference*` creation exports plus 5 duplicate/close/view exports) with automatic DOS (`1`) versus NT (`2`) path detection, `ESP_COLLECTION_DESCRIPTOR` collections, and `ESP_CONTEXT_KEY_UPDATE` (`op 1..5`) operations. |
| Filter comparands and combinators | Implements all 18 `ESP_COMPARISON_TYPE` encoders (`1..18`, including `STRING` `\|` wildcard escaping and `MEMORY_ADDRESS_BASIC`), `ESP_NUMERICAL_TRANSFORM` (`1..9`), homogeneous N-ary `<and>`, `<or>`, `<xor>`, and `<not>` combinators, and multi-slot `<filter>` routing. |
| Notification and property decoders | Decodes `ESP_EVENT_NOTIFICATION`, `ESP_EVENT_NOTIFICATION_DATA_V1`, all 46 typed `ESP_<EVENT>_PARAMETERS` payloads, and all 33 `ESP_VARIANT_TYPE` property variants (`0..32`) via `EspPropertyDecode`. |
| Named-pipe IPC, service, and JSON | Overlapped local-only `PipeServer` (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, `TokenUser` SDDL DACL, standby instances) and mutex-synchronized `ProtectedService` (`service install\|uninstall\|run\|foreground`, `--pipe`) in COM MTA (`COINIT_MULTITHREADED`), with 34 CLI commands, 25 `ipc` opcodes, and `--json` output. |

## Repository Layout

| Path | Contents |
| --- | --- |
| `docs/` | Technical reference manuals: [docs/wesp_re_tech_reference.md](docs/wesp_re_tech_reference.md) (kernel, DLL, ELAM, and SDK architecture) and [docs/esptool_tech_reference.md](docs/esptool_tech_reference.md) (`esptool` implementation and CLI reference). |
| `esptool/` | C++20 source tree (`src/`), 32 `doctest` host unit test suites (`tests/`, 230 test cases), bundled `doctest` header (`third_party/doctest/`), `esptool.sln`, `esptool.vcxproj`, and `tests/esptool_tests.vcxproj`. |
| `rules/` | Corpus of 177 declarative XML rule documents covering events, filters, combinators, collections, context keys, `BLOCK` dispositions, and `ESP_EVENT_MODIFY` mutations, documented in [rules/README.md](rules/README.md). |
| `smoke/` | PowerShell guest verification harness (`Run-EsptoolSmoke.ps1`, `Invoke-EsptoolDenyMatrix.ps1`, `Invoke-EsptoolXmlCoverage.ps1`, `Invoke-EsptoolGapCases.ps1`, `Trigger-*.ps1`), SHA-256 corpus index ([smoke/rules.manifest.json](smoke/rules.manifest.json)), and [smoke/README.md](smoke/README.md). |

## Building and Unit Testing

### MSBuild Compilation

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

Project configuration in `esptool\esptool.vcxproj` and `esptool\tests\esptool_tests.vcxproj`:

- **Platform and Configurations**: `Debug|x64` and `Release|x64`.
- **Language and Compiler Flags**: ISO C++20 (`/std:c++20`), `/permissive-`, `/Zc:__cplusplus`, `/utf-8`, `/W4`, `/WX` (warnings as errors), `/sdl`, `/MP`, and Control Flow Guard (`/guard:cf`).
- **CRT Linkage**: Static CRT (`MultiThreaded` `/MT` in `Release|x64` and `MultiThreadedDebug` `/MTd` in `Debug|x64`) so `esptool.exe` runs on clean guest images without redistributable runtime DLLs.
- **Link Libraries**: `xmllite.lib`, `shlwapi.lib`, `advapi32.lib`, `ole32.lib`, and `ntdll.lib` (`espclient.dll` is loaded dynamically via `LoadLibraryExW` with no import library dependency).
- **Output Artifacts**:
  - `esptool\build\bin\Debug\esptool.exe` and `esptool\build\bin\Debug\esptool_tests.exe`
  - `esptool\build\bin\Release\esptool.exe` and `esptool\build\bin\Release\esptool_tests.exe`
  - Intermediate objects under `esptool\build\obj\<ProjectName>\<Configuration>\`

### Host Unit Tests

`esptool_tests.exe` runs 32 `doctest` unit test suites (230 test cases, 16,348 assertions) covering ABI struct sizes and field offsets, `EventSchema` and `ESP_*_CONFIG` layouts, all 18 comparand encoders, all 33 property decoders, and XML rule parsing with SHA-256 parity against the 177-file `rules.manifest.json`. Additional suites verify `WESP_CLAIMS_V1` token attribute parsing, child-process handle deduplication and argument quoting, mocked CLI dispatch, and 16-thread `ProtectedService` named-pipe concurrency. The test binary runs offline on any x64 Windows host without requiring `wesp.sys` or `espclient.dll`:

```powershell
esptool\build\bin\Debug\esptool_tests.exe
esptool\build\bin\Release\esptool_tests.exe
```

## Onboarding, Authorization Tiers, and Target Setup

### Capability Tiers and `WESP_CLAIMS_V1`

`wesp.sys` (`ClientManager::handle_connect_request`, `CapabilityTier`) enforces a two-tier capability model governed by the 16-byte `WESP_CLAIMS_V1` octet-string token security attribute named `WESP://Permission` (kernel claim flags `0x41` = `NON_INHERITABLE | SYSTEM`) and Antimalware Protected Process Light (`AM-PPL`, `(PsProtection & 0xF7) == 0x31`):

```c
// CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE payload for "WESP://Permission"
typedef struct _WESP_CLAIMS_V1 {
    UINT32 Version;          // 1
    UINT32 Permissions;      // 1 = Restricted (Tier 1), 2 = Full (Tier 0)
    UINT32 DebugAttributes;  // 1 when stamped by IFEO WespPermissions
    UINT32 Reserved;         // 0
} WESP_CLAIMS_V1;
```

| Capability | Tier 0 (`Permissions = 2`, Full) | Tier 1 (`Permissions = 1`, Restricted / Monitoring) |
| --- | --- | --- |
| Altitude & persistence (`EspRegisterClient`) | Any valid decimal altitude (1–256 characters), persisted to `PersistedStore\Clients`. | Caller altitude ignored; `ClientObject::new` assigns a synthetic in-memory altitude (`"0.<10-digit atomic counter>"`) and skips `ClientPersistedStore`. |
| Rule actions (`ESP_RULE_ACTION`) | All 9 actions (`1..9`), including `BLOCK` (`5`) and `ALLOW` (`6`). | Non-blocking actions (`1..4`, `7..9`) only; `BLOCK` (`5`) and `ALLOW` (`6`) are rejected. |
| Event modifications (`ESP_EVENT_MODIFY`) | All 4 non-zero modification types (`1..4`) plus `NONE` (`0`). | `NONE` (`0`) only; `Rule::build` rejects all four non-zero modification types (`1..4`). |
| Lifetimes (`ESP_RULE_LIFETIME`, collections, queues) | All 4 rule lifetimes (`1..4`, including `BOOT_SESSION`, `PERSISTED`, and `PERSISTED_EARLY_BOOT`) and persisted collections/queues. | `CLIENT_SESSION` (`1`) only; `BOOT_SESSION` (`2`), `PERSISTED` (`3`), and `PERSISTED_EARLY_BOOT` (`4`) are rejected. |
| Object references & context keys | All 16 `EspCreate*Reference*` creation exports (of 21 total reference/view exports), plus context-key writes and enumerations. | Object-reference creation (`EspCreate*Reference*`) and context-key operations are rejected (notification object views only). |
| Properties (143 standard + 16 `CONTEXT_KEY`) | All 143 standard properties (including `Process:22` `IS_WESP_CLIENT` and `Process:23` `IS_WESP_CLIENT_SELF`) and all 16 `0x80000000` `CONTEXT_KEY` macros. | 141 of 143 standard properties (`Process:1..21` allowed); `Process:22`, `Process:23`, and all `0x80000000` context-key IDs are rejected. |

### Official Oct 2026 (`10D`, `.9818`) vs Insider Build `29712` Prerequisites

When token-claim mutation (`WESP://Permission`) is required outside test-signed auto-bypass mode, `esptool` elevates by spawning a short-lived child worker process running as `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege` to stamp the token claim before connecting.

| Onboarding Dimension | Official Oct 2026 (`10D`, `.9818+`: `25H2 26200.9818` and `26H2 26300.9818`) | Windows 11 Insider Preview Build `10.0.29712.1013` |
| --- | --- | --- |
| Retail production (`!testsigning`) | Requires an Azure **Artifact Signing** Public Trust embedded signature (`Windows endpoint security platform` profile EKU OID in Windows CI policy `{60fd87f8-4593-44a0-91b0-2e0da022f248}`) plus `/INTEGRITYCHECK` (`0x0080`) on the main executable. Tier 0 (`Permissions = 2`) requires `AM-PPL` (`0x31`) and a Microsoft Virus Initiative (MVI) client GUID prefix (`ClientId.Data1 == 0x4D564900`). | Enforces the same retail `wesp.sys` (`ClientManager::handle_connect_request`) biconditional `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` and `AM-PPL` check when `!testsigning`. The CLI validates `--mvi-guid` and `<client guid="{4D564900-...}"/>` before connecting. |
| IFEO debug process tagging | Supported natively by the kernel (`PspReadWespPermissionsFromIFEO`). Setting `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`, via `esptool ifeo-tag <exe>:<1\|2\|clear>`) stamps `WESP_CLAIMS_V1` (`DebugAttributes = 1`) at process creation when Secure Boot is off, `testsigning` is on, HVCI is off, and `/INTEGRITYCHECK` is set. | Predates `PspReadWespPermissionsFromIFEO` in `ntoskrnl.exe` and `ci.dll` (and HVCI `0x400` is commonly active alongside `testsigning`). `esptool status` and `esptool trust` report the IFEO registry value alongside a kernel-support compatibility note. |
| Test-signing (`TESTSIGNING`) execution | Supports IFEO `WespPermissions` tagging (`DebugAttributes = 1`) or `SYSTEM` + `SeTcbPrivilege` token stamping. | Under `TESTSIGNING` (`CodeIntegrityOptions & 0x02`), `wesp.sys` bypasses both the `0x4D564900` MVI `ClientId.Data1` gate and `AM-PPL`. A process without a `WESP://Permission` token claim (`--no-provision`, selected automatically by `esptool` on non-PPL `TESTSIGNING` hosts unless token mutation is explicitly requested) connects at Tier 0 (Full), while `SYSTEM` + `SeTcbPrivilege` token stamping (`--permission 1\|2` or `token set`) selects Tier 1 or Tier 0 explicitly. |

### Preparing a Test-Signed Windows Virtual Machine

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
- On `.9818+` builds with HVCI disabled and `/INTEGRITYCHECK` linked, optional IFEO debug tagging can be configured with `esptool.exe ifeo-tag esptool.exe:2` (or `:1` for Tier 1, `:clear` to remove).

## CLI Command and IPC Reference

`esptool` implements 34 direct CLI commands and 25 named-pipe `ipc <subcmd>` opcodes (59 command entrypoints total). Commands exit `0` on success, `1` on runtime or WESP API failure, and `2` on invalid CLI arguments or malformed XML rules (validated before spawning any elevated worker process). Passing `--json` emits a single JSON envelope (`ok`, `command`, `hresult`, `data`, `steps`) to `stdout`.

| Category | CLI Commands (34 Total) | Purpose |
| --- | --- | --- |
| Library, trust, and capabilities | `exports`, `status`, `trust`, `capabilities`, `match-pattern`, `ppl status`, `token status`, `token set`, `token clear`, `provision`, `ifeo-tag` | Resolve `espclient.dll` exports, inspect DLL path, `PS_PROTECTION`, `WESP://Permission` claims, Code Integrity (`testsigning`, `hvci`), Secure Boot, and IFEO `WespPermissions`, query `EspGetEventCapabilities` across all active events, evaluate `EspStringMatchesPattern` offline, and stamp or clear token claims and IFEO tags. |
| Client, queue, and rule lifecycle | `connect`, `rules`, `persist-rules`, `enum-rules`, `remove-rules`, `enable-rule`, `disable-rule`, `delete-rule`, `monitor`, `clients`, `queues`, `open-queue`, `unregister` | Register or reattach (`--guid`, `--mvi-guid`) and enumerate (`--connected`, `--descriptor`) clients, manage event queues (`--clear-queue`, `--iocp`, `--state-callback <m[:r]>`), compile and install XML rule batches (`UpdateType 1 = ADD`, `2 = ADD_OR_REPLACE`, `0x1 = --replace-all`), mutate installed rule GUIDs (`3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE`), and pump decoded notifications. |
| Objects, properties, collections, context | `query`, `refs <kind>`, `collections`, `context` | Mint and duplicate object references across all reference constructors (`process`, `process-token`, `thread`, `thread-token`, `file`, `filestream`, `registry`, `volume`, `disk`, `pipe`, `mailslot`, `desktop`, `event`, plus `--from-notify` and `--duplicate`), query standard properties plus `context:<key>` and `--supported`, manage `INTEGER`, `STRING`, and `BINARY` collections (`1..3`), and update or enumerate client and object context keys (`op 1..5`). |
| Export exerciser, SCM service, and IPC | `exercise`, `call-one <name>`, `service install`, `service uninstall`, `service run`, `service foreground` | Sweep all `espclient.dll` exports in-process or per-process (`--isolated`), invoke one named export, or host a persistent mutex-guarded `EspSession` inside `ProtectedService` over `\\.\pipe\<name>`. |

The `esptool.exe ipc <subcmd> [args]` client dispatches 25 framed `RequestKind` opcodes (`1..25`) over `\\.\pipe\esptool` (or `--pipe <name>`): `ping`, `status`, `exports`, `exercise`, `rules`, `connect`, `persist-rules`, `enum-rules`, `remove-rules`, `monitor`, `clients`, `queues`, `open-queue`, `unregister`, `refs`, `query`, `collections`, `context`, `capabilities`, `trust`, `call-one`, `match-pattern`, `enable-rule`, `disable-rule`, and `delete-rule`. The `ipc rules`, `ipc persist-rules`, and `ipc monitor` subcommands accept either `--rules <path>` or a positional `<path>`. For backward script compatibility, `--enforce-compat` is accepted as a no-op flag.

## Live Research Workflows

Run the workflows below from an elevated PowerShell prompt in the repository root directory with `esptool\build\bin\Release\esptool.exe` built. On non-PPL `TESTSIGNING` hosts, `esptool` defaults to `--no-provision` (running directly in the current process at Tier 0 unless `--permission 1|2`, `--force-provision`, or claim cleanup is requested).

### Sanity Check: DLL Exports, Trust State, and Event Capabilities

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

### Live and Filtered Process Creation Monitoring

Capture process creation notifications (`ProcessCreate`, `1000`) across the system or filter specifically on `Process:20` (`ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH`, `comparand="1"` default string equality):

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

Running `cmd.exe /c echo test` in a second console triggers a decoded `ProcessCreate` notification (including event parameters and typed `ESP_PROPERTY` entries), while non-matching launches such as `notepad.exe` are filtered out:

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

Supply `--iocp` to pump notifications via 3-argument `EspConnectEventQueueWithIocp` instead of `EspConnectEventQueueWithCallback`, or `--state-callback 80:50` to register `EspSetEventQueueStateChangeCallback` memory and recovery thresholds. The `monitor` command exits `0` when at least one notification is received and `1` on timeout (0 notifications).

### `BLOCK` Enforcement and Inline `ESP_EVENT_MODIFY`

With `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`), `espclient.dll` compiles `Action = 5` (`ESP_RULE_ACTION_BLOCK`) across all 33 block-capable events. For example, blocking file creation (`FoCreate`, `2000`) or process creation (`ProcessCreate`, `1000`) enforces pre-operation denials in kernel mode:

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

Supported `ESP_BLOCK_REASON` (`disposition`) values:

- `disposition="virus"` (`1 = ESP_BLOCK_REASON_VIRUS_INFECTED`): Returns `STATUS_VIRUS_INFECTED` (`0xC0000906`).
- `disposition="access_denied"` (`2 = ESP_BLOCK_REASON_ACCESS_DENIED`): Returns `STATUS_ACCESS_DENIED` (`0xC0000022`, Win32 `ERROR_ACCESS_DENIED`).
- `disposition="not_found"` (`3 = ESP_BLOCK_REASON_NOT_FOUND`, default for runtime `BLOCK`): Returns `STATUS_NOT_FOUND` (`0xC0000225`, Win32 `ERROR_NOT_FOUND`).
- `disposition="bad_image"` (`4 = ESP_BLOCK_REASON_BAD_IMAGE`) and `disposition="bad_image_boot_critical"` (`5 = ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL`): Valid exclusively on `9000` (`BootLoadDriver`).

Adding `notify="true"` to an `action="block"` or `action="allow"` rule attaches an `AsyncEventQueue` so matching operations also emit asynchronous notifications. For non-blocking inline mutations (`ESP_EVENT_MODIFY` `1..4`), `<modify type="ob-create|ob-duplicate|fo-create" accessToSet="..." accessToClear="..."/>` applies access-mask modifications on events `8000`, `8001`, and `2000` (`rules\enforce_fo_create_empty_rewrite.xml`), while `<modify type="fs-query-open" shouldVetoBinding="true"/>` applies `ESP_FS_QUERY_OPEN_FILE_MODIFY` on event `3007`.

### Object References, Property Queries, Collections, and Context Keys

Mint live kernel object references (auto-detecting DOS versus NT path formats), query typed properties and `context:<key>` slots, and manage in-kernel collections and context keys:

```powershell
esptool\build\bin\Release\esptool.exe refs process --pid self --properties 6,20,1,13 --context-set --context-enum
esptool\build\bin\Release\esptool.exe refs file --path C:\Windows\System32\ntdll.dll --properties 1,6 --duplicate
esptool\build\bin\Release\esptool.exe refs registry --path HKLM\Software --properties 1,2
esptool\build\bin\Release\esptool.exe query --kind process --properties 6,20,1,13 --supported all
esptool\build\bin\Release\esptool.exe collections --type 2 --collection-lifetime 1 --enum-ids
esptool\build\bin\Release\esptool.exe match-pattern --pattern "*|*\cmd.exe" --input "C:\Windows\System32\cmd.exe" --ignore-case
```

### Persisted Rules, Incremental `EspUpdateRules`, and `ProtectedService` IPC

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

Run the persistent named-pipe host in foreground or as a Windows SCM service and dispatch structured `--json` requests over `\\.\pipe\esptool`:

```powershell
Start-Process esptool\build\bin\Release\esptool.exe -ArgumentList 'service foreground --pipe esptool --no-provision' -WindowStyle Hidden
esptool\build\bin\Release\esptool.exe ipc status --pipe esptool --json
esptool\build\bin\Release\esptool.exe ipc capabilities --pipe esptool --event FoCreate --json
```

## Automated Guest Verification

The PowerShell suite under `smoke/` validates `esptool.exe` end-to-end on a test-signed Windows 11 Insider Preview (`10.0.29712+`) virtual machine (118 checks under `-DenyOnly` and 556 checks across the full suite). It exercises all 59 CLI/IPC commands, 97 tracked CLI option forms (88 plain flags plus 9 `--flag=value` forms across the parser's 89 CLI tokens and an unknown-flag probe), 120 PE exports, 46 active event types, 33 `BLOCK` events, 4 `ESP_EVENT_MODIFY` types, 21 object-reference and view exports, 17 filter constructors (`0..16`), and all 177 XML rule documents in [smoke/rules.manifest.json](smoke/rules.manifest.json):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
  -Exe esptool\build\bin\Release\esptool.exe -RulesDir rules -OutDir smoke\results -DenyOnly

powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
  -Exe esptool\build\bin\Release\esptool.exe -RulesDir rules -OutDir smoke\results
```

See [smoke/README.md](smoke/README.md) for prerequisite privilege setup, guest cleanup behavior (including isolated `HKLM\esptool_pend_tmp_<pid>` hives and virtual-disk stimuli), full pass results, and `summary.tsv` and `coverage.json` output schemas.
