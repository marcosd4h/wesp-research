Esptool Automated Guest Smoke Suite Reference

Automated Windows PowerShell 5.1+ end-to-end verification suite for `esptool.exe`. The harness executes against a live Windows 11 guest with `wesp.sys` attached and `C:\Windows\System32\espclient.dll` loaded, verifying all `59` CLI and `ipc` commands, `97` CLI option forms, `120` PE exports, `46` active `ESP_EVENT_TYPE` events, `33` native unpatched `Action = 5` (`BLOCK`) events, `4` `ESP_EVENT_MODIFY` types, `17` filter constructors, `21` object-reference and view exports, and `177` declarative XML rule documents indexed in [rules.manifest.json](rules.manifest.json).

# Suite Layout

| File | Role and Key Parameters |
|---|---|
| `Run-EsptoolSmoke.ps1` | Primary guest runner (`#Requires -RunAsAdministrator`). Accepts `-Exe <path>`, `-Dll <path>` (default `C:\Windows\System32\espclient.dll`), `-RulesDir <path>`, `-OutDir <path>` (default `smoke\results`), `-SkipIsolated`, `-SkipHeavy`, and `-DenyOnly`. Defines `Add-Case`, `New-UniqueRules`, `Add-UniqueEqualsFilter`, `Split-CommandLineArgs`, `Invoke-AdminEsp`, `Invoke-SystemEsp`, `Invoke-MonitorTrigger`, `New-PendingTrigger`, `Invoke-SerializeRules`, and `Invoke-SmokeFinalCleanup` before dot-sourcing sub-suites. |
| `Invoke-EsptoolDenyMatrix.ps1` | Dot-sourced enforcement and event-modification suite (`Invoke-HeldDeny` and `Invoke-DenyCoverageSuite`). Verifies native unpatched `Action = 5` (`BLOCK`, `EventModify.Type = 0`) across all `33` block-capable events (including `deny_file_create_virus.xml` returning `0x800700E1` `ERROR_VIRUS_INFECTED`), `Action = 5` with `+1120` notification queue, `Action = 6` (`ALLOW`) overriding lower-priority `BLOCK`, fail-closed `8000` `BLOCK` refusal (`deny_registry_object.xml`), `Action = 4` (`SUPPRESS_NOTIFY`) installation (`deny_registry_create.xml`), and all `4` `ESP_EVENT_MODIFY` types (`1..4`). |
| `Invoke-EsptoolGapCases.ps1` | Dot-sourced kernel event and query suite. Exercises `enforce_fo_create_empty_rewrite.xml` serialization (`EspUpdateRules == 0x00000000`), bound `FoOpen` and `FoCreate` property queries, KTM commit and rollback (`3010`, `3011`) with `EspQueryKtmTransactionProperties`, registry operations (`7001`, `7003`, `7004`, `7005`, `7008`, `7012`, `7014`), filtered `PipeCreate` and `MailslotCreate` (`5000`, `6000`) with `EspQueryPipeProperties` and `EspQueryMailslotProperties`, `<not>` and unmatched NT-path negative controls, VHDX volume mount and dismount (`4000`, `4001`), and `9000` `BootLoadDriver` (`lifetime="persisted-early-boot"`). |
| `Invoke-EsptoolXmlCoverage.ps1` | Dot-sourced corpus runner pumping the remaining combinator (`<and>`, `<or>`, `<xor>`, `<not>`, 3-child N-ary trees, multi-slot `<filter>` siblings), parent-chain (`scope="parent"` / `"ancestors"` + `parentFlags`/`parentDepth`, `RuleDescriptor +680`, `8000`/`8001` union tags), `<bind-property>` + `bindingKey`, `<include-value>` (`EcpList`, `RemoteClient`, `RegValueQuery`), `skipIfAbsent` / `objectFlags`, `IoOperationConfig` base slots, `AccessState` + `SubjectToken`, action (`1..9`, two-rule `NOTIFY_ON_COMPLETION`, parent-only `subrule="true"`), comparand (`1..18` + composite sub-predicate operators/slices, numeric transforms `1..9`, loopback SMB `ECP_LIST`, `NETWORK_IP`, and `NETWORK_PORT`), signed `INT64` / literal `STRING` collections, context-write (`op 1..5`, transforms `1..9`, string/binding-key values), and multi-event telemetry rules, followed by `Invoke-DenyCoverageSuite`. |
| `Start-EsptoolSmokeDetached.ps1` | Detached WMI `Win32_Process.Create` launcher (`-OutName`, `-DenyOnly`, `-SkipIsolated`, `-SkipHeavy`) invoking `WindowsPowerShell\v1.0\powershell.exe` on `Run-EsptoolSmoke.ps1` and redirecting console output to `<OutDir>\smoke_run.log`. Note: under short-lived WinRM sessions that close immediately and unload the launching user's profile hive, `Start-ScheduledTask` may encounter `ERROR_KEY_DELETED`; run `Run-EsptoolSmoke.ps1` directly inside an active WinRM session when driving over WinRM. |
| `Read-EsptoolSmokeStatus.ps1` | Non-intrusive progress reader (`-OutName`) reporting active `Run-EsptoolSmoke.ps1` instances (`smoke_alive`), `rules.manifest.json` count (`manifest_count=177`), `summary.tsv` pass and fail totals, failing rows, and the tail of `smoke_run.log`. |
| `rules.manifest.json` | Deterministic SHA-256 inventory (`"count": 177`) recording `file`, `sha256`, `event_types`, `ctors`, `comparands`, `actions`, `tier` (`tier1` or `negative`), and `negative_control` across every XML document in `rules/`. |
| `Trigger-CreateNew.ps1` | Calls Win32 `CreateFileW` (`CREATE_NEW`) with `-Path` and `-DesiredAccess`, queries post-create `GrantedAccess` via `NtQueryObject(ObjectBasicInformation)`, and prints `create=<code> exists=<bool> granted=0x<hex>` plus `operation=OK` or `operation=DENIED 0x<hresult>`. |
| `Trigger-OpenExisting.ps1` | Calls Win32 `CreateFileW` (`OPEN_EXISTING`) with `-Path` and `-DesiredAccess` without pre-probing via `Test-Path`, preserving `FoOpen` (`2001`) `Block.Reason = 3` (`NOT_FOUND`, `0x80070002` or `0x80070490`) semantics. |
| `Trigger-Spawn.ps1` | Calls Win32 `CreateProcessW` (`CREATE_NO_WINDOW`) on a unique `cmd.exe` copy (`-Path`, `-Arguments`) and emits `operation=OK pid=<id>` or `operation=DENIED 0x<hresult>`. |
| `Trigger-IpcObjects.ps1` | Creates `\\.\pipe\<ObjectName>` and `\\.\mailslot\<ObjectName>` (`5000`, `6000`). When `-HoldSeconds` is greater than `0`, prints `ipc-object holding` and keeps both handles open for live `esptool refs pipe` and `esptool refs mailslot` probes before `finally` disposal. |
| `Trigger-Pending.ps1` | Unified P/Invoke stimulus driver (`EspPendingNative`, `-Mode`, `-WorkDir`, `-ObjectName`, `-FilePath`, `-WriteOffset`, `-WriteAscii`, `-EaName`, `-EaValue`) generating KTM (`ktm`, `ktmrollback`, `ktmreg`), filesystem (`foread`, `fowrite`, `setea`, `fsop`), volume (`volfsctl`, `volmount`, `voldismount`), registry (`regreplace`, `regrestore`, `regload`, `regrename`, `regsetsec`, `regsave`, `regop`), and IPC (`pipe`, `mailslot`, `pipemail`) kernel operations. |
| `Trigger-FileLock.ps1` | Locks and unlocks a 1-byte range on `%TEMP%\esptool-smoke-lock.bin` to fire `FsLock` (`3008`) and `FsUnlock` (`3009`). |
| `Trigger-Section.ps1` | Maps and disposes a `MemoryMappedFile` section over the target file to fire `FsCreateSection` (`3000`). |
| `Trigger-ThreadHandle.ps1` | Starts and joins a managed thread (`1`, `2`, `3`), duplicates a self-process handle (`8001`), and opens plus duplicates a scratch desktop (`-DesktopName`, `-SkipDesktop`, `reqAccess = 0x0103`), reporting `create_granted=0x<hex>` and `dup_granted=0x<hex>` via `NtQueryObject`. |

# Guest Prerequisites

- Windows 11 Insider Preview (Build `10.0.29712.1013`, test-signing enabled) or Windows 11 25H2/26H2 (`26200.9818` or `26300.9818` and later) configured for WESP client registration (see [../README.md](../README.md)).
- Elevated Administrator Windows PowerShell `5.1` or PowerShell `7` session (`#Requires -RunAsAdministrator`). `SYSTEM` worker invocations register transient scheduled tasks running as `NT AUTHORITY\SYSTEM`.
- `wesp` minifilter loaded and attached (`fltmc.exe filters` listing `wesp` at altitude `329500`).
- `C:\Windows\System32\espclient.dll` present in the system directory (or supplied explicitly with `-Dll`).
- Release `esptool.exe` (`esptool\build\bin\Release\esptool.exe`) and the `177` XML rule documents in `rules\` matching [rules.manifest.json](rules.manifest.json).

On a test-signed Windows 11 Insider Preview guest without Antimalware Protected Process Light (`AM-PPL`) signing on `esptool.exe`, stamping `WESP://Permission` without `AM-PPL` is accepted by `wesp.sys` only while `CODEINTEGRITY_OPTION_TESTSIGN` is active; unattributed registration (`--no-provision`) also connects at Tier 0 under test-signing. The harness exercises both `--no-provision` and explicit token-provisioning paths across `admin` and `SYSTEM` contexts.

# Execution

## Foreground Execution from Repository Root

Run the fast native `Action = 5` (`BLOCK`) and `ESP_EVENT_MODIFY` (`1..4`) gate (`-DenyOnly`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
    -Exe esptool\build\bin\Release\esptool.exe `
    -RulesDir rules `
    -OutDir smoke\results_deny `
    -DenyOnly
```

Run the full end-to-end verification suite (including `exercise --isolated` and VHDX volume mount and dismount cases):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 `
    -Exe esptool\build\bin\Release\esptool.exe `
    -RulesDir rules `
    -OutDir smoke\results
```

## Detached Execution and Status Inspection

When running over remote management sessions, launch the detached runner from `smoke\` and poll status separately:

```powershell
Set-Location smoke
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-EsptoolSmokeDetached.ps1 -OutName results
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Read-EsptoolSmokeStatus.ps1 -OutName results
```

For standalone guest staging outside the repository layout, copy `smoke\*.ps1`, `smoke\rules.manifest.json`, `smoke\README.md`, `esptool\build\bin\Release\esptool.exe` (placed at `smoke\esptool.exe` or `..\bin\esptool.exe`), and `rules\*.xml` (placed at `smoke\rules\*.xml` or `..\rules\*.xml`).

## Runner Switches and Exit Codes

- `-Exe <path>`: Overrides automatic binary discovery (`smoke\esptool.exe`, `..\esptool.exe`, `..\esptool\build\bin\Release\esptool.exe`, `C:\tools\esptool.exe`).
- `-Dll <path>`: Overrides `C:\Windows\System32\espclient.dll`.
- `-RulesDir <path>`: Overrides automatic XML directory discovery (`smoke\rules`, `..\rules`, `C:\tools\esptool-rules`).
- `-OutDir <path>`: Overrides the output directory (`smoke\results`).
- `-SkipIsolated`: Skips `exercise --isolated` (`120` child-process `call-one` invocations) and removes `--isolated` from the `option_coverage` gate.
- `-SkipHeavy`: Skips `diskpart.exe` VHDX volume mount and dismount cases (`4000`, `4001`, and the `7` volume XML leaves listed in `$heavyLeaves`).
- `-DenyOnly`: Runs `xml_rules_present`, `cli_help`, `Invoke-DenyCoverageSuite`, `Invoke-SmokeFinalCleanup`, `deny_event_coverage`, and `event_modify_coverage` without running the remaining CLI, reference, gap, corpus, `exercise`, or `service`/`ipc` sections.

`Run-EsptoolSmoke.ps1` exits `0` when `FAIL == 0`, exits `1` when one or more rows record `FAIL`, and exits `2` if `-Exe`, `-Dll`, `-RulesDir`, or a required sub-suite script is missing.

## Output Artifacts

Each run writes structured artifacts under `-OutDir`:

- `summary.tsv`: Tab-separated ledger (`case`, `want`, `got`, `verdict`, `group`, `note`) streamed incrementally by `Add-Case`.
- `summary.json`: UTF-8 JSON report containing `exe`, `dll`, `rules_dir`, `out_dir`, `case_count`, `pass`, `fail`, and `cases` (materialized via `$script:Cases.ToArray()` so PowerShell `7` `List[object]` serialization never collapses to `null`).
- `coverage.json`: Pass-gated coverage map (`deny_events` and `modify_types` under `-DenyOnly`; `commands`, `options`, `ctors`, `ref_exports`, and `events` on full runs).
- `rewritten-rules\`: Per-case rewritten XML rule files with isolated client names, altitudes, and scratch target paths.
- Per-case logs: `admin_*.out`, `sys_*.out`, `mon_*.out`, `mon_*.log`, `neg_*.out`, `trig_*.out`, `hold_*.out`, `hold_*.log`, `deny_*.out`, and `ctrl_*.out`.

# Verified Results on Windows 11 Insider Preview (Build 10.0.29712.1013)

Live verification on Windows 11 Insider Preview (Build `10.0.29712.1013`, x64, test-signing enabled, `wesp.sys` attached at altitude `329500`, `espclient.dll` `0.1.0.160494635` / `10.0.29712.1013`) alongside offline `esptool_tests.exe` (`211 / 211` test cases, `14,619 / 14,619` assertions, `0` failures) produced zero failures across every suite mode.

## Enforcement and Modification Gate (`-DenyOnly`: `118 / 118 PASS`)

| Metric or Coverage Gate | Verified Count | Scope Verified |
|---|---|---|
| Total `-DenyOnly` cases | `118 / 118 PASS` (`FAIL = 0`) | `xml_rules_present` (`have=177 want=177`), `cli_help`, `Invoke-DenyCoverageSuite` (including live `deny_fo_create_virus_2000` `0x800700E1`), `deny_event_coverage`, and `event_modify_coverage`. |
| `deny_event_coverage` | `33 / 33 PASS` | All `33` block-capable `ESP_EVENT_TYPE` IDs (`32` runtime `0x02` events plus `9000` `BootLoadDriver`) using native unpatched `Action = 5` (`BLOCK`, `EventModify.Type = 0`, without `--enforce-compat`), including `disposition="virus"` (`1`), `access_denied` (`2`), `not_found` (`3`), and `bad_image` (`4`). |
| `event_modify_coverage` | `4 / 4 PASS` | All `4` `ESP_EVENT_MODIFY` types (`1` on `8000`, `2` on `8001`, `3` on `2000`, and `4` on `3007`). |

Specific enforcement and modification behaviors proven in `-DenyOnly` and full runs:

- **Active Pre-Operation Denial Across Enforceable Runtime Events**: `Invoke-HeldDeny` holds `--worker rules --duration 20000 --no-provision` as `SYSTEM` until `hold_<Title>.log` emits `rules: holding session` or `rules: rules installed, pumping`, runs the blocked target stimulus (`DENY_DONE`), asserts `operation=DENIED` matching `$ExpectedDeniedHresult`, and then runs a non-matching control stimulus (`CTRL_DONE`) asserting `operation=OK`. Active denial plus negative-control `operation=OK` is verified across `1000` (`ProcessCreate`, `deny_process_create.xml` and `enforce_process_create_process_deny.xml`), `2000` (`FoCreate`, `deny_file_create.xml` plus `deny_file_create_file_absent`, `deny_file_create_virus.xml` returning `0x800700E1` `ERROR_VIRUS_INFECTED` + `deny_file_create_virus_file_absent`, and `enforce_fo_create_fileobject_deny.xml`), `2001` (`FoOpen` with `Block.Reason = 3` `NOT_FOUND` returning `0x80070002` or `0x80070490`, `deny_fo_open_fileobject_deny.xml`), `2002` and `2003` (`FoRead` and `FoWrite`, `deny_fo_io_matrix.xml`), `3000..3006` and `3008` (`deny_fs_io_matrix.xml`), combined DLL loading (`deny_multi_dll_load.xml` blocking `LoadLibraryExW` with `0x80070005` plus pre-opened handle `NtCreateSection` `SEC_IMAGE` and `SEC_IMAGE_NO_EXECUTE` mappings with `0x800705AA`), `4002` (`VolumeFsctl` `0x80070005` denial and control `operation=OK`, `deny_ipc_vol_regcreate_accept.xml`), and `7002..7014` (`13` registry handle operations, `deny_reg_handle_matrix.xml`).
- **Remaining `0x02` Block Events and Early-Boot `9000` Rule Installation**: `deny_ipc_vol_regcreate_accept.xml` (`4000`, `4002`, `5000`, `6000`, `7000`, `7001`) and `deny_boot_load_driver_9000.xml` (`9000` `BootLoadDriver`, `lifetime="persisted-early-boot"`) verify `EspCreateRule == 0x00000000` and `EspUpdateRules == 0x00000000`, with immediate `unregister --all` cleanup inside `finally`.
- **`Action = 5` (`BLOCK`) Queue Telemetry and `Action = 6` (`ALLOW`) Precedence**: `action_block_with_notify_queue.xml` proves simultaneous pre-operation file-create denial (`0x80070005`) and asynchronous `+1120` `Block.AsyncEventQueue` delivery (`event=2000`). `action_allow_with_notify_queue.xml` proves higher-priority `Action = 6` (`ALLOW` with `+1112` `Allow.AsyncEventQueue`) overriding a lower-priority `Action = 5` (`BLOCK`) rule (`action_allow_file_created`).
- **Fail-Closed `8000` `BLOCK` Refusal and `7000` Suppress**: `deny_registry_object.xml` (`eventType="8000" action="deny"`) exits `1` fail-closed with `BLOCK (5) is unavailable for event type 8000` because `ObCreateHandle` (`caps_mask = 0x19`) exposes `Modify` (`0x10`) rather than `Block` (`0x02`). `deny_registry_create.xml` (`Action = 4` `SUPPRESS_NOTIFY`) installs with `EspUpdateRules == 0x00000000`.
- **All `4` `ESP_EVENT_MODIFY` Types**:
  - `ESP_EVENT_MODIFY_OB_CREATE_HANDLE` (`1`, `8000`, `modify_ob_create_handle_strip_access.xml`): Clears `DESKTOP_SWITCHDESKTOP` (`0x0100`) on `CreateDesktopW(0x0103)`, verified via `NtQueryObject` (`create_granted=0x00000003`).
  - `ESP_EVENT_MODIFY_OB_DUPLICATE_HANDLE` (`2`, `8001`, `modify_ob_duplicate_handle_strip_access.xml`): Preserves initial `CreateDesktopW` access (`create_granted=0x00000103`) while stripping `0x0100` on `DuplicateHandle` (`dup_granted=0x00000003`).
  - `ESP_EVENT_MODIFY_FO_CREATE` (`3`, `2000`, `enforce_fo_create_empty_rewrite.xml`): Compiles and installs with `EspCreateRule == 0x00000000` and `EspUpdateRules == 0x00000000`, setting `FILE_READ_ATTRIBUTES` (`0x0080`) and clearing `FILE_WRITE_DATA` (`0x0002`) on a scoped scratch-file `CreateFileW(DesiredAccess = 0x3)` (`granted=0x00100081`).
  - `ESP_EVENT_MODIFY_FS_QUERY_OPEN_FILE` (`4`, `3007`, `modify_fs_query_open_veto_binding.xml`): Installs `shouldVetoBinding="true"` (`ShouldVetoBinding = 1`) and delivers `event=3007` when `NtQueryInformationByName` (`FileStatInformation = 68`) executes against the scoped target file.

## Full End-to-End Suite (`556 / 556 PASS`)

| Coverage Gate | Verified Count | Scope Verified |
|---|---|---|
| Total full-suite cases | `556 / 556 PASS` (`FAIL = 0`) | Complete run without `-SkipHeavy` or `-SkipIsolated`, exiting `0` with `0` leaked guest resources (`tasks=0`, `services=0`, `hives=0`, `vhdx=0`, `registered-clients 0`). |
| `command_coverage` | `59 / 59 PASS` | All `34` direct CLI commands (`exports`, `status`, `connect`, `rules`, `monitor`, `query`, `refs`, `collections`, `context`, `clients`, `queues`, `capabilities`, `match-pattern`, `ifeo-tag`, `unregister`, `enum-rules`, `remove-rules`, `enable-rule`, `disable-rule`, `delete-rule`, `persist-rules`, `open-queue`, `trust`, `exercise`, `call-one`, `ppl status`, `token status`, `token set`, `token clear`, `provision`, `service install`, `service uninstall`, `service run`, `service foreground`) plus all `25` `ipc` subcommands (`ipc ping` through `ipc delete-rule`). |
| `option_coverage` | `97 / 97 PASS` | All `82` prior CLI option forms plus all `15` new context, collection, and queue options (`--context-key`, `--context-value`, `--context-value-type`, `--context-op`, `--context-transform`, `--context-lifetime`, `--context-remove`, `--collection-add`, `--collection-remove`, `--collection-string-flags`, `--no-pattern-match`, `--case-sensitive`, `--queue-guid`, `--max-workers`, `--queue-buffers`; `0` `cli_help` masking). |
| `ctor_coverage` | `17 / 17 PASS` | Generic `EspCreateFilter` (`0`, FFI `3`) plus all `16` typed object-family filter constructors (`1..16`), alongside `ContextKey` (`0x80000000`, `context:1` set, enumerate, and query). |
| `ref_export_coverage` | `21 / 21 PASS` | All `21` object-reference and view PE exports mapped strictly to dedicated live `refs` and `monitor` cases (`0` `sys_exercise` fallbacks): `EspCreateProcessReference`, `EspCreateProcessTokenReference`, `EspCreateThreadReference`, `EspCreateThreadTokenReference`, `EspCreateDesktopReference`, `EspCreateVolumeReference` (`mountvol.exe C:\ /L` volume GUID), `EspCreateDiskReference` (`C:` volume path plus `\\.\PhysicalDrive0` and `\\.\PhysicalDrive99` fail-closed `wesp.sys ID=2118` hint), `EspCreatePipeReference` and `EspCreateMailslotReference` (`Trigger-IpcObjects.ps1 -HoldSeconds 8`), `EspCreateRegistryKeyReference`, `EspCreateFileReferenceByPath`, `EspCreateFileStreamReferenceByPath`, `EspCreateFileReferenceById` (`fsutil.exe file queryfileid` 128-bit `FILE_ID_128` reversed from big-endian display order to little-endian memory order), `EspCreateFileStreamReferenceById` (`:esptool_ads` alternate data stream), `EspCreateEventObjectReference`, `EspCreateEventObjectReferenceById` (`--from-notify` plus unknown `--event-id 999999999` fail-closed `exit 1`), `EspDuplicateEventObjectReference`, `EspCloseEventObjectReference`, `EspGetEventObjectFromReference`, `EspGetEventObjectId`, and `EspGetEventObjectType`. |
| `event_id_coverage` | `46 / 46 PASS` | All `46` active sparse `ESP_EVENT_TYPE` IDs (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002` with `4000` `VolumeMount` keeping `TargetFileObject` `+960 = 0`, `5000`, `6000`, `7000..7014`, `8000..8001`, and `9000`). |
| `xml_leaf_coverage` | `177 / 177 PASS` | Every XML rule leaf in `rules/` (`177 / 177`) exercised with a `PASS` verdict and zero failing cases on that leaf (including `deny_event_coverage = 33/33` and `event_modify_coverage = 4/4`), alongside `sys_exercise` and `sys_exercise_isolated` (`resolved 120, invoked 120, faulted 0`). |

# Test Design and Safety Invariants

- **Mandatory Pre-Stimulus Negative Controls on Filter Rules**: `Invoke-MonitorTrigger` rejects any `-Want '0'` `filter_*.xml` invocation that omits `-NegativeTriggerLines` (`missing-negative-control`). After `mon_<Title>.log` confirms `monitor: rules installed, pumping`, the harness executes `-NegativeTriggerLines` (`NEG_TRIGGER_DONE`) before running positive triggers. Any `[INFO ] notification #` entry logged during the negative window sets `neg=FIRED` (`neg-ctrl-fired`) and fails the case; passing rows record `neg=0`.
- **Unique Client Identity and Bound Stimulus Scoping**: `New-UniqueRules` rewrites `<client name="esptool-sm-<12hex>" altitude="<seq>">` starting at altitude `710000` (`+10` per rule) via single-match instance `[regex]::Replace(..., 1)` so `<collection name=...>` and `<rule name=...>` attributes are preserved. `New-TriggerImage` copies `C:\Windows\System32\cmd.exe` to a per-run `esptool-sm-trig-<8hex>.exe` image, and `Add-UniqueEqualsFilter` binds empty telemetry rules to `Process:20` (`IMAGE_FILE_NT_PATH`, `type="10" property="20"`), `FileObject:1` (`type="6" property="1"`), or `RegistryKey:1` (`type="8" property="1"`). Every `-Want '0'` `Invoke-MonitorTrigger` call must specify `-ExpectEvent` or `-ExpectName` (`unbound-want0` fails otherwise), matching `event=<id>` at word boundaries so `event=1000` never false-matches `event=10000`.
- **Decoded `<query>` Assertions and Exact Denied `HRESULT` Checks**: Monitor `<query>` cases assert `-ExpectText 'ok\s+EspQuery<Family>Properties'` (or `'ok\s+EspIsEventPropertySupported'` for `Event`) plus `-ExpectProps '<Family>:<Id>'` on stdout so undecoded or failed queries fail closed. `Invoke-HeldDeny` checks `operation=DENIED <hresult>` against `$ExpectedDeniedHresult` and requires `operation=OK` on the paired control stimulus.
- **Homogeneous `<and>` Trees Versus Multi-Slot `<filter>` Siblings**: `EspCreateAndFilter` (`wesp.sys ID=308`) requires every operand inside `<and>` to belong to the same object family (`filter_process_create_and_process.xml` combines `Process:20` and `Process:11`; `filter_process_create_and3_process.xml` folds three `Process` predicates). Cross-family predicates (`Process:20` plus `Client:1` in `filter_process_create_process_implicit_and.xml`) are authored as sibling `<filter>` nodes directly under `<rule>`, routing each predicate to its respective `EventConfig` slot.
- **Two-Rule `NOTIFY_ON_COMPLETION` Contract (`PostOperationClientMap`)**: Post-operation rules (`Action = 2`, `notify-on-completion`) require a companion pre-operation rule on the same `ESP_EVENT_TYPE` carrying `RuleFlags = 0x2` (`notifyOnCompletion="true"`) so `wesp.sys` inserts the client into `PostOperationClientMap` during pre-operation handling (`filter_process_create_event.xml` pairs `ev-pre-arm` with `ev-post-ntstatus` filtering `Event:2` `NTSTATUS == 0` on `FoCreate` `2000`).
- **`ProtectedService` Foreground `--pipe` Wiring and Space-Safe Hop Forwarding**: `service foreground --service <svc> --pipe <svc>-custom` binds `\\.\pipe\<svc>-custom` (`admin_ipc_ping` exits `0` while `--pipe <svc>` exits `1`). All batch wrappers quote `--dll`, `--rules`, and `--log`, and `sys_rules_space_path` verifies `rules --force-hop` forwarding across `$OutDir\space path test\space rules test.xml` and `$OutDir\space path test\space log test.log`.
- **Native Kernel Syscall Triggers (`3006`, `3007`, `RegistryKeyObject:1`)**: `Trigger-Pending.ps1` triggers `3006` (`FsSetEa`) via `ntdll!NtSetEaFile` with 4-byte-aligned `FILE_FULL_EA_INFORMATION`, triggers `3007` (`FsQueryOpenFile`) via `ntdll!NtQueryInformationByName` (`FileStatInformation = 68` driving `IRP_MJ_NETWORK_QUERY_OPEN`), and triggers `RegistryKeyObject:1` (`IS_TRANSACTED`) via real KTM transactions (`ktmw32!CreateTransaction`, `advapi32!RegCreateKeyTransactedW`, `RegDeleteKeyTransactedW`, and `CommitTransaction`).
- **`HKCU` Preservation and Deterministic `try/finally` Resource Cleanup**: Registry hive-swap triggers (`7006` `RegReplaceKey`, `7007` `RegRestoreKey`, `7012` `RegLoadKey`) seed scratch hives from `HKLM\SOFTWARE\esptool_seed_*` and mount strictly under `HKLM\esptool_pend_tmp_<pid>_<guid>` or `HKLM\esptool_pend_load_<pid>_<guid>` with `RegUnLoadKeyW` inside `finally`, leaving `HKCU` untouched. Expandable 16 MB VHDX volumes (`pend_<pid>.vhdx` and `pend_dismount_<pid>.vhdx`) detach and delete inside `finally`. `Invoke-SmokeFinalCleanup` unregisters `Esptool-Smoke-*` scheduled tasks, stops and deletes temporary `esptool-sm*` SCM services, runs `unregister --all`, clears `ifeo-tag esptool_smoke_probe.exe:clear`, unloads any residual `HKLM\esptool_*` hives, and detaches any residual `pending\*.vhdx` images.

# Expected Non-Zero Exit Contracts and SYSTEM Wrapper

`Add-Case` accepts expected exit codes `0`, `1` (runtime, trust, driver, or idle-pump failure), `2` (`ValidateUsageBeforeHop` CLI or XML parse rejection), and `nz` (any non-zero exit). Key non-zero contracts verified by the suite:

| Case Pattern | Expected Exit | Contract Verified |
|---|---|---|
| Missing or malformed CLI arguments (`cli_*`, `admin_*_missing`, `--helpfulness`, `--no-provision --force-provision`, `--no-hop --force-hop`, `--state-callback 50:80`, invalid `--mvi-guid`) | `2` | `ValidateUsageBeforeHop` rejects invalid flags, conflicting options, and malformed GUID or ratio arguments before any worker hop. |
| Malformed XML fixtures (`fixture_process_create_process_bad_eventtype.xml`, `fixture_collection_open_missing_guid.xml`, `ipc rules --rules ...bad_eventtype.xml`) | `2` | `RuleParser` rejects invalid XML attributes and missing collection GUIDs at parse time. |
| Driver-rejected rule fixtures (`fixture_combinator_invalid_eventtype.xml`, `deny_registry_object.xml`, `ipc rules` driver reject) | `1` | Valid XML syntax rejected at rule compilation or `EspCreateRule` / `EspUpdateRules` returns runtime exit `1`. |
| Unprivileged `Administrator` token-mutation commands (`token set`, `token clear`, `provision`, `connect --force-provision`, `connect --no-auto-provision`, `connect --clear-attribute`) | `1` | `RequireSystemWithTcb()` blocks `WESP://Permission` token attribute mutation outside `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege`. |
| Per-process claim absence (`token clear`, `--worker connect --clear-attribute`, `--worker provision --no-provision`) | `1` | `WESP://Permission` claims are per-process; clearing an absent attribute returns `STATUS_NOT_FOUND` (`0xC0000225`). |
| Idle `monitor` (`sys_monitor_idle`, `sys_hop_monitor_idle`, `monitor_proc_ntpath_neg`, `monitor_fo_equals_neg`) and unknown `--event-id` | `1` | `monitor` exits `1` when zero notifications arrive within `--duration`; `refs event --event-id 999999999` fails closed via `EspCreateEventObjectReferenceById`. |
| `service run` outside SCM, duplicate `service install`, and `ipc` without server | `1` | `StartServiceCtrlDispatcherW` outside SCM, duplicate SCM service creation, and pipe client calls with no active listener exit `1`. |

`Invoke-SystemEsp` executes `SYSTEM` scheduled tasks through a temporary `cmd.exe` batch wrapper:

```bat
@echo off
cd /d "<WorkingDirectory>"
"<Exe>" <ArgLine> > "<StdoutPath>" 2>&1
echo EXIT=%ERRORLEVEL% >> "<StdoutPath>"
```

The space between `%ERRORLEVEL%` and `>>` is mandatory so `cmd.exe` never parses a trailing exit-code digit (`1` or `2`) as stream redirection (`1>>` or `2>>`), ensuring `Wait-Out` reliably observes `EXIT=<code_int>`.
