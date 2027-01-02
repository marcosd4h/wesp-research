# esptool integration checks

The [PowerShell runner](Run-EsptoolSmoke.ps1) checks the command line, the service, XML rules and WESP behavior on Windows x64. The platform references apply to build `10.0.29712.1013`. Each case has its own expected result. A successful installation shows that WESP accepted the rule. A separate check must observe the operation to establish that enforcement took effect.

> **Use a dedicated test system.** The runner requires administrator rights and starts some commands as Local System. It can block operations, change persistent policy, create scheduled tasks and services, and attach or detach virtual disks. Cleanup can stop all `esptool` processes, delete services matching `esptool-sm*` and run `unregister --all`. Cleanup also attempts to detach and delete every `*.vhdx` file in the output directory's `pending` subdirectory. These actions can affect unrelated clients and files, even in `-DenyOnly` mode.

## Check the result parser offline

Run [the synthetic checks](Test-EsptoolSmokeEvidence.ps1) from the repository root in PowerShell. They require neither an elevated session nor a WESP installation.

```powershell
.\smoke\Test-EsptoolSmokeEvidence.ps1
```

The script tests the [same evidence checks](EsptoolSmokeEvidence.ps1) that the live runner uses. The fixtures include malformed JSON fields, duplicate rule IDs, a failed second update, an interrupted monitor, an unrelated delivery and a failed cleanup inspection. They also check that a successful final command cannot hide an earlier trigger failure. A failed assertion stops the script. A successful run prints the number of checks that passed.

## Run the integration checks

Build [esptool](../README.md) and keep the scripts, [manifest](rules.manifest.json) and [XML examples](../rules/README.md) together in their repository layout. Use an elevated PowerShell session on a system with WESP and a compatible `espclient.dll`. The accounts running each case need the [permissions](../docs/wesp_security_model.md) for that operation.

From the repository root, run the following command.

```powershell
.\smoke\Run-EsptoolSmoke.ps1 -Exe .\esptool\build\bin\Release\esptool.exe -RulesDir .\rules -OutDir .\smoke\results
```

| Option | Effect |
| --- | --- |
| `-Exe` | Select the executable. Automatic discovery checks the script directory, the repository root and the Release build before a system-specific fallback. |
| `-Dll` | Select the client library. The default points to the Windows system directory on drive C. |
| `-RulesDir` | Select a directory containing the XML files. Discovery checks a local `rules` directory and then the sibling `rules` directory before a system-specific fallback. |
| `-OutDir` | Select the output directory. The default is `results` beside the runner. Use a fresh directory to keep logs from different runs separate. |
| `-DenyOnly` | Check the XML count and command help, run the [denial and modification cases](Invoke-EsptoolDenyMatrix.ps1), and evaluate their coverage. |
| `-SkipHeavy` | Skip selected disk and volume checks. In the full suite this also removes mount and dismount from the event requirements and exempts seven XML files from individual coverage. The initial file count still includes them. |
| `-SkipIsolated` | Omit the exercise that starts a child process per export and remove `--isolated` from option coverage. The full suite still exercises exports in one process. |

### Run in the background

[Start-EsptoolSmokeDetached.ps1](Start-EsptoolSmokeDetached.ps1) accepts `-OutName` and the three mode switches above. It stops matching runner processes and **deletes the selected output directory** before recreating it. Choose a dedicated directory name under `smoke`. The launcher reports process creation. Check the results separately with [Read-EsptoolSmokeStatus.ps1](Read-EsptoolSmokeStatus.ps1) and the same name.

```powershell
.\smoke\Start-EsptoolSmokeDetached.ps1 -OutName results -DenyOnly
.\smoke\Read-EsptoolSmokeStatus.ps1 -OutName results
```

## Interpret the results

Start with `summary.tsv`. Look for `FAIL` in the `verdict` column, then read the case log and the `note`. A passing negative test can have a nonzero result. For example, a command missing a required argument can pass with `want=2` and `got=2`. A case can also check output text or an observed operation, so `got` can differ from the process exit code.

| Artifact | Contents |
| --- | --- |
| `summary.tsv` | A row per completed case with `case`, `want`, `got`, `verdict`, `group` and `note`. The runner appends rows as it works. |
| `summary.json` | Paths, counts and a `cases` array. Each case uses `name` for the case label and `rule_leaf` for the associated XML filename, if any. A compact fallback contains `json_error` and omits the array. |
| `coverage.json` | Maps coverage categories to case names. Check the summary for their verdicts. The runner reports an export error separately if it cannot write this file. |
| `rewritten-rules` | Copies of rules adjusted for individual cases. Compare these with the source XML when a filter fails to match. |
| Case logs | Command output and diagnostic details. The detached launcher also captures the runner output in `smoke_run.log`. |

### Expected results

| Case | Expected command result | What the result establishes |
| --- | --- | --- |
| [Nonnumeric event ID](../rules/fixture_process_create_process_bad_eventtype.xml) or [collection without a GUID](../rules/fixture_collection_open_missing_guid.xml) | `2` | The parser rejects the input before installation. |
| [Unsupported event selection](../rules/fixture_combinator_invalid_eventtype.xml) through `rules` or `ipc rules` | `2` | The rule plan fails validation before submission. |
| Idle monitor with `--expect-zero --json` | `0` | The monitor armed a receive, observed zero deliveries, and reached its deadline. |

The runner compares `0`, `1` and `2` exactly. The expectation `nz` accepts only positive exit codes. The runner uses the last value of an array. A missing result or runner timeout produces `-1` and fails the case. For an unexpected result, use the [troubleshooting guide](../docs/wesp_troubleshooting.md) to locate the failed operation.

### Verify the evidence for a case

- **Rule submission.** Compare the `plan --json` output with the `rules --json` output for the same rewritten XML. Serialization cases check each top-level rule's name, event, lifetime, GUID, submission status, and result. Each successful update must have a distinct ID in `rule_ids`. Child rules do not require separate updates.
- **Command results.** Check the command name, exit code, JSON `ok` and `hresult` together. The `offline_reject` case expects exit `2`, Boolean `false` and `0x80070057`. Numeric counters must be integers. Quoted numbers and quoted Boolean values fail the checks.
- **Trigger steps.** In the trigger output, look for a numbered line such as `POS_TRIGGER_DONE_STEP_1=0` for each command and a final `POS_TRIGGER_DONE=0`. Every command must exit successfully, including commands that report an expected denial. Check the separate `operation` line for the requested HRESULT. The open of an intentionally absent file expects `0x80070002`.
- **Notification delivery.** Trigger cases wait for a receive to arm. Check the trigger completion marker and the monitor log. A rule summary alone cannot establish delivery. All expected events must occur. The requested property IDs must appear together in one matching notification. `Process:10` cannot satisfy `Process:1`.
- **File attribution.** The held notification check matches the event and file in a new delivery before running its control. The positional IPC monitor filters on a unique file and creates it after the foreground service arms a receive. Compare `admin_ipc_monitor.out` with `svc_foreground.out`. The expected result is one completed delivery for event `2000` and one hit on the committed rule. For unfiltered monitors, a matching event alone cannot identify the triggering process.
- **Filter controls.** For paired triggers, check both rows. The case ending in `_negative` runs first with `--expect-zero`. The positive case starts a new monitor with the same filter. Each case has its own trigger and log.
- **Zero deliveries.** In the monitor JSON, check that `armed` is positive, `received` and `completed` are zero, and `first_failure` is `0x00000000`. The expected `stop_reason` is `timeout`. A trigger for a zero-count case must finish before the monitor stops.
- **Required properties.** The process query case requests `pid` with `--require-all-properties`. A failed property read fails the command. Check the output for `prop[Process:6]`.
- **Cleanup.** Check the `cleanup` rows for unregister, probe tag removal, IPC trigger cleanup and disk detach results. The runner inspects matching processes, services, tasks, mounted registry hives and pending virtual disk files. A remaining resource or failed inspection fails the run. A failed detach leaves the disk file in place for inspection. These checks cover the listed resources only. They do not establish that every machine setting was restored.

### Runner exit codes

| Runner exit code | Meaning |
| --- | --- |
| `0` | All recorded cases passed. |
| `1` | At least one recorded case failed. |
| `2` | A required executable, library, rules directory or supporting script was missing at an explicit prerequisite check. |

These codes describe the runner. See [command results and exit codes](../docs/esptool_tech_reference.md#results-and-exit-codes) for individual commands. If execution stops early, inspect the TSV and logs for the last completed case. Check for remaining tasks, services, mounted disks and registered clients before repeating the run.

## Understand coverage

The runner compares the number of XML files with the manifest count. A missing manifest fails that case. The count alone cannot detect a renamed or edited rule.

The full suite includes [additional event and query cases](Invoke-EsptoolGapCases.ps1), [XML coverage](Invoke-EsptoolXmlCoverage.ps1), service requests and local commands. A command, option, filter constructor, reference export or event ID counts as covered when at least one mapped case passes. An XML file must have an associated pass and no associated failure. A case that fails still counts against the overall result even if another case covers the same event.

The export exercises expect 120 exports resolved, 120 invoked and no faults. A successful invocation count alone says nothing about whether a particular operation succeeded.

### Denial and modification checks

The denial coverage table maps 33 event IDs to two kinds of checks. Use the distinction below when interpreting [event delivery](../docs/wesp_event_model.md) and [rule evaluation](../docs/wesp_rule_engine.md).

| Check | Event IDs | Evidence |
| --- | --- | --- |
| Denial of a requested operation | 1000, 2000 through 2003, 3000 through 3006, 3008, 4002, 7002 through 7014 | A mapped case checks the operation result. |
| Rule installation | 4000, 5000, 6000, 7000, 7001, 9000 | The [combined rules](../rules/deny_ipc_vol_regcreate_accept.xml) and [boot rule](../rules/deny_boot_load_driver_9000.xml) check successful rule creation and update. These checks do not establish that a live operation was denied. |

Modification coverage uses separate cases for handle creation, handle duplication, file creation and the file query-open operation. See [event modification](../docs/esptool_tech_reference.md#event-modification) for the effects of each type.

### Trigger scripts

The trigger scripts generate operations while the corresponding monitor runs.

| Operation | Scripts |
| --- | --- |
| File creation, open, locking and section creation | [Create](Trigger-CreateNew.ps1), [open](Trigger-OpenExisting.ps1), [lock](Trigger-FileLock.ps1), [section](Trigger-Section.ps1) |
| Processes and thread handles | [Spawn](Trigger-Spawn.ps1), [thread handle](Trigger-ThreadHandle.ps1) |
| Interprocess communication and pending operations | [IPC objects](Trigger-IpcObjects.ps1), [pending operations](Trigger-Pending.ps1) |
