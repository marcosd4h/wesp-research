# esptool technical reference

`esptool` is a Windows x64 command-line client for the Windows Endpoint Security Platform (WESP). It runs commands in a local process or sends requests to a service over a named pipe. Both paths use `espclient.dll` for platform operations.

The command and structure tables apply to WESP build `10.0.29712.1013`. The [client architecture](wesp_client_architecture.md) describes the library's ownership contracts. The [platform reference](wesp_re_tech_reference.md) covers the event and property catalogs. The [driver architecture](wesp_driver_architecture.md) describes callback registration. See the [event model](wesp_event_model.md) for event phases, the [rule engine](wesp_rule_engine.md) for evaluation order, and [policy persistence](wesp_persistence.md) for rule lifetimes.

## Reference index

| Task | Reference |
| --- | --- |
| Interpret syntax and results | [Execution model](#execution-model) |
| Inspect DLL exports and platform support | [Inspection commands](#inspection-commands) |
| Manage a client or receive events | [Clients and queues](#clients-and-queues), [rules and monitoring](#rules-and-monitoring) |
| Query an object or manage stored values | [References, properties, and client data](#references-properties-and-client-data) |
| Interpret access checks and errors | [Diagnostics and permissions](#diagnostics-and-permissions), [diagnostic statuses](#diagnostic-statuses) |
| Use the service | [Windows service](#windows-service) |
| Describe rules and read their output | [XML rule documents](#xml-rule-documents), [notifications and property data](#notifications-and-property-data) |
| Look up sizes and capabilities | [Event matrix](#event-matrix) |

## Execution model

The x64 console build uses C++20, the v143 toolset, a static C runtime, and Control Flow Guard. Both Debug and Release use warning level 4 and treat warnings as errors. The executable links to XmlLite, Shlwapi, Advapi32, Ole32, and Ntdll.

The tool uses the Windows x64 calling convention. It loads `espclient.dll` dynamically and resolves the 120 public exports by name. The catalog records the argument count for each call. A missing export affects the operations that require it. The loader entry point is separate from the 120 exported functions.

The command parser checks option syntax before dispatch. Commands that require a change to the process token can run in a second instance of the same executable. The parent waits for the worker and reports its result. Commands that query the local environment can run without a WESP connection.

A direct command normally owns its session until the command ends. A service can retain a connection between requests. An explicit client GUID lets an operation address an existing registration. The [service protocol](#service-protocol) carries command options between processes. WESP uses a separate [Filter Manager protocol](wesp_filter_communication.md) between the DLL and the driver.

### Build outputs and tests

The [solution](../esptool/esptool.sln) produces `esptool.exe` and `esptool_tests.exe` in the same configuration directory. The [build instructions](../README.md#build-and-run-the-unit-tests) give the commands for both configurations.

The [unit tests](../esptool/tests/) cover command parsing, XML validation, filter and rule layouts, event configuration, and property decoding. They also check pipe encoding, service concurrency, and cleanup on failure. These checks exercise the application contract. Driver admission and rule installation are separate operations.

### Command syntax

`esptool.exe <command> [arguments] [options]` selects a direct command. `esptool.exe ipc <command> [arguments] [options]` selects a service request. The syntax examples use square brackets for optional arguments and angle brackets for values.

Valued options accept `--option value` or `--option=value`. A bare Boolean option means true. Explicit Boolean values are `true`, `1`, `false`, and `0` after an equals sign. The token `--` ends option parsing. Further tokens are positional arguments. Rule installation, update, and removal commands reject surplus positional arguments, including those after `--`.

Use `--rules` for a direct installation. For `ipc rules`, `ipc monitor`, or `ipc persist-rules`, supply the XML path either positionally or with `--rules`.

Supply each client, queue, or rule selector once. `--guid`, `--queue-guid`, and the rule update lists require nonzero GUIDs. A comma-separated list of rule IDs, properties, or support probes must contain a value in every position. A leading, trailing, or doubled comma makes the entire list invalid.

| Option | Meaning |
|---|---|
| `--help`, `-h` | Show the command and option list. |
| `--dll <path>` | Select a client DLL instead of relying on the default loader search. |
| `--log <path>` | Append UTF-8 diagnostics to a file. |
| `--level <level>` | Select `trace`, `debug`, `info`, `warn`, or `error`. The default is `info`. |
| `--verbose`, `-v` | Enable debug diagnostics. |
| `--json` | Request structured output on standard output. |
| `--pipe <name>` | Select the service pipe. The default is `esptool`. |
| `--service <name>` | Select the Windows service. The default is `esptool`. |

The parser rejects conflicting options before executing the command.

| Option | Conflicts with |
|---|---|
| `--no-provision` | `--force-provision`, `--permission` |
| `--force-provision` | `--permission none` |
| `--no-hop` | `--force-hop` |
| `--expect-zero` | `--allow-zero` |
| `--context-set` | `--context-remove` |

### Results and exit codes

| Code | Meaning | Examples |
|---:|---|---|
| 0 | Success | Help, completed command, or a monitor result that meets its count condition |
| 1 | Runtime failure | Registration failure, permission failure, pipe failure, or unmet monitor condition |
| 2 | Usage or load error | Invalid option, missing input, malformed rule document, unknown export, or DLL load failure |

`call-one --raw-exit` returns the full 32-bit result instead of the command exit code. The ordinary JSON envelope separates command success from the operation-specific data. The following example shows the envelope with an empty data object.

```json
{
	"ok": true,
	"command": "status",
	"hresult": "0x00000000",
	"data": {}
}
```

The `hresult` field is a hexadecimal string. Command errors can include `data.error`. `--help --json` returns the help text in `data.usage`. A command can return several API results under `data`. The outer status describes the command as a whole.

## Inspection commands

### exports

```text
esptool.exe exports [--dll <path>] [--json]
```

Lists the catalog names, argument counts, and resolution results. The summary counts only PE exports. The separate loader entry does not contribute to the expected total of 120.

### status

**Registry change.** The direct commands `status`, `trust` and `token status` apply `--ifeo-tag` before reporting. The option writes or clears the image setting. Omit it to inspect the setting without changing it.

```text
esptool.exe status [--dll <path>] [--ifeo-tag <exe>:<1|2|clear>] [--json]
```

Reports the loaded DLL, export resolution, account, elevation, privilege state, process protection, token attribute, Code Integrity, Secure Boot, and image settings. The output describes the current process. `trust` also attempts a client connection.

### capabilities

```text
esptool.exe capabilities [--event <id|name>] [--json]
```

Calls `EspGetEventCapabilities` for all 46 active event types or one selected ID or name. The [event matrix](#event-matrix) gives the static masks. The live call operates on a connected client.

### match-pattern

```text
esptool.exe match-pattern --pattern <wesp_glob> --input <text> [--ignore-case] [--json]
```

Calls `EspInitUnicodeString` and `EspStringMatchesPattern` without opening a client session. The result is Boolean. Matching is case-sensitive by default. `--ignore-case` applies invariant lowercasing to both strings.

To check whether a wildcard stays within one directory, compare `logs\*{0}.txt` with `logs\*.txt` against `logs\daily\a.txt`. Only the second pattern matches because it can cross a separator. See [string patterns](wesp_rule_engine.md#strings-paths-and-patterns) for wildcard limits and escaping.

## Clients and queues

### connect

```text
esptool.exe connect [--client-name <name>] [--altitude <alt>] [--guid <guid>] [--mvi-guid[=<guid>]] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--duration <ms>] [--json]
```

Registers a client, connects it, creates a queue, and arms callback delivery. A positive `--duration` keeps the session open for the specified number of milliseconds after setup. The command disconnects on exit.

By default, `connect` generates a name beginning with `esptool-conn-` followed by eight hexadecimal digits. The initial altitude ranges from `450000` through `489999`. Without a supplied client GUID, the command generates an identity. [XML client defaults](../rules/README.md#client-settings) apply to rule documents.

A client name and altitude must each contain 1 to 256 UTF-16 code units. A positive numeric altitude that fits an unsigned 32-bit value permits up to **32 registration attempts in total**. On `0x800700B7` each new attempt adds 10 to the altitude. Other errors stop the loop. An altitude outside this numeric form receives one attempt.

### clients

```text
esptool.exe clients [--connected] [--descriptor] [--guid <guid>] [--json]
```

Lists registered clients. Use `--connected` to enumerate active connections and `--descriptor` to request names and altitudes. With `--guid`, the command queries that identity's descriptor directly. It skips enumeration even when `--connected` is present.

### queues

> **Clearing can affect multiple queues.** When reattaching to a client, `--clear-queue` attempts to clear every queue enumerated for the selected lifetimes. `--queue-guid` does not narrow this operation.

```text
esptool.exe queues [--guid <client-guid>] [--rules <path.xml>] [--queue-guid <guid>] [--lifetime <1..3>] [--clear-queue] [--json]
```

Lists queue IDs by lifetime. Without `--lifetime`, the command checks client session (1), boot session (2), and persisted (3).

- With `--guid`, the command reattaches to the specified client. Otherwise it can use an explicit client GUID from `--rules`. An unsuccessful open during clearing can leave a queue untouched. Inspect the individual steps.
- Without a client GUID, the command connects a new client. Supplying `--queue-guid` or `--clear-queue` requests queue creation before enumeration. The default creation lifetime is 1.

### open-queue

```text
esptool.exe open-queue [<queue-guid> | --queue-guid <guid>] [--guid <client-guid>] [--rules <path.xml>] [--lifetime <1..3>] [--clear-queue] [--json]
```

The direct and IPC commands accept at most one queue GUID. Supply a nonzero GUID either positionally or with `--queue-guid`. Combining the two forms is an argument error. The source of the queue ID determines whether the command opens an existing queue or creates one. As with [queues](#queues), `--guid` takes precedence over a client GUID from `--rules`.

| Input | Direct command behavior |
| --- | --- |
| Positional queue GUID | Open that queue. |
| Client GUID and `--queue-guid` | Reattach to the client and open the specified queue. |
| Client GUID only | Try the first ID from the first selected lifetime that returns any queues. Stop after this attempt, even if opening or clearing the queue fails. |
| No client GUID or positional queue GUID | Create a queue. Use `--queue-guid` as its creation ID if supplied. Try to open it from a second session. If that fails, retry from the owner session. |

With only a client GUID, `ipc open-queue` tries the first ID in each selected lifetime until the queue opens and any requested clear succeeds. Specify a queue ID to target a single queue.

In the creation case, `opened=true` can reflect the owner retry. It does not prove cross-session access. With `--clear-queue`, the command requests a clear after opening an existing queue or after creating the test queue. Check the clear result separately.

### unregister

```text
esptool.exe unregister (--guid <guid> | --all) [--json]
```

Select one registration with `--guid` or use `--all`. Combining the two is an argument error. An active client must disconnect first. `--all` can remove multiple disconnected registrations and their associated persisted state.

## Rules and monitoring

### validate and plan

```text
esptool.exe validate --rules <path.xml> [--client-name <name>] [--altitude <alt>] [--guid <guid>] [--json]
esptool.exe plan --rules <path.xml> [--client-name <name>] [--altitude <alt>] [--guid <guid>] [--queue-guid <guid>] [--clear-queue] [--fresh] [--add-or-replace] [--replace-all] [--json]
```

Both commands parse the [esptool XML document](#xml-rule-documents) and check the rule construction steps locally. They run before token inspection, worker creation, DLL loading, or registration. Invalid input returns exit code `2`. Use `validate` for a pass or fail check. Use `plan` to inspect the intended installation.

```powershell
.\esptool\build\bin\Release\esptool.exe plan --rules rules\monitor_process_create.xml --json
```

The plan shows the client ID, cleanup scope, replacement mode, queue requirements, and collections. Each rule lists its event, action, effective lifetime, targets, and child rules. A generated ID is a placeholder.

Preview with the same identity, update, and queue options as the installation. `--client-name` and a nonempty `--altitude` override the XML settings. The effective name and altitude must each contain 1 to 256 UTF-16 code units after applying the [client defaults](../rules/README.md#client-settings). An explicit `--guid` takes precedence over a valid XML client ID. Omit the client ID for automatic generation. An all-zero client GUID in either input is invalid.

A successful preview cannot establish authorization, prove that referenced objects exist, or predict driver acceptance. It shows the XML lifetimes before any changes made by `persist-rules`.

### Startup cleanup and rule replacement

**Cross-client cleanup requires `--fresh`.** Without it, installing XML leaves unrelated registrations alone. With it, the tool enumerates clients and attempts to unregister them before connecting. The service skips its own active client. Disconnected registrations with persisted rules can be removed. A client GUID limits the installation target but does not limit this cleanup. `--no-provision` controls token changes only.

Before cleanup or rule replacement, the tool checks the document, effective client settings, and any notification query selections. If no rule needs a queue, omit `--clear-queue`, `--queue-guid`, `--state-callback`, `--queue-buffers`, `--max-workers`, and `--iocp`. Even `--max-workers 0` explicitly requests a queue setting. `monitor` and `--from-notify` always require a queue. A live failure after cleanup can still leave changes in place.

**Rule replacement is a separate step.** By default, both direct and service installations remove all rules for the selected client before submitting the XML rules. If installation fails, the client can lose its existing policy.

`--add-or-replace` skips the initial removal and updates incoming rule IDs. `--replace-all` also skips that separate removal. It requests removal of existing rules as part of the first successful update. The tool submits top-level XML rules individually. A document can therefore install only partially.

You can combine `--add-or-replace` with `--replace-all`. The first option selects the operation for each rule. The second changes the first successful update. In JSON, inspect `data.rule_results` for the rule ID, name, event type, lifetime, and HRESULT. `submitted` records an attempted update, `committed` records acceptance, and `verified` records the separate persistence check. Ordinary installation leaves `verified` false. A later failure does not roll back earlier commits.

**Registration cleanup depends on ownership.** When a direct command or a temporary service session creates a registration, it attempts to unregister it on disconnect unless a rule with lifetime 3 or 4 committed. Cleanup still applies after a queue setup failure or a partial installation with only lifetime 1 or 2 commits. Once a persisted rule commits, the registration remains even if a later update or verification fails. Disconnecting a reattached session leaves the existing registration in place.

### rules

```text
esptool.exe rules --rules <path.xml> [--add-or-replace] [--replace-all] [--duration <ms>] [--max <count>] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--clear-queue] [--fresh] [--guid <guid>] [--json]
```

Reads an [XML rule document](#xml-rule-documents), prepares collections and filters, creates local rule handles, and submits the top-level rules. The longest applicable rule lifetime determines the required queue lifetime. A rule that emits no notifications can operate without a queue.

When reattaching with both client and queue GUIDs, the tool tries to open the specified queue first. A missing queue (`0x80070490`) permits creation. A different open failure ends the operation.

| Option | Effect |
|---|---|
| `--add-or-replace` | Select update operation 2 to add or replace each incoming rule. |
| `--replace-all` | Set update flag `0x1` until the first successful submission. |
| `--duration <ms>` | Keep the session open for the requested time. A queue-backed session can process notifications during this interval. |
| `--fresh` | Run [startup cleanup](#startup-cleanup-and-rule-replacement) without checking for persisted rules. |
| `--remove-rule`, `--enable-rule`, `--disable-rule` | Select one operation and supply a list of rule GUIDs with `--guid`. Omit the XML path. `rules` rejects a bare `--rule-id` because it specifies no operation. |
| `--enforce-compat`, `--bypass-eventtype` | Accepted options with no change to the encoded rule. |

### persist-rules

```text
esptool.exe persist-rules --rules <path.xml> [--add-or-replace] [--replace-all] [--fresh] [--guid <guid>] [--json]
```

The command requires full access. It sets lifetime 3 except for early boot rules with lifetime 4. An explicit XML `modifier` takes precedence. The command rejects a modifier below 3 before installation. Rules that request notifications determine the queue lifetime. See [early boot delivery](wesp_elam_architecture.md).

After a commit, the tool retains the registration and enumerates each persisted lifetime used by committed rules. Each committed GUID must appear in the list for its effective lifetime. Success requires a complete installation and a successful check for every rule. A partial installation can leave verified rules in place. This check confirms the presence of the IDs at enumeration time. It does not test delivery after a restart.

### enum-rules

```text
esptool.exe enum-rules [--guid <client-guid>] [--lifetime <1..4>] [--json]
```

Enumerates top-level rule GUIDs and counts. Without `--lifetime` the command selects all client lifetimes. The selector values are 1 for client session, 2 for boot session, 3 for persisted, and 4 for persisted early boot.

### Rule ID selectors

Only the following commands and their IPC equivalents accept rule ID selectors. Choose one flag and supply a comma-separated list of nonzero GUIDs. An empty list, a repeated flag, or a second selector is an argument error.

| Command | Accepted selectors |
| --- | --- |
| `rules` without XML | `--remove-rule`, `--enable-rule`, or `--disable-rule` |
| `remove-rules`, `delete-rule` | `--rule-id` or `--remove-rule` |
| `enable-rule` | `--rule-id` or `--enable-rule` |
| `disable-rule` | `--rule-id` or `--disable-rule` |

Direct updates by ID require `--guid <client-guid>`. The `ipc rules` form also requires it. Do not combine a rule ID selector with `--lifetime`, `--all-client`, or `--clear-queue`.

### remove-rules

```text
esptool.exe remove-rules [--guid <client-guid>] [--lifetime <1..4>] [--all-client] [--rule-id <guid[,...]>] [--clear-queue] [--json]
```

Removes all client rules by default. `--lifetime` selects one lifetime unless `--all-client` is present. After a successful bulk removal, `--clear-queue` attempts to clear queues across **all three queue lifetimes**, even when rule removal selected just one lifetime.

For a targeted removal, specify a [rule ID selector](#rule-id-selectors). A bare GUID is invalid, even after `--`. If a literal argument looks like a scope selector, attach it to the option with `=`. For example, `--client-name=--rule-id` sets the name to `--rule-id`.

```text
esptool.exe remove-rules --guid <client-guid> --rule-id <rule-guid>
esptool.exe ipc remove-rules --guid <client-guid> --rule-id <rule-guid>
```

### enable-rule, disable-rule, and delete-rule

```text
esptool.exe enable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]
esptool.exe disable-rule --guid <client-guid> --rule-id <guid[,...]> [--json]
esptool.exe delete-rule --guid <client-guid> --rule-id <guid[,...]> [--json]
```

Each direct command reattaches to the client and submits one batch with an entry for each GUID. The update codes are 4 for enable, 5 for disable, and 3 for remove.

After reattachment, direct JSON results include `data.client_id`, `data.update_type`, and `data.rule_ids`. IPC results report `data.update_type` and `data.rule_ids` with the corresponding Boolean field, `data.enabled`, `data.disabled`, or `data.removed`.

### monitor

```text
esptool.exe monitor --rules <path.xml> [--guid <guid>] [--duration <ms>] [--max <count>] [--expect-zero | --allow-zero] [--iocp] [--queue-guid <guid>] [--max-workers <n>] [--queue-buffers <1..1024>] [--state-callback <mem[:rec]>] [--add-or-replace] [--replace-all] [--clear-queue] [--fresh] [--json]
```

Installs the document and receives notifications until the time limit or count limit is reached. The defaults are 5,000 milliseconds and ten notifications. The command processes attached queries, acknowledges each delivery, and rearms the buffer for reuse. Text output reports `rule-hits`. JSON groups counts under `by_rule`.

The monitor requires a queue and at least one successfully posted receive. By default, it also requires a delivery. `--allow-zero` accepts any count. `--expect-zero` requires positive time and count limits, zero deliveries, and a stop reason of `timeout`. Early cancellation or disconnection does not establish a successful negative test. A failed completion or rearm fails the command even after a delivery.

For direct and service monitoring, inspect these fields in the JSON `data` object.

| Field | Meaning |
|---|---|
| `queue_id` | Queue identity, or `null` when unavailable. |
| `armed` | Number of initial receives posted successfully. |
| `received`, `completed` | Deliveries observed and deliveries successfully acknowledged. |
| `skipped_unrelated` | Zero for ordinary monitoring. [Notification queries](#notification-queries) count unrelated deliveries separately. |
| `rearmed`, `rearm_failures` | Successful and failed attempts to post another receive. |
| `stop_reason` | Why processing ended, such as `timeout`, `limit`, `cancelled`, `disconnected`, `completion_failed`, or `rearm_failed`. |
| `first_failure` | First failing status from the receive loop. A count assertion can fail even when this field is `0x00000000`. |

For a negative test, start the workload after a receive is armed and confirm that the workload completed during the observation window. The [smoke checks](../smoke/README.md) describe the evidence to retain.

### Queue options

| Option | Behavior |
|---|---|
| `--queue-guid <guid>` | Select the queue identity. |
| `--iocp` | Use an I/O completion port (IOCP) in place of callback delivery. |
| `--max-workers <n>` | Zero selects the processor count. One serializes callbacks. |
| `--queue-buffers <n>` | Arm from 1 to 1,024 notifications. The default is one. |
| `--state-callback <memory[:recovery]>` | Set percentage thresholds. Recovery must be positive and below the memory threshold. The upper threshold is at most 99. |
| `--clear-queue` | Request a clear of the rule delivery queue. See [queues](#queues) and [remove-rules](#remove-rules) for the broader scope of this flag in those commands. |

A single threshold from 2 to 99 selects half that value for recovery, rounded down. For example, `--state-callback 80` selects 80 and 40. Worker count limits concurrent processing. Buffer count limits outstanding reads.

## References, properties, and client data

### refs

```text
esptool.exe refs <kind> [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--file-id <hex32> --volume <guid>] [--stream <name>] [--name <desktop>] [--event-id <id>] [--properties <list>] [--require-all-properties] [--supported <all|list>] [--duplicate] [--context-set] [--context-remove] [--context-enum] [--context-key <id>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>] [--from-notify [--rules <path>]]
```

The command acquires an object reference, reads its type and identity, and optionally requests properties or updates context keys. `--duplicate` obtains an independent reference. The object view belongs to the reference. Both references require a close.

| Kind | Reference constructors |
|---|---|
| `process` | `EspCreateProcessReference` |
| `thread` | `EspCreateThreadReference` |
| `process-token` or `token` | `EspCreateProcessTokenReference` |
| `thread-token` (`token --tid`) | `EspCreateThreadTokenReference` |
| `file` | `EspCreateFileReferenceByPath`, `EspCreateFileReferenceById` |
| `stream` or `filestream` | `EspCreateFileStreamReferenceByPath`, `EspCreateFileStreamReferenceById` |
| `registry` or `registry-key` | `EspCreateRegistryKeyReference` |
| `volume` | `EspCreateVolumeReference` |
| `disk` | `EspCreateDiskReference` |
| `desktop` | `EspCreateDesktopReference` |
| `pipe` | `EspCreatePipeReference` |
| `mailslot` | `EspCreateMailslotReference` |
| `event` | `EspCreateEventObjectReferenceById` (`--event-id`) |

The tool uses `--from-notify` to acquire an object from a live notification. File objects (`fileobject`), registry key objects (`registry-key-object`), and transaction objects (`ktm`) have no dedicated standalone constructor. The tool obtains their event object views before releasing the notification.

With `--from-notify`, the tool queries a [matching delivery](#notification-queries) before acknowledging it. Use `--iocp` for completion port delivery. `--duplicate` and `--supported` are unavailable in this mode. To change object context, specify `--context-set` or `--context-remove` and select a single target. Client and event property queries cannot update or enumerate object context. The `refs event --from-notify` form selects objects from the notification.

A file or stream ID uses `--file-id` with 32 hexadecimal digits and a volume GUID. The 24-byte `FILE_ID_DESCRIPTOR` contains type 2 and the 128-bit ID at offset 8. Stream selection also accepts `--stream`. A disk reference takes a mounted volume path. A desktop reference uses a desktop name such as `Default`.

### query

```text
esptool.exe query [--kind <family>] [--properties <id|name|context:k,...>] [--require-all-properties] [--supported <all|id|name,...>] [--pid <pid|self>] [--tid <tid|self>] [--path <path>] [--file-id <hex32>] [--volume <guid>] [--stream <name>] [--name <desktop>] [--event-id <id>] [--guid <client-guid>] [--duplicate] [--context-*] [--from-notify [--rules <path>]] [--json]
```

Without `--from-notify` or a family, `query` issues zero-count calls to the 15 live property query APIs. Specify `--kind` for property lists, support probes, duplication, or context operations in this mode. A family-specific query accepts numeric property IDs, names, and aliases. `--properties 6,20` selects the process ID and NT image path for the process family. `context:7` encodes the key as property `0x80000007`.

A support-only query with `--supported all` or a list checks the requested IDs without acquiring a live object reference. The support probe and typed filter constructor exist for all 16 families. Event properties come from a notification. There is no separate live Event property query.

`--supported` accepts nonzero identifiers and property names such as `pid`. A dynamic key such as `context:7` is valid in `--properties` only. A failed support probe reports `ok: false`, its HRESULT, and `supported: null`. A successful probe can return `supported: false`.

Inspect each property's `ok` field for individual failures. Use `--require-all-properties` with `query` or `refs` to fail the command if an individual property read fails. Both commands support this option through `ipc`. The tool checks the family and each property token before installing a rule document.

`--duplicate` and object context options require an object reference. A client property query or a support-only event query cannot perform those operations.

### Notification queries

`query --from-notify` and `refs --from-notify` wait for one matching delivery. Specify `--rules` to use a custom document. An unqualified `query --from-notify --properties` list applies to process objects. A `query` for client or event properties in this mode requires a rule document.

For both callbacks and IOCP, the event type must match a top-level rule committed by the current request. The delivered rule GUID must identify that rule or one of its descendants. A matching event type alone is insufficient, even when the command uses the default query.

The tool acknowledges unrelated deliveries and rearms the receive without running the requested property query, updating context, recording a hit, or consuming the requested result. The original deadline still applies. A timeout with only unrelated deliveries fails the command. A completion or rearm error also fails the command.

In direct and IPC JSON, `data.received` counts matching deliveries and `data.skipped_unrelated` counts skipped deliveries. `data.completed` and `data.rearmed` include successful operations on skipped deliveries and can exceed `data.received`. An ordinary [monitor](#monitor) counts all deliveries.

### collections

```text
esptool.exe collections [--type <1|2|3>] [--collection-lifetime <1|2|3>] [--collection-id <guid>] [--collection-string-flags <0..3>] [--no-pattern-match] [--case-sensitive] [--collection-add <val>]... [--collection-remove <val>]... [--replace-all] [--enum-ids [--all-client]] [--open] [--guid <client-guid>]
```

The command creates or opens a collection, updates entries, and enumerates IDs or values. `--collection-lifetime` and `--lifetime` set the same selector. Use one option. Only rules support lifetime 4. A collection ID is a GUID. `--enum-ids` selects identity enumeration. `--open` uses an existing collection. Addition and removal options can repeat.

| Option | Values and defaults |
|---|---|
| `--type` | 1 integer, 2 string (default), 3 binary |
| `--collection-lifetime` | 1 client session (default), 2 boot session, 3 persisted |
| `--collection-string-flags` | Bit 0 enables case sensitivity. Bit 1 enables patterns. The default is 2. |
| `--case-sensitive`, `--no-pattern-match` | Set bit 0 or clear bit 1 for string collections. |
| `--replace-all` | Remove existing values as part of the update. |

The 28-byte `ESP_COLLECTION_DESCRIPTOR` holds the GUID at 0, type at 16, lifetime at 20, and string flags at 24. Integer results use unsigned 64-bit JSON numbers. The [collection limits](wesp_client_architecture.md#collections) count the input payload for each collection.

When opening a collection for reading, check `entries_read` before interpreting an empty `entries` array. Enumerating collection IDs alone does not read their contents.

### context

```text
esptool.exe context [--guid <client-guid>] [--context-set] [--context-remove] [--context-enum] [--context-key <0..0x7FFFFFFF>] [--context-value <val>] [--context-value-type <int|string|binary>] [--context-op <create|create-or-replace|create-if-not-found|remove|modify>] [--context-transform <add|sub|mul|div|mod|bitand|bitor|bitxor|bitnot>] [--context-lifetime <client-session|boot-session>]
```

This command acts on client context. The same options on `refs` or `query` can select object context. A key fits in 31 bits. The operation distinguishes creation, replacement, creation only when absent, removal, and modification. The transform selects arithmetic or bitwise processing for modification. Use `context --context-enum` to list keys without writing. When combining enumeration with update parameters, specify `--context-set` or `--context-remove` explicitly.

The caller supplies a 40-byte update. Enumeration returns 32-byte records with the key at offset 0, lifetime at 4, value type at 8, and value at 16. A key belongs to the selected client or event object. Key 7 on the client and key 7 on a process identify separate values.

## Diagnostics and permissions

### exercise

```text
esptool.exe exercise [--isolated]
```

Runs the export diagnostics for the 120 public DLL entries. `--isolated` runs each export in a separate child process. The diagnostic dispatcher supplies up to five argument positions and clears unused positions. A structured exception returns its exception code. A completed call to `EspFreeMemory` or `EspFreeEventNotification` records zero because these exports return no status.

A resolved address establishes availability. Each JSON row distinguishes `resolved` from `invoked`. The `stage` field records `not_invoked`, `startup`, `timeout`, `exception`, or `api`. An isolated call requires a worker result that matches the process exit code. A worker startup failure or timeout does not count as an invocation. The timeout is 20 seconds per isolated call.

A successful sweep requires at least one resolved export, invocation of every resolved export, and no faults. Individual functions can return errors for the diagnostic arguments. Check `failed` and each row's `result` and `fault` fields.

### call-one

```text
esptool.exe call-one <export_name> [--raw-exit]
```

Selects one export by exact name. The command uses the same diagnostic inputs as `exercise`. `--raw-exit` suppresses ordinary output and returns the 32-bit result. The JSON `fault` field distinguishes a caught exception from a returned error with the same numeric value.

### trust

```text
esptool.exe trust [--mvi-guid[=<guid>]] [--ifeo-tag <exe>:<1|2|clear>] [--permission <1|2|full|restricted|none>]
```

Reports Code Integrity, Secure Boot, process protection, token permissions, and image settings. It also tests registration and connection. An image setting and the effective WESP permission are separate results. The [security model](wesp_security_model.md) covers the platform's admission checks.

### ppl

```text
esptool.exe ppl status
```

Reports the current process protection level, signer, and audit bit. A protected process light (PPL) classification is separate from the client identity.

### token

```text
esptool.exe token status
esptool.exe token set [--permission <full|restricted|monitoring|1|2>]
esptool.exe token clear
```

`status` inspects the process token. `set` and `clear` change the `WESP://Permission` token attribute and require the system account with `SeTcbPrivilege`. The permission selector accepts restricted or monitoring (1) and full (2).

### provision

```text
esptool.exe provision [--permission <full|restricted|1|2>]
```

Checks the account and privilege required for token changes. On success it reports the token attribute after the change. The attribute belongs to the process token.

### ifeo-tag

```text
esptool.exe ifeo-tag <exe>:<1|2|clear>
```

Changes the per-image `WespPermissions` registry setting. The tool reports this mechanism as unsupported on this build. A successful registry operation does not establish WESP authorization.

### Process options

| Option | Scope |
|---|---|
| `--permission <value>` | Request a permission or select `none` for no provisioning. |
| `--mvi-guid[=<guid>]` | Request the MVI client identity format, with first GUID field `0x4D564900`. |
| `--no-provision` | Skip permission stamping and automatic removal of an existing attribute. `--clear-attribute` still requests removal explicitly. |
| `--force-provision` | Request explicit provisioning. |
| `--no-auto-provision` | Disable automatic selection based on the environment. |
| `--clear-attribute` | Request removal of an existing token attribute. |
| `--no-hop` | Keep execution in the current process. |
| `--force-hop` | Request a child process for commands that support a worker. |
| `--no-elevate` | Suppress automatic elevation and worker creation. |

A worker does not start another worker. For eligible commands the explicit process options take precedence over automatic worker selection. A matching token attribute can avoid a change. The tool validates command usage before attempting a worker launch. Explicit `--permission none` also suppresses automatic removal. When the tool chooses to skip provisioning automatically on a test-signing system, it can clear an existing attribute on a process that does not run as a protected process light.

## Windows service

```text
esptool.exe service install [--service <name>] [--pipe <name>] [--dll <path>] [--no-provision]
esptool.exe service uninstall [--service <name>]
esptool.exe service run [--service <name>] [--pipe <name>] [--dll <path>]
esptool.exe service foreground [--pipe <name>] [--dll <path>] [--duration <ms>]
```

`install` registers a demand-start service under LocalSystem. `run` enters the Windows service dispatcher. `uninstall` requests a stop when needed and polls the service state at 100 ms intervals for up to 15 seconds before deletion. `foreground` hosts the same request handler in a console. A duration limit or console control event can request shutdown.

Startup, request processing, and disconnection serialize access to the active session. Each request starts with fresh diagnostics, delivery counts, and query results. A retained session keeps its committed rules and their associated queries. A stop event interrupts pending waits. Shutdown joins the startup and timer threads before disconnecting the session.

### Service protocol

`esptool.exe ipc <subcommand> [arguments] [options]` sends a request to the local pipe `\\.\pipe\<name>`. The service uses byte mode, overlapped operations, and 64 KiB input and output buffers. It rejects remote pipe clients. The first pipe instance reserves the name. The service maintains 12 standby instances.

The pipe access list grants access to the system account and administrators. A foreground host also includes the current user when the account differs from LocalSystem. On timeout or shutdown the host cancels the pending operation and drains its completion before releasing the operation's storage.

The 4 MiB frame limit includes the command or response code and body. The four-byte length prefix sits outside that limit. The default client timeout is 15 seconds. `ipc exercise` uses 180 seconds. For duration-bound `monitor`, `rules`, `persist-rules`, `query`, `refs`, and `connect`, the timeout adds 15 seconds to the duration and stays between 15 seconds and one hour.

The client sends a length followed by a command code and a body. Bit 31 of the code marks a structured request. The client writes version 2. The reader accepts versions 1 and 2. Each integer field below occupies four bytes. Strings carry a length prefix.

| Part | Contents in transmission order |
|---|---|
| Common header | Version, first option mask |
| Numeric fields | Duration, maximum notifications, collection type, collection lifetime |
| Payload | Command data, such as the XML text read by the requesting process |
| Base options | 28 strings in the order below |
| Version 2 flags | Second option mask |
| Version 2 numbers | Collection string flags, worker count, queue buffer count |
| Version 2 strings | Context value type, operation, transform, queue GUID |
| Version 2 vectors | Addition strings, then removal strings, each prefixed with an element count |

The first mask has 31 flags. Each row lists the bits in ascending order.

| Bits | Meaning |
|---|---|
| 0 through 4 | Presence of duration, count limit, collection type, lifetime, and collection lifetime |
| 5 through 8 | Client name, pattern, input, and MVI identity requested |
| 9 through 12 | Isolated execution, JSON output, IOCP delivery, compatibility option |
| 13 through 17 | Add or replace, replace all, fresh session, all registrations, all client lifetimes |
| 18 through 23 | Connected only, descriptor, clear queue, ignore case, from notification, duplicate |
| 24 through 28 | Set context, enumerate context, enumerate collection IDs, open collection, remove context |
| 29 and 30 | Expect zero, allow zero |

The second mask uses bits 0 through 5 for explicit string flags, disabled pattern matching, case sensitivity, explicit worker count, explicit buffer count, and `--require-all-properties`, respectively. The first 28 strings retain the same positions in both versions.

| Positions | Contents |
|---|---|
| 1 to 5 | Client GUID, collection GUID, MVI GUID, client name, altitude |
| 6 to 10 | Family, process ID, thread ID, path, file ID |
| 11 to 15 | Volume, stream, object name, event ID, requested properties |
| 16 to 20 | Support list, event selector, pattern, pattern input, rule ID |
| 21 to 25 | Remove, enable, and disable lists, state callback thresholds, export name |
| 26 to 28 | Context key, context value, context lifetime |

### Service commands

The table gives the service command code and the principal arguments. The command code belongs to the named pipe protocol. The corresponding direct command defines the option values.

| Code | Command | Principal arguments | Operation |
| ---: | --- | --- | --- |
| `1` | `ipc ping` | None | Check service readiness. |
| `2` | `ipc status` | None | Read service status. |
| `3` | `ipc exports` | None | Count exports resolved by the service. |
| `4` | `ipc exercise` | `[--isolated]` | Run export diagnostics in a separate session. |
| `5` | `ipc rules` | `(<rules.xml> \| --rules <path>) [--fresh] [--add-or-replace] [--replace-all] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Install the XML payload. For an ID update, replace the XML path with `--guid` and one [update selector](#rule-id-selectors). |
| `6` | `ipc connect` | `[--guid <g>] [--client-name <n>] [--altitude <a>] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>]` | Connect a client and arm notifications. |
| `7` | `ipc persist-rules` | `(<rules.xml> \| --rules <path>) [--fresh] [--add-or-replace] [--replace-all] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Install persisted rules. |
| `8` | `ipc enum-rules` | `[--guid <g>] [--lifetime <1..4>] [--all-client]` | List rule IDs. |
| `9` | `ipc remove-rules` | `[--guid <g>] [--rule-id <id> \| --remove-rule <ids> \| --lifetime <1..4> \| --all-client]` | Remove selected or all rules. Bulk removal also accepts `--clear-queue`. |
| `10` | `ipc monitor` | `(<rules.xml> \| --rules <path>) [--guid <g>] [--fresh] [--add-or-replace] [--replace-all] [--duration <ms>] [--max <n>] [--expect-zero \| --allow-zero] [--iocp] [--queue-guid <g>] [--max-workers <n>] [--queue-buffers <n>] [--state-callback <m[:r]>] [--clear-queue]` | Receive notifications. |
| `11` | `ipc clients` | `[--connected] [--descriptor]` | List client IDs and descriptors. |
| `12` | `ipc queues` | `[--guid <g>] [--queue-guid <g>] [--lifetime <1..3>] [--max-workers <n>] [--queue-buffers <n>] [--clear-queue]` | Enumerate queues. Clearing applies to the enumerated queues across the selected lifetimes. A queue GUID alone requests creation for a temporary client. |
| `13` | `ipc open-queue` | `[<queue-guid> \| --queue-guid <g>] [--guid <client-guid>] [--lifetime <1..3>] [--max-workers <n>] [--queue-buffers <n>] [--clear-queue]` | Open an existing queue by positional ID or client selection. Otherwise create a queue and reopen it from its owner session. |
| `14` | `ipc unregister` | `--guid <g> \| --all` | Remove disconnected registrations. The active service client is excluded from bulk removal. |
| `15` | `ipc refs` | `<kind> [natural-key-flags] [--guid <g>] [--properties <list>] [--require-all-properties] [--supported <all\|list>] [--duplicate] [--context-*] [--from-notify [--rules <path>]]` | Acquire an object reference. |
| `16` | `ipc query` | `[--kind <family>] [--guid <g>] [--properties <list>] [--require-all-properties] [--supported <all\|list>] [--context-*] [--from-notify [--rules <path>]]` | Check support or query values. |
| `17` | `ipc collections` | `[--type <1..3>] [--collection-lifetime <1..3>] [--collection-string-flags <0..3>] [--no-pattern-match] [--case-sensitive] [--collection-add <v>] [--collection-remove <v>] [--replace-all] [--enum-ids] [--open]` | Update or enumerate a collection. |
| `18` | `ipc context` | `[--guid <g>] [--context-set] [--context-remove] [--context-enum] [--context-key <id>] [--context-value <val>] [--context-value-type <t>] [--context-op <op>] [--context-transform <tf>] [--context-lifetime <l>]` | Update or enumerate context keys. |
| `19` | `ipc capabilities` | `[--event <id\|name>]` | Report event capabilities. |
| `20` | `ipc trust` | `[--mvi-guid[=<g>]]` | Check the service's trust state. |
| `21` | `ipc call-one` | `<export_name> [--raw-exit]` | Select a single export diagnostic. |
| `22` | `ipc match-pattern` | `--pattern <glob> --input <text> [--ignore-case]` | Match a string against a pattern. |
| `23` | `ipc enable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Enable selected rules. |
| `24` | `ipc disable-rule` | `--rule-id <guid> [--guid <client-guid>]` | Disable selected rules. |
| `25` | `ipc delete-rule` | `--rule-id <guid> [--guid <client-guid>]` | Remove selected rules. |

<a id="declarative-xml-rule-engine-schemas-and-comparand-encoders"></a>

## XML rule documents

The [XML rule reference](../rules/README.md) defines the grammar. The root `<esptool>` contains client settings, optional collections, and rules. The parser uses XmlLite and limits the input file to 64 MiB and filter nesting to 16 levels. Unknown elements and attributes fail validation.

The following document selects process creation and requests the target process ID and image path.

```xml
<esptool>
	<client name="esptool-example" altitude="385000"/>
	<rules>
		<rule name="process-create" event="ProcessCreate" lifetime="client-session" action="notify">
			<query kind="process" scope="target" properties="6,20"/>
		</rule>
	</rules>
</esptool>
```

A rule selects an event by name or numeric `eventType`. The event determines the available subjects and fields. A `<filter>` on a property selects a family and scope. A `field` filter targets an event value. A `<query>` requests values to include with the notification.

### Subjects and filters

Sibling filters on the same field combine with AND. Filters on different subjects attach independently. A top-level process filter can describe the actor while a second filter describes the file involved in the same operation. A field unavailable on the selected event produces `E_INVALIDARG`.

`<not>` requires one child. Each `<and>`, `<or>`, or `<xor>` requires at least two inputs for the same subject. An expression can test different properties of one object. Standalone values must share the field and comparison type. The builder combines the first two inputs, then combines that result with each remaining input in order.

The generic constructor `EspCreateFilter` takes a comparison and an output argument. A typed constructor also takes the property ID first. See [filter types and SDK constructors](../rules/README.md#filter-types) for the XML mapping and [property names](../rules/README.md#property-names) for each family's IDs and aliases.

The families contain 143 standard IDs. Of those, 142 have comparison types. Token property 1 (`DEFAULT_DACL`) supports queries alone. A support result does not establish permission to use a property in a rule. A context-key property sets bit 31 of the key.

### Event configuration

An event-specific configuration can include objects, value fields, and requested properties. The common object configuration contains the filter, context configuration, inclusion flag, property count, and property array. The [SDK configuration records](wesp_re_tech_reference.md#configuration-records) give the x64 sizes and field offsets for each value type.

In an `esptool` document, `format` selects DOS or NT paths for notification values. A byte range can bind its length with `lengthKey` alone. For `<include-value field="EcpList">`, `ecpGuid` selects the extended create parameter and `includeEcpContext` requests its context. See the [XML attributes](../rules/README.md#bind-a-value) for binding options.

An extended create parameter descriptor occupies 24 bytes. A registry value query configuration occupies 64 bytes. Remote client and access state configurations occupy 88 and 152 bytes respectively.

The 19 I/O events with IDs 2000 through 2004, 3000 through 3009, 4000, 4002, 5000, and 6000 share a 1,384-byte operation configuration. It begins with flags at 0, the requesting thread at 16, the requesting process at 536, and the target file object at 928. Volume mount has no target file object for this purpose.

Pipe creation uses event 5000. Opening an existing pipe uses file-object open (2001) with file-object property 28 set to target type 3. The other target types are 0 for absent, 1 for a file stream, 2 for a volume, and 4 for a mailslot.

`skipIfAbsent="true"` selects object flag `0x01` for threads, processes, tokens, file streams, file objects, disks, and transactions. The remaining object configurations require zero flags. The process flags add the following choices.

| Bit | Process behavior |
|---|---|
| `0x02` | Include the parent chain. |
| `0x04` | Query properties along the parent chain. |
| `0x08` | Match any parent. |
| `0x10` | Match all parents. |

The final two choices are mutually exclusive. A parent or ancestor filter selects `parentDepth` from 1 through 8. Each linked process configuration occupies 392 bytes.

### Comparison data

The table describes the x64 input to filter construction. Byte offsets are relative to the selected comparison. The client compiles these values into predicates before transferring the rule.

| Code | `ESP_COMPARISON_TYPE` | Size | Input layout and encoding |
|---|---|---|---|
| `1` | `CONTEXT_KEY` | 64B | `+0 ComparisonType` (`1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER`, `4 = STRING`, `5 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON` (56B), `ESP_STRING_COMPARISON` (32B), or `ESP_BINARY_COMPARISON` (48B). Empty-value inference resolves collection type when `collection="..."` is specified. |
| `2` | `BOOL` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 SourceType` (`1 = RAW`, `2 = BINDING_KEY`), `+8` union `{ BOOL Value. UINT64 BindingKey. }` (8B). |
| `3` | `INTEGER` | 56B | `+0 ComparisonType` (`1..11`. Codes `1..6` select `==`, `!=`, `<`, `<=`, `>`, `>=`. `7 = ARE_ALL_FLAGS_SET`, `8 = ARE_ALL_FLAGS_CLEAR`, `9 = IS_ANY_FLAG_SET`, `10 = IS_ANY_FLAG_CLEAR`, `11 = IS_IN_COLLECTION`), `+8` 16B `LhsTransformList` (`ESP_NUMERICAL_TRANSFORM_TYPE` `1..9` in order are `ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`, `MODULO`, `BITWISE_AND`, `BITWISE_OR`, `BITWISE_XOR`, `BITWISE_NOT`), `+24` union of `ESP_COLLECTION` (for `11`, unsigned `UINT64` collection) or 32B `ESP_INTEGER_VALUE_SOURCE` (`SourceType`, `RhsTransformList`, `Raw`/`BindingKey`). |
| `4` | `STRING` | 32B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`), `+8` `ESP_COLLECTION` or 24B `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, `+12 BOOL CaseSensitive` [4B], `+16 ESP_UNICODE_STRING` or `BindingKey`). |
| `5` | `STRING_LIST` | 40B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8` embedded 32B `ESP_STRING_COMPARISON` (supporting raw strings, binding keys, and string `ESP_COLLECTION` handles across all 4 string operators). |
| `6` | `BINARY` | 48B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`), `+4 LhsOffset`, `+8 LhsLength`, `+16` binary `ESP_COLLECTION` (`CollectionType = 3`) or 32B `ESP_BINARY_VALUE_SOURCE` (`SourceType`, `RhsOffset`, `RhsLength`, `ESP_BUFFER` / `BindingKey`). See binary literal decoding below. |
| `7` | `EA_LIST` | 104B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 EaName` (48B `ESP_BINARY_COMPARISON`), `+56 EaValue` (48B `ESP_BINARY_COMPARISON`). XML attributes (`eaNameOp`, `eaNameLhsOffset`, `eaValueOp`, `eaValueCollection`, and related attributes) expose other operators, slices, collections, and binding keys. |
| `8` | `ECP_LIST` | 120B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 Ecp` (48B `ESP_BINARY_COMPARISON`), `+56 IsFromUserMode` (16B `ESP_BOOL_COMPARISON`), `+72 Contents` (48B `ESP_BINARY_COMPARISON`). XML attributes (`ecpGuid*`, `ecpIsFromUserMode*`, `ecpContents*`) expose other operators, binary slices, collections, and binding keys. |
| `9` | `BYTE_RANGE` | 24B | `+0 ComparisonType` (1 subset, 2 intersecting, 3 disjoint). The offset starts at 8 and the positive length at 16. Their sum must fit. |
| `10` | `REG_DATA` | 64B | `+0 ComparisonType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+8` union of `ESP_INTEGER_COMPARISON`, `ESP_STRING_COMPARISON`, or `ESP_BINARY_COMPARISON`. |
| `11` | `SID` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 Format` (`1 = BINDING_KEY`, `2 = RAW`, `3 = SDDL`), `+8` `SID*` / `PCWSTR` / `BindingKey`. |
| `12` | `TOKEN_GROUPS` | 80B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 SidComparison` (16B `ESP_SID_COMPARISON`), `+24 AttributesComparison` (56B `ESP_INTEGER_COMPARISON`). XML attributes (`tokenSid*`, `tokenAttributes*`) expose other operators, transforms, collections, and binding keys. |
| `13` | `TOKEN_PRIVILEGES` | 112B | `+0 ComparisonType` (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`), `+8 LuidComparison` (48B `ESP_BINARY_COMPARISON` over 8B `LUID` via `LookupPrivilegeValueW`), `+56 AttributesComparison` (56B `ESP_INTEGER_COMPARISON`). XML attributes (`tokenLuid*`, `tokenAttributes*`) expose other operators, transforms, collections, and binding keys. |
| `14` | `PATH` | 40B | For `ESP_PATH_CONFIG` with `EspCreateFilter`. Format 1 denotes DOS and 2 denotes NT. The embedded `ESP_STRING_COMPARISON` starts at 8. |
| `15` | `NETWORK_IP_ADDRESS` | 56B | `+0 ComparisonType` (`1 = INCLUDES`, `2 = IN_RANGE` span or CIDR subnet, `3 = IS_IN_COLLECTION`), IPv4 (4B) or IPv6 (16B) address or binary IP `ESP_COLLECTION` (`CollectionType = 3`). |
| `16` | `NETWORK_PORT` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IN_RANGE`, `4 = IS_IN_COLLECTION`), 16-bit host-order port scalar, inclusive range, or integer port `ESP_COLLECTION` (`CollectionType = 1`). |
| `17` | `MEMORY_ADDRESS_BASIC` | 448B | 8 inline 56B `ESP_INTEGER_COMPARISON` slots (`BaseAddress`, `AllocationBase`, `AllocationProtect`, `PartitionId` at `+168`, `RegionSize`, `State`, `Protect`, `Type`), with full `mbi<Field>*` field operations, transforms, collections, and binding keys. |
| `18` | `SECURITY_DESCRIPTOR` | 80B | `+0 Owner` (16B `ESP_SID_COMPARISON`), `+16 PrimaryGroup` (16B `ESP_SID_COMPARISON`), `+32 Raw` (48B `ESP_BINARY_COMPARISON`, hex or SDDL via `ConvertStringSecurityDescriptorToSecurityDescriptorW`). The SDK has no separate DACL or SACL comparison field. XML attributes (`sdOwner*`, `sdGroup*`, `sdRaw*`) expose other operators, slices, collections, and binding keys. |

Binary literals with `guid:` or a canonical hyphenated GUID use the Windows GUID byte layout. The first three components use little-endian storage. A bare 32-digit hexadecimal string and a `0x` byte sequence preserve byte order. The prefix `ascii:` selects literal ASCII bytes.

Integer comparisons and integer collections use unsigned 64-bit values. Equality and bitmask operations accept signed negative input in two's complement form. Ordered comparisons reject negative literals. The string operator `contains` escapes pattern characters before adding a wildcard on either side.

### Path expansion

The tool expands path prefixes before creating the filter or reference descriptor. The prefix `$nt:` selects a native device path. The prefix `$reg:` selects a registry path.

| Input prefix | Expansion |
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

For an existing path the tool can resolve the device name and on-disk casing. A wildcard pattern retains its pattern text during expansion. The 24-byte `ESP_PATH` holds the format at 0 and the counted string at 8. Format 1 denotes a DOS path and 2 an NT path.

### Rule descriptor

The x64 `ESP_RULE_DESCRIPTOR` occupies 1,128 bytes. `esptool` reserves 1,152 bytes for a padded copy with the same field offsets. The table uses offsets from the start of the descriptor. The event-specific configuration is a separate allocation whose size depends on the event.

| Offset | Size | Field and layout |
|---:|---:|---|
| 0 | 16 | `RuleId` identifies the rule. |
| 16 | 8 | `OrderGroup` orders top-level rules within a client. |
| 24 | 4 | `Lifetime` selects client session, boot session, persisted, or early boot. |
| 28 | 4 | `RuleFlags` uses bit 0 for disabled and bit 1 for completion processing. |
| 32 | 4 | `EventType` selects the sparse event ID. |
| 40 | 64 | Event configuration. The event-specific pointer starts at 96. |
| 104 | 56 | Client configuration. |
| 160 | 520 | Current thread configuration. |
| 680 | 392 | Current process configuration. |
| 1,072 | 16 | Extension count and pointer. Both are zero. |
| 1,088 | 16 | Modification type at 1,088, data size at 1,092, and data pointer at 1,096. |
| 1,104 | 4 | Action. |
| 1,112 | 16 | Action-specific data. |

The rule builder creates local handles before calling `EspUpdateRules`. Each 24-byte update entry contains the operation at 0. At offset 8 it holds a handle for add and add-or-replace or a GUID for remove, enable, and disable. The SDK supports multiple top-level entries per batch. Direct XML installation submits one top-level entry at a time. Referenced subrules belong to their parent.

### Actions

In XML, omitting `action` or setting `action="0"` selects `notify` (1) by default. The [process creation example](../rules/monitor_process_create.xml) uses this shorthand. Zero is not a valid action in the SDK rule descriptor.

An explicit `selector` overrides a numeric `action`. When both a name and a selector appear, they must agree. Installation rejects conflicting names and selectors, as well as selectors outside 1 through 9, including `selector="0"`. Selector 9 is valid only on a subrule.

| Code | XML action | Associated data or effect |
|---:|---|---|
| 1 | `notify` | Queue at 1,112. |
| 2 | `notifyOnCompletion` | Queue at 1,112. A pre-operation match for the client requests completion processing. |
| 3 | `noNotify` | Apply the configured side effects without sending a notification. |
| 4 | `ignore`, `suppress` | Suppress notification for the match. |
| 5 | `block`, `deny` | Reason at 1,112 and optional queue at 1,120. |
| 6 | `allow` | Optional queue at 1,112. |
| 7 | `matchSubrules` | Count at 1,112 and pointer to the child handles at 1,120. |
| 8 | `continueRule` | Continue with the next top-level rule. |
| 9 | `continueSubrule` | Continue with the next sibling subrule. |

The static masks mark 33 block-capable events. The 32 runtime events use reason 1 for infection, 2 for access denied, or 3 for a missing target. The boot driver event uses reasons 4 and 5 and lifetime 4. A block action can use modification type zero. The action and modification fields serve different purposes.

A matching pre-operation rule must request completion for that client. Set `notifyOnCompletion="true"` or set bit `0x2` in `flags`. An explicit Boolean setting overrides that bit. Action 2 selects the completion notification rule. That rule can query the final status through event property 2. See [completion correlation](wesp_event_model.md#pre-operation-and-completion-correlation).

### Event modification

| Type | Event | Size | Data |
|---:|---|---:|---|
| 0 | Any supported event | 0 | No modification |
| 1 | 8000, handle creation | 16 | Access-mask modification list |
| 2 | 8001, handle duplication | 16 | Access-mask modification list |
| 3 | 2000, file-object creation | 16 | Access-mask modification list for desired access |
| 4 | 3007, query-open | 4 | Boolean `ShouldVetoBinding` |

An access-mask list holds the count at 0 and the array pointer at 8. Each eight-byte entry contains `AccessToSet` at 0 and `AccessToClear` at 4. The tool requires disjoint masks. Registry events 7000 and 7001 advertise modification capability, but the DLL provides no corresponding nonzero modification type.

## Notifications and property data

The application can receive notifications in a callback or from an IOCP. The DLL returns a duplicate completion port handle for the caller to close. The [notification lifetime](wesp_client_architecture.md#notification-lifetime) covers the 32-byte public header and 168-byte version 1 record.

A packet with completion key zero carries a notification. A packet with key one, zero bytes, and a null pointer ends the IOCP binding. A disconnected flag in event data indicates a buffered event. A notification with a null data pointer cannot supply parameters or object views.

The tool reads the event type before selecting a parameter layout. The current thread and process describe the executing context. Other objects come from the event parameters. The formatter can include the rule ID, event ID, action, flags, parameters, and requested properties. Counts by rule track notifications observed by the command.

Teardown removes the state callback, disconnects the queue, and closes the queue handle before freeing the notification allocations. The tool then closes local rules, filters, collections, and object references before disconnecting the client.

### Property variants

Each 16-byte `ESP_PROPERTY` contains the ID at 0, the type at 4, and an eight-byte value slot at 8. The slot holds an inline value or a pointer. The allocation remains live through formatting. The tool releases an independent query result with `EspFreeMemory`.

| Type numbers | Storage | Values |
|---|---|---|
| 0 | Inline, 4 bytes | Property-specific `HRESULT` |
| 3, 14 | Inline, 1 byte | Unsigned byte, signing level |
| 4 | Inline, 2 bytes | Unsigned 16-bit integer |
| 2, 5, 7, 9, 22 | Inline, 4 bytes | Boolean, unsigned and signed 32-bit integers, native status, impersonation level |
| 25 through 32 | Inline, 4 bytes | Token type, elevation, transaction outcome and state, storage bus, device, subsystem, file-object target |
| 6, 10, 13 | Inline, 8 bytes | Unsigned 64-bit integer, `FILETIME`, update sequence number |
| 1, 11 | Pointer | Context key information (32 bytes), memory information (48 bytes) |
| 8, 12, 15, 17, 18, 19 | Pointer | Counted Unicode string, file ID, extended attributes, buffer, string list, GUID. Each header occupies 16 bytes. |
| 16, 20, 21, 23, 24 | Pointer | Security descriptor, access control list, security identifier, token privileges, token groups |

Counted Unicode values use the declared byte length. A null access control list can be a successful value. The formatter displays up to 256 token group or privilege entries and reports truncation separately from the total count.

## Diagnostic statuses

| Status | Symbol | Typical context |
|---|---|---|
| `0x00000000` | `S_OK` | Operation succeeded. A Boolean result can still be false. |
| `0x80070057` | `E_INVALIDARG` | Invalid selector, missing argument, or filter field unavailable for the event |
| `0x80004001` | `E_NOTIMPL` | Filter on a query-only property such as Token property 1 |
| `0x80004003` | `E_POINTER` | Required pointer unavailable during property decoding |
| `0x80070005` | `E_ACCESSDENIED` | The caller lacks permission for the requested operation. |
| `0x80070490` | `ERROR_NOT_FOUND` | Missing queue or absent target rule ID |
| `0x80070015` | `ERROR_NOT_READY` | Disk lookup could not resolve a mounted volume. |
| `0x8007007B` | `ERROR_INVALID_NAME` | Invalid path syntax |
| `0x8007007E` | `ERROR_MOD_NOT_FOUND` | The loader could not find the client DLL. |
| `0x800700B7` | `ERROR_ALREADY_EXISTS` | Registration or altitude conflict |
| `0x8007139F` | `ERROR_INVALID_STATE` | An active registration cannot be removed. |
| `0x800703E5` | `ERROR_IO_PENDING` | An overlapped read is outstanding. |
| `0x800705B4` | `ERROR_TIMEOUT` | A wait expired or a property query exhausted its sizing attempts. |

## Event matrix

The event ID is the sparse WESP value. The name column gives the CLI spelling. The configuration and parameter sizes use bytes. The mask bits are `0x01` for monitor, `0x02` for block, `0x04` for allow, `0x08` for completion notification, and `0x10` for modification. The final column gives the supported client modification type. Zero denotes no nonzero modification type.

| Event ID | CLI name | SDK event | Config | Parameters | Mask | Modify |
| ---: | --- | --- | ---: | ---: | --- | ---: |
| 0 | `None` | `ESP_EVENT_TYPE_NONE` | 0 | 0 | `0x00` | 0 |
| 1 | `ThreadCreate` | `ESP_EVENT_TYPE_THREAD_CREATE` | 536 | 48 | `0x01` | 0 |
| 2 | `ThreadStart` | `ESP_EVENT_TYPE_THREAD_START` | 520 | 40 | `0x01` | 0 |
| 3 | `ThreadTerminate` | `ESP_EVENT_TYPE_THREAD_TERMINATE` | 520 | 40 | `0x01` | 0 |
| 1000 | `ProcessCreate` | `ESP_EVENT_TYPE_PROCESS_CREATE` | 1328 | 152 | `0x03` | 0 |
| 1001 | `ProcessTerminate` | `ESP_EVENT_TYPE_PROCESS_TERMINATE` | 392 | 48 | `0x01` | 0 |
| 1002 | `ProcessLoadImage` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE` | 880 | 152 | `0x01` | 0 |
| 2000 | `FoCreate` | `ESP_EVENT_TYPE_FO_CREATE` | 1760 | 184 | `0x1B` | 3 |
| 2001 | `FoOpen` | `ESP_EVENT_TYPE_FO_OPEN` | 1728 | 168 | `0x03` | 0 |
| 2002 | `FoRead` | `ESP_EVENT_TYPE_FO_READ` | 1408 | 64 | `0x0B` | 0 |
| 2003 | `FoWrite` | `ESP_EVENT_TYPE_FO_WRITE` | 1448 | 80 | `0x0B` | 0 |
| 2004 | `FoCleanup` | `ESP_EVENT_TYPE_FO_CLEANUP` | 1384 | 48 | `0x09` | 0 |
| 3000 | `FsCreateFileSection` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION` | 1432 | 64 | `0x0B` | 0 |
| 3001 | `FsQueryFileInformation` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION` | 1400 | 56 | `0x0B` | 0 |
| 3002 | `FsSetFileInformation` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION` | 1864 | 128 | `0x0B` | 0 |
| 3003 | `FsSetFileSecurity` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY` | 1424 | 64 | `0x0B` | 0 |
| 3004 | `FsQueryDirectoryInformation` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` | 1424 | 72 | `0x0B` | 0 |
| 3005 | `FsFsctlFile` | `ESP_EVENT_TYPE_FS_FSCTL_FILE` | 1440 | 64 | `0x0B` | 0 |
| 3006 | `FsSetEa` | `ESP_EVENT_TYPE_FS_SET_EA` | 1400 | 64 | `0x0B` | 0 |
| 3007 | `FsQueryOpenFile` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE` | 1416 | 56 | `0x19` | 4 |
| 3008 | `FsLockFile` | `ESP_EVENT_TYPE_FS_LOCK_FILE` | 1848 | 128 | `0x0B` | 0 |
| 3009 | `FsUnlockFile` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE` | 1832 | 128 | `0x09` | 0 |
| 3010 | `KtmTransactionCommit` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT` | 64 | 24 | `0x01` | 0 |
| 3011 | `KtmTransactionRollback` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK` | 64 | 24 | `0x01` | 0 |
| 4000 | `VolumeMount` | `ESP_EVENT_TYPE_VOLUME_MOUNT` | 1528 | 88 | `0x0B` | 0 |
| 4001 | `VolumeDismount` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT` | 128 | 32 | `0x01` | 0 |
| 4002 | `VolumeFsctl` | `ESP_EVENT_TYPE_VOLUME_FSCTL` | 1568 | 96 | `0x0B` | 0 |
| 5000 | `PipeCreate` | `ESP_EVENT_TYPE_PIPE_CREATE` | 1680 | 128 | `0x0B` | 0 |
| 6000 | `MailslotCreate` | `ESP_EVENT_TYPE_MAILSLOT_CREATE` | 1648 | 120 | `0x0B` | 0 |
| 7000 | `RegCreateKey` | `ESP_EVENT_TYPE_REG_CREATE_KEY` | 384 | 112 | `0x1B` | 0 |
| 7001 | `RegOpenKey` | `ESP_EVENT_TYPE_REG_OPEN_KEY` | 336 | 88 | `0x1B` | 0 |
| 7002 | `RegDeleteKey` | `ESP_EVENT_TYPE_REG_DELETE_KEY` | 192 | 40 | `0x0B` | 0 |
| 7003 | `RegSetValueKey` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY` | 344 | 88 | `0x0B` | 0 |
| 7004 | `RegDeleteValueKey` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY` | 280 | 72 | `0x0B` | 0 |
| 7005 | `RegRenameKey` | `ESP_EVENT_TYPE_REG_RENAME_KEY` | 216 | 56 | `0x0B` | 0 |
| 7006 | `RegReplaceKey` | `ESP_EVENT_TYPE_REG_REPLACE_KEY` | 240 | 88 | `0x0B` | 0 |
| 7007 | `RegRestoreKey` | `ESP_EVENT_TYPE_REG_RESTORE_KEY` | 600 | 96 | `0x0B` | 0 |
| 7008 | `RegSetKeySecurity` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY` | 232 | 56 | `0x0B` | 0 |
| 7009 | `RegQueryKey` | `ESP_EVENT_TYPE_REG_QUERY_KEY` | 208 | 48 | `0x0B` | 0 |
| 7010 | `RegQueryValueKey` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY` | 232 | 64 | `0x0B` | 0 |
| 7011 | `RegSaveKey` | `ESP_EVENT_TYPE_REG_SAVE_KEY` | 600 | 96 | `0x0B` | 0 |
| 7012 | `RegLoadKey` | `ESP_EVENT_TYPE_REG_LOAD_KEY` | 320 | 112 | `0x0B` | 0 |
| 7013 | `RegEnumKey` | `ESP_EVENT_TYPE_REG_ENUM_KEY` | 224 | 48 | `0x0B` | 0 |
| 7014 | `RegEnumValueKey` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY` | 224 | 48 | `0x0B` | 0 |
| 8000 | `ObCreateHandle` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE` | 576 | 72 | `0x19` | 1 |
| 8001 | `ObDuplicateHandle` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE` | 1360 | 168 | `0x19` | 2 |
| 9000 | `BootLoadDriver` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` | 224 | 128 | `0x07` | 0 |
