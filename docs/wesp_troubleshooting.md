# Troubleshooting WESP clients and rules

Use this guide to locate a failure in a Windows Endpoint Security Platform (WESP) application or an existing esptool run. The checks apply to Windows x64 build `10.0.29712.1013`.

Start with the **last operation that succeeded** and the next result the application expected. Preserve the original results before restarting the client. A restart ends session rules and changes the queue connections available for inspection.

| Symptom | Start with |
|---|---|
| A command cannot load the library or find a function | [Check the loaded DLL](#check-the-loaded-dll) |
| Registration, connection, or queue access fails | [Identify the failed connection](#identify-the-failed-connection) |
| A rule fails to install or only some rules appear | [Locate the rejected rule](#locate-the-rejected-rule) |
| An installed rule produces no visible notification | [Trace one expected notification](#trace-one-expected-notification) |
| Delivery starts and then stops | [Check the receive cycle](#check-the-receive-cycle) |
| A property is absent, different, or an error | [Check the property result](#check-the-property-result) |
| A rule or queue disappears after a restart | [Check what survived the restart](#check-what-survived-the-restart) |

## Preserve the original evidence

Record the time interval, process, client GUID, and operation name. Keep the hexadecimal `HRESULT` beside the call that returned it. For a rule or queue problem, also record the event type, rule GUID, and queue GUID. Use GUIDs to correlate records across sessions. Handles belong to the process that opened them.

For an existing esptool JSON result, read the command's `ok` and `hresult` first. If `data.steps` is present, inspect each step's `step`, `ok`, `hresult`, and `detail`. Follow a failed step through any later retry. For example, a failed attempt to open an existing queue can precede successful queue creation.

Keep the original XML and the reported rule IDs. A second `monitor` run can change the client's installed rules. Avoid clearing a queue, unregistering a client, or replacing the rule set to gather evidence.

## Check the loaded DLL

Run these inspection commands from the directory containing the intended esptool executable.

```powershell
.\esptool.exe status --json
.\esptool.exe exports --json
```

1. Check `data.dll` in the status result. Compare it with the DLL path recorded by the failing application. A service can load a different copy.
2. Check `data.resolved`, `data.total`, and `data.missing_count` in the exports result. For the matching library, expect 120 resolved exports out of 120 and zero missing.
3. If any are missing, find the required function by name in `data.exports`. The separate loader entry does not count toward the 120 public exports.

The exports command can return process exit code 0 after listing a partially resolved library. Check the JSON result even when the shell reports success. If loading fails before the listing, keep the loader error and the requested path.

These commands inspect the local tool process. A successful result does not establish that the application opened a WESP session. For the output format, see [esptool results and exit codes](esptool_tech_reference.md#results-and-exit-codes).

### Interpret an existing exercise result

In `data.exports`, find the API by name. Check `resolved` and `invoked` before interpreting `result`. A successful `exercise` command can include ordinary API failures. The command checks whether the tool invoked all resolved exports without a fault.

For an isolated worker, inspect `stage`. A `startup` or `timeout` result gives no confirmed API return value. An `exception` with `invoked: false` means the worker exited with a fault code without confirming a call. If `stage` is `api`, interpret the returned status even when the same number can also identify an exception.

## Identify the failed connection

Separate the client registration from the session and from queue delivery. Use the application's existing call results where possible. Even the client discovery APIs can ask Windows to start the WESP driver.

| Failed operation | Check | Next step |
|---|---|---|
| Client discovery | Check whether the DLL reached the driver. A service startup failure can occur before the port opens. | If discovery failed, treat the list of registrations as unknown. |
| `EspRegisterClient` | Compare the requested GUID and altitude with registered clients. A collision can return `0x800700B7`. | Confirm which identity the application owns before attempting another registration. |
| `EspConnectClient` | Compare the target GUID with the registered and connected client lists. | If the GUID already has a session, identify its owner. The same identity cannot hold two active sessions. |
| Queue creation or opening | Check the session's client GUID and the requested queue GUID. | Compare the target with the IDs returned by `EspEnumerateEventQueueIds` for the intended lifetime. |
| Queue delivery | Check the process that opened the session and the queue's client identity. | Confirm that the same process has a session for that client. Check for an existing delivery listener. |

`EspEnumerateRegisteredClients` reports registrations. `EspEnumerateConnectedClients` reports active clients. `EspQueryClientDescriptor` supplies the name and altitude for a registered identity. A descriptor lookup can succeed while a connection fails. The three results describe different observations and can change between calls.

For `0x80070005`, identify the process that made the failing call. A successful inspection from a console supplies little evidence about the service process. If the session succeeded and only a particular operation failed, check the [permissions for that operation](wesp_security_model.md#full-and-restricted-access).

## Locate the rejected rule

Check the original XML without connecting to WESP or changing the installed policy. Replace `rules.xml` with the path to the document.

```powershell
.\esptool.exe validate --rules .\rules.xml --json
.\esptool.exe plan --rules .\rules.xml --json
```

If `validate` fails, correct the reported XML or rule configuration first. Both commands check local construction. Neither checks authorization, the existence of referenced objects, or driver acceptance.

Compare `data.rules` in the plan with the expected event types, targets, children, and lifetimes. Check `data.queue_required` and `data.queue_lifetime`. A generated ID is a placeholder until the application creates the rule. For `persist-rules`, account for the command's promotion of ordinary rule lifetimes to persisted lifetime 3.

For an installation preview, pass the same identity, queue, and replacement options to `plan`. If validation fails, check the [client settings](../rules/README.md#client-settings), including the UTF-16 length after overrides. If `data.queue_required` is false, remove all queue options, including `--max-workers 0`. Choose a rule that requests notifications for `monitor` or `--from-notify`.

Check `data.replacement`, `data.clear_queue`, and `data.cleanup_scope`. The default `remove-before-install` can remove existing rules even if a later submission fails. With `--fresh`, the preview shows cleanup of disconnected clients beyond the selected identity.

Use the original application's results to trace the submission. Stop at the first stage without a successful result for the intended rule.

1. **Parse the document.** For esptool XML, locate any rule parse error and the associated element. A parse error occurs before the monitor prepares its session. Check the [XML rule authoring guide](wesp_rule_authoring_guide.md).
2. **Check local construction.** Find the result of `EspCreateRule`. For `0x80070057`, compare the event configuration, action, and required queue with the [rule descriptor](wesp_re_tech_reference.md#rule-layout). Record the identifier from `EspGetRuleId` if the application requested a generated GUID.
3. **Check submission.** Find the corresponding `EspUpdateRules` result. The DLL checks the update array and the local handles. The driver checks the submitted rule and its dependencies. A local rule handle alone gives no installation result.
4. **Confirm membership.** For a top-level rule, compare the GUID with the list from `EspEnumerateAllRulesForClient` on the intended session. If only a lifetime-specific list is available, check the lifetime passed to `EspEnumerateRuleIds`. A listed ID establishes membership. It does not establish that the rule is enabled or that it matched.

For a rejected update, compare these inputs with the submitted rule.

| Input | Expected relationship |
|---|---|
| Queue lifetime | A persisted rule that uses a queue requires a persisted queue. A boot-session rule cannot depend on a client-session queue. |
| Action | A notify action needs a queue. A completion notification also requires an eligible event. |
| Subrules | The parent and child must have the same event type and lifetime. A completion notification belongs at the top level. |
| Modification | Verify the event and the modification type together. The advertised capability bit alone cannot validate the payload. |

In esptool JSON, check each top-level rule in `data.rule_results`. A row with `submitted: false` never reached the update call. For a submitted rule, read `committed` and `hresult` together. A later failure can leave earlier commits in place. A partial installation stops `monitor` before it arms the queue. Session rules expire at disconnect.

If a registration appears to be missing, check whether any rule with lifetime 3 or 4 committed. At disconnect a direct or temporary service session attempts to remove a new registration without such a commit. A reattached registration survives disconnect. Check `--fresh` separately because it can remove disconnected registrations before installation.

For `persist-rules`, check each committed rule's `verified` field. Verification looks up the GUID in the list for its intended lifetime. A successful lookup before restart cannot establish that Windows reloaded the rule. Other installation commands leave `verified` false.

## Trace one expected notification

Choose one operation with a known time, subject, and target. Distinguish what the application attempted from the event that Windows reported.

1. **Confirm the event type.** File object open (2001) can reach a rule after the file system opens the target. A read uses 2002 and a write uses 2003. Evidence of an open alone says nothing about a write rule. Use the [event model](wesp_event_model.md) to identify the relevant operation and phase.
2. **Check the rule's state at that time.** Compare the installation time, enabled state, session lifetime, and later updates. The disabled flag is bit `0x1` in `RuleFlags`. A later enumeration cannot reconstruct the entire interval.
3. **Check earlier matches.** Review lower order groups for the same client. An earlier matching `NO_NOTIFY` rule can finish that client's evaluation before a later notify rule runs. Check the [action and continuation rules](wesp_rule_engine.md#actions-and-continuation).
4. **Check the comparison inputs.** Compare the actual event arguments with the complete filter. A condition on the current process can inspect a different process from a condition on the requestor.
5. **Check the destination.** Compare the action's queue with the listener's `EspGetEventQueueId` result. Confirm that the application connected delivery and successfully armed a receive. A queue can hold an item while no receive is pending.

For a completion notification, check the event mask returned by `EspGetEventCapabilities`. Bit `0x08` indicates support for completion. The file-write mask is `0x0B`. The file-open mask is `0x03`. For an eligible event, look for a pre-operation match with flag `0x2` and a matching `NOTIFY_ON_COMPLETION` rule for the same client.

### Interpret a monitor result

For `monitor` and `ipc monitor`, check the receive results before the count policy. If the response includes diagnostics, use `data.queue_id` to identify the queue. A null value means that the tool did not obtain its ID.

| Observation | Interpretation |
|---|---|
| `data.armed` is zero | No receive was successfully armed. Neither `--allow-zero` nor `--expect-zero` can make this a successful observation. Check setup and `data.stop_reason`. |
| `data.first_failure` contains an error | The receive loop failed. Check `data.stop_reason` and the failed call even if the tool already received an item. |
| A successful wait ends with zero deliveries and the default count check | The command reports `0x800705B4`. A normal timeout can leave `data.first_failure` at `0x00000000`. |
| `--allow-zero` was active | The count check accepts any count after the monitor arms a receive and the receive loop succeeds. |
| `--expect-zero` was active | The check requires positive `--duration` and `--max` values, zero deliveries, and `data.stop_reason` equal to `timeout`. Confirm that the expected operation occurred during the wait. |
| `data.received` is positive but the expected rule has zero hits | Compare `id` and `hits` in `data.by_rule`. The tool increments the total before matching the rule GUID. A child match can count toward its parent. |

A hit counts a delivery attributed to a rule. It does not count every operation that reached the driver. If the loop stopped at a limit or was cancelled, check the actual interval before drawing conclusions about a missing event.

## Check the receive cycle

Compare `data.armed`, `data.received`, `data.completed`, and `data.rearmed` over the same interval. The initial arm count excludes rearms. At the delivery limit, the tool completes the last item without rearming that buffer.

For example, `received: 1` and `completed: 0` with `stop_reason: "completion_failed"` identify a failed acknowledgment. If `completed` is 1 and `rearm_failures` is 1, the failure occurred while posting the next receive. Track that buffer through the following checks.

| Last observation | Check next |
|---|---|
| Queue opened, no deliveries | Verify that either `EspConnectEventQueueWithCallback` or `EspConnectEventQueueWithIocp` succeeded. A state callback alone receives only usage changes. |
| Listener connected, no deliveries | Find a successful `EspArmEventNotification` for an allocated buffer. The DLL treats a pending overlapped receive as a successful arm. |
| One delivery per buffer, then silence | Check `EspCompleteEventNotification` and the next arm for each buffer. Completion alone does not post a new receive. |
| A delivery has null `NotificationData` | Skip the data fields. Retrieval of additional data or pointer initialization can fail. Keep the notification available for completion. |
| High usage or a full queue | Compare outstanding deliveries with successful acknowledgments. A full queue can reject new items. A usage transition supplies no count of lost events. |

For an I/O completion port, key 0 with 32 bytes and a notification pointer indicates a delivery. The byte count covers the public notification header. Key 1 with zero bytes and a null pointer indicates teardown. There is no item to acknowledge for that packet.

A real event can carry the disconnected flag because it entered the queue while delivery was disconnected. Complete that delivery normally. The flag alone never identifies an I/O completion port teardown packet.

If shutdown stalls, look for in-progress callbacks and outstanding reads. Keep armed buffers alive through disconnect and drain. The DLL can cancel pending reads and wait separately for callbacks. See [ownership and shutdown](wesp_filter_communication.md#ownership-and-shutdown) before releasing storage.

## Check the property result

Separate the property request, its result type, and the lifetime of the source object.

1. Verify the family and property ID together. For example, property 1 identifies the thread ID in the thread family and the command line in the process family.
2. Check both the result of the family's support call and its Boolean output. A true result establishes support. The client still needs access to an available value.
3. For a notification, check that the rule requested the field for output. A filter can inspect a value without including it in the notification. Event properties have no separate live query.
4. For a live query, confirm that the notification or independent object reference still owns the view. A later query can return a different value because the object changed.
5. Inspect each returned `ESP_PROPERTY`. Variant type zero carries an `HRESULT` for that property. A successful batch can contain an error in one entry and useful values in others.

For example, if `EspQueryProcessProperties` returns success with an error in the command-line entry, record that entry's status. Treating the error as an empty command line loses the distinction between an unavailable value and an empty value.

For an esptool `query` or `refs` result, inspect `ok` on each entry in `data.properties`. By default, a successful batch can contain failed entries. Add `--require-all-properties` to a typed query to make any individual error fail the command. The JSON result retains the successful entries.

For `--from-notify`, a timeout with `data.received` equal to zero and `data.skipped_unrelated` above zero means the queue delivered other notifications. Check the event type and the GUID of the current rule or its descendants. [Notification queries](esptool_tech_reference.md#notification-queries) acknowledge unrelated deliveries without running the requested property query or changing context.

If a delivery matched, compare the object role with the query. A process-create event can include both the current process and the new process. An included object of the wrong role cannot satisfy a scoped query. The tool reads the object before it acknowledges the delivery.

A live property query can also return `0x800705B4` after ten unsuccessful sizing attempts. That result has a different cause from a direct monitor's zero-count timeout. Preserve the exact API name and requested property IDs.

Copy any needed strings or binary data before releasing the owner. Free a live query's result with `EspFreeMemory`. Data embedded in a notification belongs to that notification. The [SDK programming guide](wesp_sdk_programming_guide.md) covers object and buffer ownership.

## Check what survived the restart

Compare the identity, policy, and delivery state separately.

- **Service restart.** A session rule expires at disconnect. A boot-session or persisted rule can remain active. Recheck the client GUID and queue GUID before comparing the old and new listener results.
- **Windows restart.** Only committed persisted definitions can return from the store. A loaded registration alone gives no evidence that its queues and rules loaded successfully.
- **Early boot event.** Check that the target client and queue were available when the runtime driver imported the event. The end of import gives no delivery count for an individual queue.

Use the [persistence guide](wesp_persistence.md#reconstructing-policy) to follow the dependencies. If the evidence still leaves a gap, record the last confirmed stage and the first missing result. Follow the [telemetry guide](wesp_telemetry.md) to correlate the available records. An activity start alone cannot establish that a call succeeded.
