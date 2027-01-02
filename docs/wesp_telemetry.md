# WESP telemetry

Event Tracing for Windows (ETW) records activity in the Windows Endpoint Security Platform (WESP) client library and runtime driver. A trace can show a rule update, a failure to evaluate a filter, or the removal of pending notifications during disconnect. The application receives policy notifications through a separate queue.

This reference covers Windows x64 build `10.0.29712.1013`. It describes selected TraceLogging records and the counters most useful for interpreting them.

## Choosing the observation

| Question | Evidence | Limit |
|---|---|---|
| Did the application call an API? | Client activity start | Local validation can still fail. |
| Did the driver process an update? | Driver update activity and its stop record | An update can finish without any matching operation. |
| Did the rule request a notification? | The action and matching rule identified by a notification | A rule can also match without requesting delivery. |
| Did a particular monitor receive an item? | The monitor's delivery count and per-rule summary | Other clients and queues have their own deliveries. |
| Did the original operation succeed? | The operation status from a supported completion event | An API result describes the API call. A delivery acknowledgment releases the item. |

## Provider and event identity

| Component | TraceLogging provider | Provider GUID |
|---|---|---|
| `espclient.dll` | `Microsoft.Windows.WESP.Client` | `{EA3FDB23-A523-45DB-BBC2-7B3BDDF65666}` |
| `wesp.sys` | `Microsoft.Windows.WESP.Driver` | `{EDFDCE69-B825-484F-BD28-2A91DACD4A0F}` |

The records described here use ETW event descriptor ID zero. The provider, event name, opcode, and field metadata identify the record. A start and a stop can share a name. Even two stops with the same name can have different fields.

Opcode 1 starts an activity. Opcode 2 stops it. Opcode 0 identifies a standalone record in the examples below. The level and keyword affect which records a trace can contain.

| Examples | Level | Keyword |
|---|---|---|
| Client connection and rule update | Information (4) | `0` |
| Client property support, receive arming, and notification completion | Verbose (5) | `0` |
| Client `wil_error` | Error (2) | `0` |
| Driver load, client registration, queue setup, and rule update | Information (4), with separate error stops at level 2 | `0x400000000000` |
| Driver process creation dispatch | Verbose (5), with an error stop at level 2 | `0x1` |
| Driver filter evaluation error | Error (2) | `0x1` |
| Driver pending notification loss | Warning (3) | `0x1` |

A trace limited to informational activity can omit verbose calls. Keyword selection can also exclude an entire group of driver records. A missing record alone cannot establish that an operation never occurred.

### Correlating activities

Within a provider, the event name and a nonzero ETW activity GUID can pair a start with its stop. Client start records can also carry a related activity GUID. The driver creates its own activity GUID for operations such as client registration and rule updates.

Across providers, a client GUID identifies a registration. A queue GUID narrows the comparison to one destination. A time interval and the requested operation can help associate records. Concurrent updates for one client can remain ambiguous because the two providers assign separate activity IDs.

| Identifier | Scope |
|---|---|
| ETW activity GUID | One traced activity, potentially spanning several records |
| `ClientId` in a client record or `ClientGuid` in a driver record | A WESP client |
| `QueueId` or `QueueGuid` | A notification queue |
| `RuleGuid` | A rule associated with the observation |
| WESP event ID | One operation, including its correlated completion when available |
| WESP notification ID | One delivery that the client library can retrieve and acknowledge |

Multiple deliveries can describe one WESP event. The 64-bit WESP event ID and the ETW activity GUID belong to separate identifier spaces.

## Client activity records

The DLL starts an activity around most public calls. A start can precede argument validation. For example, `EspUpdateRules` records the requested entry count before checking whether the count is zero. A start by itself establishes neither transmission nor installation.

The following examples list the operation-specific fields. The activity data also includes `threadId`. A normal stop records `hresult`, and some successful calls add an output value.

| Event name | Start fields | Useful stop fields |
|---|---|---|
| `EspRegisterClient` | `ClientName`, `ClientId`, `Altitude` | `hresult` |
| `EspConnectClient` | `ClientId` | `hresult` |
| `EspCreateEventQueue` | `ClientId`, `QueueType`, `Lifetime`, `MaxCapacityBytes`, `NotificationVersion` | `QueueId` on success |
| `EspSetEventQueueStateChangeCallback` | `QueueId`, `MemoryThresholdPercent`, `RecoveryThresholdPercent` | `hresult` |
| `EspGetEventCapabilities` | `ClientId`, `EventType` | `Capabilities` on success |
| `EspUpdateRules` | `ClientId`, `Flags`, `EntriesCount` | `hresult` |
| `EspArmEventNotification` | `QueueId` | `hresult` |
| `EspCompleteEventNotification` | No operation-specific start field | `hresult` |
| `property_supported_query` | `ClientId`, `FilterType`, `PropertyId` | `IsSupported` on success |

The 16 property support functions share the event name `property_supported_query`. The `FilterType` string distinguishes families. For example, `File` and `FileStream` give different meanings to the same `PropertyId`. In this build, a successful probe sets `IsSupported` to true. Zero and out-of-range IDs fail the call. Support alone cannot guarantee that a later query will return a value.

The four Boolean filter constructors also illustrate the importance of exact names. The TraceLogging events use `EspCreateANDFilter`, `EspCreateORFilter`, `EspCreateXORFilter`, and `EspCreateNOTFilter`. The public function names use `And`, `Or`, `Xor`, and `Not`.

### Coverage and errors

Of 120 exports, 117 directly start activities. Thirty use level 4 and 87 use level 5. The 16 shared support calls bring the number of distinct start names to 102.

`EspConnectEventQueueWithCallback`, `EspConnectEventQueueWithIocp`, and `EspInitUnicodeString` have no direct activity start. A lower layer can still report activity. These counts describe instrumentation coverage. They cannot predict the number of records in a trace.

A client error stop can include `failureType`, `message`, and `failureCount` along with `hresult` and thread information. The separate `wil_error` event includes `message`, `file`, `line_number`, and a 32-bit `hr` value. One failed operation can therefore produce more than one diagnostic record. Counting all error records can overstate the number of failed calls.

## Driver activities

Driver activity records can repeat the ETW activity GUID in an `ActivityId` payload field. An informational stop often contains only activity metadata. An error stop can add `Error` and `ErrorTruncated`. A set truncation flag means the available text omits part of the diagnostic.

| TraceLogging name | Interpretation |
|---|---|
| `DriverLoad` | Start and stop of runtime driver initialization. The error stop carries diagnostic details. |
| `DriverUnloading` | Standalone indication that the unload path is running. |
| `ClientRegister` | The start identifies the client GUID, altitude, and name. |
| `ClientConnect` | The start identifies the client opening a session. |
| `ClientObject_CreateEventQueue` | The start reports `ClientGuid` and `MaxCapacityBytes`. The successful stop supplies `QueueGuid`. |
| `ClientManager_ConnectEventQueue` | The start identifies the client and queue for a delivery connection. |
| `ClientManager_SetStateChangeCallback` | The start identifies the client, queue, memory threshold, and recovery threshold. |
| `EventQueueDisconnect` | The start identifies the client and queue of a closing connection. |
| `DispatchEvent_ProcessCreated` | The verbose start includes `CommandLine`. The verbose stop reports a text `Disposition`. The error stop carries diagnostic details. |

The configured queue capacity is a byte limit. The two threshold percentages describe when the client wants state changes. None of these fields measures current occupancy. The process creation record describes driver dispatch. Its disposition text cannot establish whether any particular client received a notification.

## Interpreting counts

### Rule updates

`EspUpdateRules.EntriesCount` counts public update entries supplied by the caller. The driver starts `ClientManager_UpdateRules` with `ClientGuid` and six 32-bit counts. It computes them from the operations in the incoming batch before applying the changes.

| Driver field | What it counts |
|---|---|
| `Adds` | Add operations |
| `Replaces` | Add-or-replace operations, including requests for a previously unused identity |
| `Removes` | Explicit removal operations |
| `Enables`, `Disables` | Requests to change rule eligibility |
| `EnsureSubrules` | Operations to establish referenced child rules |

A parent with child rules can require extra work beyond the public entries. Adding all six fields need not reproduce the caller's count. An add-or-replace request also need not increase the number of installed rules.

A failed batch can still have a complete set of start counts. The corresponding stop describes the outcome. The [rule engine](wesp_rule_engine.md) explains when the replacement collection becomes active.

### Event interest

The runtime driver separately tracks how many clients have active policy for each event type. A second active file read rule for the same client leaves that client's contribution at one. The contribution falls to zero when the last active read rule for the client disappears.

An update in progress can temporarily keep callback processing active. These counters guide callback selection. They count neither intercepted operations nor rule matches. The update activity reports operation counts for a batch, independent of these counters.

### Persisted state

The `PersistedStateLoad` stop reports three 32-bit fields for one restoration pass.

- `ClientCount` counts clients that reach the loader's client accounting step. A client can contribute even with no rules to apply.
- `RuleCount` accumulates rule entries prepared for the update step. A failed update can still contribute to this count.
- `ErrorCount` accumulates errors encountered during restoration. Several errors can concern a single client.

A nonzero rule count and a nonzero error count can coexist. Subtracting one from the other does not yield the active rule count. The [persistence guide](wesp_persistence.md) covers restoration and rule lifetimes.

### Pending notifications at disconnect

During queue disconnect, the driver removes selected pending entries and compares the number of entries before and after cleanup. When the count decreases, `PendingNotificationsDropped` can report the difference in `DroppedCount`. The field saturates at 4,294,967,295.

This warning contains no client or queue GUID. The driver supplies no explicit activity GUID for the warning. Nearby disconnect activity can provide context, but simultaneous disconnects can prevent unique attribution. The count covers removals during that cleanup. It cannot measure every source of notification loss.

## Decoding a filter evaluation error

`FilterEvaluationError` reports `ClientGuid`, `RuleGuid`, `EventType`, and a text `Reason`. A comparison that returns false follows the normal rule evaluation path. This diagnostic concerns a failure to produce the expected result.

The meaning of `EventType` depends on the record. The client activity for `EspGetEventCapabilities` carries the public SDK value. The driver's `FilterEvaluationError` uses a compact index. The table covers the 45 runtime event types. Within each range, values increase in the same order.

| Driver error index | SDK event type | Family |
|---:|---:|---|
| 1 to 3 | 1 to 3 | Thread |
| 4 to 6 | 1000 to 1002 | Process and image |
| 7 to 11 | 2000 to 2004 | File object |
| 12 to 23 | 3000 to 3011 | File system and transactions |
| 24 to 26 | 4000 to 4002 | Volume |
| 27 | 5000 | Named pipe |
| 28 | 6000 | Mailslot |
| 29 to 43 | 7000 to 7014 | Registry |
| 44 to 45 | 8000 to 8001 | Handle |

For example, `EventType` 10 in this driver error identifies a file write. The corresponding SDK value is 2003. The [event catalog](wesp_re_tech_reference.md#event-catalog) lists each mapping. Boot-driver load uses a separate [early launch path](wesp_elam_architecture.md).

The error identifies a client and rule but carries no WESP event ID or notification ID. A trace consumer can group repeated failures by rule. It cannot pair each failure with a specific queue item from those fields alone.

## Comparing a trace with esptool output

The direct `esptool monitor` command increments `received` when it processes a delivery. It excludes the queue disconnect indication. The increment precedes notification completion, so the count alone does not confirm successful acknowledgment.

The text output labels each installed rule's count `rule-hits`. JSON reports `hits` in each `by_rule` entry. The monitor credits a rule when it decodes a nonzero rule GUID and finds that GUID in its installed rule summaries. A delivery can increase `received` without increasing a listed rule's count.

Consider one file read with a pre-operation notification and a completion notification for the same client. Each phase uses its own rule. If the monitor receives both items and recognizes both GUIDs, it reports two deliveries and one hit per rule. The shared WESP event ID relates the observations to one operation. The ETW activities for arming and completing receives describe separate API calls.

The [event model](wesp_event_model.md) explains how the phases relate. The [communication guide](wesp_filter_communication.md) describes delivery and acknowledgment. The [esptool reference](esptool_tech_reference.md#rules-and-monitoring) describes the monitor's count limits and result conditions.
