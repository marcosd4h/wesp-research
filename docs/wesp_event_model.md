# WESP event model

A Windows callback reports an operation. The Windows Endpoint Security Platform (WESP) assigns the operation an event type, evaluates the rules for that type and captures the data selected by each matching notification rule. A single read can produce a notification at dispatch, another at completion and separate deliveries for several clients. A rule can also update state without sending anything.

This guide covers Windows x64 build `10.0.29712.1013`. Sizes and offsets are in bytes. The [event catalog](wesp_re_tech_reference.md#event-catalog) lists the SDK constants. The [worked example](#example-correlating-a-file-read) follows a read from the request to a later query of the same stream.

## Event generation

The driver registers callbacks with several Windows subsystems. WESP selects a more specific event type from the operation, its target and the callback phase. The diagram follows a runtime operation that supports completion.

```mermaid
flowchart TD
	OS[Windows callback] --> Type[Select event type and check activity]
	Type -->|Active| Pre[Evaluate pre-operation rules per client]
	Pre -->|Notification requested| Capture[Capture selected values]
	Pre -->|Completion requested| Save[Retain event ID and client selection]
	Save --> Post[Recover state in the completion callback]
	Post --> Match[Evaluate completion rules for selected clients]
	Match -->|Notification requested| Capture
	Capture --> Queue[Queue one delivery for the matching rule]
	Queue --> Read[Read captured values and retain needed objects]
	Read --> Ack[Acknowledge this delivery]
```

### Activation

The driver uses 47 counter positions for 46 event types and the zero sentinel. It translates the sparse SDK values into consecutive positions. For example, file read has type 2002 and occupies position 9. Applications pass 2002 to the SDK.

A rule update compares the client's active event types before and after the change. The first active read rule adds that client's contribution to the read counter. A second read rule for the same client leaves the contribution at one. Removing the last one withdraws it. A separate count of updates in progress can keep a callback active during a change.

This lets a callback skip rule evaluation when no client is interested. The driver still has work on some paths. For example, process exit can remove tracked process state even when no termination rule needs evaluation. The callback registrations stay in place as the active set changes.

### Callback map

| Windows source | WESP type and operation |
|---|---|
| `PsSetCreateThreadNotifyRoutineEx` | 1 thread create, 2 thread start, 3 thread terminate |
| `PsSetCreateProcessNotifyRoutineEx2` | 1000 process create, 1001 process terminate |
| `PsSetLoadImageNotifyRoutineEx` | 1002 image load |
| `IRP_MJ_CREATE` | 2000 create, 2001 open |
| `IRP_MJ_READ`, `IRP_MJ_WRITE`, `IRP_MJ_CLEANUP` | 2002 read, 2003 write, 2004 cleanup |
| `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` | 3000 create a section backed by a file |
| `IRP_MJ_QUERY_INFORMATION`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_SET_SECURITY` | 3001 query file information, 3002 set file information, 3003 set file security |
| `IRP_MJ_DIRECTORY_CONTROL` | 3004 query directory information |
| `IRP_MJ_FILE_SYSTEM_CONTROL` | 3005 file control, 4002 volume control |
| `IRP_MJ_SET_EA`, `IRP_MJ_QUERY_OPEN` | 3006 set extended attributes, 3007 query open |
| `IRP_MJ_LOCK_CONTROL` | 3008 lock, 3009 unlock |
| Filter Manager transaction notifications | 3010 transaction commit, 3011 transaction rollback |
| Volume mount and instance teardown | 4000 mount, 4001 dismount |
| `IRP_MJ_CREATE_NAMED_PIPE`, `IRP_MJ_CREATE_MAILSLOT` | 5000 pipe create, 6000 mailslot create |
| `CmRegisterCallbackEx` for key operations | 7000 create, 7001 open, 7002 delete, 7005 rename, 7006 replace, 7007 restore, 7008 set security, 7009 query |
| `CmRegisterCallbackEx` for values | 7003 set value, 7004 delete value, 7010 query value |
| `CmRegisterCallbackEx` for save, load and enumeration | 7011 save, 7012 load, 7013 enumerate keys, 7014 enumerate values |
| `ObRegisterCallbacks` for process, thread and desktop objects | 8000 create handle, 8001 duplicate handle |
| Early Launch Anti-Malware (ELAM) boot callback | 9000 boot driver load |

The two thread registrations separate creation from the start of a nonsystem thread. Process creation, thread start and image load each produce a distinct kind of observation. The boot driver event follows a separate path. Early launch policy selects the record and the runtime driver consumes it through a shared queue. The [ELAM architecture](wesp_elam_architecture.md) describes that handoff.

The minifilter registers 18 operations. Registration count and event count differ because several callbacks branch on the target or suboperation. For example, a file system control request can concern either a file or a volume. The transaction commit event runs at precommit. An observer that needs the final transaction outcome must distinguish that stage from a later outcome query.

### Create and open

One `IRP_MJ_CREATE` request can reach both events. Event 2000 covers the request before the file system processes it and can report the outcome at completion. Event 2001 covers an eligible open after the file system succeeds. Both events expose the requested create disposition. To tell whether Windows created a new file, check the create outcome at completion.

Event 2001 runs in a Windows post-operation callback. Its WESP capability mask is `0x03`, which supports monitoring and blocking. Event 2000 has mask `0x1B`, which also supports completion. See [enforcement and dispositions](wesp_re_tech_reference.md#enforcement-and-dispositions) for the eligibility checks and the effect of a block.

## Pre-operation and completion correlation

`EspGetEventCapabilities` reports completion support in bit `0x08`. The 35 types with that bit are 2000, 2002 through 2004, 3000 through 3009, 4000, 4002, 5000, 6000, 7000 through 7014, 8000 and 8001.

Three decisions control a completion delivery.

1. A pre-operation rule matches with rule flag `0x2`. The driver records that client's interest in the completion. The pre-operation rule can separately request a notification.
2. The completion callback recovers the operation state. A client must appear in the saved selection for its completion rules to run.
3. A rule for that client matches at completion with `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION`. This rule selects the queue and the data to capture. Its rule GUID can differ from the one in the first notification.

For a file read, the driver saves correlation data under the event ID. It keeps two tables and checks a threshold of 1,024 entries in the current table when inserting. On completion it removes the entry from the selected table or tries the other table on a miss. Registry operations also recover saved state by event ID. A client should use the event ID to pair phases even if other deliveries intervene.

The completion callback supplies the operation status. A later call to `EspCompleteEventNotification` acknowledges a queue delivery. The application acknowledges each delivery independently, including a pre-operation delivery that has a matching completion.

The [rule engine](wesp_rule_engine.md) describes evaluation order. The [persistence guide](wesp_persistence.md) explains which rules and queues survive a disconnect or reboot.

## Identities and object relationships

| Identity | What it identifies | Typical use |
|---|---|---|
| Event type | An operation class | Choose the parameter layout |
| Event ID | One occurrence | Pair observations of the same operation |
| Rule GUID | The matching rule | Identify the configuration that selected the fields |
| Queue GUID | The destination queue | Route deliveries to a consumer |
| Notification ID | One outstanding delivery | The DLL retrieves additional data and acknowledges the item |
| Event object ID | An entity tracked by WESP | Relate observations while that identity remains valid |

An object can participate in many operations. For example, two reads can have different event IDs and the same file object ID. Reopening the path can produce another file object for the same stream. A numeric ID alone gives its holder no ownership of the object.

### Object types

The 14 information records share a 24-byte prefix for the object view and its property results. The table lists the total size of each record on x64. A nested pointer can be absent because the rule omitted the relationship or the driver could not resolve it.

| Type | Object | Bytes | Related information |
|---:|---|---:|---|
| 1 | Thread | 40 | Token at 24 and owning process at 32 |
| 2 | Process | 48 | Token at 24, image stream at 32 and parent process at 40 |
| 3 | File | 32 | Volume at 24 |
| 4 | File object | 48 | Transaction at 24, target type at 32 and target pointer at 40 |
| 5 | File stream | 32 | File at 24 |
| 6 | Volume | 32 | Disk at 24 |
| 7 | Disk | 24 | Device properties |
| 8 | Registry key | 24 | Key path and metadata |
| 9 | Registry key object | 40 | Key at 24 and transaction at 32 |
| 10 | Desktop | 24 | Desktop name |
| 11 | Kernel Transaction Manager (KTM) transaction | 24 | Unit-of-work GUID, state and outcome |
| 12 | Pipe | 24 | Named pipe paths |
| 13 | Mailslot | 24 | Mailslot paths |
| 14 | Token | 24 | User, groups and other token properties |

### Processes, threads and tokens

The common record identifies the current thread and process at the callback. The operation parameters identify the subject. For process creation, the 152-byte parameter record starts with the new process. It carries the image file object at offset 48, the original command line at 96 and the creating thread at 112. The creating thread's owner and the new process's recorded parent describe separate relationships.

The driver uses the process start key and thread creation time when tracking process and thread identities. The Windows process ID and thread ID remain useful for display. Long-running consumers also need an identity that distinguishes separate lifetimes when Windows reuses a number.

A process can supply its primary token. A thread can supply an impersonation token when one exists. A query for the user SID must select the intended token. Token property 10 on the thread token describes the impersonated user. The same property on the process token describes the process identity.

Handle duplication has three distinct roles. The target object is the process, thread or desktop to which the handle refers. The source process holds the original handle. The target process receives the duplicate. The target object can be a third process.

### Files, streams and opens

An open file object carries access and path information for that open. Its target type selects the object at offset 40 in `ESP_FILE_OBJECT_INFO`.

| Target type | Meaning | Event object type |
|---:|---|---|
| 0 | No target | None |
| 1 | Stream | 5 |
| 2 | Volume | 6 |
| 3 | Pipe | 12 |
| 4 | Mailslot | 13 |

The target selector and the event object type use separate number spaces. Opening an existing named pipe can produce event 2001 with file object property 28 equal to 3. Creating the pipe uses event 5000.

For a stream target, the chain can continue through the file, volume and disk. The normalized NT path belongs to the open. The logical size and allocation size belong to the stream. A named alternate stream can have its own size while sharing the same underlying file and volume as the default stream. File property 1 returns a 128-bit file ID. A consumer comparing file identities across volumes also needs the volume identity.

### Registry keys and opened key objects

The driver normalizes case for registry key lookup. The key describes the named entity and exposes its NT path, DOS path, symbolic link flag and security descriptor. An opened key object can point to that key and to a bound transaction. Registry key object property 1 indicates whether it is transacted. Property 2 returns the registry object identifier.

For a set-value event, the key path identifies the location and the value name identifies the entry within the key. Two operations at that location can have different transaction contexts. Capturing the key path alone loses that distinction.

## Property selection and availability

WESP defines 143 standard properties in 16 families. The 14 object types each have a family. The other two describe the event and the client. An ID has meaning within its family. For example, property 1 can mean a normalized NT path on a file object, a name on a file stream or a file ID on a file.

| Question | Mechanism | Interpretation |
|---|---|---|
| Does the DLL recognize the property? | The family's `EspIs*PropertySupported` function | Check the call result and the Boolean output |
| Can a rule compare the property? | The comparison type for the family and ID | Some properties support retrieval alone. Token property 1, the default discretionary access control list, is one example |
| What value did the driver observe? | Request the property in the rule's notification configuration | The driver captures selected values while processing the event. The queue can deliver them later |
| What can the driver resolve now? | `EspQueryClientProperties` or one of the 14 object query functions | A separate request can return a changed value or an error |

The driver resolves a property against a particular argument. A condition on the current process and a condition on the requestor process can use the same process property ID and inspect different processes. A condition selects matches. A property request selects data to return. A consumer that needs the value for its own records requests it explicitly.

Event properties have no separate live query. The rule can request previous mode (1), operation `NTSTATUS` (2) and event time (3). Status requires the completion phase of a supported operation. Time records the observation at interception. The time at which a listener receives the item includes any delay in the queue.

### Reading a result

An `ESP_PROPERTY` occupies 16 bytes. The ID starts at offset 0, the variant type at 4 and the value at 8. Type zero holds an `HRESULT` for this property. A successful batch can contain a mixture of values and errors. For example, an unavailable path must remain distinguishable from a returned empty string.

A scalar fits in the value slot. A string or a list can refer to other storage in the same result. A consumer retaining a string copies the characters as well as its length. Copying the 16-byte record alone leaves a pointer into the original storage.

The [property catalog](wesp_re_tech_reference.md#property-catalog) gives the types and comparisons for each family. The [security model](wesp_security_model.md) describes the access checks that can limit retrieval.

## Notification construction and ownership

The driver builds the versioned record for the matching rule. It fills the common fields, resolves the requested object relationships and appends the event parameters and selected property results. It records where the DLL must resolve pointers after transfer. The receiver can therefore read a chain of typed records even when the data spans several storage regions.

The DLL reserves 4,112 bytes for the first receive. A 16-byte Filter Manager header precedes 4,096 bytes of WESP data. After the 120-byte WESP header, up to 3,976 bytes remain for inline data. The 32-byte public `ESP_EVENT_NOTIFICATION` begins at offset 24 in the receive allocation. If the driver reports additional data, the DLL requests it once using the notification ID.

The public header identifies the queue and version. Its data pointer can be null if retrieval or initialization failed. For a delivered item the consumer checks the pointer and version before decoding, then completes the delivery even if the payload could not be read. The final disconnect indication on an I/O completion port carries no notification to complete.

### Version 1 data

Offsets here start at `ESP_EVENT_NOTIFICATION_DATA_V1`. The record occupies 168 bytes.

| Offset | Contents |
|---:|---|
| 0 | 64-bit event ID |
| 8 | Rule GUID |
| 24 and 28 | Rule action and notification flags |
| 32 and 72 | Current thread and current process information |
| 120 | Event type that selects the parameter record |
| 128 and 144 | Client and event property results |
| 160 | Pointer to the event parameters |

The [communication guide](wesp_filter_communication.md#asynchronous-notification-delivery) describes transfer and completion. The [SDK layouts](wesp_re_tech_reference.md#event-configuration-and-parameter-layouts) give each parameter record's size.

### Retaining data

| Resource | Owner and release |
|---|---|
| Notification data, parameters, nested views and captured properties | Borrowed from the notification. Finish reading before `EspCompleteEventNotification`. Rearm the idle buffer or release it with `EspFreeEventNotification` |
| `ESP_EVENT_OBJECT_REF` | A successful `EspCreateEventObjectReference` retains an object. `EspDuplicateEventObjectReference` gives another owner a separate reference. Close each with `EspCloseEventObjectReference` |
| `ESP_EVENT_OBJECT` from `EspGetEventObjectFromReference` | Borrowed from the reference. Keep the reference open throughout the query |
| Results of a live query | Caller owns the returned allocation. Release its base once with `EspFreeMemory` |

A retained reference keeps the WESP object available for subsequent requests. The underlying process can still exit and a particular property can become unavailable. Consumers that need a historical value copy it from the notification before completion. The [client architecture](wesp_client_architecture.md#notification-lifetime) describes receive buffers and shutdown.

## Example correlating a file read

Suppose a thread requests 4,096 bytes starting at offset 8,192. A client with [full access](wesp_security_model.md#full-and-restricted-access) needs to record the request, learn whether it succeeded and compare the observed stream size with a later value.

1. **Select the two phases.** Event 2002 has mask `0x0B`, which includes monitoring, blocking and completion. The client installs a pre-operation notification rule with flag `0x2` and a completion notification rule for the same type. The first requests the read range, requestor, target path and stream size. The second requests event property 2.
2. **Read the operation.** The pre-read callback obtains stream context and records the requestor independently of the current execution context. The returned 64-byte record starts with a 48-byte `ESP_IO_OPERATION`. Its requestor thread, requestor process and target file object pointers are at offsets 8, 16 and 24. The 16-byte `ReadRange` follows at 48. The range describes the request. The number of bytes actually transferred cannot be inferred from that range.
3. **Identify the stream.** The consumer records the event ID and reads file object property 1 for the normalized NT path. If the target type is 1 and the stream pointer is present, it reads stream property 2, the logical size. It checks each variant and copies the values. It obtains an independent reference from the stream view before acknowledging this delivery.
4. **Pair the result.** On a matching completion, the consumer pairs the event ID with the saved request and reads the `NTSTATUS` variant. It keeps the completion rule GUID with this observation and acknowledges the second delivery separately.
5. **Query the stream later.** The consumer obtains a view from the saved reference, calls `EspQueryFileStreamProperties` for property 2 and checks the result. It frees the query allocation and closes the reference.

If the captured size is 16,384 bytes and the later query returns 24,576 bytes, the two observations establish a change in logical size. They do not identify which operation changed it. The event ID links the read to its completion. The retained stream reference links the two size observations.
