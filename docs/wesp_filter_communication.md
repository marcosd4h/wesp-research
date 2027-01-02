# WESP filter communication

The Windows Endpoint Security Platform (WESP) uses a Filter Manager communication port for client requests and event delivery. An application can register a client, start a session, and create a queue without receiving an event. Delivery also requires a queue connection and a posted receive.

This reference describes the x64 protocol in Windows build `10.0.29712.1013`. The public interface consists of the `Esp` functions in `espclient.dll`. The connection types, request kinds, and byte offsets below describe how this build implements that interface.

## Port and connection roles

The driver creates `\EspFilterPort` with `FltCreateCommunicationPort`. The server accepts up to 512 simultaneous connections. The limit counts port connections. A session, a delivery listener, and a state listener for one client consume three connections.

`FilterConnectCommunicationPort` supplies a context when the DLL opens a handle. Filter Manager calls the driver to establish the connection. The driver retains the role for subsequent requests on that handle. The [WESP security model](wesp_security_model.md) describes the identity checks for each role.

### Connection contexts

The context starts with a 32-bit type. All sizes and offsets are in bytes from the start of the context. The sizes describe the contexts the DLL sends.

| Type | Purpose | Size | Fields after the type | Lifetime |
|---:|---|---:|---|---|
| 1 | `EspRegisterClient` | 24 plus text | Client GUID at 4, two 16-bit byte counts at 20 and 22, then text at 24 | Registration call |
| 2 | `EspUnregisterClient` | 20 | Client GUID at 4 | Unregistration call |
| 3 | `EspConnectClient` | 20 | Client GUID at 4 | Client session |
| 4 | Callback or completion port delivery | 36 | Client GUID at 4 and queue GUID at 20 | Delivery connection |
| 5 | Enumerate clients or query a descriptor | 12 | The type selects the query connection. A separate request identifies the operation. | Query or enumeration |
| 6 | `EspSetEventQueueStateChangeCallback` | 40 | Client GUID at 4, queue GUID at 20, usage percentage at 36, and recovery percentage at 37 | State listener |

The registration text contains the client name followed by the altitude. Each supplied UTF-16 string contributes its terminating null to the byte count. An absent field contributes zero bytes. The driver separately validates the client name and the altitude for the applicable access level.

For example, a five-character ASCII name occupies 12 bytes after UTF-16 conversion and termination. An altitude of `100` occupies eight bytes. The registration context occupies 44 bytes, including the 24-byte prefix.

### Session and queue setup

Registration and unregistration perform their work while opening the connection. The DLL closes the temporary handle on success. A successful `EspConnectClient` retains a handle for management requests. Closing that handle ends the session. The registration has its own lifetime.

The diagram shows one new queue. An application with an existing queue can call `EspOpenEventQueue` instead.

```mermaid
sequenceDiagram
	participant App as Application
	participant DLL as espclient.dll
	participant FM as Filter Manager
	participant Driver as wesp.sys
	App->>DLL: EspRegisterClient
	DLL->>FM: Open registration connection
	FM->>Driver: Register client identity
	Driver-->>FM: Result
	FM-->>DLL: Temporary handle
	DLL->>FM: Close temporary handle
	App->>DLL: EspConnectClient
	DLL->>FM: Open client session
	FM->>Driver: Associate client with process
	FM-->>DLL: Session handle
	App->>DLL: EspCreateEventQueue
	DLL->>Driver: Kind 25 on the session
	Driver-->>DLL: Queue reference
	DLL-->>App: Queue handle
	App->>DLL: Connect queue for delivery
	DLL->>FM: Open delivery connection
	FM->>Driver: Associate client and queue
	FM-->>DLL: Delivery handle
	App->>DLL: Allocate and arm a notification
	DLL->>FM: Post an asynchronous receive
```

The queue GUID identifies the queue across opens. Each successful create or open returns a separate eight-byte reference over the session. The application receives an opaque queue handle. Closing the handle releases its reference. Other references, including those held by rules, can keep the queue alive.

The delivery connection also coordinates with boot processing. The driver waits for the boot import to finish when that work is outstanding. The [early launch architecture](wesp_elam_architecture.md) describes the transfer to the main driver.

## Requests and replies

The DLL calls `FilterSendMessage` with a 64-byte input record, an optional output buffer, and a returned byte count. The driver probes the input and output ranges separately. It reads the request, converts the selected fields, and checks the operation against the connection and client permissions.

| Offset | Width | Meaning |
|---:|---:|---|
| 0 | 8 | Request kind |
| 8 | 56 | Fields specific to the operation, including any padding |

A record can refer to additional input through a pointer and a count. The driver reads the referenced data during the call. For example, the 64-byte rule update contains a description of the batch. The rules and their filter data occupy additional storage.

A **connection type** selects a role when the DLL opens the port. A **request kind** selects an operation on an open connection. An **event type** identifies a monitored operation. For example, connection type 3 opens a session, request kind 10 queries event capabilities, and event type 2001 identifies a file open.

### Message catalog

The kind numbers are decimal. The reply column gives data bytes returned through Filter Manager. A zero-byte reply still has a status. A variable reply uses a caller-supplied capacity.

| Kind | Operation | Connection | Main input | Reply |
|---:|---|---|---|---|
| 0 | `EspUpdateRules` | Session | Converted entries, count, and batch flags | 0 |
| 1 | `EspSetEventObjectContextKey` | Session | Event object ID and update | 0 |
| 2 | `EspCompleteEventNotification` | Delivery | Notification ID | 0 |
| 3 | Create an event object reference | Session | Reference description | 32 |
| 4 | `EspCloseEventObjectReference` | Session | Reference identifier | 0 |
| 5 | Driver-recognized kind with no identified public DLL sender | No public mapping | No public mapping | No public mapping |
| 6 | Query properties | Session | Query family, target, and property list | Variable |
| 7 | `EspEnumerateRegisteredClients` | Client query | None | Variable |
| 8 | `EspEnumerateConnectedClients` | Client query | None | Variable |
| 9 | `EspQueryClientDescriptor` | Client query | Client GUID | Variable |
| 10 | `EspGetEventCapabilities` | Session | Event type | 4 |
| 11 | Enumerate client rules | Session | Optional lifetime selection | Variable |
| 12 | `EspRemoveAllRulesForClient` | Session | None | 0 |
| 13 | `EspRemoveRulesForClient` | Session | Lifetime selection | 0 |
| 14 | `EspSetClientContextKey` | Session | Client context update | 0 |
| 15 | `EspEnumerateAllClientContextKeys` | Session | None | Variable |
| 16 | `EspEnumerateAllEventObjectContextKeys` | Session | Event object ID | Variable |
| 17 | `EspCreateCollection` | Session | Collection descriptor | Up to 32 |
| 18 | `EspOpenCollection` | Session | Collection GUID | Up to 32 |
| 19 | `EspCloseCollection` | Session | Collection reference | 0 |
| 20 | `EspUpdateCollection` | Session | Collection GUID, batch description, and flag | 0 |
| 21 | `EspEnumerateCollectionIds` | Session | Lifetime selection | Variable |
| 22 | `EspEnumerateCollectionEntries` | Session | Collection GUID | Variable |
| 23 | `EspClearEventQueue` | Session | Queue GUID | 0 |
| 24 | `EspEnumerateEventQueueIds` | Session | Lifetime selection | Variable |
| 25 | `EspCreateEventQueue` | Session | Queue descriptor | 8 |
| 26 | `EspOpenEventQueue` | Session | Queue GUID | 8 |
| 27 | `EspCloseEventQueue` | Session | Queue reference | 0 |
| 28 | Retrieve additional notification data | Delivery | Notification ID | Variable |

The catalog associates public operations with their transport requests. Constructors, reference counts, and destructors can separate a public call from the actual send. For example, closing a collection releases a local reference. The DLL sends the close request when the collection is destroyed and the client port is available.

### Selected request layouts

The DLL converts public structures before sending them. The following offsets start at the request kind. The layout of an application descriptor can differ from its representation in a request.

| Kind | Fields |
|---|---|
| 0 | The entry pointer starts at 8, the count at 16, and the batch flags at 24. |
| 2 and 28 | Both use the eight-byte notification ID at 8. |
| 4, 19, and 27 | The eight-byte reference starts at 8. |
| 9, 18, 22, 23, and 26 | The GUID starts at 8. |
| 11 | A presence byte at 8 indicates whether the selector at 16 applies. |
| 16 | The event object ID starts at 8. |
| 17 | The converted collection descriptor occupies 40 bytes at 8. The final 16 bytes are zero. |
| 20 | The GUID starts at 8, the converted batch description at 24, and the one-byte flag at 48. |
| 25 | The converted queue descriptor occupies 48 bytes at 8. The final eight bytes are zero. |

### Reply sizes and retries

The DLL checks the returned count against the output capacity. Some operations also require an exact size. Queue creation and opening require eight bytes. The capabilities query requires four. Collection creation and opening accept a successful count up to 32 bytes.

For property queries and context-key enumeration, a zero capacity selects a null output address. On success, the returned count gives the number of bytes written. On `0x8007007A`, the count gives the required capacity. Other transport failures clear the count on these paths.

The property query and general enumeration retry loops start with 256 bytes. An insufficient-buffer result permits a replacement allocation using the reported size. The tenth consecutive sizing failure ends the loop with `0x800705B4`. Retrieval of additional notification data has a separate, single-request path.

GUID enumeration places a 32-bit count at the end of the result. Three GUIDs require 52 bytes. For an empty result the DLL releases the temporary allocation and returns a null array. The caller releases returned arrays and property results with `EspFreeMemory`.

## Rule submission

`EspCreateFilter` and `EspCreateRule` construct local objects. `EspUpdateRules` submits the changes to the driver. Each public `ESP_RULE_UPDATE_ENTRY` occupies 24 bytes on x64. The operation starts at byte 0 and its data starts at byte 8.

1. The DLL checks the client, count, entry array, operations, and required handles.
2. The DLL expands each entry and takes the shared client lock. The lock keeps the session available during descriptor lookup and submission.
3. The rule compiler builds decision diagrams and serializes the filter data. The DLL sends kind 0 with a description of the converted batch.
4. The driver checks the referenced arrays, converts the commands, and validates the rules. An accepted change can update event counters without registering the operating system callbacks again.

A rule that requests a notification must identify the intended queue. A file-open monitor can match event 2001 after the driver accepts the rule. An active rule can produce a queued notification before the application posts a receive. The posted receive supplies space for delivery.

The [driver architecture](wesp_driver_architecture.md) explains rule evaluation. The [client architecture](wesp_client_architecture.md) covers construction and handle lifetimes.

## Asynchronous notification delivery

The DLL binds thread-pool I/O to the delivery connection. `EspArmEventNotification` posts `FilterGetMessage` with an `OVERLAPPED` structure. Each outstanding receive has its own allocation. A successful arm means the DLL posted the receive. It gives no indication of when a rule will match.

The driver queues a matching notification and sends the first portion with `FltSendMessage`. The sender supplies no reply buffer and no timeout. It can wait for a receive. The client later acknowledges processing in a separate request.

```mermaid
sequenceDiagram
	participant App as Application
	participant DLL as espclient.dll
	participant FM as Filter Manager
	participant Driver as wesp.sys
	App->>DLL: EspArmEventNotification
	DLL->>FM: FilterGetMessage
	Driver->>Driver: Queue a matching notification
	Driver->>FM: FltSendMessage
	FM-->>DLL: Complete the posted receive
	FM-->>Driver: Return the send result
	opt Additional data is present
		DLL->>Driver: Kind 28 with notification ID
		Driver-->>DLL: Additional data
	end
	DLL->>DLL: Prepare public fields
	alt Callback delivery
		DLL-->>App: Invoke callback with notification and context
	else Completion port delivery
		DLL-->>App: Post notification with key 0
	end
	App->>DLL: EspCompleteEventNotification
	DLL->>Driver: Kind 2 with notification ID
	Driver-->>DLL: Completion status
	DLL-->>App: HRESULT
```

### Receive capacity and public data

The DLL allocates 4,112 bytes for the initial receive. The following table uses offsets from the allocation base. The maximum transfer of WESP data is 4,096 bytes. The actual transfer can be shorter.

| Allocation offset | Bytes | Contents |
|---:|---:|---|
| 0 | 16 | `FILTER_MESSAGE_HEADER` |
| 16 | 120 | WESP header, including the public notification |
| 136 | 3,976 | Space for inline structures, identifiers, pointer information, and other data |

The public `ESP_EVENT_NOTIFICATION` begins at allocation byte 24, eight bytes into the WESP header. The next table measures offsets from the **public pointer**. Only the first 32 bytes form the public structure.

| Public offset | Contents |
|---:|---|
| 0 | Queue GUID |
| 16 | Notification version |
| 24 | `NotificationData` pointer |
| 32 | Storage for the overlapped receive |
| 64 | Notification ID used for retrieval and completion |
| 72 | Declared length of additional data |
| 80 and 88 | Queue association and additional allocation |
| 96 and 104 | Count and offset of pointer fixup records |

The notification ID identifies one delivery. The event type describes the operation. The Filter Manager message ID belongs to the transport. Completion uses the notification ID.

### Additional data and pointer fixups

A zero additional length selects the inline data. For a positive length, the DLL tries to allocate that number of bytes. After allocation succeeds and the DLL acquires the queue connection, it requests the remaining data once with kind 28. The DLL checks that the successful byte count fits the allocation.

The DLL walks 24-byte fixup records to translate stored offsets into addresses in the initial or additional allocation. If retrieval or initialization fails, the application can still receive the notification with a null `NotificationData` pointer. The application checks that pointer before reading any event fields.

### Callback and completion port modes

A queue delivery connection uses one mode at a time. In both modes the DLL prepares the notification before handing it to the application. The application completes the notification and controls whether to post another receive.

| Mode | Delivery contract |
|---|---|
| `EspConnectEventQueueWithCallback` | A worker invokes the callback with the notification and the application context. |
| `EspConnectEventQueueWithIocp` | The DLL creates an I/O completion port (IOCP) and gives the application a duplicate handle. A worker posts the prepared notification to that port. |

A worker limit of zero selects the processor count. Several workers can process different notifications concurrently. A limit of one serializes callback invocation. The completion port consumer also controls how many threads process its packets.

| IOCP packet | Completion key | Byte count | Pointer |
|---|---:|---:|---|
| Notification | 0 | 32 | Public notification pointer |
| Disconnect | 1 | 0 | Null |

The 32-byte count covers the public structure. It excludes the data behind `NotificationData`. The application owns the duplicate IOCP handle. The DLL logs a failed teardown post and continues disconnecting. See [disconnect and drain](wesp_client_architecture.md#disconnect-and-drain) if the packet never arrives.

### Queue state

`MaxCapacityBytes` limits the memory available to queued notifications. A full queue can drop new notifications. The state listener reports usage independently of individual events. Both threshold percentages must be between 1 and 99, and the recovery threshold must be lower than the usage threshold.

For example, a usage threshold of 80 and a recovery threshold of 60 separate the high-usage and recovery indications. The state listener uses a 20-byte receive for a 16-byte Filter Manager header and a four-byte state. The sender supplies a 30-second timeout. After the callback, the DLL attempts to post the next state receive. No application notification buffer is involved.

## Acknowledgment and synchronization

The I/O completion indicates that the receive finished. `EspCompleteEventNotification` reports that the application has finished using the data. A rule can also request notification when a monitored operation completes. These three uses of completion refer to different events.

If an acknowledgment reaches the driver while its send is still active, the acknowledgment path waits for the send result.

1. The driver looks up the notification by ID. If the send is in progress, it releases the queue lock and checks the send state again.
2. If the send remains active, the driver registers a waiter and releases the entry locks before waiting.
3. The delivery worker records success or failure and signals the waiters.
4. The acknowledgment path rechecks the state after waking. When the send has finished, it repeats the lookup. A failed send can already have removed the entry.

A wakeup alone does not establish delivery success. The application checks the completion result before reusing the buffer. Filter Manager supplies no application decision through the original send.

## Ownership and shutdown

The application copies any data it needs before completion. A retained event object requires a separate reference while the notification is valid. The application closes that reference with `EspCloseEventObjectReference`.

| Buffer state | Owner and next operation |
|---|---|
| Allocated | The application can arm the buffer with `EspArmEventNotification`. |
| Armed | The DLL and Filter Manager use the allocation. The application keeps it alive. |
| Delivered | The application reads the data and calls `EspCompleteEventNotification`. |
| Completed | The data is invalid. Rearming releases any additional allocation and resets the receive buffer. |
| Disconnected and drained | The application releases unused buffers with `EspFreeEventNotification`. The DLL releases additional storage before the base allocation. |

`EspClearEventQueue` changes queued work. It does not release application buffers. A shutdown that stops delivery while preserving a registered client follows this order.

1. Stop posting receives. Finish processing delivered notifications and acknowledge them while the delivery connection is available.
2. Remove the state callback with `EspRemoveEventQueueStateChangeCallback` if one is installed. Its listener drains independently.
3. Disconnect delivery with `EspDisconnectEventQueue`. The DLL uses `CancelIoEx` if reads remain outstanding, then drains thread-pool I/O.
4. In IOCP mode, drain the packets and close the duplicate with `CloseHandle`. Use a bounded wait for the disconnect indication. Confirm that the listener has drained before releasing storage.
5. Release the notification allocations, close the queue with `EspCloseEventQueue`, and end the session with `EspDisconnectClient`.

If the drain remains unsignaled, the listener waits with a five-minute budget. Expiry or a failed drain wait triggers fail-fast termination of the process. During normal shutdown the DLL separately waits for thread-pool callbacks before releasing the listener. The drain budget does not set a deadline for event acknowledgment.

For a queue retained by persisted rules, a later session can enumerate queue IDs, reopen the queue, reconnect delivery, and arm new receives. The [WESP technical reference](wesp_re_tech_reference.md) covers the event and API catalogs.
