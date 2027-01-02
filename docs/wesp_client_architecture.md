# WESP client architecture

The Windows Endpoint Security Platform (WESP) exposes its client API through `espclient.dll`. An application uses the DLL to register a client, select events with rules, and receive notifications. The DLL builds requests and owns the connections to Filter Manager. The [WESP driver](wesp_driver_architecture.md) evaluates installed rules and maintains the associated state.

This guide covers Windows x64 build `10.0.29712.1013`. Structure offsets and sizes are in bytes. The [technical reference](wesp_re_tech_reference.md) lists the platform interfaces. The [esptool reference](esptool_tech_reference.md) describes their use from the command line.

## Library lifetime

Loading the DLL initializes the C runtime, registers the client tracing provider once, and installs a diagnostic callback. A runtime initialization failure can prevent the module from starting. On a normal process detach the module clears the callback before runtime cleanup. A process can open and end many client sessions during one load.

A client session begins with `EspConnectClient`. The DLL has no separate public initialization or shutdown call. A dynamic caller must retain the loaded module while a handle, a callback, or a returned allocation still depends on the DLL.

## API organization

The DLL exports 120 functions. The table groups them by the resource or operation visible to the caller.

| Family | Exports | Coverage or examples |
|---|---:|---|
| Clients | 7 | `EspRegisterClient`, `EspConnectClient`, `EspQueryClientDescriptor` |
| Capabilities and support probes | 17 | `EspGetEventCapabilities` and 16 `EspIs*PropertySupported` probes |
| Queues, listeners and notifications | 15 | Six queue management, five delivery and four notification functions |
| Rules | 8 | `EspCreateRule`, `EspUpdateRules`, `EspEnumerateRuleIds` |
| Filters | 22 | One generic and 16 typed constructors, four combinators and `EspCloseFilter` |
| Collections | 8 | `EspCreateCollection`, `EspUpdateCollection`, `EspEnumerateCollectionEntries` |
| Context keys | 4 | Set and enumerate for the client and event-object scopes |
| Object references and views | 21 | 14 specific constructors and seven common operations |
| Live property queries | 15 | One live query per family other than Event |
| Utilities | 3 | `EspFreeMemory`, `EspInitUnicodeString`, `EspStringMatchesPattern` |

`EspAllocateEventNotification` takes no arguments and returns a pointer or null. `EspFreeEventNotification` and `EspFreeMemory` return `VOID`. The other 117 exports return an `HRESULT`. A successful call can still report a false predicate or a property with an individual error.

## Registration and connection

A GUID identifies a registration across connections. `EspRegisterClient` stores the identity and registration text through a temporary connection. `EspConnectClient` takes an identity and returns the handle for a working session. Client admission depends on the caller and the registration. The [security model](wesp_security_model.md) describes those checks.

The driver can retain a registration after the final connection ends. `EspEnumerateRegisteredClients` lists identities. `EspEnumerateConnectedClients` lists active clients. `EspQueryClientDescriptor` returns the descriptor for a specified identity. A successful transfer shorter than 32 bytes fails the descriptor check with `E_UNEXPECTED`.

The DLL checks the name and altitude independently. A supplied string must terminate within 257 UTF-16 code units, so at most 256 units precede the terminator. The registration message includes the terminator in the byte count for each supplied string. An absent string contributes no bytes. The driver applies its own registration rules.

A client request holds the shared lock on the connection while using the port. Disconnect takes that lock exclusively, closes the port, and clears the connection. A request that needs a missing port can return `0x8007139F`. The queue listener uses a separate connection. The [Filter Manager protocol](wesp_filter_communication.md) describes connection tags, request kinds, and message sizes.

## Ownership and cleanup

A handle refers to a resource managed by the DLL. Copying a handle value creates another way to access the same resource. Only a successful acquisition or explicit duplication gives the caller a separate reference to release.

| Resource | Acquire or initialize | Release or end | Ownership |
|---|---|---|---|
| Client registration | `EspRegisterClient` | `EspUnregisterClient` | Identified by client GUID |
| Client session | `EspConnectClient` | `EspDisconnectClient` | The connection handle belongs to the caller |
| Queue handle | `EspCreateEventQueue` or `EspOpenEventQueue` | `EspCloseEventQueue` | Disconnecting delivery leaves the handle available |
| Delivery binding | `EspConnectEventQueueWithCallback` or `EspConnectEventQueueWithIocp` | `EspDisconnectEventQueue` | Select one mode per connected queue |
| Completion port | `EspConnectEventQueueWithIocp` | `CloseHandle` on the returned handle | The application receives its own duplicate |
| Queue state listener | `EspSetEventQueueStateChangeCallback` | `EspRemoveEventQueueStateChangeCallback` | Independent of the event read |
| Notification | `EspAllocateEventNotification` | `EspFreeEventNotification` | Free only after the queue finishes using the allocation |
| Local rule handle | `EspCreateRule` | `EspCloseRule` | Removing installed rules requires a rule operation |
| Local filter handle | A filter constructor | `EspCloseFilter` | Release the caller's reference after use |
| Collection handle | `EspCreateCollection` or `EspOpenCollection` | `EspCloseCollection` | Close each acquired handle |
| Object reference | A reference constructor or `EspDuplicateEventObjectReference` | `EspCloseEventObjectReference` | A duplicate has its own close obligation |
| Returned allocation | A query or enumeration with an allocated output | `EspFreeMemory` | Use the API's documented release function |

A nonempty enumeration result has its own allocation. For an empty array the enumeration helpers can release the temporary buffer and return a null pointer with count zero. `EspFreeMemory` accepts null. The caller passes the base pointer to release the allocation once.

A typical listener ends a session in the following order.

1. Stop scheduling new reads. Finish processing delivered notifications and acknowledge them while delivery remains connected.
2. Remove the queue state callback if installed. Disconnect event delivery and let outstanding work drain.
3. In IOCP mode, drain the completion packets before closing the application's duplicate port handle. Release idle notification allocations after the drain.
4. Close queue handles, object references, collections, and local rule and filter handles that remain open. Release query results.
5. Disconnect the client. Unregister the identity only when the application intends to remove the registration.

A successful `EspDisconnectClient` ends use of that client handle. Closing a local rule leaves installed policy under its configured lifetime.

## Rules and event selection

`EspGetEventCapabilities` takes a connected client, an event type, and an output pointer. The mask describes which operations the event supports. The bits are `0x01` for monitoring, `0x02` for blocking, `0x04` for allowing, `0x08` for completion notification, and `0x10` for modification. Admission, the selected action, and the modification record have separate checks.

For example, six event types advertise modification. The client accepts nonzero modification records for file creation (2000), query-open (3007), and handle creation and duplication (8000 and 8001). A capability bit alone does not identify a valid input record.

### Local rule construction

`EspCreateRule` validates a 1,128-byte `ESP_RULE_DESCRIPTOR` and produces a local handle. If the rule ID is zero, the DLL generates an identity. `EspGetRuleId` retrieves it. The event type selects the event-specific configuration. The caller must keep referenced data valid throughout construction.

| Offset | Descriptor content |
|---:|---|
| 0 | Rule GUID |
| 16 | 64-bit order group |
| 24 | Rule lifetime |
| 28 | Rule flags, including disabled (`0x1`) and request for completion processing (`0x2`) |
| 32 | Event type |
| 40 | Event configuration, including the event-specific configuration pointer at 96 |
| 104 | Client configuration |
| 160 | Current thread configuration |
| 680 | Current process configuration |
| 1,072 | Extension count and pointer, both zero |
| 1,088 | Event modification |
| 1,104 | Action and associated data |

For process creation, distinguish the current process, the creating thread's owner, and the new process. Use `CurrentProcessConfig` for the current execution context. To test the creator, select the owning process of the creating thread. To test the new process, use the target process configuration. See [process relationships](wesp_event_model.md#identities-and-object-relationships).

### Filter construction

`EspCreateFilter` takes a comparison type, comparison data, and an output pointer. A typed constructor such as `EspCreateProcessFilter` adds a property ID as its first argument. Each family defines its own property numbers. A property filter can test a named value. A generic filter can apply directly to an event configuration field.

The comparison selector determines the layout of the input. A Boolean comparison occupies 16 bytes, an integer comparison 56 bytes, and a string comparison 32 bytes. A 40-byte path comparison includes a format and a string comparison. Several unrelated layouts have the same size. The [comparison table](esptool_tech_reference.md#comparison-data) lists the supported forms.

The four combinators each return a new handle. `EspCreateAndFilter` requires both inputs to match. `EspCreateOrFilter` requires at least one, and `EspCreateXorFilter` requires exactly one. `EspCreateNotFilter` negates a single input.

For a condition that requires A and excludes B, the caller constructs both input filters, negates B, and combines A with the negated filter. Each successful constructor gives the caller a handle to release with `EspCloseFilter`. A composite retains its inputs, and a completed rule retains the predicates it needs.

### Predicate compilation and serialization

The caller submits handles to the DLL. The driver receives a representation of the predicates that it can evaluate independently. The conversion takes place in stages.

1. A typed constructor pairs the property with its comparison. Local conversion checks the selector and the data required by that comparison.
2. The rule associates each predicate with its subject. The same numeric property ID in two object families can therefore select different values.
3. During the update the DLL builds reduced ordered binary decision diagrams for the configured filters. Each decision tests a condition and selects a branch. Terminal outcomes represent true and false.
4. The builder reuses equivalent nodes and caches intermediate results. For A combined with the negation of B, a false A already determines a false result. When A is true, the result depends on B.
5. The serializer groups the decision data and comparison values for transfer. Separately allocated values retain their addresses while the list of values grows. The sender keeps the backing storage alive for the request.

The local graph uses 24-byte node records. A public comparison, a graph node, and a serialized predicate carry different information. An application passes the documented SDK structures and lets the DLL build the message.

### Installation and lifetime

`EspUpdateRules` takes a client, batch flags, an entry count, and an array of 24-byte `ESP_RULE_UPDATE_ENTRY` records. The operation begins at offset 0. The data begins at offset 8.

| Operation | Value | Data |
|---|---:|---|
| Add | 1 | Local rule handle |
| Add or replace | 2 | Local rule handle |
| Remove | 3 | Rule GUID |
| Enable | 4 | Rule GUID |
| Disable | 5 | Rule GUID |

The DLL rejects an empty batch, a missing array, an unknown operation, or a missing handle on either add operation. The client holds the connection lock while it resolves the rule descriptors and sends the update. Batch flag `0x1` requests removal of all existing rules. It applies to the batch. A rule's own disabled flag and lifetime travel in the descriptor.

| SDK lifetime | Value | End condition |
|---|---:|---|
| `ESP_RULE_LIFETIME_CLIENT_SESSION` | 1 | Client disconnect |
| `ESP_RULE_LIFETIME_BOOT_SESSION` | 2 | Reboot |
| `ESP_RULE_LIFETIME_PERSISTED` | 3 | Remains across reboot after persistence |
| `ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` | 4 | Also applies during early boot |

Each subrule must match the event type and effective lifetime of its parent. A persisted rule that uses a queue requires a persisted queue. `EspEnumerateRuleIds` and `EspRemoveRulesForClient` select one lifetime. `EspEnumerateAllRulesForClient` and `EspRemoveAllRulesForClient` cover the client across lifetimes. The [ELAM architecture](wesp_elam_architecture.md) describes early boot processing.

## Queues and delivery

An `ESP_EVENT_QUEUE_DESCRIPTOR` occupies 32 bytes. The queue GUID begins at 0, the asynchronous queue type at 16, and the lifetime at 20. The maximum capacity in bytes starts at 24. A value of zero selects the driver default. The notification version at 28 selects version 1.

`EspCreateEventQueue` creates a queue. A client can retrieve the GUID with `EspGetEventQueueId` and later use `EspOpenEventQueue` to obtain another handle. `EspEnumerateEventQueueIds` lists IDs for the requested lifetime. `EspClearEventQueue` clears queued data. A delivery connection and a queue handle have separate lifetimes.

### Delivery modes

A queue delivers notifications to a callback or to an I/O completion port (IOCP). Both connection functions take the queue and a maximum worker count as their first two arguments. Zero selects the processor count. A value of one serializes delivery callbacks. The number of armed buffers determines how many reads the caller can keep outstanding.

| API | Remaining arguments | Delivery |
|---|---|---|
| `EspConnectEventQueueWithCallback` | Callback and context | The DLL invokes the application callback on a worker thread. |
| `EspConnectEventQueueWithIocp` | Address of a handle | The DLL posts packets to an IOCP. The caller receives a duplicate handle. |

For an IOCP consumer the completion key, byte count, and pointer distinguish data from disconnection.

| Completion key | Byte count | Pointer | Meaning |
|---:|---:|---|---|
| 0 | 32 | Public notification | The caller owns a delivered buffer. Its data pointer can be null. |
| 1 | 0 | Null | Delivery has disconnected. There is no notification to complete. |

A notification carrying `ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED` records an event from a period when delivery was disconnected. The flag belongs to a real notification. The final IOCP packet has no notification structure.

The optional state callback uses a separate listener. `EspSetEventQueueStateChangeCallback` supplies memory and recovery thresholds, a callback, and a context. The DLL rearms the state read after the callback returns. The application controls each event read.

### Notification lifetime

The buffer returned by `EspAllocateEventNotification` starts idle. Its 32-byte public `ESP_EVENT_NOTIFICATION` contains a queue GUID at 0, a version at 16, and a data pointer at 24. The allocation also contains receive storage. The DLL reserves 4,112 bytes for the receive allocation in this build.

1. `EspArmEventNotification` releases any previous overflow data and starts an overlapped read. A pending read counts as a successful arm. The caller leaves the buffer alone until delivery or cancellation completes.
2. If the driver reports overflow, the DLL allocates the declared size and makes one payload request. It checks that the reply fits. An inline notification needs no second transfer.
3. The DLL resolves references into the available buffers. If retrieval or initialization fails, delivery can still occur with a null `NotificationData` pointer. The application checks the pointer and version before decoding.
4. The consumer reads the event and any requested properties. It copies values or acquires object references that must survive reuse of the buffer.
5. `EspCompleteEventNotification` acknowledges processing by notification ID. The caller separately rearms the idle notification or releases it with `EspFreeEventNotification`.

The version 1 data record occupies 168 bytes. The event and rule IDs identify the occurrence and the matching rule. The event type selects the parameter layout.

| Offset | Field | Width |
|---:|---|---:|
| 0 | Event ID | 8 |
| 8 | Rule GUID | 16 |
| 24 | Rule action | 4 |
| 28 | Notification flags | 4 |
| 32 | Current thread information | 40 |
| 72 | Current process information | 48 |
| 120 | Event type | 4 |
| 128 | Client property query | 16 |
| 144 | Event property query | 16 |
| 160 | Pointer to event parameters | 8 |

The notification owns its inline and overflow data. The caller finishes using those views before acknowledging the notification. The byte count of an IOCP packet describes the public notification header and cannot be used to size the event parameters.

### Disconnect and drain

The DLL tracks outstanding reads through callback completion. Disconnect marks the listener as closing and cancels outstanding reads when needed. The last completion signals the drain. An unsignaled drain has a 300,000 ms wait budget. Timeout and other wait errors trigger fail-fast termination. The normal path waits separately for thread pool callbacks.

In IOCP mode, the DLL attempts to post a final disconnect packet before closing its internal port handle. If the post fails, the DLL logs the error and continues. A successful disconnect therefore does not guarantee a final packet.

Use a bounded wait for the disconnect packet. If it never arrives, confirm that the listener has drained and account for outstanding packets before closing the duplicate with `CloseHandle`. A timeout alone cannot establish that the port is empty. After disconnect, the queue can accept another delivery binding.

## Object references and property queries

The driver captures selected values while processing the event. Delivery can occur later. An object reference gives access to later queries. For example, a process creation notification can include a command line. A later query can fail if the process has exited. The captured value remains usable while the notification is valid.

### Retaining an object

`EspCreateEventObjectReference` acquires a reference from an event object. `EspCreateEventObjectReferenceById` uses the object identity. The event occurrence ID in the notification and an object ID serve different purposes.

The typed constructors accept natural identifiers for processes, threads, tokens, files, streams, volumes, disks, registry keys, desktops, pipes, and mailslots. File and stream references support paths or IDs. A disk reference needs a path that resolves to a volume. The driver obtains the associated disk device from that volume.

`EspGetEventObjectFromReference` returns a borrowed view. `EspGetEventObjectId` and `EspGetEventObjectType` expose the view's identity and type. For a second owner, `EspDuplicateEventObjectReference` creates a separate reference. Each owner releases its reference with `EspCloseEventObjectReference`.

### Selecting properties

The SDK defines 143 standard properties across 16 families. Each family has a support probe. A successful probe reports support through its Boolean output. A property can support retrieval alone. The Token default discretionary access control list (DACL) is one example.

`EspQueryClientProperties` takes a connected client, a property count, an array of IDs, and the address of a result pointer. The 14 object query APIs take an event object view as the first argument. The view can come from a notification or from `EspGetEventObjectFromReference`. The owner of the view must remain valid during the call. Event properties come from an event configuration and its notification. The DLL exposes no live Event query.

The live object query starts with 256 bytes. On insufficient capacity the DLL allocates the required size before releasing the previous buffer. The limit is ten attempts including the first. For example, a first response requesting 640 bytes followed by a successful transfer uses two attempts. Failure to allocate the replacement ends the query.

Each `ESP_PROPERTY` occupies 16 bytes. The property ID starts at 0, the variant type at 4, and the value at 8. Type zero holds an error for this property. Scalars occupy the value slot directly. Pointer-backed values can refer to storage elsewhere in the same result. The caller inspects the type before decoding, then frees the base result with `EspFreeMemory`. Properties embedded in a notification share the notification lifetime.

## Collections and context keys

A collection holds values that several rules can test. A context key records state for a client or an individual event object. The target determines which API sets and retrieves the value.

### Collections

`EspCreateCollection` accepts a 28-byte descriptor. The DLL generates an identity when the supplied GUID is zero. The descriptor selects integer, string, or binary values and a client-session, boot-session, or persisted lifetime. String flags select case sensitivity (`0x1`) and pattern matching (`0x2`).

`EspGetCollectionId` and `EspGetCollectionType` describe the open collection. `EspUpdateCollection` accepts a nonempty array of 24-byte entries. Each entry holds an operation at 0 and the value at 8. Operation 1 adds a value and 2 removes it. Batch flag `0x1` clears existing entries before applying the batch.

| Value type | Per-value input | Aggregate input limit |
|---|---|---|
| Integer | Unsigned 64-bit value | 13,107,200 values |
| String | Up to 32,767 UTF-16 code units | 100 MiB of UTF-16 data |
| Binary | Up to 1 MiB | 100 MiB of value bytes |

The limits measure input data. The driver's indexes and the queue budget have separate accounting. `EspEnumerateCollectionIds` returns identities and `EspEnumerateCollectionEntries` returns values. The caller releases each returned array separately from the open collection.

### Context keys

`EspSetClientContextKey` and `EspSetEventObjectContextKey` target different scopes. The corresponding enumeration functions are `EspEnumerateAllClientContextKeys` and `EspEnumerateAllEventObjectContextKeys`. An update occupies 40 bytes. An enumerated `ESP_CONTEXT_KEY_INFO` occupies 32 bytes.

| Update offset | Field | Meaning |
|---:|---|---|
| 0 | Key | Unsigned 31-bit key |
| 4 | Lifetime | Client session or boot session |
| 8 | Operation | 1 create, 2 create or replace, 3 create if absent, 4 remove, 5 modify |
| 12 | Flags | Zero |
| 16 | Transform | Selects the operation on an existing value for modify |
| 20 | Value type | Integer, string, binary, or a binding key where supported |
| 24 | Value | 16-byte union selected by type |

The property form of a context key sets bit 31. For example, key 7 becomes property ID `0x80000007` in the relevant family. The setter takes key 7. Using the property form as the key would violate the input range.

## Validation and error reporting

A local validation failure can end an operation before the driver sees a request. A transport failure can follow successful local construction. A property result can contain an error after a successful query. Recording the public API name, its status, and any property-specific error distinguishes these cases.

| Status | Interpretation |
|---|---|
| `0x80070057` | Invalid input, such as a missing required output address |
| `0x8007000E` | Allocation failed |
| `0x8007007A` | The output needs more space |
| `0x800705B4` | The live property query exhausted ten sizing attempts |
| `0x8007139F` | The required client connection is unavailable |
| `0x8000FFFF` | An unexpected result, such as a short descriptor reply |

The DLL can convert a native failure to an `HRESULT` through a Windows error code. When a native status has no usable mapping, conversion can preserve the status with bit 28 set. Multiple native results can map to the same `HRESULT`.

`EspInitUnicodeString` initializes a view of the caller's text. The byte length excludes the terminator. The limit is 32,767 UTF-16 code units. A null source produces an empty view with a null buffer. An empty string retains its source pointer. `EspStringMatchesPattern` accepts the input and pattern views and writes a Boolean on success.

## Client telemetry

Event Tracing for Windows (ETW) records client API activity independently of queue delivery. A call can start an activity before input validation. An ETW start therefore provides no guarantee of a successful request or a matching rule.

The client records the client GUID for a connection attempt. Property support activities identify the family and property ID. See [client activity records](wesp_telemetry.md#client-activity-records) for activity IDs, result fields, and failure reporting.

For a missing notification, [trace one expected notification](wesp_troubleshooting.md#trace-one-expected-notification) from the rule update to the posted receive.
