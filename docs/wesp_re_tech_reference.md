# WESP architecture and SDK reference

Windows Endpoint Security Platform (WESP) evaluates policy in the kernel. An application submits rules and receives notifications through the client library. A rule can affect an operation before the application receives any notification.

This reference covers the x64 images from Windows 11 build `10.0.29712.1013`. The [public WESP API](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-reference) defines the application interface. The layouts and observed behavior below apply to this build. Transport encodings are implementation details and can differ from SDK values.

## Reference index

| Topic | Lookup |
| --- | --- |
| Components and access | [System boundaries](#system-boundaries), [client identity](#client-identity-and-authorization), [connection types](#connection-types) |
| Protocol | [Request catalog](#request-catalog), [notifications](#notification-layout), [errors](#status-and-recovery) |
| Kernel | [Callback registration](#callback-registration), [object identity](#object-identity-and-lifetime), [early launch](#early-launch-and-persistence) |
| Policy | [Rule layout](#rule-layout), [actions](#rule-actions), [dispositions](#enforcement-and-dispositions), [filters](#filters-and-comparisons) |
| Values | [Collections](#collections), [context keys](#context-keys), [variants and accessors](#variants-and-inline-accessors) |
| Events | [Event catalog](#event-catalog), [capabilities](#event-capabilities), [configuration and parameter layouts](#event-configuration-and-parameter-layouts) |
| Objects | [Reference inputs](#object-reference-inputs), [object layouts](#object-layouts), [property catalog](#property-catalog) |
| SDK | [Public C API catalog](#public-c-api-catalog), [build-specific behavior](#build-specific-behavior), [sizes and limits](#sizes-and-limits) |

## System boundaries

| Component | Responsibility | Related guide |
| --- | --- | --- |
| `espclient.dll` | Owns client handles, builds filters, submits updates, and presents received records through the C API | [Client library architecture](wesp_client_architecture.md) |
| `wesp.sys` | Registers callbacks, evaluates policy, maintains object identities, and delivers events | [Kernel driver architecture](wesp_driver_architecture.md) |
| `wesp_elam.sys` | Evaluates early policy and stages boot records for the runtime driver | [Early launch architecture](wesp_elam_architecture.md) |
| Filter Manager | Connects the library to the driver and routes file system operations to the minifilter | [Filter communication protocol](wesp_filter_communication.md) |
| Windows and WESP | Check process identity, client registration, session permissions, and requested actions | [Security model](wesp_security_model.md) |
| `esptool` | Converts [XML rules](../rules/README.md) into SDK requests and displays results | [esptool technical reference](esptool_tech_reference.md) |

```mermaid
flowchart LR
    A[Application] -->|C API| L[Client library]
    L -->|Rules and queries| P[Filter Manager]
    P --> D[Runtime driver]
    S[System operation] --> C[Registered callback]
    C --> D
    D -->|Disposition| C
    D -->|Matched event| Q[Event queue]
    Q -->|Posted receive| L
    L -->|Notification| A
    E[Early launch driver] -->|Boot records| D
```

The control connection carries rule updates and queries. A delivery connection carries notifications for one queue. A separate state channel reports memory pressure. The acknowledgment for a notification releases delivery resources. It does not supply the disposition for the original operation.

### Module characteristics

| Security Mitigation or Attribute | Kernel Driver (`wesp.sys`) | ELAM Producer (`wesp_elam.sys`) | User-Mode Client (`espclient.dll`) |
| --- | --- | --- | --- |
| Address Space Layout Randomization (ASLR) | Enabled | Enabled | Enabled |
| Data Execution Prevention (DEP / NX) | Enabled | Enabled | Enabled |
| Control Flow Guard (CFG) | Enabled | Enabled | Enabled |
| Structured Exception Handling (SEH) | Present | Present | Present |
| Imported Modules | `FLTMGR.sys`, `ntoskrnl.exe`, `HAL.dll` | `ntoskrnl.exe` | `ADVAPI32.dll`, `KERNEL32.dll`, `kernelbase.dll`, `ntdll.dll`, `ucrtbase.dll`, `FLTLIB.dll`, `RPCRT4.dll`, `USER32.dll` |

The driver is a file system minifilter in the `FSFilter Anti-Virus` group at altitude `329500`. This altitude orders filter instances. Client altitudes order registered WESP clients. Rule order groups order policy within one client. These three values belong to different interfaces.

## Client identity and authorization

Registration creates a client identity. Connection opens a session for that identity. The registration descriptor contains a 16-byte client GUID at offset 0, a name pointer at 16, and an altitude pointer at 24. Both pointers refer to wide strings. The descriptor occupies 32 bytes on x64.

Windows checks access to the port. The driver also checks the caller's process and primary token. Client identity alone does not authorize a request. An established session can still reject an operation, a property, or a rule.

The `WESP://Permission` token attribute carries an octet string. The name, value type, flags, and count belong to the enclosing attribute. The following offsets start at the first payload byte.

| Offset | Width in bytes | Meaning |
| --- | --- | --- |
| 0 | 4 | Version 1 |
| 4 | 4 | Permission 1 for restricted access or 2 for full access |
| 8 | 4 | Debug attributes |
| 12 | 4 | Reserved word |

The permission number and the tier number use different scales. Tier 0 denotes full access. Tier 1 denotes restricted access. The [security model](wesp_security_model.md) describes other admission conditions, the distinction between an absent and an invalid value, and the checks that follow admission.

| Operation | Full access | Restricted access |
| --- | --- | --- |
| Register a client | Persistent registration with the supplied altitude | In-memory registration with a generated altitude |
| Install a rule | Subject to the event and lifetime checks | Client-session lifetime and restricted actions |
| Request a block, an explicit allow, or a modification | Subject to rule validation | Denied |
| Open an independent event object reference | Supported for eligible objects | Denied |
| Request process properties 22 and 23 or context keys | Subject to object availability | Denied |

A successful capability query describes an event. It cannot establish that a particular client may use every advertised action.

## Connection types

The client passes a connection context to `FilterConnectCommunicationPort` for `\EspFilterPort`. The first 32-bit value selects the operation. The sizes below describe the client buffer, including the opcode. They do not describe subsequent request messages.

| Opcode | Context bytes | Remaining data | Connection role |
| --- | --- | --- | --- |
| 1 | 24 plus strings | Client GUID, name and altitude lengths, then the two strings | Registration and discovery (0) |
| 2 | 20 | Client GUID | Unregistration and discovery (0) |
| 3 | 20 | Client GUID | Client session (1) |
| 4 | 36 | Client and queue GUIDs | Queue delivery (2) |
| 5 | 12 | The driver accepts the four-byte opcode as the minimum | Discovery (0) |
| 6 | 40 | Client and queue GUIDs, memory and recovery percentages | State changes (3) |

The delivery and state channels require a connection owned by the process. On the state channel, each threshold is between 1 and 99. The recovery threshold must be lower than the memory threshold. The state channel receives four-byte messages and accepts no ordinary client requests.

### Registration and rule lifetime

| Operation | Survives process exit | Survives reboot |
| --- | --- | --- |
| Opcode 1 register | Yes, in the client table | Full registration persists. Restricted registration exists only in memory. |
| Opcode 3 session | No. Disconnect closes the port. | No |
| Opcode 4 delivery connection | No | No |
| Kind 0 rules | `CLIENT_SESSION` rules expire on disconnect. `BOOT_SESSION` and persisted rules can survive process exit. | Only committed `PERSISTED` and `PERSISTED_EARLY_BOOT` rules survive reboot. |

Unregistration removes the registration. Disconnect closes the session. The queue and its delivery connection have separate lifetimes. A listener disconnect can leave a queue available for another connection.

## Request catalog

The client sends a 64-byte request through `FilterSendMessage`. The kind starts at byte 0. The operation-specific data starts at byte 8. A request can refer to a separate array or string. Its total data size can exceed 64 bytes. The driver checks lengths, counts, and the referenced data before use.

The DLL has senders for 28 request kinds in the range 0 through 28. Kind 5 has a reader and no corresponding public sender. The driver rejects 29 and 30. The session role and the permitted request kinds are separate checks.

| Request kind | Connection role | Operation | Request data | Reply | Access or constraint |
| --- | --- | --- | --- | --- | --- |
| `0` | Session | Rule update batch | 64-byte request with a reference to the rule update array | 0 bytes (`STATUS_SUCCESS`) | Both tiers |
| `1` | Session | Set event object context | 64 bytes with object ID and context update | 0 bytes | Full access only |
| `2` | Delivery | Complete Asynchronous Notification | 64 bytes (notification id) | No data. Completion releases tracking and quota. | Delivery only |
| `3` | Session | Reference Event Object | 64 bytes. The encoded selector ranges from 0 through 14. | 32 bytes for the close key, object identity, and type | Full access only |
| `4` | Session | Close Event Object Reference | 64 bytes, including the eight-byte close key | 0 bytes | Both tiers |
| `5` | Session | No public sender | 64 bytes with an eight-byte value at offset 8 | An eight-byte value of zero at offset 8 fails validation. Otherwise the request returns success without a reply body. | No SDK operation |
| `6` | Session | Query Object Properties | 64 bytes + output buffer (256 bytes initial) | Variable data. A sizing response returns `0x8007007A`. | Live queries cover 15 families. The three Event IDs have no standalone query API. Tier 1 also excludes process properties 22 and 23 and context keys. |
| `7` | Discovery | Enumerate Registered Clients | 64 bytes (kind 7) | Client GUIDs and a trailing 32-bit count | Discovery only |
| `8` | Discovery | Enumerate Connected Clients | 64 bytes (kind 8) | Active client GUIDs and a trailing 32-bit count | Discovery only |
| `9` | Discovery | Query Client Descriptor | 64 bytes (target client GUID) | 32-byte header + UTF-16 Name & Altitude | Discovery only |
| `10` | Session | Get Event Capabilities | 64 bytes (sparse event type) | Four-byte capability mask | Both tiers |
| `11` | Session | Enumerate Client Rules | 64 bytes (lifetime flag `0..1`, wire rule lifetime `0..3`) | Array of Rule GUIDs + trailing count | Both tiers |
| `12` | Session | Remove All Client Rules | 64 bytes (kind 12) | 0 bytes | Both tiers |
| `13` | Session | Remove Client Rules (by lifetime) | 64 bytes (lifetime filter) | 0 bytes | Both tiers |
| `14` | Session | Set client context | 64 bytes with a client context update | 0 bytes | Full access only |
| `15` | Session | Enumerate All Client Context Keys | 64 bytes (kind 15) | Array of client context key entries | Both tiers |
| `16` | Session | Enumerate All Event Object Keys | 64 bytes (event object ID) | Array of event object context keys | Both tiers |
| `17` | Session | Create Collection | 64 bytes (wire collection type 0-2, wire lifetime 0-2, `StringFlags`, GUID) | 32-byte layout. The GUID starts at 0, the type at 16, and the handle at 24. The sender checks the upper bound. | Full access for all lifetimes. Restricted access for session lifetime only. |
| `18` | Session | Open Collection | 64 bytes (collection GUID) | 32-byte layout. The GUID starts at 0, the type at 16, and the handle at 24. The sender checks the upper bound. | Both tiers |
| `19` | Session | Close Collection | 64 bytes (8-byte collection handle / close key) | 0 bytes | Both tiers |
| `20` | Session | Update Collection Entries | 64 bytes with collection GUID, batch description, and flag | 0 bytes | Both tiers |
| `21` | Session | Enumerate Collection IDs | 64 bytes (wire lifetime `0..2`) | Array of Collection GUIDs + trailing count | Both tiers |
| `22` | Session | Enumerate Collection Entries | 64 bytes (collection GUID) | Serialized collection entries array | Both tiers |
| `23` | Session | Clear Event Queue | 64 bytes (queue GUID) | 0 bytes. Removes pending entries. | Both tiers |
| `24` | Session | Enumerate Event Queue IDs | 64 bytes (wire lifetime `0..2`) | Queue GUIDs and a trailing count | Both tiers |
| `25` | Session | Create Event Queue | 64 bytes (queue GUID, lifetime, capacity) | 8-byte queue handle | Full access for all lifetimes. Restricted access for session lifetime only. |
| `26` | Session | Open Event Queue | 64 bytes (queue GUID) | 8-byte queue handle | Both tiers |
| `27` | Session | Close Event Queue | 64 bytes (8-byte event queue handle / close key) | 0 bytes | Both tiers |
| `28` | Delivery | Retrieve Variable Payload | 64 bytes with an eight-byte notification ID. `FilterSendMessage` supplies the output capacity. | Variable-length payload bytes | A session request fails with `STATUS_INVALID_PORT_HANDLE`. |
| `29` | None | Unsupported | No defined request | Invalid argument | Rejected |
| `30` | None | Unsupported | No defined request | Invalid argument | Rejected |

### Reply lengths and validation

A successful transport call reports the actual number of bytes returned. This count can differ from the capacity provided by the caller.

- Capabilities require exactly four bytes. Queue creation and opening require eight. An object reference requires 32.
- Collection creation and opening allow at most 32 bytes. The library does not require equality in these two cases.
- Enumeration uses the trailing count at the end of the returned data. An unused part of the allocation lies outside that data.
- A property query can resize and retry. Overflow retrieval for a notification uses the declared size and a single request.

The [protocol guide](wesp_filter_communication.md) describes dispatch by role, ordering during completion, and shutdown while requests are in progress.

## Callback registration

Startup registers callbacks before policy activates individual event types. Registration therefore describes which operations the driver can observe. The active rules determine which callbacks need full evaluation.

The driver establishes shared state, registers the minifilter and the communication port, and starts filtering before the boot-record worker runs. Cleanup depends on the last completed stage. A failure to create the worker occurs after filtering has started. The [driver guide](wesp_driver_architecture.md) covers publication, synchronization, and the cleanup sequence.

### Event counters

The public event type is sparse. The driver indexes counters by a compact slot. Slot zero represents the sentinel. The update counter can keep a pre-operation path active during a rule change. Post-operation processing uses the state retained for the operation.

| Dense Slot(s) | Sparse Event Type(s) | Event Family |
| --- | --- | --- |
| `0` | `0` | None (`ESP_EVENT_TYPE_NONE`) |
| `1` to `3` | `1` / `2` / `3` | Thread create (subsystems) / start (nonsystem) / terminate |
| `4` to `6` | `1000` / `1001` / `1002` | Process create / terminate / load image |
| `7` to `11` | `2000` to `2004` | File-object create / open / read / write / cleanup |
| `12` to `21` | `3000` to `3009` | Filesystem section, query-info, set-info, security, directory, FSCTL, EA, query-open, lock, unlock |
| `22` to `23` | `3010` / `3011` | Kernel transaction commit / rollback |
| `24` to `26` | `4000` / `4001` / `4002` | Volume mount / dismount / FSCTL |
| `27` | `5000` | Named pipe create |
| `28` | `6000` | Mailslot create |
| `29` to `43` | `7000` to `7014` | Registry family (15 event types) |
| `44` to `45` | `8000` / `8001` | Object handle create / duplicate |
| `46` | `9000` | Boot load driver |
| Wildcard | N/A | Global in-flight update counter |

### File system operations

The minifilter registers 18 operation entries plus a terminator. Negative numbers identify Filter Manager operations outside the ordinary IRP major function range.

| Major | Name | Skip flags |
| --- | --- | --- |
| `-20` | `IRP_MJ_VOLUME_DISMOUNT` | none |
| `-19` | `IRP_MJ_VOLUME_MOUNT` | none |
| `-7` | `IRP_MJ_QUERY_OPEN` | none |
| `-1` | `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` | none |
| `0` | `IRP_MJ_CREATE` | none |
| `1` | `IRP_MJ_CREATE_NAMED_PIPE` | none |
| `3` | `IRP_MJ_READ` | skip paging I/O |
| `4` | `IRP_MJ_WRITE` | none |
| `5` | `IRP_MJ_QUERY_INFORMATION` | none |
| `6` | `IRP_MJ_SET_INFORMATION` | none |
| `7` | `IRP_MJ_QUERY_EA` | none |
| `8` | `IRP_MJ_SET_EA` | skip paging I/O |
| `12` | `IRP_MJ_DIRECTORY_CONTROL` | none |
| `13` | `IRP_MJ_FILE_SYSTEM_CONTROL` | none |
| `17` | `IRP_MJ_LOCK_CONTROL` | none |
| `18` | `IRP_MJ_CLEANUP` | none |
| `19` | `IRP_MJ_CREATE_MAILSLOT` | none |
| `21` | `IRP_MJ_SET_SECURITY` | none |

### Contexts

The size column gives bytes per context on x64. A stream context follows the stream. A stream handle context tracks one open handle. The driver can attach transaction state when it encounters an eligible transaction.

| Context | Type | Size in bytes | Purpose |
| --- | --- | --- | --- |
| Instance | `2` | 368 | Volume mount metadata |
| Stream | `8` | 112 | Open file stream flags and identifiers |
| Stream handle | `16` | 24 | Per-handle direct volume write tracking |
| Transaction | `32` | 176 | Kernel Transaction Manager enlistments |
| Section | `64` | 8 | Memory-mapped file sections |

### Registry operations

The first column is the Windows registry notification class. A post-operation callback can consume state from a pre-operation callback without generating a second event type.

| Class | Name | Counter Slot / Sparse ID | Event |
| --- | --- | --- | --- |
| 0 | `RegNtPreDeleteKey` | Slot `31` (`7002`) | `RegDeleteKey` |
| 1 | `RegNtPreSetValueKey` | Slot `32` (`7003`) | `RegSetValueKey` |
| 2 | `RegNtPreDeleteValueKey` | Slot `33` (`7004`) | `RegDeleteValueKey` |
| 4 | `RegNtPreRenameKey` | Slot `34` (`7005`) | `RegRenameKey` |
| 5 | `RegNtPreEnumerateKey` | Slot `42` (`7013`) | `RegEnumKey` |
| 6 | `RegNtPreEnumerateValueKey` | Slot `43` (`7014`) | `RegEnumValueKey` |
| 7 | `RegNtPreQueryKey` | Slot `38` (`7009`) | `RegQueryKey` |
| 8 | `RegNtPreQueryValueKey` | Slot `39` (`7010`) | `RegQueryValueKey` |
| 15, 16, 17, 19, 20, 21, 22, 23 | `RegNtPost*` | None (correlated) | Post-operation pairs |
| 26 | `RegNtPreCreateKeyEx` | Slot `29` (`7000`) | `RegCreateKey` |
| 27 | `RegNtPostCreateKeyEx` | None (correlated) | Post |
| 28 | `RegNtPreOpenKeyEx` | Slot `30` (`7001`) | `RegOpenKey` |
| 29 | `RegNtPostOpenKeyEx` | None (correlated) | Post |
| 32 | `RegNtPreLoadKey` | Slot `41` (`7012`) | `RegLoadKey` |
| 33 | `RegNtPostLoadKey` | None (correlated) | Post |
| 38 | `RegNtPreSetKeySecurity` | Slot `37` (`7008`) | `RegSetKeySecurity` |
| 39 | `RegNtPostSetKeySecurity` | None (correlated) | Post |
| 40 | `RegNtCallbackObjectContextCleanup` | None | Context teardown |
| 41 | `RegNtPreRestoreKey` | Slot `36` (`7007`) | `RegRestoreKey` |
| 42 | `RegNtPostRestoreKey` | None (correlated) | Post |
| 43 | `RegNtPreSaveKey` | Slot `40` (`7011`) | `RegSaveKey` |
| 44 | `RegNtPostSaveKey` | None (correlated) | Post |
| 45 | `RegNtPreReplaceKey` | Slot `35` (`7006`) | `RegReplaceKey` |
| 46 | `RegNtPostReplaceKey` | None (correlated) | Post |

### Worker lifetimes

| Thread | Created by | Lifetime | Purpose |
| --- | --- | --- | --- |
| ELAM drain | Driver startup | One shot, then `PsTerminateSystemThread` | Map the ELAM queue section and inject boot notifications |
| Event-queue worker | Port connection (Opcode `4`) | Per connected event queue | Wait on the queue and issue `FltSendMessage` for notifications |
| State-change worker | Port connection (Opcode `6`) | Per state-change port | Deliver 4-byte state-change pings |
| Disk identity worker | On demand | Short | Query the disk instance identifier |

### Callback execution constraints

Execution level affects which data can be read and whether a callback can wait. A deferred operation runs under different constraints from the callback that scheduled it.

| Callback path | Work that depends on execution context |
| --- | --- |
| File system pre-operation | Entry can wait for readiness and acquire rundown protection. Name resolution can call `FltGetFileNameInformation`. |
| Synchronized post-operation | The driver can reuse the completion context on the requesting thread. |
| Read and write post-operation | Work that needs a safe execution level can be deferred through `FltDoCompletionProcessingWhenSafe`. |
| Mount and dismount | Mount processing checks for an execution level below dispatch. Dismount also checks for a deferred procedure call. |
| Registry | Property lookup can open a key or query security information. Context cleanup skips the early launch wait. |
| Object handles | A desktop query can reference the handle and resolve an object name. |
| Process, thread, and image callbacks | Readiness and rundown checks precede object lookup and evaluation. |
| Transactions | Property resolution can defer a query until evaluation needs it. The query path requires passive level. |
| Port requests | The caller supplies the input data. Token checks, copying, and registry operations can require a wait. |
| Background workers | The event sender can wait for a posted receive. The state sender has a separate 30-second timeout. |

## Early launch and persistence

The runtime driver and the early launch driver load policy from `HKLM\SYSTEM\Wesp`. The persisted store contains registrations, rules, collections, and queues. The boot state identifies the current boot. The policy store and the early event queue have different lifetimes.

The early launch driver registers for registry and boot-driver notifications. A boot-driver classification is input to Windows boot policy. A runtime image load produces event 1002. Only the early launch producer creates boot-driver event 9000.

### Shared boot queue

The producer writes a 64 MiB shared section. All four header fields occupy eight bytes. The first record follows the 32-byte header.

| Offset | Initial value | Meaning |
| --- | --- | --- |
| 0 | 67,108,864 | Section capacity in bytes |
| 8 | 32 | Offset immediately after the committed data |
| 16 | 0 | Committed record count |
| 24 | 0 | Event ID of the last appended record once the queue contains an entry |

An append writes the notification ID at record offset 8 and the event ID at 16. On commit, the producer advances the cursor, increments the count, and copies the event ID to header offset 24. The queue grows linearly. An append that does not fit cannot displace a committed record.

A record has an 80-byte fixed part, 24-byte object entries, and two variable regions with eight-byte alignment. The consumer validates the section before it imports records. A zero object ID or an object kind outside the range 0 through 4 prevents import of the batch.

The producer signals that writing has stopped. The runtime driver can acknowledge the handoff even if it cannot open the section. A successful acknowledgment supplies no event count and makes no guarantee of delivery to a particular client. See [early launch and boot event processing](wesp_elam_architecture.md).

### Stored rule format

The store uses length-delimited records. A six-byte header contains a two-byte tag and a four-byte payload length. A filter record with version tag zero has fields for the diagram, predicates, and options. The diagram contains a node vector and a root index.

| Stored node | Tag | Payload bytes | Encoded bytes including a four-byte element length and the six-byte header |
| --- | --- | --- | --- |
| Terminal | 1 | 1 for the Boolean value | 11 |
| Decision | 2 | 12 for the decision data | 22 |

Two terminal nodes and one decision node occupy 44 encoded bytes before the enclosing vector header. They occupy three 16-byte slots after decoding. Evaluation uses 32-byte nodes and a 272-byte stride between predicates. The evaluator interprets node offset 8 as a Boolean for a terminal or a predicate index for a decision.

The same distinction applies to updates. The public rule update entry is 24 bytes. A stored element has its own length. The rule update layout cannot serve as a parser for the persisted store.

## Rule layout

`ESP_RULE_DESCRIPTOR` occupies 1,128 bytes. Offsets are relative to the start of the descriptor. A pointer to a nested configuration identifies a separate allocation. Adding the size of that allocation to the descriptor would give the wrong stride for an array.

| Byte Offset | Size | `ESP_RULE_DESCRIPTOR` Field | Type | Binary and SDK Semantics |
| --- | --- | --- | --- | --- |
| `+0` | 16 bytes | `RuleId` | `GUID` | Rule identifier. `GUID_NULL` instructs `espclient.dll` to generate a random `GUID` via `UuidCreate` (accepting both `RPC_S_OK` `0` and `RPC_S_UUID_LOCAL_ONLY` `1824`). |
| `+16` | 8 bytes | `OrderGroup` | `UINT64` | Ascending intra-client evaluation precedence (ignored on subrules). Ties preserve insertion order in `wesp.sys`, though SDK ordering is unspecified. |
| `+24` | 4 bytes | `Lifetime` | `ESP_RULE_LIFETIME` | `1` lasts for the client session. `2` lasts for the boot session. `3` persists across boots. `4` enables early policy for eligible registry and boot-driver events. Zero fails validation. Tier 1 permits only `1`. |
| `+28` | 4 bytes | `RuleFlags` | `ESP_RULE_FLAGS` | `0` sets no flags. `0x1` disables the rule. `0x2` records the client on a pre-operation match so a completion rule for that client can run. |
| `+32` | 4 bytes | `EventType` | `ESP_EVENT_TYPE` | Sparse active event ID (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`). Bytes `+36..+39` are 4 bytes of alignment padding. |
| `+40` | 64 bytes | `RuleConfig.EventConfig` | `ESP_EVENT_CONFIG` | `+40 Filter`, `+48 ContextConfig` (16 bytes: `+48 UpdatesCount`, `+56 Updates`), `+64 PropertiesCount`, `+72 Properties`, `+80 BindingsCount`, `+88 Bindings`, `+96 EventTypeConfig` (`const void*` to `ESP_<EVENT>_CONFIG` or `NULL`). `ESP_EVENT_CONFIG` has no `IncludeInNotification` field. |
| `+104` | 56 bytes | `RuleConfig.ClientConfig` | `ESP_CLIENT_CONFIG` | `+104 Filter`, `+112 ContextConfig` (16 bytes), `+128 PropertiesCount`, `+136 Properties`, `+144 BindingsCount`, `+152 Bindings`. |
| `+160` | 520 bytes | `RuleConfig.CurrentThreadConfig` | `ESP_THREAD_CONFIG` | Configuration and filter over `PsGetCurrentThread`. |
| `+680` | 392 bytes | `RuleConfig.CurrentProcessConfig` | `ESP_PROCESS_CONFIG` | Configuration and filter over `PsGetCurrentProcess`. |
| `+1072` | 16 bytes | `RuleConfig.ExtensionsCount` (`+1072`, 4 bytes + 4 bytes pad) / `Extensions` (`+1080`, 8 bytes) | `UINT32` + `const ESP_RULE_CONFIG_EXTENSION*` | Reserved. The library ignores both fields in this build. |
| `+1088` | 16 bytes | `EventModify` | `ESP_EVENT_MODIFY` | `+1088 Type` (`ESP_EVENT_MODIFY_TYPE` `0..4`), `+1092 DataSize` (`UINT32`), `+1096 Data` (`const void*`). |
| `+1104` | 4 bytes | `Action` | `ESP_RULE_ACTION` | Action 1 through 9. Bytes 1108 through 1111 provide alignment padding. |
| `+1112` | 16 bytes | `u` | Action union | Action-dependent tail across `+1112..+1127` (`Notify`, `NotifyOnCompletion`, `Allow`, `Block`, or `MatchSubrules`). |

The configuration starts at offset 40. The event-specific configuration pointer at 96 selects one of the [46 event layouts](#event-configuration-and-parameter-layouts). An object configuration can supply its own property list and filter. A child included in a notification also needs its enclosing object to be included.

### Update operations

The batch must contain at least one entry. `ESP_RULE_UPDATE_FLAGS_NONE` (0) leaves existing rules in place except for the requested changes. `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (1) requests replacement of the existing rule set. The batch flags have a different scope from `ESP_RULE_FLAGS_DISABLED` (1) and `ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION` (2) on a single rule.

The 24-byte `ESP_RULE_UPDATE_ENTRY` has a four-byte operation at offset 0 and an eight-byte aligned union at offset 8. The union carries a rule handle or a 16-byte rule GUID.

| Value | Operation | Input at offset 8 |
| --- | --- | --- |
| 1 | `ESP_RULE_UPDATE_TYPE_ADD` | Rule handle |
| 2 | `ESP_RULE_UPDATE_TYPE_ADD_OR_REPLACE` | Rule handle |
| 3 | `ESP_RULE_UPDATE_TYPE_REMOVE` | Rule GUID |
| 4 | `ESP_RULE_UPDATE_TYPE_ENABLE` | Rule GUID |
| 5 | `ESP_RULE_UPDATE_TYPE_DISABLE` | Rule GUID |

`EspCreateRule` constructs a local rule. `EspUpdateRules` submits a batch for validation and installation. Closing a local rule handle releases that handle. Removing an installed rule requires a policy operation or expiration of its lifetime.

### Rule actions

The SDK action and the encoded action use different numbers. The request kind for a rule update is always 0. An encoded action is a field within the submitted rule.

| `ESP_RULE_ACTION` | Encoded action | Action data at bytes 1112 through 1127 | Capability and access | Effect |
| --- | --- | --- | --- | --- |
| `1 = ESP_RULE_ACTION_NOTIFY` | `0` | `+1112 u.Notify.AsyncEventQueue` (non-`NULL`) | `MONITOR` (`0x01`), Both tiers | Queue a notification, apply context updates and any permitted modification, then end evaluation for this client. |
| `2 = ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `1` | `+1112 u.NotifyOnCompletion.AsyncEventQueue` (non-`NULL`) | `NOTIFY_ON_COMPLETION` (`0x08`), Both tiers | Notify after the operation if a pre-operation rule for the same client matched with flag `0x2`. |
| `3 = ESP_RULE_ACTION_NO_NOTIFY` | `6` | Unused | `MONITOR` (`0x01`), Both tiers | Apply context updates, bindings, and any permitted modification. End evaluation for this client without a notification. |
| `4 = ESP_RULE_ACTION_IGNORE` | `2` | Unused | `MONITOR` (`0x01`), Both tiers | End evaluation for this client without updating context or queuing a notification. |
| `5 = ESP_RULE_ACTION_BLOCK` | `3` | `+1112 u.Block.Reason` (`1..5`), `+1120 u.Block.AsyncEventQueue` (optional) | `BLOCK` (`0x02`), Tier 0 (`Full`) | Block the operation and stop evaluation across clients. Reasons 1 through 3 apply at run time. Reasons 4 and 5 apply to early launch. A queue is optional. |
| `6 = ESP_RULE_ACTION_ALLOW` | `4` | `+1112 u.Allow.AsyncEventQueue` (optional) | `ALLOW` (`0x04`), Tier 0 (`Full`) | End evaluation for this client. A lower-altitude client can still block the operation. A queue is optional. |
| `7 = ESP_RULE_ACTION_MATCH_SUBRULES` | `7` | `+1112 u.MatchSubrules.SubrulesCount` (`>= 1`), `+1120 u.MatchSubrules.Subrules` (`const ESP_RULE*`) | `MONITOR` (`0x01`), Both tiers | Evaluate at least one child in array order. Each child must have the same event type and effective lifetime as its parent. A child cannot be added as a top-level rule. |
| `8 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `5` | Unused | `MONITOR` (`0x01`), Both tiers | Apply context updates, bindings, any permitted modification, and the completion flag. Continue with the next rule for this client. |
| `9 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `8` | Unused | `MONITOR` (`0x01`), Both tiers | Apply context updates and continue with the next sibling. Valid only within a subrule list. |

A pre-operation match with flag `0x2` records the client for completion. A completion rule must belong to the same client. The completion rule identifies the notification queue. An allow action ends the current client's evaluation. Another client can still block the operation.

## Enforcement and dispositions

A valid block needs full access, a block-capable event, a compatible reason, and a matching rule that evaluation reaches. A notification queue is optional for this action. The client can request a plain block with modification type zero, size zero, and a null data pointer.

### Block reasons

The encoded reason index is one less than the public reason. The first three reasons select runtime status values. The final two select boot classifications. The callback can translate a selected status before returning it to Windows.

| `ESP_BLOCK_REASON` (`+1112`) | Encoded index | Runtime `NTSTATUS` (`!= 9000`) | Win32 / HRESULT Equivalence | Event `9000` (`BOOT_LOAD_DRIVER`) Effect |
| --- | --- | --- | --- | --- |
| `1` (`ESP_BLOCK_REASON_VIRUS_INFECTED`) | `0` | `0xC0000906` (`STATUS_VIRUS_INFECTED`) | `ERROR_VIRUS_INFECTED` (`0x800700E1`) | Invalid for early launch |
| `2` (`ESP_BLOCK_REASON_ACCESS_DENIED`) | `1` | `0xC0000022` (`STATUS_ACCESS_DENIED`) | `ERROR_ACCESS_DENIED` (`0x80070005`) | Invalid for early launch |
| `3` (`ESP_BLOCK_REASON_NOT_FOUND`) | `2` | `0xC0000225` (`STATUS_NOT_FOUND`) | `ERROR_NOT_FOUND` (`0x80070490`) | Invalid for early launch |
| `4` (`ESP_BLOCK_REASON_BAD_IMAGE`) | `3` | Invalid for runtime rules | Does not apply | `BdCbClassificationBadImage` (2). Windows applies its boot policy. |
| `5` (`ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL`) | `4` | Invalid for runtime rules | Does not apply | `BdCbClassificationBadCriticalImage` (3). Windows also considers whether the driver is boot critical. |

### Effect by event family

| Family | Event Types | Capability Bits | Native `BLOCK` (`Action = 5`) and `EventModify` Behavior on Build `10.0.29712.1013` |
| --- | --- | --- | --- |
| Thread & Process Exit / Image Load | `1..3`, `1001..1002` | `0x01` | Monitor only. These callbacks have no veto status. |
| Process Create | `1000` | `0x03` | A block sets `PS_CREATE_NOTIFY_INFO.CreationStatus` and prevents creation. |
| File Create | `2000` | `0x1B` | Native `Action = 5` (`Reason 1..3`) completes pre-create with `FLT_PREOP_COMPLETE`. Non-blocking rules also support `EventModify.Type = 3` (`ESP_FO_CREATE_MODIFY`, Tier 0 only). |
| File Open | `2001` | `0x03` | The post-create callback can call `FltCancelFileOpen` after a successful open. It reports the selected failure status. |
| File Read & Write | `2002`, `2003` | `0x0B` | Native `Action = 5` (`Reason 1..3`) completes pre-read / pre-write with `FLT_PREOP_COMPLETE`. |
| File Cleanup & Unlock | `2004`, `3009` | `0x09` | Monitoring and completion only. The block bit is clear. |
| Section Sync Pre-Create | `3000` | `0x0B` | The section synchronization callback reports `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) for a block, regardless of the runtime reason. |
| Filesystem Operations | `3001..3006`, `3008` | `0x0B` | Native `Action = 5` (`Reason 1..3`) fails query/set info, set security, directory query, FSCTL, set EA, and byte-range lock in pre-operation callbacks with the Filesystem Disposition Table status (`0xC0000906` / `0xC0000022` / `0xC0000225`). |
| File Query-Open | `3007` | `0x19` | A block is unavailable. Modification type 4 can veto binding through `ECP_TYPE_VETO_BINDING`. The callback can return `FLT_PREOP_DISALLOW_FSFILTER_IO`. |
| KTM Commit & Rollback | `3010`, `3011` | `0x01` | Monitor only. Neither transaction event advertises the block bit. |
| Volume Mount & FSCTL | `4000`, `4002` | `0x0B` | A block fails the mount or file system control request. If `SL_ALLOW_RAW_MOUNT` is set, a blocked mount reports `STATUS_UNRECOGNIZED_VOLUME`. Mount has no target file object. Requesting that object prevents notification construction. |
| Volume Dismount | `4001` | `0x01` | Monitor-only (`0x02` clear). |
| Named Pipe & Mailslot Create | `5000`, `6000` | `0x0B` | With stream context support, a post-create block calls `FltCancelFileOpen`, clears the information field, and returns the selected status. |
| Registry Pre-Operations | `7000..7014` | `0x1B` (`7000..7001`), `0x0B` (`7002..7014`) | The registry callback returns the selected failure status directly to Configuration Manager for all 15 operations. |
| Object Handle Create & Duplicate | `8000`, `8001` | `0x19` | Block is unavailable. Modification types 1 and 2 can remove requested access rights during handle creation and duplication, respectively. |
| Boot Driver Load | `9000` | `0x07` | Supports `Action = 5` (`Reason 4..5` only) and `Action = 6` (`ALLOW`, `0x04`). Enforcement requires `Lifetime = 4` (`PERSISTED_EARLY_BOOT`) during boot. |

### File creation and opening

An `IRP_MJ_CREATE` request can reach both policy checks. Before the file system processes the request, event 2000 can block it. If the request continues, the driver can report a correlated completion for event 2000. The driver then checks eligible successful opens under event 2001. Both events expose the create disposition as a filter input.

The open check requires a successful status other than `STATUS_REPARSE`. On the ordinary stream path, the file system must support stream contexts. The driver also checks for a non-null second file system context pointer on the file object or a volume open recorded during pre-create. The [event model](wesp_event_model.md#create-and-open) distinguishes this check from a WESP completion rule.

The pre-create provider selects one of five eight-byte entries. The low 32 bits contain the result 1. The high 32 bits hold the status. Indices 0 through 4 select `0xC0000906`, `0xC0000022`, `0xC0000225`, `0xC0000022`, and `0xC0000022`, respectively. An out-of-range index selects zero. The last two slots do not authorize boot-only reasons in a runtime rule.

The wrapper translates its own result separately. The numbers below are local to that translation. They are neither SDK action numbers nor Filter Manager return values.

| Result | Filter Manager outcome | Completion context |
| --- | --- | --- |
| 0 | Invalid state | No normal return |
| 1 | `FLT_PREOP_COMPLETE` after checking the status for `STATUS_PENDING` | Clear |
| 2 | `FLT_PREOP_DISALLOW_FASTIO` | Clear |
| 3 | `FLT_PREOP_PENDING` | Clear |
| 4 | `FLT_PREOP_SUCCESS_WITH_CALLBACK` | Retain |
| 5 | `FLT_PREOP_SUCCESS_NO_CALLBACK` | Clear |
| 6 | `FLT_PREOP_SYNCHRONIZE` | Retain |
| 7 | `FLT_PREOP_DISALLOW_FSFILTER_IO` | Clear |

The create continuation uses result 6. A block after a successful open can cancel the open, clear the information count, set the failure status, and release tracking state. This timing differs from a refusal before creation.

### Modifications

| Type | Event | Effect |
| --- | --- | --- |
| 0 | Any otherwise valid rule | No modification |
| 1 | 8000 | Modify requested handle access on creation |
| 2 | 8001 | Modify requested handle access on duplication |
| 3 | 2000 | Modify requested file access during creation |
| 4 | 3007 | Veto binding during query-open |

Access modification applies the set bits before the clear bits. A bit present in both masks ends up clear. File creation (2000) accepts both a block and an access modification. If the driver blocks creation, the modified access mask cannot grant an open. A binding veto affects the query-open path. A subsequent create request is a separate operation.

## Filters and comparisons

A typed filter selects an object family and a property. An untyped filter compares a field in a configuration. The field determines which comparison types are valid. The [property catalog](#property-catalog) lists the comparison type separately from the returned variant.

### Filter constructors

| Filter type | Public constructor | Target Domain / Schema Family |
| --- | --- | --- |
| `1` | `EspCreateFilter(ComparisonType, Comparison, &Filter)` | Untyped value/field filter (`PropertyId == 0`, bound to `ESP_*_CONFIG.Filter` slots including `ESP_PATH_CONFIG`) |
| `2` | `EspCreateClientFilter` | `Client` (`ESP_CLIENT_PROPERTY_ID`, 1 property + `CONTEXT_KEY`) |
| `3` | `EspCreateEventFilter` | `Event` (`ESP_EVENT_PROPERTY_ID`, 3 properties + `CONTEXT_KEY`) |
| `4` | `EspCreateThreadFilter` | `Thread` (`ESP_THREAD_PROPERTY_ID`, 11 properties + `CONTEXT_KEY`) |
| `5` | `EspCreateProcessFilter` | `Process` (`ESP_PROCESS_PROPERTY_ID`, 23 properties + `CONTEXT_KEY`) |
| `6` | `EspCreateFileFilter` | `File` (`ESP_FILE_PROPERTY_ID`, 18 properties + `CONTEXT_KEY`) |
| `7` | `EspCreateFileObjectFilter` | `FileObject` (`ESP_FILE_OBJECT_PROPERTY_ID`, 28 properties + `CONTEXT_KEY`) |
| `8` | `EspCreateFileStreamFilter` | `FileStream` (`ESP_FILE_STREAM_PROPERTY_ID`, 4 properties + `CONTEXT_KEY`) |
| `9` | `EspCreateVolumeFilter` | `Volume` (`ESP_VOLUME_PROPERTY_ID`, 16 properties + `CONTEXT_KEY`) |
| `10` | `EspCreateDiskFilter` | `Disk` (`ESP_DISK_PROPERTY_ID`, 13 properties + `CONTEXT_KEY`) |
| `11` | `EspCreateRegistryKeyFilter` | `RegistryKey` (`ESP_REGISTRY_KEY_PROPERTY_ID`, 4 properties + `CONTEXT_KEY`) |
| `12` | `EspCreateRegistryKeyObjectFilter` | `RegistryKeyObject` (`ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `13` | *(Unexported in `espclient.dll`)* | Network connection. No public constructor in this build. |
| `14` | `EspCreateDesktopFilter` | `Desktop` (`ESP_DESKTOP_PROPERTY_ID`, 1 property + `CONTEXT_KEY`) |
| `15` | `EspCreateKtmTransactionFilter` | `KtmTransaction` (`ESP_KTM_TRANSACTION_PROPERTY_ID`, 3 properties + `CONTEXT_KEY`) |
| `16` | `EspCreatePipeFilter` | `Pipe` (`ESP_PIPE_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `17` | `EspCreateMailslotFilter` | `Mailslot` (`ESP_MAILSLOT_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `18` | `EspCreateTokenFilter` | `Token` (`ESP_TOKEN_PROPERTY_ID`, 12 properties + `CONTEXT_KEY`, property 1 returns `E_NOTIMPL` when used as a filter) |

The binary AND, OR, and XOR constructors require two non-null operands. Typed operands must belong to the same object family. Untyped operands must use the same comparison type. Negation takes one operand. Conditions on different objects belong in their respective configuration slots.

The client compiles predicates into a reduced ordered binary decision diagram. Equivalent subgraphs can share a node. The evaluator starts at the root and follows one branch per decision until a terminal supplies the result. A missing value can prevent a leaf from matching even when the property ID is valid.

### Comparison layouts

The following sizes and offsets describe the public comparison structures on x64. A binding key selects a value captured during evaluation. A collection handle selects a set of values.

| ID | `ESP_COMPARISON_TYPE` | Struct (`esptypes.h`) | `sizeof` | Field Offsets, Operators, and Constraints |
| --- | --- | --- | --- | --- |
| `1` | `CONTEXT_KEY` | `ESP_CONTEXT_KEY_COMPARISON` | 64 bytes | `+0 ComparisonType`: `1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER` (`+8..+63`), `4 = STRING` (`+8..+39`), `5 = BINARY` (`+8..+55`). Requires `PropertyId = 0x80000000 \| key` on a typed `EspCreate<Object>Filter` call. Restricted clients receive an error (`0x80070057`). |
| `2` | `BOOL` | `ESP_BOOL_COMPARISON` | 16 bytes | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 ESP_VALUE_SOURCE_TYPE SourceType` (`1 = RAW` `BOOL` at `+8`, `2 = BINDING_KEY` `UINT64` at `+8`). |
| `3` | `INTEGER` | `ESP_INTEGER_COMPARISON` | 56 bytes | `+0 ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = LESS_THAN`, `4 = LESS_THAN_OR_EQUALS`, `5 = GREATER_THAN`, `6 = GREATER_THAN_OR_EQUALS`, `7 = ARE_ALL_FLAGS_SET`, `8 = ARE_ALL_FLAGS_CLEAR`, `9 = IS_ANY_FLAG_SET`, `10 = IS_ANY_FLAG_CLEAR`, `11 = IS_IN_COLLECTION`. `+8..+23 ESP_NUMERICAL_TRANSFORM_LIST LhsTransformList`, `+24`: `ESP_COLLECTION` (`INTEGER=1`, for `11`) or `ESP_INTEGER_VALUE_SOURCE` (`+24 SourceType`, `+32..+47 TransformList`, `+48 Raw/BindingKey`). |
| `4` | `STRING` (`ESP_COMPARISON_TYPE_STRING`) | `ESP_STRING_COMPARISON` | 32 bytes | `+0 ESP_STRING_COMPARISON_TYPE ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`. `+8`: `ESP_COLLECTION` (`STRING=2`, for `4`) or `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, **`+12 BOOL CaseSensitive`** [`1` = case-sensitive, `0` = case-insensitive], `+16..+31 ESP_UNICODE_STRING Raw` or `UINT64 BindingKey`, the comparison requires a non-null buffer even for an empty string). |
| `5` | `STRING_LIST` | `ESP_STRING_LIST_COMPARISON` | 40 bytes | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**, `+8..+39 ESP_STRING_COMPARISON String`. |
| `6` | `BINARY` | `ESP_BINARY_COMPARISON` | 48 bytes | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`), `+4 UINT32 LhsOffset`, `+8 UINT32 LhsLength` (`0` = to end), `+16`: `ESP_COLLECTION` (`BINARY=3`, for `3`) or `ESP_BINARY_VALUE_SOURCE` (`+16 SourceType`, `+20 Offset`, `+24 Length`, `+32..+47 ESP_BUFFER Raw` or `UINT64 BindingKey`). |
| `7` | `EA_LIST` | `ESP_EA_LIST_COMPARISON` | 104 bytes | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**, `+8..+55 ESP_BINARY_COMPARISON EaName`, `+56..+103 ESP_BINARY_COMPARISON EaValue`. |
| `8` | `ECP_LIST` | `ESP_ECP_LIST_COMPARISON` | 120 bytes | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**, `+8..+55 ESP_BINARY_COMPARISON Ecp` (16-byte `GUID`), `+56..+71 ESP_BOOL_COMPARISON IsFromUserMode`, `+72..+119 ESP_BINARY_COMPARISON Contents`. |
| `9` | `BYTE_RANGE` | `ESP_BYTE_RANGE_COMPARISON` | 24 bytes | `+0 ComparisonType`: `1 = SUBSET` (`LHS` subset of `RHS`), `2 = INTERSECTING`, `3 = DISJOINT`, `+8 UINT64 Offset`, `+16 UINT64 Length` (`> 0` and non-overflow validated in `wesp.sys`, `espclient.dll` copies `Offset`/`Length` verbatim). |
| `10` | `REG_DATA` | `ESP_REG_DATA_COMPARISON` | 64 bytes | `+0 ComparisonType`: `1 = INTEGER` (`+8..+63`), `2 = STRING` (`+8..+39`), `3 = BINARY` (`+8..+55`). |
| `11` | `SID` | `ESP_SID_COMPARISON` | 16 bytes | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`), `+4 ESP_SID_FORMAT Format`: `1 = BINDING_KEY` (`UINT64` at `+8`), `2 = RAW` (`const SID*` at `+8`), `3 = SDDL` (`PCWSTR` at `+8`, parsed via `ConvertStringSidToSidW`). |
| `12` | `TOKEN_GROUPS` | `ESP_TOKEN_GROUPS_COMPARISON` | 80 bytes | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**, `+8..+23 ESP_SID_COMPARISON SidComparison`, `+24..+79 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `13` | `TOKEN_PRIVILEGES` | `ESP_TOKEN_PRIVILEGES_COMPARISON` | 112 bytes | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**, `+8..+55 ESP_BINARY_COMPARISON LuidComparison` (8-byte `LUID`), `+56..+111 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `14` | `PATH` | `ESP_PATH_COMPARISON` | 40 bytes | **`+0 ESP_PATH_FORMAT Format`** (`1 = ESP_PATH_FORMAT_DOS`, `2 = ESP_PATH_FORMAT_NT`), `+8..+39 ESP_STRING_COMPARISON Comparison`. Valid only on untyped `EspCreateFilter` (`ESP_PATH_CONFIG.Filter`). |
| `15` | `NETWORK_IP_ADDRESS` | `ESP_NETWORK_IP_ADDRESS_COMPARISON` | 56 bytes | `+0 ComparisonType`: `1 = INCLUDES` (20 bytes `ESP_NETWORK_IP_ADDRESS`: `1=IPV4`, `2=IPV6`), `2 = RANGE` (44 bytes `ESP_NETWORK_IP_ADDRESS_RANGE`: `1=SPAN`, `2=SUBNET`), `3 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_BINARY = 3`** containing 4-byte `IN_ADDR` or 16-byte `IN6_ADDR` buffers). |
| `16` | `NETWORK_PORT` | `ESP_NETWORK_PORT_COMPARISON` | 16 bytes | `+0 ComparisonType`: `1 = EQUALS` (`UINT16 Port`, host byte order), `2 = NOT_EQUALS` (`UINT16 Port`), `3 = RANGE` (`UINT16 StartPort`, `UINT16 EndPort` inclusive, host byte order), `4 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_INTEGER = 1`** containing host-order `UINT64` ports). |
| `17` | `MEMORY_ADDRESS_BASIC` | `ESP_MEMORY_ADDRESS_BASIC_COMPARISON` | 448 bytes | Eight contiguous 56-byte `ESP_INTEGER_COMPARISON` fields: `+0 BaseAddress`, `+56 AllocationBase`, `+112 AllocationProtect`, **`+168 PartitionId`**, `+224 RegionSize`, `+280 State`, `+336 Protect`, `+392 Type`. |
| `18` | `SECURITY_DESCRIPTOR` | `ESP_SECURITY_DESCRIPTOR_COMPARISON` | 80 bytes | `+0..+15 ESP_SID_COMPARISON Owner`, `+16..+31 ESP_SID_COMPARISON PrimaryGroup`, `+32..+79 ESP_BINARY_COMPARISON Raw`. (`ESP_SECURITY_DESCRIPTOR_FORMAT` in `esptypes.h` is unused by this structure.) |

### Numeric transforms

Each `ESP_NUMERICAL_TRANSFORM` occupies 16 bytes. The type starts at offset 0 and the unsigned 64-bit operand starts at offset 8. The transform list applies in order.

| Type | Operation | Constraint |
| --- | --- | --- |
| 1, 2, 3 | Add, subtract, multiply | Arithmetic wraps at 64 bits |
| 4, 5 | Unsigned divide, remainder | The divisor must be nonzero |
| 6, 7, 8 | Bitwise AND, OR, XOR | Operates on the current value and operand |
| 9 | Bitwise complement | Inverts the current value |

For a mask comparison, operator 7 requires every selected bit to be set. Operator 8 requires every selected bit to be clear. Operators 9 and 10 require at least one selected bit to be set or clear, respectively. A zero mask satisfies 7 and 8 and fails 9 and 10.

### String patterns

The matching unit is one UTF-16 code unit. A supplementary character occupies two units. A separator can be a backslash or a forward slash.

- `*` matches zero or more units, including separators.
- `*{0}` stays within one path component. A decimal bound from 0 through 65,535 limits how many separators the wildcard can cross.
- `?` matches one unit, including a separator.
- `|` escapes the next pattern character. For example, `||` matches a vertical bar and `|*` matches an asterisk. A trailing escape or a malformed bound returns `E_INVALIDARG`.

`EspStringMatchesPattern` compares case sensitively. A string comparison in a rule carries a separate case-sensitivity flag at offset 12. The matcher compiles patterns into a trie and a nondeterministic finite automaton.

### Configuration records

The sizes below describe individual configuration records. The process configuration rejects flags outside the low five bits. The flags for matching any parent and matching all parents cannot be combined. Thread, token, file object, file stream, disk, and transaction configurations accept only the low flag bit.

| # | `ESP_*_CONFIG` Struct | `sizeof` | Field Layout (`offset` : `type` `name`) |
| --- | --- | --- | --- |
| `1` | `ESP_INTEGER_CONFIG` | 16 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `2` | `ESP_BOOL_CONFIG` | 16 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `3` | `ESP_STRING_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4 bytes pad) |
| `4` | `ESP_BINARY_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4 bytes pad) |
| `5` | `ESP_PATH_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter` (`ESP_COMPARISON_TYPE_PATH = 14`), `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification`, `+20 ESP_PATH_FORMAT NotificationFormat` (`1=DOS` or `2=NT` when included, `0` when excluded) |
| `6` | `ESP_BYTE_RANGE_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 OffsetBindingKey`, `+16 UINT64 LengthBindingKey` |
| `7` | `ESP_SID_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4 bytes pad) |
| `8` | `ESP_SECURITY_DESCRIPTOR_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4 bytes pad) |
| `9` | `ESP_MEMORY_ADDRESS_BASIC_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4 bytes pad) |
| `10` | `ESP_NETWORK_IP_ADDRESS_CONFIG` | 8 bytes | `+0 ESP_FILTER Filter` |
| `11` | `ESP_NETWORK_PORT_CONFIG` | 8 bytes | `+0 ESP_FILTER Filter` |
| `12` | `ESP_EA_LIST_CONFIG` | 16 bytes | `+0 ESP_FILTER Filter`, `+8 BOOL IncludeInNotification`, `+12 BOOL IncludeEaValueBuffers` (requires `+8 == TRUE`) |
| `13` | `ESP_ECP_DESCRIPTOR_CONFIG` | 24 bytes | `+0 GUID Ecp`, `+16 BOOL IncludeInNotification`, `+20 BOOL IncludeEcpContext` (4-byte aligned) |
| `14` | `ESP_ECP_LIST_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT32 DescriptorsCount`, `+16 const ESP_ECP_DESCRIPTOR_CONFIG* Descriptors` |
| `15` | `ESP_REG_DATA_CONFIG` | 24 bytes | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 ESP_BINDING_KEY_DATA_TYPE BindingKeyDataType` (`0=NONE, 1=INTEGER, 2=STRING, 3=BINARY`), `+20 BOOL IncludeInNotification` |
| `16` | `ESP_REG_VALUE_QUERY_CONFIG` | 64 bytes | `+0 ESP_INTEGER_CONFIG DataTypeConfig` (16 bytes), `+16 ESP_INTEGER_CONFIG DataSizeConfig` (16 bytes), `+32 ESP_REG_DATA_CONFIG DataConfig` (24 bytes), `+56 BOOL IncludeInNotification` (`+60` 4 bytes pad, the library consults only `+56` and never reads child `DataConfig.IncludeInNotification` at `+52`) |
| `17` | `ESP_REMOTE_CLIENT_CONFIG` | 88 bytes | `+0 IsPresentConfig` (16 bytes), `+16 ShareNameConfig` (24 bytes), `+40 UserSidConfig` (24 bytes), `+64 IpAddressConfig` (8 bytes), `+72 PortConfig` (8 bytes), `+80 BOOL IncludeInNotification` (`+84` 4 bytes pad) |
| `18` | `ESP_ACCESS_STATE_CONFIG` | 152 bytes | `+0 FlagsConfig` (16 bytes), `+16 RemainingDesiredAccessConfig` (16 bytes), `+32 PreviouslyGrantedAccessConfig` (16 bytes), `+48 OriginalGrantedAccessConfig` (16 bytes), `+64 SecurityDescriptorConfig` (24 bytes), `+88 SubjectTokenConfig` (64 bytes `ESP_TOKEN_CONFIG`) |
| `19` | `ESP_IO_OPERATION_CONFIG` | 1,384 bytes | `+0 IoFlagsConfig` (16 bytes), `+16 RequestorThreadConfig` (520 bytes), `+536 RequestorProcessConfig` (392 bytes), `+928 TargetFileObjectConfig` (392 bytes), `+1320 IrpFlagsConfig` (16 bytes), `+1336 OperationFlagsConfig` (16 bytes), `+1352 RequestorModeIsKernelModeConfig` (16 bytes), `+1368 IoPriorityHintConfig` (16 bytes) |

## Collections

A collection holds one type of value. The 28-byte `ESP_COLLECTION_DESCRIPTOR` contains the GUID at 0, type at 16, lifetime at 20, and string flags at 24. The string flags select case sensitivity (`0x1`) and pattern support (`0x2`). They are cleared for other collection types.

The type values below depend on the operation. A create request and an update for the same collection can use different encodings.

| Public `ESP_COLLECTION_TYPE` | Create request (kind 17) | Update request (kind 20) |
| --- | --- | --- |
| `1 = INTEGER` | `2` | `2` |
| `2 = STRING` | `0` | `1` |
| `3 = BINARY` | `1` | `0` |

| Type | Maximum per entry | Aggregate input limit | Membership comparisons |
| --- | --- | --- | --- |
| Integer | One unsigned 64-bit value | 13,107,200 values | Integer and network port |
| String | 32,767 UTF-16 code units | 100 MiB of UTF-16 data | String, including patterns when enabled |
| Binary | 1 MiB | 100 MiB of data | Binary and IP address |

These limits apply to each collection separately. They measure payload and exclude storage overhead. A network port uses a host-order integer. Address membership uses four bytes for IPv4 and sixteen for IPv6.

## Context keys

A context key identifies data attached to a client or an event object. A key must be less than `0x80000000`. The property ID for that key sets the high bit. The same numeric key can identify separate values on different objects.

The `ESP_CONTEXT_KEY_UPDATE` structure occupies 40 bytes. Kinds 1 and 14 update object and client context, respectively.

| Offset | Type & Field | Values / Constraints |
| :---: | :--- | :--- |
| `+0` | `UINT32 ContextKey` | `< 0x80000000` |
| `+4` | `ESP_CONTEXT_KEY_LIFETIME Lifetime` | `1 = CLIENT_SESSION`, `2 = BOOT_SESSION` (no persisted lifetime) |
| `+8` | `ESP_CONTEXT_KEY_UPDATE_TYPE UpdateType` | `1 = CREATE`, `2 = CREATE_OR_REPLACE`, `3 = CREATE_IF_NOT_FOUND`, `4 = REMOVE`, `5 = MODIFY` |
| `+12` | `UINT32 Flags` | `0` |
| `+16` | `ESP_NUMERICAL_TRANSFORM_TYPE TransformType` | `1..9` when `UpdateType == 5`, else `0` |
| `+20` | `ESP_CONTEXT_KEY_VALUE_TYPE ValueType` | `1 = INTEGER`, `2 = STRING`, `3 = BINARY`, `4 = BINDING_KEY` (rule `ESP_CONTEXT_KEY_CONFIG` only) |
| `+24..+39` | `Value` | Union payload |

The returned `ESP_CONTEXT_KEY_INFO` record occupies 32 bytes. The key, lifetime, and value type start at offsets 0, 4, and 8. The value occupies bytes 16 through 31. An absent key can return `ERROR_NOT_FOUND` (`0x80070490`). A context-key comparison uses `ESP_COMPARISON_TYPE_CONTEXT_KEY`. A query returns `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO`.

## Object identity and lifetime

An event identifies an occurrence. An event object identifies an entity involved in that occurrence. A notification ID identifies an outstanding delivery. None of these values substitutes for the close key of an independent object reference.

A notification contains views into its storage. A separately created reference holds an object beyond the lifetime of a view. A property query returns its own allocation. A retained reference does not keep every property available after the underlying entity exits.

### Object reference inputs

An `ESP_EVENT_OBJECT_REF` owns a reference. `EspGetEventObjectFromReference` supplies the borrowed `ESP_EVENT_OBJECT` view used by property queries. Keep the reference alive while using the view.

Request kind 3 carries an encoded selector from 0 through 14. The selector identifies the input representation. It differs from the type of object returned and the family used to query it.

| Encoded selector | Input | Key bytes before serialization |
| --- | --- | --- |
| 0 | Event object ID, including promotion of a view or duplication | 8 |
| 1, 2 | Process or thread ID | 4 |
| 3, 5 | File or stream path | 16 |
| 4 | Volume GUID and file ID | 32 |
| 6 | Volume GUID, file ID, and stream name | 48 |
| 7 | Volume GUID | 16 |
| 8, 9, 10, 11 | Disk, pipe, mailslot, or registry path | 16 |
| 12, 13 | Process or thread ID for a token | 4 |
| 14 | Desktop handle | 8 |

A path key describes a string. Its size excludes the referenced text. The driver returns 32 bytes with a close key at 0, a client slot at 8, the object ID at 16, and a type at 24. Kind 4 releases the reference by close key.

| Object / scope kind | Out-of-Band `EspCreate*Reference*` Input | Live Property Query Export | Binary and SDK Contract Notes |
| --- | --- | --- | --- |
| `Process` (`2`) | `UINT32 ProcessId` (`!= 0`) | `EspQueryProcessProperties` | Tier 1 permits IDs 1 through 21. IDs 22 and 23 require tier 0. |
| `Thread` (`1`) | `UINT32 ThreadId` (`!= 0`) | `EspQueryThreadProperties` | The library translates the system-thread and host-silo property selectors for kind 6. Use the public IDs in filters and queries. |
| `Token` (`14`) | `UINT32 ProcessId` (`ProcessToken`) or `UINT32 ThreadId` (`ThreadToken`) | `EspQueryTokenProperties` | `EspCreateThreadTokenReference` requires an active impersonation token. `Token:1` (`DEFAULT_DACL`) is queryable here. |
| `File` (`3`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` (`ById`) | `EspQueryFileProperties` | Supply a volume GUID and `ExtendedFileIdType` (2). The file constructor checks the type without checking the descriptor size. |
| `FileObject` (`4`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryFileObjectProperties` | No standalone path constructor. A view can come from an I/O or process notification. |
| `FileStream` (`5`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` + `PCWSTR` (`ById`) | `EspQueryFileStreamProperties` | Use an extended file ID and supply the stream name without a leading colon. |
| `Volume` (`6`) | `const GUID* VolumeGuid` | `EspQueryVolumeProperties` | Mounted Filter Manager volume `GUID`. |
| `Disk` (`7`) | `const ESP_PATH* DiskPath` (a 24-byte `ESP_PATH`) | `EspQueryDiskProperties` | The driver resolves a mounted volume path and calls `FltGetDiskDeviceObject`. A physical drive path can return `0x80070015`. |
| `RegistryKey` (`8`) | `const ESP_PATH* KeyPath` (`1=DOS` `HKLM\...` or `2=NT` `\REGISTRY\...`) | `EspQueryRegistryKeyProperties` | Accepts `ESP_PATH_FORMAT_NT` (`2`) and `ESP_PATH_FORMAT_DOS` (`1`, restricted to `HKLM` and `HKU` prefixes during path conversion, other DOS prefixes fail with `0x800700A1`). |
| `RegistryKeyObject` (`9`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryRegistryKeyObjectProperties` | Bound to an open registry key object in `7000..7014` notifications. |
| `Desktop` (`10`) | `PCWSTR DesktopName` | `EspQueryDesktopProperties` | The library opens the named desktop with `OpenDesktopW` and closes the temporary handle after the request. |
| `KtmTransaction` (`11`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryKtmTransactionProperties` | Bound to transacted file/registry or `3010..3011` KTM notifications. |
| `Pipe` (`12`) | `const ESP_PATH* PipePath` (`1=DOS` or `2=NT`) | `EspQueryPipeProperties` | Named pipe server/client endpoint reference. |
| `Mailslot` (`13`) | `const ESP_PATH* MailslotPath` (`1=DOS` or `2=NT`) | `EspQueryMailslotProperties` | The lookup requires `FO_MAILSLOT`. A different object type returns `STATUS_OBJECT_TYPE_MISMATCH` (`0xC0000024`). |
| `Client` *(scope)* | `ESP_CLIENT` session handle | `EspQueryClientProperties` | First argument is `ESP_CLIENT` directly rather than `ESP_EVENT_OBJECT`. |
| `Event` *(scope)* | *(No reference or live query export)* | *(Rule `EventConfig.Properties` only)* | `EspIsEventPropertySupported` checks IDs 1 through 3. There is no live event query. |

### Object layouts

The configuration describes the requested data. The information record describes the returned view. Sizes and offsets refer to x64.

| `ESP_EVENT_OBJECT_TYPE` | `ESP_*_CONFIG` (`sizeof`) | `ESP_*_INFO` (`sizeof`) | Kind 3 selectors and other sources |
| --- | --- | --- | --- |
| `1 = THREAD` | `ESP_THREAD_CONFIG` (520 bytes: `+64 Token`, `+128 OwningProcess`) | `ESP_THREAD_INFO` (40 bytes: `+24 Token*`, `+32 OwningProcess*`) | `Selector 2` (`TID`), `Selector 0` (`ById`), notifications |
| `2 = PROCESS` | `ESP_PROCESS_CONFIG` (392 bytes: `+64 Token`, `+128 ImageFile`, `+384 Parent*`) | `ESP_PROCESS_INFO` (48 bytes: `+24 Token*`, `+32 ImageFile*`, `+40 Parent*`) | `Selector 1` (`PID`), `Selector 0` (`ById`), notifications |
| `3 = FILE` | `ESP_FILE_CONFIG` (192 bytes: `+64 Volume`) | `ESP_FILE_INFO` (32 bytes: `+24 Volume*`) | `Selector 3` (`ByPath`), `Selector 4` (`ById`), `Selector 0` |
| `4 = FILE_OBJECT` | `ESP_FILE_OBJECT_CONFIG` (392 bytes: `+64 Tx`, `+128 TargetType`, `+136 TargetUnion`) | `ESP_FILE_OBJECT_INFO` (48 bytes: `+24 Tx*`, `+32 TargetType`, `+40 TargetUnion*`) | Notification view + `Selector 0` (`ById`) while live |
| `5 = FILE_STREAM` | `ESP_FILE_STREAM_CONFIG` (256 bytes: `+64 File`) | `ESP_FILE_STREAM_INFO` (32 bytes: `+24 File*`) | `Selector 5` (`ByPath`), `Selector 6` (`ById`), `Selector 0` |
| `6 = VOLUME` | `ESP_VOLUME_CONFIG` (128 bytes: `+64 Disk`) | `ESP_VOLUME_INFO` (32 bytes: `+24 Disk*`) | `Selector 7` (`GUID`), `Selector 0` (`ById`), notifications |
| `7 = DISK` | `ESP_DISK_CONFIG` (64 bytes) | `ESP_DISK_INFO` (24 bytes) | `Selector 8` (`DiskPath`), `Selector 0` (`ById`), notifications |
| `8 = REGISTRY_KEY` | `ESP_REGISTRY_KEY_CONFIG` (64 bytes) | `ESP_REGISTRY_KEY_INFO` (24 bytes) | `Selector 11` (`KeyPath`), `Selector 0` (`ById`), notifications |
| `9 = REGISTRY_KEY_OBJECT` | `ESP_REGISTRY_KEY_OBJECT_CONFIG` (192 bytes: `+64 Key`, `+128 Tx`) | `ESP_REGISTRY_KEY_OBJECT_INFO` (40 bytes: `+24 Key*`, `+32 Tx*`) | Notification view + `Selector 0` (`ById`) while live |
| `10 = DESKTOP` | `ESP_DESKTOP_CONFIG` (64 bytes) | `ESP_DESKTOP_INFO` (24 bytes) | `Selector 14` (`OpenDesktopW` `HDESK`), `Selector 0`, `8000..8001` |
| `11 = KTM_TRANSACTION` | `ESP_KTM_TRANSACTION_CONFIG` (64 bytes) | `ESP_KTM_TRANSACTION_INFO` (24 bytes) | Notification view + `Selector 0` (`ById`) while live |
| `12 = PIPE` | `ESP_PIPE_CONFIG` (64 bytes) | `ESP_PIPE_INFO` (24 bytes) | `Selector 9` (`PipePath`), `Selector 0`, `5000` notifications |
| `13 = MAILSLOT` | `ESP_MAILSLOT_CONFIG` (64 bytes) | `ESP_MAILSLOT_INFO` (24 bytes) | `Selector 10` (`MailslotPath`), `Selector 0`, `6000` notifications |
| `14 = TOKEN` | `ESP_TOKEN_CONFIG` (64 bytes) | `ESP_TOKEN_INFO` (24 bytes) | `Selector 12` (`ProcessToken`), `Selector 13` (`ThreadToken`), `Selector 0` |

### File objects and named pipes

A pipe creation (5000) and an open of an existing pipe (2001) reach different event paths. For an open, file object property 28 describes the target object type. The pipe value is 3. The filter takes an integer comparison. The property result uses variant 32.

| Representation | Target selector | Selected data |
| --- | --- | --- |
| `ESP_FILE_OBJECT_CONFIG` | Offset 128 | Union at 136 |
| `ESP_FILE_OBJECT_INFO` | Offset 32 | Pointer at 40 |

The selector values are 0 for no target, 1 for a stream, 2 for a volume, 3 for a pipe, and 4 for a mailslot. A file stream describes the stream. A file object describes a particular open. A file identifies the underlying file.

### Reference errors

| Condition | Status |
| --- | --- |
| Unknown process or thread ID | `STATUS_INVALID_CID` |
| Unknown event-object ID or close key | `STATUS_NOT_FOUND` |
| Object type mismatch on open | `STATUS_OBJECT_TYPE_MISMATCH` |
| Short reply buffer (driver requires 32 bytes) | `STATUS_BUFFER_TOO_SMALL` |
| Thread with no impersonation token | `0xC000005C` |
| Null process primary token | `STATUS_INVALID_HANDLE` |
| Pipe path missing an accepted prefix (`\\.\pipe\` or `\Device\NamedPipe\`) | `STATUS_OBJECT_NAME_INVALID` |
| Request kind `3` at restricted tier | `STATUS_ACCESS_DENIED` |
| Request kind `3` on a non-session connection | `STATUS_INVALID_PORT_HANDLE` |
| Invalid key size, odd path length in bytes, or a required nonzero GUID set to zero | `E_INVALIDARG` before transmission |

## Notification layout

The Filter Manager receive buffer, public notification, and versioned data have different origins. The receive uses a 16-byte Filter Manager header followed by a 4,096-byte inline region. The first 120 bytes of that region form the WESP header. The 32-byte public notification starts eight bytes into this header, at offset 24 in the receive allocation.

| Public structure | Offset | Field | Width in bytes |
| --- | --- | --- | --- |
| `ESP_EVENT_NOTIFICATION` | 0 | Queue GUID | 16 |
| | 16 | Version 1 | 4 plus 4 padding |
| | 24 | Notification data pointer | 8 |
| `ESP_EVENT_NOTIFICATION_DATA_V1` | 0 | Event ID | 8 |
| | 8 | Rule GUID | 16 |
| | 24 | Rule action | 4 |
| | 28 | Flags, including the disconnected bit `0x1` | 4 |
| | 32 | Current thread | 40 |
| | 72 | Current process | 48 |
| | 120 | Event type | 4 plus 4 padding |
| | 128 | Client property query | 16 |
| | 144 | Event property query | 16 |
| | 160 | Event parameters pointer | 8 |

A 24-byte relocation record has an object flag at 0, a pointer slot offset at 8, and a target offset at 16. The client resolves offsets into addresses in the inline or overflow storage. Object records also receive the client association. A copied pointer becomes invalid when the owning storage is released or reused.

### Event queue descriptor

The 32-byte `ESP_EVENT_QUEUE_DESCRIPTOR` defines a queue independently of the listener.

| Offset | SDK field | Meaning |
| --- | --- | --- |
| 0 | `QueueId` | A zero GUID requests a generated identifier. |
| 16 | `QueueType` | `ESP_EVENT_QUEUE_TYPE_ASYNC` (1) |
| 20 | `Lifetime` | 1 for client session, 2 for boot session, 3 for persisted |
| 24 | `MaxCapacityBytes` | Zero selects the default capacity of 100 MiB. |
| 28 | `NotificationVersion` | `ESP_EVENT_NOTIFICATION_VERSION_1` (1) |

The optional state callback receives a separate four-byte state. `ESP_EVENT_QUEUE_STATE_FULL` (1) indicates saturation. `ESP_EVENT_QUEUE_STATE_MEMORY_THRESHOLD_EXCEEDED` (2) reports high usage. `ESP_EVENT_QUEUE_STATE_RECOVERED` (3) reports recovery at the lower threshold.

For an I/O completion port, `ESP_IOCP_COMPLETION_KEY_NOTIFICATION` (0) accompanies a public notification pointer and a byte count of 32. `ESP_IOCP_COMPLETION_KEY_TEARDOWN` (1) accompanies a null pointer and zero bytes. The application owns the duplicate completion port handle.

### Delivery and completion

```mermaid
sequenceDiagram
    participant A as Application
    participant L as Client library
    participant D as Driver
    A->>L: Arm a receive
    L->>D: Post the receive
    D-->>L: Deliver the inline record
    opt Overflow length is positive
        L->>D: Request remaining payload (28)
        D-->>L: Return payload bytes
    end
    L-->>A: Present the decoded notification
    A->>L: Complete the notification
    L->>D: Acknowledge delivery (2)
    D-->>L: Release the delivery charge
    A->>L: Rearm or free the buffer
```

The queue charges 4,096 bytes plus 65,536 bytes for each additional allocation unit. It accounts for the charge when it queues the event. A successful send alone does not release the charge. If completion arrives while the worker is sending, the handler can wait for the worker and repeat the lookup.

An application must distinguish a posted receive from an available buffer. The application reuses a buffer only after completing its notification. Disconnect cancels outstanding receives and drains work. If outstanding work requires a drain wait, the five-minute budget applies to that wait. Expiry triggers a fail-fast termination. The [client guide](wesp_client_architecture.md) describes the ownership rules for callbacks and completion ports.

## Event catalog

The 46 active event types use sparse public IDs. The dense slot indexes the corresponding counter. `ESP_EVENT_TYPE_NONE` occupies slot zero and identifies no operation. The application supplies the public ID when constructing a rule.

| Dense | Sparse | Symbolic Identifier | Subsystem | Description |
| --- | --- | --- | --- | --- |
| 0 | `0` | `ESP_EVENT_TYPE_NONE` | Core | Null or uninitialized event record. |
| 1 | `1` | `ESP_EVENT_TYPE_THREAD_CREATE` | Thread | Creation of an execution thread. |
| 2 | `2` | `ESP_EVENT_TYPE_THREAD_START` | Thread | Initial execution phase of a thread. |
| 3 | `3` | `ESP_EVENT_TYPE_THREAD_TERMINATE` | Thread | Termination and exit cleanup of a thread. |
| 4 | `1000` | `ESP_EVENT_TYPE_PROCESS_CREATE` | Process | Creation of a new user-mode process. |
| 5 | `1001` | `ESP_EVENT_TYPE_PROCESS_TERMINATE` | Process | Process exit and rundown. |
| 6 | `1002` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE` | Process | Executable image or module mapping into process memory. |
| 7 | `2000` | `ESP_EVENT_TYPE_FO_CREATE` | File Object | File object creation callback. |
| 8 | `2001` | `ESP_EVENT_TYPE_FO_OPEN` | File Object | File object open callback. |
| 9 | `2002` | `ESP_EVENT_TYPE_FO_READ` | File Object | Read dispatch against an open file object. |
| 10 | `2003` | `ESP_EVENT_TYPE_FO_WRITE` | File Object | Write dispatch against an open file object. |
| 11 | `2004` | `ESP_EVENT_TYPE_FO_CLEANUP` | File Object | Cleanup processing for a file object handle. |
| 12 | `3000` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION` | Filesystem | Creation of a memory-mapped section backed by a file. |
| 13 | `3001` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION` | Filesystem | File metadata and attribute queries. |
| 14 | `3002` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION` | Filesystem | Modification of file metadata, disposition, or names. |
| 15 | `3003` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY` | Filesystem | Modification of security descriptors (DACL, SACL, Owner). |
| 16 | `3004` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` | Filesystem | Directory enumeration requests. |
| 17 | `3005` | `ESP_EVENT_TYPE_FS_FSCTL_FILE` | Filesystem | Filesystem control (FSCTL) operations. |
| 18 | `3006` | `ESP_EVENT_TYPE_FS_SET_EA` | Filesystem | Application of Extended Attributes to files. |
| 19 | `3007` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE` | Filesystem | Fast-path query open operations. |
| 20 | `3008` | `ESP_EVENT_TYPE_FS_LOCK_FILE` | Filesystem | Acquisition of byte-range locks on a file. |
| 21 | `3009` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE` | Filesystem | Release of byte-range locks on a file. |
| 22 | `3010` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT` | Transaction | Commit phase of a Kernel Transaction Manager transaction. |
| 23 | `3011` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK` | Transaction | Rollback phase of a KTM transaction. |
| 24 | `4000` | `ESP_EVENT_TYPE_VOLUME_MOUNT` | Volume | Mounting of a filesystem volume. |
| 25 | `4001` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT` | Volume | Dismounting of a filesystem volume. |
| 26 | `4002` | `ESP_EVENT_TYPE_VOLUME_FSCTL` | Volume | Volume-targeted filesystem control operations. |
| 27 | `5000` | `ESP_EVENT_TYPE_PIPE_CREATE` | IPC | Creation of a named pipe instance. |
| 28 | `6000` | `ESP_EVENT_TYPE_MAILSLOT_CREATE` | IPC | Creation of a mailslot endpoint. |
| 29 | `7000` | `ESP_EVENT_TYPE_REG_CREATE_KEY` | Registry | Registry key creation. |
| 30 | `7001` | `ESP_EVENT_TYPE_REG_OPEN_KEY` | Registry | Registry key open operation. |
| 31 | `7002` | `ESP_EVENT_TYPE_REG_DELETE_KEY` | Registry | Registry key deletion. |
| 32 | `7003` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY` | Registry | Registry value writing or modification. |
| 33 | `7004` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY` | Registry | Deletion of a registry value. |
| 34 | `7005` | `ESP_EVENT_TYPE_REG_RENAME_KEY` | Registry | Renaming of a registry key. |
| 35 | `7006` | `ESP_EVENT_TYPE_REG_REPLACE_KEY` | Registry | Hive key replacement. |
| 36 | `7007` | `ESP_EVENT_TYPE_REG_RESTORE_KEY` | Registry | Registry hive restoration from backup file. |
| 37 | `7008` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY` | Registry | Security descriptor modification on a registry key. |
| 38 | `7009` | `ESP_EVENT_TYPE_REG_QUERY_KEY` | Registry | Registry key metadata query. |
| 39 | `7010` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY` | Registry | Querying data from a registry value. |
| 40 | `7011` | `ESP_EVENT_TYPE_REG_SAVE_KEY` | Registry | Saving a registry hive to disk. |
| 41 | `7012` | `ESP_EVENT_TYPE_REG_LOAD_KEY` | Registry | Dynamically mounting a registry hive. |
| 42 | `7013` | `ESP_EVENT_TYPE_REG_ENUM_KEY` | Registry | Enumerating subkeys under a registry key. |
| 43 | `7014` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY` | Registry | Enumerating values under a registry key. |
| 44 | `8000` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE` | Handle | Handle creation for process, thread, or desktop objects. |
| 45 | `8001` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE` | Handle | Handle duplication between process contexts. |
| 46 | `9000` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` | System | Driver initialization during boot sequence. |

### Event capabilities

`EspGetEventCapabilities` returns a four-byte mask for the event type. The same mask applies across clients. Access checks and validation can narrow what a particular rule can do.

| `ESP_EVENT_CAPABILITIES` Bit | Value | Gated Action / Feature | Validation and scope |
| --- | --- | --- | --- |
| `ESP_EVENT_CAPABILITIES_MONITOR` | `0x01` | `NOTIFY` (`1`), `NO_NOTIFY` (`3`), `IGNORE` (`4`), `MATCH_SUBRULES` (`7`), `CONTINUE_*` (`8..9`) | Monitoring is available for all 46 active events. |
| `ESP_EVENT_CAPABILITIES_BLOCK` | `0x02` | `ESP_RULE_ACTION_BLOCK` (`5`, wire action `3`) | The driver checks the block bit. Full access is required. |
| `ESP_EVENT_CAPABILITIES_ALLOW` | `0x04` | `ESP_RULE_ACTION_ALLOW` (`6`, wire action `4`) | Only boot-driver load advertises this bit. The full-access rule validator does not require the bit for an allow action. |
| `ESP_EVENT_CAPABILITIES_NOTIFY_ON_COMPLETION` | `0x08` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` (`2`, wire action `1`) | The driver checks the completion bit. The pre-operation rule must also request completion. |
| `ESP_EVENT_CAPABILITIES_MODIFY` | `0x10` | `ESP_EVENT_MODIFY` (`Type 1..4`) | The rule validator accepts modifications for 8000, 8001, 2000, and 3007. The advertised mask alone does not establish support. |

| Static `caps` | Sparse `ESP_EVENT_TYPE` Set |
| --- | --- |
| `0x01` | `1`, `2`, `3`, `1001`, `1002`, `3010`, `3011`, `4001` (8 events) |
| `0x03` | `1000`, `2001` (2 events) |
| `0x07` | `9000` (1 event) |
| `0x09` | `2004`, `3009` (2 events) |
| `0x0B` | `2002`, `2003`, `3000..3006`, `3008`, `4000`, `4002`, `5000`, `6000`, `7002..7014` (27 events) |
| `0x19` | `3007`, `8000`, `8001` (3 events) |
| `0x1B` | `2000`, `7000`, `7001` (3 events) |

The block bit appears on 33 event types, including boot-driver load. The modification bit appears on six. Only four have a supported nonzero modification type. Registry create and open advertise the bit but have no matching modification type in this build.

### Event configuration and parameter layouts

All offsets are decimal bytes on x64. Configuration offsets start at the input record. Parameter offsets start at the output record. A field with the same purpose can occupy a different position in each record. The modification column gives a type number. Zero means no supported nonzero type.

Many file system events embed the following operation records. The configuration reserves space for nested objects. The returned operation contains pointers to the views.

| `ESP_IO_OPERATION_CONFIG` (1,384 bytes) | `ESP_IO_OPERATION` (48 bytes) |
| --- | --- |
| `+0` `IoFlagsConfig` (16 bytes) | `+0` `IoFlags` (4 bytes + 4 bytes pad: `0x1 = IRP`, `0x2 = FAST_IO`) |
| `+16` `RequestorThreadConfig` (520 bytes) | `+8` `RequestorThread*` (8 bytes) |
| `+536` `RequestorProcessConfig` (392 bytes) | `+16` `RequestorProcess*` (8 bytes) |
| `+928` `TargetFileObjectConfig` (392 bytes) | `+24` `TargetFileObject*` (8 bytes) |
| `+1320` `IrpFlagsConfig` (16 bytes) | `+32` `IrpFlags` (4 bytes) |
| `+1336` `OperationFlagsConfig` (16 bytes) | `+36` `OperationFlags` (`UINT8` + 3 bytes pad) |
| `+1352` `RequestorModeIsKernelModeConfig` (16 bytes) | `+40` `RequestorModeIsKernelMode` (4 bytes) |
| `+1368` `IoPriorityHintConfig` (16 bytes) | `+44` `IoPriorityHint` (4 bytes) |

The two rightmost columns below give the total size followed by each field offset. Prefix the event name with `ESP_` and append `_CONFIG` or `_PARAMETERS` to identify the corresponding SDK layout.

| Sparse ID | `ESP_EVENT_TYPE` | Capability mask | Modification type | `ESP_<EVENT>_CONFIG` (`sizeof` & Field Offsets) | `ESP_<EVENT>_PARAMETERS` (`sizeof` & Field Offsets) |
| --- | --- | --- | --- | --- | --- |
| `1` | `THREAD_CREATE` | `0x01` | `0` | 536 bytes: `+0 ThreadConfig` (520 bytes), `+520 FlagsConfig` (16 bytes) | 48 bytes: `+0 Thread` (40 bytes), `+40 Flags` (4 bytes `0x1=REMOTE` + 4 bytes pad) |
| `2` | `THREAD_START` | `0x01` | `0` | 520 bytes: `+0 ThreadConfig` (520 bytes) | 40 bytes: `+0 Thread` (40 bytes) |
| `3` | `THREAD_TERMINATE` | `0x01` | `0` | 520 bytes: `+0 ThreadConfig` (520 bytes) | 40 bytes: `+0 Thread` (40 bytes) |
| `1000` | `PROCESS_CREATE` | `0x03` | `0` | 1,328 bytes: `+0 ProcessConfig` (392 bytes), `+392 FileObjectConfig` (392 bytes), `+784 OriginalCommandLineConfig` (24 bytes), `+808 CreatingThreadConfig` (520 bytes) | 152 bytes: `+0 Process` (48 bytes), `+48 FileObject` (48 bytes), `+96 OriginalCommandLine` (16 bytes), `+112 CreatingThread` (40 bytes) |
| `1001` | `PROCESS_TERMINATE` | `0x01` | `0` | 392 bytes: `+0 ProcessConfig` (392 bytes) | 48 bytes: `+0 Process` (48 bytes) |
| `1002` | `PROCESS_LOAD_IMAGE` | `0x01` | `0` | 880 bytes: `+0 ProcessConfig` (392 bytes), `+392 ImageFileConfig` (392 bytes), `+784 ImageBaseConfig` (16 bytes), `+800 ImageBaseBasicConfig` (24 bytes), `+824 ImageBaseMappedFilePathConfig` (24 bytes `ESP_PATH_CONFIG`), `+848 ImageSizeConfig` (16 bytes), `+864 PropertiesConfig` (16 bytes) | 152 bytes: `+0 Process` (48 bytes), `+48 ImageFile` (48 bytes), `+96 ImageBase` (`UINT64`), `+104 ImageBaseBasic*` (8 bytes), `+112 ImageBaseMappedFilePath` (a 24-byte `ESP_PATH`), `+136 ImageSize` (`UINT64`), `+144 Properties` (4 bytes + 4 bytes pad) |
| `2000` | `FO_CREATE` | `0x1B` | `3` | 1,760 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 DesiredAccessConfig` (16 bytes), `+1400 CreateOptionsConfig` (16 bytes), `+1416 CreateDispositionConfig` (16 bytes), `+1432 FileAttributesConfig` (16 bytes), `+1448 ShareAccessConfig` (16 bytes), `+1464 AllocationSizeConfig` (16 bytes), `+1480 EcpListConfig` (24 bytes), `+1504 RemoteClientConfig` (88 bytes), `+1592 AccessStateConfig` (152 bytes), `+1744 CreateOutcomeConfig` (16 bytes, completion-only) | 184 bytes: `+0 Operation` (48 bytes), `+48 DesiredAccess` (4 bytes), `+52 CreateOptions` (4 bytes), `+56 CreateDisposition` (4 bytes), `+60 FileAttributes` (2 bytes), `+62 ShareAccess` (2 bytes), `+64 AllocationSize` (8 bytes), `+72 EcpList` (16 bytes), `+88 RemoteClient` (56 bytes), `+144 AccessState` (32 bytes), `+176 CreateOutcomeIsPresent` (4 bytes), `+180 CreateOutcome` (4 bytes) |
| `2001` | `FO_OPEN` | `0x03` | `0` | 1,728 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 DesiredAccessConfig` (16 bytes), `+1400 CreateOptionsConfig` (16 bytes), `+1416 CreateDispositionConfig` (16 bytes), `+1432 FileAttributesConfig` (16 bytes), `+1448 ShareAccessConfig` (16 bytes), `+1464 EcpListConfig` (24 bytes), `+1488 RemoteClientConfig` (88 bytes), `+1576 AccessStateConfig` (152 bytes) | 168 bytes: `+0 Operation` (48 bytes), `+48 DesiredAccess` (4 bytes), `+52 CreateOptions` (4 bytes), `+56 CreateDisposition` (4 bytes), `+60 FileAttributes` (2 bytes), `+62 ShareAccess` (2 bytes), `+64 EcpList` (16 bytes), `+80 RemoteClient` (56 bytes), `+136 AccessState` (32 bytes) |
| `2002` | `FO_READ` | `0x0B` | `0` | 1,408 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 ReadRangeConfig` (24 bytes) | 64 bytes: `+0 Operation` (48 bytes), `+48 ReadRange` (16 bytes `ESP_BYTE_RANGE`) |
| `2003` | `FO_WRITE` | `0x0B` | `0` | 1,448 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 WriteRangeConfig` (24 bytes), `+1408 WriteBufferSizeConfig` (16 bytes), `+1424 WriteBufferConfig` (24 bytes) | 80 bytes: `+0 Operation` (48 bytes), `+48 WriteRange` (16 bytes), `+64 WriteBufferSize` (4 bytes + 4 bytes pad), `+72 WriteBuffer*` (8 bytes, up to 64 KiB) |
| `2004` | `FO_CLEANUP` | `0x09` | `0` | 1,384 bytes: `+0 OperationConfig` (1,384 bytes) | 48 bytes: `+0 Operation` (48 bytes) |
| `3000` | `FS_CREATE_FILE_SECTION` | `0x0B` | `0` | 1,432 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 PageProtectionConfig` (16 bytes), `+1400 FlagsConfig` (16 bytes), `+1416 DesiredReadAlignmentConfig` (16 bytes) | 64 bytes: `+0 Operation` (48 bytes), `+48 PageProtection` (4 bytes), `+52 Flags` (4 bytes), `+56 DesiredReadAlignment` (4 bytes + 4 bytes pad) |
| `3001` | `FS_QUERY_FILE_INFORMATION` | `0x0B` | `0` | 1,400 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 InformationClassConfig` (16 bytes) | 56 bytes: `+0 Operation` (48 bytes), `+48 InformationClass` (4 bytes + 4 bytes pad) |
| `3002` | `FS_SET_FILE_INFORMATION` | `0x0B` | `0` | 1,864 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 InformationClassConfig` (16 bytes), `+1400 ParentOfTargetConfig` (392 bytes `ESP_FILE_OBJECT_CONFIG`), `+1792 ReplaceIfExistsConfig` (16 bytes), `+1808 AdvanceOnlyConfig` (16 bytes), `+1824 InformationBufferSizeConfig` (16 bytes), `+1840 InformationBufferConfig` (24 bytes) | 128 bytes: `+0 Operation` (48 bytes), `+48 InformationClass` (4 bytes + 4 bytes pad), `+56 ParentOfTarget` (48 bytes), `+104 ReplaceIfExists` (4 bytes), `+108 AdvanceOnly` (4 bytes), `+112 InformationBufferSize` (4 bytes + 4 bytes pad), `+120 InformationBuffer*` (8 bytes) |
| `3003` | `FS_SET_FILE_SECURITY` | `0x0B` | `0` | 1,424 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 SecurityInformationConfig` (16 bytes), `+1400 SecurityDescriptorConfig` (24 bytes) | 64 bytes: `+0 Operation` (48 bytes), `+48 SecurityInformation` (4 bytes + 4 bytes pad), `+56 SecurityDescriptor*` (8 bytes) |
| `3004` | `FS_QUERY_DIRECTORY_INFORMATION` | `0x0B` | `0` | 1,424 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 FileNameMatchConfig` (24 bytes), `+1408 InformationClassConfig` (16 bytes) | 72 bytes: `+0 Operation` (48 bytes), `+48 FileNameMatch` (16 bytes), `+64 InformationClass` (4 bytes + 4 bytes pad) |
| `3005` | `FS_FSCTL_FILE` | `0x0B` | `0` | 1,440 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 ControlCodeConfig` (16 bytes), `+1400 InputBufferSizeConfig` (16 bytes), `+1416 InputBufferConfig` (24 bytes) | 64 bytes: `+0 Operation` (48 bytes), `+48 ControlCode` (4 bytes), `+52 InputBufferSize` (4 bytes), `+56 InputBuffer*` (8 bytes) |
| `3006` | `FS_SET_EA` | `0x0B` | `0` | 1,400 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 ExtendedAttributesConfig` (16 bytes `ESP_EA_LIST_CONFIG`) | 64 bytes: `+0 Operation` (48 bytes), `+48 ExtendedAttributes` (16 bytes `ESP_EA_LIST`) |
| `3007` | `FS_QUERY_OPEN_FILE` | `0x19` | `4` | 1,416 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 InformationClassConfig` (16 bytes), `+1400 IsBindLinkConfig` (16 bytes) | 56 bytes: `+0 Operation` (48 bytes), `+48 InformationClass` (4 bytes), `+52 IsBindLink` (4 bytes `BOOL`) |
| `3008` | `FS_LOCK_FILE` | `0x0B` | `0` | 1,848 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 LockRangeConfig` (24 bytes), `+1408 KeyConfig` (16 bytes), `+1424 ProcessConfig` (392 bytes), `+1816 FailImmediatelyConfig` (16 bytes), `+1832 ExclusiveLockConfig` (16 bytes) | 128 bytes: `+0 Operation` (48 bytes), `+48 LockRange` (16 bytes), `+64 Key` (4 bytes + 4 bytes pad), `+72 Process` (48 bytes), `+120 FailImmediately` (4 bytes), `+124 ExclusiveLock` (4 bytes) |
| `3009` | `FS_UNLOCK_FILE` | `0x09` | `0` | 1,832 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 UnlockTypeConfig` (16 bytes), `+1400 LockRangeConfig` (24 bytes), `+1424 KeyConfig` (16 bytes), `+1440 ProcessConfig` (392 bytes) | 128 bytes: `+0 Operation` (48 bytes), `+48 UnlockType` (4 bytes `1=BY_RANGE, 2=BY_KEY, 3=ALL` + 4 bytes pad), `+56 LockRange` (16 bytes), `+72 Key` (4 bytes + 4 bytes pad), `+80 Process` (48 bytes) |
| `3010` | `KTM_TRANSACTION_COMMIT` | `0x01` | `0` | 64 bytes: `+0 TransactionConfig` (64 bytes `ESP_KTM_TRANSACTION_CONFIG`, no `OperationConfig`) | 24 bytes: `+0 Transaction` (24 bytes `ESP_KTM_TRANSACTION_INFO`, no `Operation`) |
| `3011` | `KTM_TRANSACTION_ROLLBACK` | `0x01` | `0` | 64 bytes: `+0 TransactionConfig` (64 bytes, no `OperationConfig`) | 24 bytes: `+0 Transaction` (24 bytes, no `Operation`) |
| `4000` | `VOLUME_MOUNT` | `0x0B` | `0` | 1,528 bytes: `+0 OperationConfig` (1,384 bytes, keep `TargetFileObjectConfig.IncludeInNotification` at `+960` set to `0` because a mount has no target file object), `+1384 VolumeConfig` (128 bytes), `+1512 DeviceTypeConfig` (16 bytes) | 88 bytes: `+0 Operation` (48 bytes), `+48 Volume` (32 bytes `ESP_VOLUME_INFO`), `+80 DeviceType` (4 bytes + 4 bytes pad) |
| `4001` | `VOLUME_DISMOUNT` | `0x01` | `0` | 128 bytes: `+0 VolumeConfig` (128 bytes, no `OperationConfig`) | 32 bytes: `+0 Volume` (32 bytes, no `Operation`) |
| `4002` | `VOLUME_FSCTL` | `0x0B` | `0` | 1,568 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 VolumeConfig` (128 bytes), `+1512 ControlCodeConfig` (16 bytes), `+1528 InputBufferSizeConfig` (16 bytes), `+1544 InputBufferConfig` (24 bytes) | 96 bytes: `+0 Operation` (48 bytes), `+48 Volume` (32 bytes), `+80 ControlCode` (4 bytes), `+84 InputBufferSize` (4 bytes), `+88 InputBuffer*` (8 bytes) |
| `5000` | `PIPE_CREATE` | `0x0B` | `0` | 1,680 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 PipeConfig` (64 bytes), `+1448 DesiredAccessConfig` (16 bytes), `+1464 CreateOptionsConfig` (16 bytes), `+1480 ShareAccessConfig` (16 bytes), `+1496 NamedPipeTypeConfig` (16 bytes), `+1512 ReadModeConfig` (16 bytes), `+1528 AccessStateConfig` (152 bytes) | 128 bytes: `+0 Operation` (48 bytes), `+48 Pipe` (24 bytes), `+72 DesiredAccess` (4 bytes), `+76 CreateOptions` (4 bytes), `+80 ShareAccess` (2 bytes + 2 bytes pad), `+84 NamedPipeType` (4 bytes), `+88 ReadMode` (4 bytes + 4 bytes pad), `+96 AccessState` (32 bytes) |
| `6000` | `MAILSLOT_CREATE` | `0x0B` | `0` | 1,648 bytes: `+0 OperationConfig` (1,384 bytes), `+1384 MailslotConfig` (64 bytes), `+1448 DesiredAccessConfig` (16 bytes), `+1464 CreateOptionsConfig` (16 bytes), `+1480 ShareAccessConfig` (16 bytes), `+1496 AccessStateConfig` (152 bytes) | 120 bytes: `+0 Operation` (48 bytes), `+48 Mailslot` (24 bytes), `+72 DesiredAccess` (4 bytes), `+76 CreateOptions` (4 bytes), `+80 ShareAccess` (2 bytes + 6 bytes pad), `+88 AccessState` (32 bytes) |
| `7000` | `REG_CREATE_KEY` | `0x1B` | `0` | 384 bytes: `+0 RegistryKeyConfig` (64 bytes), `+64 CreateOptionsConfig` (16 bytes), `+80 ClassConfig` (24 bytes), `+104 SecurityDescriptorConfig` (24 bytes), `+128 DesiredAccessConfig` (16 bytes), `+144 GrantedAccessConfig` (16 bytes, completion-only), `+160 Wow64FlagsConfig` (16 bytes), `+176 AttributesConfig` (16 bytes), `+192 ResultObjectConfig` (192 bytes, completion-only) | 112 bytes: `+0 RegistryKey` (24 bytes), `+24 CreateOptions` (4 bytes + 4 bytes pad), `+32 Class` (16 bytes), `+48 SecurityDescriptor*` (8 bytes), `+56 DesiredAccess` (4 bytes), `+60 GrantedAccess` (4 bytes), `+64 Wow64Flags` (4 bytes), `+68 Attributes` (4 bytes), `+72 ResultObject` (40 bytes) |
| `7001` | `REG_OPEN_KEY` | `0x1B` | `0` | 336 bytes: `+0 RegistryKeyConfig` (64 bytes), `+64 OptionsConfig` (16 bytes), `+80 DesiredAccessConfig` (16 bytes), `+96 GrantedAccessConfig` (16 bytes, completion-only), `+112 Wow64FlagsConfig` (16 bytes), `+128 AttributesConfig` (16 bytes), `+144 ResultObjectConfig` (192 bytes, completion-only) | 88 bytes: `+0 RegistryKey` (24 bytes), `+24 Options` (4 bytes), `+28 DesiredAccess` (4 bytes), `+32 GrantedAccess` (4 bytes), `+36 Wow64Flags` (4 bytes), `+40 Attributes` (4 bytes + 4 bytes pad), `+48 ResultObject` (40 bytes) |
| `7002` | `REG_DELETE_KEY` | `0x0B` | `0` | 192 bytes: `+0 RegistryKeyObjectConfig` (192 bytes) | 40 bytes: `+0 RegistryKeyObject` (40 bytes) |
| `7003` | `REG_SET_VALUE_KEY` | `0x0B` | `0` | 344 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 ValueNameConfig` (24 bytes), `+216 OldDataConfig` (64 bytes `ESP_REG_VALUE_QUERY_CONFIG`), `+280 NewDataConfig` (64 bytes) | 88 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 ValueName` (16 bytes), `+56 OldData` (16 bytes `ESP_REG_VALUE_QUERY`), `+72 NewData` (16 bytes) |
| `7004` | `REG_DELETE_VALUE_KEY` | `0x0B` | `0` | 280 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 ValueNameConfig` (24 bytes), `+216 DataConfig` (64 bytes) | 72 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 ValueName` (16 bytes), `+56 Data` (16 bytes) |
| `7005` | `REG_RENAME_KEY` | `0x0B` | `0` | 216 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 NewNameConfig` (24 bytes) | 56 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 NewName` (16 bytes) |
| `7006` | `REG_REPLACE_KEY` | `0x0B` | `0` | 240 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 OldFilePathConfig` (24 bytes `ESP_PATH_CONFIG`), `+216 NewFilePathConfig` (24 bytes) | 88 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 OldFilePath` (a 24-byte `ESP_PATH`), `+64 NewFilePath` (24 bytes) |
| `7007` | `REG_RESTORE_KEY` | `0x0B` | `0` | 600 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 FileConfig` (392 bytes), `+584 FlagsConfig` (16 bytes) | 96 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 File` (48 bytes), `+88 Flags` (4 bytes + 4 bytes pad) |
| `7008` | `REG_SET_KEY_SECURITY` | `0x0B` | `0` | 232 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 SecurityInformationConfig` (16 bytes), `+208 SecurityDescriptorConfig` (24 bytes) | 56 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 SecurityInformation` (4 bytes + 4 bytes pad), `+48 SecurityDescriptor*` (8 bytes) |
| `7009` | `REG_QUERY_KEY` | `0x0B` | `0` | 208 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 InformationClassConfig` (16 bytes) | 48 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 InformationClass` (4 bytes + 4 bytes pad) |
| `7010` | `REG_QUERY_VALUE_KEY` | `0x0B` | `0` | 232 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 ValueNameConfig` (24 bytes), `+216 InformationClassConfig` (16 bytes) | 64 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 ValueName` (16 bytes), `+56 InformationClass` (4 bytes + 4 bytes pad) |
| `7011` | `REG_SAVE_KEY` | `0x0B` | `0` | 600 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 FileConfig` (392 bytes), `+584 FormatConfig` (16 bytes) | 96 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 File` (48 bytes), `+88 Format` (4 bytes + 4 bytes pad) |
| `7012` | `REG_LOAD_KEY` | `0x0B` | `0` | 320 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 RootKeyNameConfig` (24 bytes), `+216 SourceFilePathConfig` (24 bytes `ESP_PATH_CONFIG`), `+240 DesiredAccessConfig` (16 bytes), `+256 FileAccessTokenConfig` (64 bytes `ESP_TOKEN_CONFIG`) | 112 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 RootKeyName` (16 bytes), `+56 SourceFilePath` (a 24-byte `ESP_PATH`), `+80 DesiredAccess` (4 bytes + 4 bytes pad), `+88 FileAccessToken` (24 bytes) |
| `7013` | `REG_ENUM_KEY` | `0x0B` | `0` | 224 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 IndexConfig` (16 bytes), `+208 InformationClassConfig` (16 bytes) | 48 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 Index` (4 bytes), `+44 InformationClass` (4 bytes) |
| `7014` | `REG_ENUM_VALUE_KEY` | `0x0B` | `0` | 224 bytes: `+0 RegistryKeyObjectConfig` (192 bytes), `+192 IndexConfig` (16 bytes), `+208 InformationClassConfig` (16 bytes) | 48 bytes: `+0 RegistryKeyObject` (40 bytes), `+40 Index` (4 bytes), `+44 InformationClass` (4 bytes) |
| `8000` | `OB_CREATE_HANDLE` | `0x19` | `1` | 576 bytes: `+0 TargetObjectType` (4 bytes + 4 bytes pad: `1=THREAD, 2=PROCESS, 10=DESKTOP`), `+8 TargetObject` (520 bytes union), `+528 KernelHandleConfig` (16 bytes), `+544 DesiredAccessConfig` (16 bytes), `+560 OriginalDesiredAccessConfig` (16 bytes) | 72 bytes: `+0 TargetObjectType` (4 bytes + 4 bytes pad), `+8 TargetObject` (48 bytes union), `+56 KernelHandle` (4 bytes), `+60 DesiredAccess` (4 bytes), `+64 OriginalDesiredAccess` (4 bytes + 4 bytes pad) |
| `8001` | `OB_DUPLICATE_HANDLE` | `0x19` | `2` | 1,360 bytes: `+0 TargetObjectType` (4 bytes + 4 bytes pad), `+8 TargetObject` (520 bytes union), `+528 SourceProcessConfig` (392 bytes), `+920 TargetProcessConfig` (392 bytes), `+1312 KernelHandleConfig` (16 bytes), `+1328 DesiredAccessConfig` (16 bytes), `+1344 OriginalDesiredAccessConfig` (16 bytes) | 168 bytes: `+0 TargetObjectType` (4 bytes + 4 bytes pad), `+8 TargetObject` (48 bytes union), `+56 SourceProcess` (48 bytes), `+104 TargetProcess` (48 bytes), `+152 KernelHandle` (4 bytes), `+156 DesiredAccess` (4 bytes), `+160 OriginalDesiredAccess` (4 bytes + 4 bytes pad) |
| `9000` | `BOOT_LOAD_DRIVER` | `0x07` | `0` | 224 bytes: `+0 ImageFlagsConfig` (16 bytes), `+16 ImagePathConfig` (24 bytes), `+40 RegistryPathConfig` (24 bytes), `+64 CertificatePublisherConfig` (24 bytes), `+88 CertificateIssuerConfig` (24 bytes), `+112 ImageHashSizeConfig` (16 bytes), `+128 ImageHashConfig` (24 bytes), `+152 CertificateThumbprintSizeConfig` (16 bytes), `+168 CertificateThumbprintConfig` (24 bytes), `+192 ImageHashAlgorithmConfig` (16 bytes), `+208 ThumbprintHashAlgorithmConfig` (16 bytes) | 128 bytes: `+0 ImageFlags` (4 bytes + 4 bytes pad), `+8 ImagePath` (24 bytes), `+32 RegistryPath` (24 bytes), `+56 CertificatePublisher` (16 bytes), `+72 CertificateIssuer` (16 bytes), `+88 ImageHashSize` (4 bytes + 4 bytes pad), `+96 ImageHash*` (8 bytes), `+104 CertificateThumbprintSize` (4 bytes + 4 bytes pad), `+112 CertificateThumbprint*` (8 bytes), `+120 ImageHashAlgorithm` (4 bytes), `+124 ThumbprintHashAlgorithm` (4 bytes) |

## Property catalog

There are 143 standard properties in 16 families. A property ID is meaningful only within its family. Fifteen families have live query functions. Event properties belong to the event configuration and the delivered notification.

The same family can have different numbers for its object type, filter, and property query. For example, a process is object type 2, uses filter type 5, and has selector 1 in a kind 6 query.

| Family | Property Enum (`esptypes.h`) | Property Count | `ESP_EVENT_OBJECT_TYPE` | Filter type | Property query selector for kind 6 |
| --- | --- | --- | --- | --- | --- |
| `Event` | `ESP_EVENT_PROPERTY_ID` | `3` | *(Event scope)* | `3` | *(Rule `EventConfig.Properties` only)* |
| `Client` | `ESP_CLIENT_PROPERTY_ID` | `1` | *(`ESP_CLIENT`)* | `2` | `12` |
| `Thread` | `ESP_THREAD_PROPERTY_ID` | `11` | `1` (`THREAD`) | `4` | `2` |
| `Process` | `ESP_PROCESS_PROPERTY_ID` | `23` | `2` (`PROCESS`) | `5` | `1` |
| `File` | `ESP_FILE_PROPERTY_ID` | `18` | `3` (`FILE`) | `6` | `7` |
| `FileObject` | `ESP_FILE_OBJECT_PROPERTY_ID` | `28` | `4` (`FILE_OBJECT`) | `7` | `5` |
| `FileStream` | `ESP_FILE_STREAM_PROPERTY_ID` | `4` | `5` (`FILE_STREAM`) | `8` | `6` |
| `Volume` | `ESP_VOLUME_PROPERTY_ID` | `16` | `6` (`VOLUME`) | `9` | `10` |
| `Disk` | `ESP_DISK_PROPERTY_ID` | `13` | `7` (`DISK`) | `10` | `11` |
| `RegistryKey` | `ESP_REGISTRY_KEY_PROPERTY_ID` | `4` | `8` (`REGISTRY_KEY`) | `11` | `3` |
| `RegistryKeyObject` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID` | `2` | `9` (`REGISTRY_KEY_OBJECT`) | `12` | `4` |
| `Desktop` | `ESP_DESKTOP_PROPERTY_ID` | `1` | `10` (`DESKTOP`) | `14` | `15` |
| `KtmTransaction` | `ESP_KTM_TRANSACTION_PROPERTY_ID` | `3` | `11` (`KTM_TRANSACTION`) | `15` | `14` |
| `Pipe` | `ESP_PIPE_PROPERTY_ID` | `2` | `12` (`PIPE`) | `16` | `8` |
| `Mailslot` | `ESP_MAILSLOT_PROPERTY_ID` | `2` | `13` (`MAILSLOT`) | `17` | `9` |
| `Token` | `ESP_TOKEN_PROPERTY_ID` | `12` | `14` (`TOKEN`) | `18` | `13` |

A property support check runs in the library. It cannot determine whether an object still exists, whether the caller has access, or whether a property is present for this event. A returned batch can contain a separate error for one property.

For a registry key, the reader handles selectors 0, 2, and 3 directly. Selector 1 also checks a second word that must be 0 or 1. These are encoded selectors. The public registry property IDs appear in the table below.

### Event, client, thread, process, and token

| Family | ID | SDK property name | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Availability and interpretation |
| --- | --- | --- | --- | --- | --- |
| `Event` | `1` | `ESP_EVENT_PROPERTY_ID_PREVIOUS_MODE_IS_KERNEL_MODE` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the previous processor mode was kernel mode. |
| `Event` | `2` | `ESP_EVENT_PROPERTY_ID_NTSTATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | Status is available on completion. Events without the completion bit return `STATUS_NOT_SUPPORTED`. The handle callbacks for 8000 and 8001 supply the resulting status. |
| `Event` | `3` | `ESP_EVENT_PROPERTY_ID_EVENT_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | Precise system time at interception. |
| `Client` | `1` | `ESP_CLIENT_PROPERTY_ID_IS_CONNECTED` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` while owning client holds an active `EspConnectClient` session. |
| `Thread` | `1` | `ESP_THREAD_PROPERTY_ID_TID` | `UINT32` (`5`) | `INTEGER` (`3`) | Thread identifier. |
| `Thread` | `2` | `ESP_THREAD_PROPERTY_ID_CREATE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | Thread creation time. |
| `Thread` | `3` | `ESP_THREAD_PROPERTY_ID_IS_SYSTEM_THREAD` | `BOOL` (`2`) | `BOOL` (`2`) | Whether this is a system thread. |
| `Thread` | `4` | `ESP_THREAD_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the thread belongs to the host silo. |
| `Thread` | `5` | `ESP_THREAD_PROPERTY_ID_BASE_PRIORITY` | `INT32` (`7`) | `INTEGER` (`3`) | Signed thread priority. |
| `Thread` | `6` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | Memory region containing the thread start address. |
| `Thread` | `7` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for thread start address (`ERROR_NOT_FOUND` on private memory). |
| `Thread` | `8` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file volume-GUID DOS path for thread start address. |
| `Thread` | `9` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | Memory region containing the Win32 start address. |
| `Thread` | `10` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for Win32 start address. |
| `Thread` | `11` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file DOS path for Win32 start address. |
| `Process` | `1` | `ESP_PROCESS_PROPERTY_ID_COMMAND_LINE` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Process command line. |
| `Process` | `2` | `ESP_PROCESS_PROPERTY_ID_CREATE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | Process creation time. |
| `Process` | `3` | `ESP_PROCESS_PROPERTY_ID_IS_SYSTEM_PROCESS` | `BOOL` (`2`) | `BOOL` (`2`) | Whether this is a system process. |
| `Process` | `4` | `ESP_PROCESS_PROPERTY_ID_IS_CRITICAL` | `BOOL` (`2`) | `BOOL` (`2`) | Whether termination triggers a critical process check. |
| `Process` | `5` | `ESP_PROCESS_PROPERTY_ID_IS_DEBUGGED` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the process has a debug port. |
| `Process` | `6` | `ESP_PROCESS_PROPERTY_ID_PID` | `UINT32` (`5`) | `INTEGER` (`3`) | Process identifier. |
| `Process` | `7` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_LEVEL` | `UINT8` (`3`) | `INTEGER` (`3`) | Complete protection byte, including the audit bit. |
| `Process` | `8` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_TYPE` | `UINT8` (`3`) | `INTEGER` (`3`) | Protection type in the low three bits. |
| `Process` | `9` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_SIGNER` | `UINT8` (`3`) | `INTEGER` (`3`) | Signer in the high four bits. |
| `Process` | `10` | `ESP_PROCESS_PROPERTY_ID_ARCHITECTURE` | `UINT16` (`4`) | `INTEGER` (`3`) | `IMAGE_FILE_MACHINE_*` (`0x8664`, `0xAA64`, `0x014C`). |
| `Process` | `11` | `ESP_PROCESS_PROPERTY_ID_IS_WOW64` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the process runs under WOW64. |
| `Process` | `12` | `ESP_PROCESS_PROPERTY_ID_SUBSYSTEM_TYPE` | `SUBSYSTEM_INFORMATION_TYPE` (`31`) | `INTEGER` (`3`) | `1 = WIN32`, `2 = WSL`. |
| `Process` | `13` | `ESP_PROCESS_PROPERTY_ID_SESSION_ID` | `UINT32` (`5`) | `INTEGER` (`3`) | Session identifier. |
| `Process` | `14` | `ESP_PROCESS_PROPERTY_ID_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | Process signature level, one byte. |
| `Process` | `15` | `ESP_PROCESS_PROPERTY_ID_SECTION_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | Section signature level, one byte. |
| `Process` | `16` | `ESP_PROCESS_PROPERTY_ID_EXTENDED_INFO_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | Extended process information flags. |
| `Process` | `17` | `ESP_PROCESS_PROPERTY_ID_START_KEY` | `UINT64` (`6`) | `INTEGER` (`3`) | 64-bit process start key. |
| `Process` | `18` | `ESP_PROCESS_PROPERTY_ID_PACKAGE_FAMILY_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Packaged app family name (`ERROR_NOT_FOUND` on unpackaged Win32 processes). |
| `Process` | `19` | `ESP_PROCESS_PROPERTY_ID_EXIT_STATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | Exit status. A running process returns `STATUS_PENDING` (`0x00000103`). |
| `Process` | `20` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT image path (`\Device\HarddiskVolumeN\...`). |
| `Process` | `21` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume-GUID DOS image path (`\\?\Volume{...}\...`). |
| `Process` | `22` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT` | `BOOL` (`2`) | `BOOL` (`2`) | Requires full access (tier 0). |
| `Process` | `23` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT_SELF` | `BOOL` (`2`) | `BOOL` (`2`) | Requires full access (tier 0). |
| `Token` | `1` | `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` | `ACL` (`20`) | **None (`E_NOTIMPL`)** | Queryable (`ACL*`, may be `NULL`), **but `EspCreateTokenFilter` returns `0x80004001` (`E_NOTIMPL`)**. |
| `Token` | `2` | `ESP_TOKEN_PROPERTY_ID_IS_IMPERSONATING` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` when token is an impersonation token. |
| `Token` | `3` | `ESP_TOKEN_PROPERTY_ID_IMPERSONATION_LEVEL` | `IMPERSONATION_LEVEL` (`22`) | `INTEGER` (`3`) | `SECURITY_IMPERSONATION_LEVEL` (`0..3`, valid on impersonation tokens only). |
| `Token` | `4` | `ESP_TOKEN_PROPERTY_ID_GROUPS` | `TOKEN_GROUPS` (`24`) | `TOKEN_GROUPS` (`12`) | `TokenGroups` (`SID_AND_ATTRIBUTES[]`). |
| `Token` | `5` | `ESP_TOKEN_PROPERTY_ID_OWNER` | `SID` (`21`) | `SID` (`11`) | `TokenOwner` `SID*`. |
| `Token` | `6` | `ESP_TOKEN_PROPERTY_ID_PRIMARY_GROUP` | `SID` (`21`) | `SID` (`11`) | `TokenPrimaryGroup` `SID*`. |
| `Token` | `7` | `ESP_TOKEN_PROPERTY_ID_PRIVILEGES` | `TOKEN_PRIVILEGES` (`23`) | `TOKEN_PRIVILEGES` (`13`) | `TokenPrivileges` (`LUID_AND_ATTRIBUTES[]`). |
| `Token` | `8` | `ESP_TOKEN_PROPERTY_ID_SESSION_ID` | `UINT32` (`5`) | `INTEGER` (`3`) | `TokenSessionId`. |
| `Token` | `9` | `ESP_TOKEN_PROPERTY_ID_TOKEN_TYPE` | `TOKEN_TYPE` (`25`) | `INTEGER` (`3`) | `1 = TokenPrimary`, `2 = TokenImpersonation`. |
| `Token` | `10` | `ESP_TOKEN_PROPERTY_ID_USER_SID` | `SID` (`21`) | `SID` (`11`) | `TokenUser` `SID*`. |
| `Token` | `11` | `ESP_TOKEN_PROPERTY_ID_INTEGRITY_LEVEL` | `UINT32` (`5`) | `INTEGER` (`3`) | Integrity RID (`0x1000` Low, `0x2000` Medium, `0x3000` High, `0x4000` System). |
| `Token` | `12` | `ESP_TOKEN_PROPERTY_ID_ELEVATION_TYPE` | `TOKEN_ELEVATION_TYPE` (`26`) | `INTEGER` (`3`) | `1 = Default`, `2 = Full`, `3 = Limited`. |

### File stream, file, file object, volume, and disk

| Family | ID | SDK property name | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Availability and interpretation |
| --- | --- | --- | --- | --- | --- |
| `FileStream` | `1` | `ESP_FILE_STREAM_PROPERTY_ID_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Stream name (`::$DATA` or `:<AdsName>:$DATA`). |
| `FileStream` | `2` | `ESP_FILE_STREAM_PROPERTY_ID_SIZE` | `UINT64` (`6`) | `INTEGER` (`3`) | Logical `EndOfFile` byte size. |
| `FileStream` | `3` | `ESP_FILE_STREAM_PROPERTY_ID_ALLOCATION_SIZE` | `UINT64` (`6`) | `INTEGER` (`3`) | On-disk `AllocationSize` in bytes. |
| `FileStream` | `4` | `ESP_FILE_STREAM_PROPERTY_ID_IS_ADS` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` for named alternate data streams. |
| `File` | `1` | `ESP_FILE_PROPERTY_ID_FILE_ID_128` | `FILE_ID_128` (`12`) | `BINARY` (`6`) | 16-byte `FILE_ID_128`. |
| `File` | `2` | `ESP_FILE_PROPERTY_ID_ATTRIBUTES` | `UINT32` (`5`) | `INTEGER` (`3`) | `FILE_ATTRIBUTE_*` bitmask. |
| `File` | `3` | `ESP_FILE_PROPERTY_ID_CREATION_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | File creation timestamp. |
| `File` | `4` | `ESP_FILE_PROPERTY_ID_LAST_ACCESS_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | File last-access timestamp. |
| `File` | `5` | `ESP_FILE_PROPERTY_ID_LAST_WRITE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | File last-write timestamp. |
| `File` | `6` | `ESP_FILE_PROPERTY_ID_CHANGE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | File metadata change timestamp. |
| `File` | `7` | `ESP_FILE_PROPERTY_ID_EA_LIST` | `EA_LIST` (`15`) | `EA_LIST` (`7`) | Extended attributes (`ESP_EA_LIST`). |
| `File` | `8` | `ESP_FILE_PROPERTY_ID_IS_REPARSE_POINT` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_ATTRIBUTE_REPARSE_POINT` set. |
| `File` | `9` | `ESP_FILE_PROPERTY_ID_IS_SYMLINK` | `BOOL` (`2`) | `BOOL` (`2`) | Reparse tag equals `IO_REPARSE_TAG_SYMLINK`. |
| `File` | `10` | `ESP_FILE_PROPERTY_ID_IS_DIRECTORY` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_ATTRIBUTE_DIRECTORY` set. |
| `File` | `11` | `ESP_FILE_PROPERTY_ID_IS_DIRECTORY_CASE_SENSITIVE` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_CS_FLAG_CASE_SENSITIVE_DIR` on directory. |
| `File` | `12` | `ESP_FILE_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR` (`16`) | `SECURITY_DESCRIPTOR` (`18`) | Self-relative file `SECURITY_DESCRIPTOR*`. |
| `File` | `13` | `ESP_FILE_PROPERTY_ID_NUMBER_OF_LINKS` | `UINT32` (`5`) | `INTEGER` (`3`) | Hard link count. |
| `File` | `14` | `ESP_FILE_PROPERTY_ID_REPARSE_TAG` | `UINT32` (`5`) | `INTEGER` (`3`) | `IO_REPARSE_TAG_*` (`FSCTL_GET_REPARSE_POINT`). |
| `File` | `15` | `ESP_FILE_PROPERTY_ID_REPARSE_BUFFER` | `BUFFER` (`17`) | `BINARY` (`6`) | Raw reparse point buffer. |
| `File` | `16` | `ESP_FILE_PROPERTY_ID_CACHED_SIGNING_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | Cached signing level as one byte. |
| `File` | `17` | `ESP_FILE_PROPERTY_ID_ADS_NAMES` | `STRING_LIST` (`18`) | `STRING_LIST` (`5`) | Alternate data stream names (`ESP_STRING_LIST`). |
| `File` | `18` | `ESP_FILE_PROPERTY_ID_USN` | `USN` (`13`) | `INTEGER` (`3`) | Update Sequence Number (`INT64`). |
| `FileObject` | `1` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT path (`FLT_FILE_NAME_NORMALIZED`). |
| `FileObject` | `2` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized volume-GUID DOS path. |
| `FileObject` | `3` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | SMB loopback resolved to local backing NT path. |
| `FileObject` | `4` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | SMB loopback resolved to local backing DOS path. |
| `FileObject` | `5` | `ESP_FILE_OBJECT_PROPERTY_ID_EXTENSION` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Filename extension without leading dot. |
| `FileObject` | `6` | `ESP_FILE_OBJECT_PROPERTY_ID_FINAL_COMPONENT` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Final filename and stream component. |
| `FileObject` | `7` | `ESP_FILE_OBJECT_PROPERTY_ID_RELATIVE_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Path relative to the volume, including the last component. |
| `FileObject` | `8` | `ESP_FILE_OBJECT_PROPERTY_ID_FILE_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Name recorded on the file object. |
| `FileObject` | `9` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_NT_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `FLT_FILE_NAME_OPENED` NT name. |
| `FileObject` | `10` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_DOS_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `FLT_FILE_NAME_OPENED` DOS name. |
| `FileObject` | `11` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `BOOL` (`2`) | `BOOL` (`2`) | Associated with a KTM transaction. |
| `FileObject` | `12` | `ESP_FILE_OBJECT_PROPERTY_ID_READ_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | Read access granted for this open. |
| `FileObject` | `13` | `ESP_FILE_OBJECT_PROPERTY_ID_WRITE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | Write access granted for this open. |
| `FileObject` | `14` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | Delete access granted for this open. |
| `FileObject` | `15` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_READ_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | This open permits shared reads. |
| `FileObject` | `16` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_WRITE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | This open permits shared writes. |
| `FileObject` | `17` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_DELETE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | This open permits shared deletion. |
| `FileObject` | `18` | `ESP_FILE_OBJECT_PROPERTY_ID_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | File object flags for this open. |
| `FileObject` | `19` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCK_OPERATION` | `BOOL` (`2`) | `BOOL` (`2`) | Whether a lock operation has been recorded. |
| `FileObject` | `20` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_PENDING` | `BOOL` (`2`) | `BOOL` (`2`) | Whether deletion is pending. |
| `FileObject` | `21` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file object belongs to the host silo. |
| `FileObject` | `22` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_PAGING_FILE` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file is a paging file. |
| `FileObject` | `23` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_SYSTEM_PAGING_FILE` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file is a system paging file. |
| `FileObject` | `24` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_IGNORING_SHARING` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file object ignores sharing checks. |
| `FileObject` | `25` | `ESP_FILE_OBJECT_PROPERTY_ID_HAS_USER_WRITABLE_REFERENCES` | `BOOL` (`2`) | `BOOL` (`2`) | Whether user-writable references exist. |
| `FileObject` | `26` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_SOURCE` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file was opened as a copy source. |
| `FileObject` | `27` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_DESTINATION` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the file was opened as a copy destination. |
| `FileObject` | `28` | `ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE` | `FO_TARGET_OBJECT_TYPE` (`32`) | `INTEGER` (`3`) | `1 = FILE_STREAM, 2 = VOLUME, 3 = PIPE, 4 = MAILSLOT`. |
| `Volume` | `1` | `ESP_VOLUME_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume NT path (`\Device\HarddiskVolumeN`). |
| `Volume` | `2` | `ESP_VOLUME_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume GUID DOS path (`\\?\Volume{...}`). |
| `Volume` | `3` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_TYPE` | `UINT32` (`5`) | `INTEGER` (`3`) | `FLT_FILESYSTEM_TYPE` (`NTFS`, `ReFS`, `FAT32`). |
| `Volume` | `4` | `ESP_VOLUME_PROPERTY_ID_DEVICE_TYPE` | `DEVICE_TYPE` (`30`) | `INTEGER` (`3`) | `FILE_DEVICE_*` type. |
| `Volume` | `5` | `ESP_VOLUME_PROPERTY_ID_SERIAL_NUMBER` | `UINT32` (`5`) | `INTEGER` (`3`) | `VolumeSerialNumber`. |
| `Volume` | `6` | `ESP_VOLUME_PROPERTY_ID_GUID` | `GUID` (`19`) | `BINARY` (`6`) | 16-byte volume `GUID`. |
| `Volume` | `7` | `ESP_VOLUME_PROPERTY_ID_LABEL` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume label string. |
| `Volume` | `8` | `ESP_VOLUME_PROPERTY_ID_IS_SNAPSHOT_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | Whether this volume is a snapshot. |
| `Volume` | `9` | `ESP_VOLUME_PROPERTY_ID_IS_READ_ONLY_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the volume is read-only. |
| `Volume` | `10` | `ESP_VOLUME_PROPERTY_ID_IS_SYSTEM_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | Hosts `\SystemRoot`. |
| `Volume` | `11` | `ESP_VOLUME_PROPERTY_ID_IS_DEV_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | Whether the volume is a Dev Drive. |
| `Volume` | `12` | `ESP_VOLUME_PROPERTY_ID_IS_TRUSTED_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | `FLTFL_INSTANCE_SETUP_TRUSTED_VOLUME`. |
| `Volume` | `13` | `ESP_VOLUME_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `UINT32` (`5`) | `INTEGER` (`3`) | Characteristics of the volume device. |
| `Volume` | `14` | `ESP_VOLUME_PROPERTY_ID_DEVICE_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | Volume device flags. |
| `Volume` | `15` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_ATTRIBUTES` | `UINT32` (`5`) | `INTEGER` (`3`) | File system attribute flags. |
| `Volume` | `16` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Filesystem driver name (`NTFS`, `ReFS`, `FAT32`). |
| `Disk` | `1` | `ESP_DISK_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Disk NT path (`\Device\HarddiskN\DRN`). |
| `Disk` | `2` | `ESP_DISK_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Physical drive DOS path (`\\?\PhysicalDrive0`). |
| `Disk` | `3` | `ESP_DISK_PROPERTY_ID_SERIAL_NUMBER` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `STORAGE_DEVICE_DESCRIPTOR` serial number. |
| `Disk` | `4` | `ESP_DISK_PROPERTY_ID_BUS_TYPE` | `STORAGE_BUS_TYPE` (`29`) | `INTEGER` (`3`) | `STORAGE_BUS_TYPE` (`NVMe`, `USB`, `SATA`). |
| `Disk` | `5` | `ESP_DISK_PROPERTY_ID_VENDOR_ID` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `STORAGE_DEVICE_DESCRIPTOR` vendor ID. |
| `Disk` | `6` | `ESP_DISK_PROPERTY_ID_PRODUCT_ID` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `STORAGE_DEVICE_DESCRIPTOR` product ID. |
| `Disk` | `7` | `ESP_DISK_PROPERTY_ID_DISK_NUMBER` | `UINT32` (`5`) | `INTEGER` (`3`) | `STORAGE_DEVICE_NUMBER.DeviceNumber`. |
| `Disk` | `8` | `ESP_DISK_PROPERTY_ID_INSTANCE_ID` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | PnP `DEVPKEY_Device_InstanceId`. |
| `Disk` | `9` | `ESP_DISK_PROPERTY_ID_IS_DEVICE_HOTPLUG` | `BOOL` (`2`) | `BOOL` (`2`) | `STORAGE_HOTPLUG_INFO.DeviceHotplug`. |
| `Disk` | `10` | `ESP_DISK_PROPERTY_ID_IS_MEDIA_HOTPLUG` | `BOOL` (`2`) | `BOOL` (`2`) | `STORAGE_HOTPLUG_INFO.MediaHotplug`. |
| `Disk` | `11` | `ESP_DISK_PROPERTY_ID_IS_MEDIA_REMOVABLE` | `BOOL` (`2`) | `BOOL` (`2`) | `STORAGE_HOTPLUG_INFO.MediaRemovable`. |
| `Disk` | `12` | `ESP_DISK_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `UINT32` (`5`) | `INTEGER` (`3`) | Characteristics of the disk device. |
| `Disk` | `13` | `ESP_DISK_PROPERTY_ID_DEVICE_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | Disk device flags. |

### Registry, desktop, transaction, pipe, and mailslot

| Family | ID | SDK property name | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Availability and interpretation |
| --- | --- | --- | --- | --- | --- |
| `RegistryKey` | `1` | `ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Registry NT path (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\...`). |
| `RegistryKey` | `2` | `ESP_REGISTRY_KEY_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | User-mode registry path (`HKLM\...`, `HKU\...`). |
| `RegistryKey` | `3` | `ESP_REGISTRY_KEY_PROPERTY_ID_IS_SYMLINK` | `BOOL` (`2`) | `BOOL` (`2`) | `KEY_FLAGS_INFORMATION` `REG_FLAG_LINK` (`0x2`). |
| `RegistryKey` | `4` | `ESP_REGISTRY_KEY_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR` (`16`) | `SECURITY_DESCRIPTOR` (`18`) | Registry key `SECURITY_DESCRIPTOR*`. |
| `RegistryKeyObject` | `1` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `BOOL` (`2`) | `BOOL` (`2`) | Whether a registry transaction is bound to the object. |
| `RegistryKeyObject` | `2` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_OBJECT_ID` | `UINT64` (`6`) | `INTEGER` (`3`) | 64-bit registry key object identifier. |
| `Desktop` | `1` | `ESP_DESKTOP_PROPERTY_ID_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Desktop name without the leading backslash. |
| `KtmTransaction` | `1` | `ESP_KTM_TRANSACTION_PROPERTY_ID_TRANSACTION_ID` | `GUID` (`19`) | `BINARY` (`6`) | Transaction unit-of-work GUID, 16 bytes. |
| `KtmTransaction` | `2` | `ESP_KTM_TRANSACTION_PROPERTY_ID_STATE` | `TRANSACTION_STATE` (`28`) | `INTEGER` (`3`) | `1 = Normal`, `2 = Indoubt`, `3 = CommittedNotify`. |
| `KtmTransaction` | `3` | `ESP_KTM_TRANSACTION_PROPERTY_ID_OUTCOME` | `TRANSACTION_OUTCOME` (`27`) | `INTEGER` (`3`) | `1 = Undetermined`, `2 = Committed`, `3 = Aborted`. |
| `Pipe` | `1` | `ESP_PIPE_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe NT path (`\Device\NamedPipe\<name>`). |
| `Pipe` | `2` | `ESP_PIPE_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe DOS path (`\\?\pipe\<name>`). |
| `Mailslot` | `1` | `ESP_MAILSLOT_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot NT path (`\Device\Mailslot\<name>`). |
| `Mailslot` | `2` | `ESP_MAILSLOT_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot DOS path (`\\?\mailslot\<name>`). |

### Variants and inline accessors

Each `ESP_PROPERTY` occupies 16 bytes. The ID starts at 0, the variant at 4, and the value at 8. A pointer in the last eight bytes can refer to another part of the same allocation. A borrowed value remains valid only while the owning allocation remains valid.

| `Type` | `ESP_VARIANT_TYPE` | Storage at `ESP_PROPERTY + 8` (`Value`) | Inline Accessor Signature |
| --- | --- | --- | --- |
| `0` | `ESP_VARIANT_TYPE_ERROR` | Inline 4-byte `HRESULT` | `EspGetPropertyError(const ESP_PROPERTY*, HRESULT*)` |
| `1` | `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO` | Pointer to a 32-byte `ESP_CONTEXT_KEY_INFO` | `EspGetPropertyContextKeyInfo(const ESP_PROPERTY*, ESP_CONTEXT_KEY_INFO*)` |
| `2` | `ESP_VARIANT_TYPE_BOOL` | Inline 4-byte `BOOL` (`0` or `1`) | `EspGetPropertyBool(const ESP_PROPERTY*, BOOL*)` |
| `3` | `ESP_VARIANT_TYPE_UINT8` | Inline 1-byte `UINT8` | `EspGetPropertyUint8(const ESP_PROPERTY*, UINT8*)` |
| `4` | `ESP_VARIANT_TYPE_UINT16` | Inline 2-byte `UINT16` | `EspGetPropertyUint16(const ESP_PROPERTY*, UINT16*)` |
| `5` | `ESP_VARIANT_TYPE_UINT32` | Inline 4-byte `UINT32` | `EspGetPropertyUint32(const ESP_PROPERTY*, UINT32*)` |
| `6` | `ESP_VARIANT_TYPE_UINT64` | Inline 8-byte `UINT64` | `EspGetPropertyUint64(const ESP_PROPERTY*, UINT64*)` |
| `7` | `ESP_VARIANT_TYPE_INT32` | Inline 4-byte `INT32` | `EspGetPropertyInt32(const ESP_PROPERTY*, INT32*)` |
| `8` | `ESP_VARIANT_TYPE_UNICODE_STRING` | Pointer to a 16-byte `ESP_UNICODE_STRING` | `EspGetPropertyUnicodeString(const ESP_PROPERTY*, ESP_UNICODE_STRING*)` |
| `9` | `ESP_VARIANT_TYPE_NTSTATUS` | Inline 4-byte `NTSTATUS` | `EspGetPropertyNtStatus(const ESP_PROPERTY*, NTSTATUS*)` |
| `10` | `ESP_VARIANT_TYPE_FILETIME` | Inline 8-byte `FILETIME` | `EspGetPropertyFileTime(const ESP_PROPERTY*, FILETIME*)` |
| `11` | `ESP_VARIANT_TYPE_MEMORY_ADDRESS_BASIC` | Pointer to a 48-byte `ESP_MEMORY_ADDRESS_BASIC` | `EspGetPropertyMemoryAddressBasic(const ESP_PROPERTY*, ESP_MEMORY_ADDRESS_BASIC*)` |
| `12` | `ESP_VARIANT_TYPE_FILE_ID_128` | Pointer to a 16-byte `FILE_ID_128` | `EspGetPropertyFileId128(const ESP_PROPERTY*, FILE_ID_128*)` |
| `13` | `ESP_VARIANT_TYPE_USN` | Inline 8-byte `USN` (`INT64`) | `EspGetPropertyUsn(const ESP_PROPERTY*, USN*)` |
| `14` | `ESP_VARIANT_TYPE_SIGNING_LEVEL` | Inline 1-byte `SE_SIGNING_LEVEL` | `EspGetPropertySigningLevel(const ESP_PROPERTY*, SE_SIGNING_LEVEL*)` |
| `15` | `ESP_VARIANT_TYPE_EA_LIST` | Pointer to a 16-byte `ESP_EA_LIST` (32-byte entries) | `EspGetPropertyEaList(const ESP_PROPERTY*, ESP_EA_LIST*)` |
| `16` | `ESP_VARIANT_TYPE_SECURITY_DESCRIPTOR` | Pointer to self-relative `SECURITY_DESCRIPTOR` | `EspGetPropertySecurityDescriptor(const ESP_PROPERTY*, SECURITY_DESCRIPTOR**)` |
| `17` | `ESP_VARIANT_TYPE_BUFFER` | Pointer to a 16-byte `ESP_BUFFER` | `EspGetPropertyBuffer(const ESP_PROPERTY*, ESP_BUFFER*)` |
| `18` | `ESP_VARIANT_TYPE_STRING_LIST` | Pointer to a 16-byte `ESP_STRING_LIST` | `EspGetPropertyStringList(const ESP_PROPERTY*, ESP_STRING_LIST*)` |
| `19` | `ESP_VARIANT_TYPE_GUID` | Pointer to a 16-byte `GUID` | `EspGetPropertyGuid(const ESP_PROPERTY*, GUID*)` |
| `20` | `ESP_VARIANT_TYPE_ACL` | Pointer to `ACL` (may be `NULL` on null DACL) | `EspGetPropertyAcl(const ESP_PROPERTY*, ACL**)` |
| `21` | `ESP_VARIANT_TYPE_SID` | Pointer to `SID` | `EspGetPropertySid(const ESP_PROPERTY*, SID**)` |
| `22` | `ESP_VARIANT_TYPE_IMPERSONATION_LEVEL` | Inline 4-byte `SECURITY_IMPERSONATION_LEVEL` | `EspGetPropertyImpersonationLevel(const ESP_PROPERTY*, SECURITY_IMPERSONATION_LEVEL*)` |
| `23` | `ESP_VARIANT_TYPE_TOKEN_PRIVILEGES` | Pointer to `TOKEN_PRIVILEGES` | `EspGetPropertyTokenPrivileges(const ESP_PROPERTY*, TOKEN_PRIVILEGES**)` |
| `24` | `ESP_VARIANT_TYPE_TOKEN_GROUPS` | Pointer to `TOKEN_GROUPS` | `EspGetPropertyTokenGroups(const ESP_PROPERTY*, TOKEN_GROUPS**)` |
| `25` | `ESP_VARIANT_TYPE_TOKEN_TYPE` | Inline 4-byte `TOKEN_TYPE` | `EspGetPropertyTokenType(const ESP_PROPERTY*, TOKEN_TYPE*)` |
| `26` | `ESP_VARIANT_TYPE_TOKEN_ELEVATION_TYPE` | Inline 4-byte `TOKEN_ELEVATION_TYPE` | `EspGetPropertyTokenElevationType(const ESP_PROPERTY*, TOKEN_ELEVATION_TYPE*)` |
| `27` | `ESP_VARIANT_TYPE_TRANSACTION_OUTCOME` | Inline 4-byte `TRANSACTION_OUTCOME` | `EspGetPropertyTransactionOutcome(const ESP_PROPERTY*, TRANSACTION_OUTCOME*)` |
| `28` | `ESP_VARIANT_TYPE_TRANSACTION_STATE` | Inline 4-byte `TRANSACTION_STATE` | `EspGetPropertyTransactionState(const ESP_PROPERTY*, TRANSACTION_STATE*)` |
| `29` | `ESP_VARIANT_TYPE_STORAGE_BUS_TYPE` | Inline 4-byte `STORAGE_BUS_TYPE` | `EspGetPropertyStorageBusType(const ESP_PROPERTY*, STORAGE_BUS_TYPE*)` |
| `30` | `ESP_VARIANT_TYPE_DEVICE_TYPE` | Inline 4-byte `DEVICE_TYPE` | `EspGetPropertyDeviceType(const ESP_PROPERTY*, DEVICE_TYPE*)` |
| `31` | `ESP_VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE` | Inline 4-byte `ESP_SUBSYSTEM_INFORMATION_TYPE` | `EspGetPropertySubsystemInformationType(const ESP_PROPERTY*, ESP_SUBSYSTEM_INFORMATION_TYPE*)` |
| `32` | `ESP_VARIANT_TYPE_FO_TARGET_OBJECT_TYPE` | Inline 4-byte `ESP_FO_TARGET_OBJECT_TYPE` | `EspGetPropertyFoTargetObjectType(const ESP_PROPERTY*, ESP_FO_TARGET_OBJECT_TYPE*)` |

The 33 inline accessors require both a property and an output pointer. A null pointer returns `E_POINTER`. A type mismatch returns `E_INVALIDARG`. An error variant has special handling.

- `EspGetPropertyError` copies the stored result and returns `S_OK`.
- Other accessors propagate a stored failure. They return `E_UNEXPECTED` if the error variant contains a success code.
- `EspFreeMemory` releases an entire query allocation. Individual pointers inside that allocation have no separate release operation.

## Public C API catalog

The DLL exports 120 functions. The tables group the exports by task. The inline property accessors above compile into the caller. They do not add DLL exports. For the order in which handles are acquired and released, see [client ownership and cleanup](wesp_client_architecture.md#ownership-and-cleanup).

### Registration and sessions

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspRegisterClient` | `HRESULT` | Register a 32-byte `ESP_CLIENT_DESCRIPTOR` with a unique client ID and altitude. Registration persists at tier 0. Tier 1 uses a generated altitude and an in-memory registration. |
| `EspUnregisterClient` | `HRESULT` | Ephemeral unregistration removing client metadata, queues, collections, and persisted rules via Opcode 2. Requires disconnected state (`0x8007139F` if connected). |
| `EspConnectClient` | `HRESULT` | Opens a session with connection type 3 and returns an `ESP_CLIENT` handle. |
| `EspDisconnectClient` | `HRESULT` | Closes the session port and releases the caller's reference. Other owners can retain the backing object. Port closure starts driver cleanup. |

### Client discovery

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspEnumerateRegisteredClients` | `HRESULT` | Queries allowlist snapshot of all registered client GUIDs via Opcode 5 control port and Kind 7 (freed via `EspFreeMemory`). |
| `EspEnumerateConnectedClients` | `HRESULT` | Queries array of currently active client session GUIDs via Opcode 5 control port and Kind 8 (freed via `EspFreeMemory`). |
| `EspQueryClientDescriptor` | `HRESULT` | Queries single-block `ESP_CLIENT_DESCRIPTOR` (32-byte header plus embedded UTF-16 `ClientName` and `Altitude` strings) via Kind 9, freed with one `EspFreeMemory`. |

### Event queues and listeners

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspCreateEventQueue` | `HRESULT` | Creates an asynchronous event queue from a 32-byte `ESP_EVENT_QUEUE_DESCRIPTOR` using kind 25. |
| `EspOpenEventQueue` | `HRESULT` | Opens an existing queue by GUID through kind 26. A boot-session or persisted queue can survive an earlier session. |
| `EspCloseEventQueue` | `HRESULT` | Disconnects the listener and releases the handle. The last reference sends kind 27. |
| `EspClearEventQueue` | `HRESULT` | Clears pending entries through kind 23. Delivered notifications still require completion. |
| `EspDisconnectEventQueue` | `HRESULT` | Cancels pending receives and drains the listener without a request message. |
| `EspConnectEventQueueWithCallback` | `HRESULT` | Opens a delivery connection and dispatches notifications to the supplied callback with its context. |
| `EspConnectEventQueueWithIocp` | `HRESULT` | Opens a delivery connection and returns a duplicate I/O completion port handle. The application closes the duplicate. |
| `EspGetEventQueueId` | `HRESULT` | Retrieves 16-byte `GUID` associated with an `ESP_EVENT_QUEUE` handle. |
| `EspEnumerateEventQueueIds` | `HRESULT` | Enumerates queue GUIDs belonging to the calling client via Kind 24 (`Client, Lifetime, &Count, &Ids`). |
| `EspSetEventQueueStateChangeCallback` | `HRESULT` | Opens a state connection with memory and recovery thresholds. Delivers `ESP_EVENT_QUEUE_STATE` changes to the callback. |
| `EspRemoveEventQueueStateChangeCallback` | `HRESULT` | Tears down dedicated state-change channel listener and closes port handle. |

### Notifications

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspAllocateEventNotification` | `ESP_EVENT_NOTIFICATION*` | Returns a pointer to the public notification within a 4,112-byte allocation. Returns `NULL` on allocation failure. |
| `EspArmEventNotification` | `HRESULT` | Posts an overlapped receive. The queue can be null when rearming on the same queue. |
| `EspCompleteEventNotification` | `HRESULT` | Acknowledges the notification ID with kind 2 so the driver can release the delivery charge. |
| `EspFreeEventNotification` | `VOID` | Releases idle notification storage and any remaining overflow buffer. An outstanding receive must finish first. |

### Filters and predicates

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspCreateFilter` | `HRESULT` | Base filter constructor allocating generic comparison filter (Type 1). |
| `EspCreateAndFilter` | `HRESULT` | Binary combinator creating logical AND composite filter inheriting left operand type. |
| `EspCreateOrFilter` | `HRESULT` | Binary combinator creating logical OR composite filter inheriting left operand type. |
| `EspCreateXorFilter` | `HRESULT` | Binary combinator creating logical XOR composite filter inheriting left operand type. |
| `EspCreateNotFilter` | `HRESULT` | Unary combinator creating logical NOT inversion filter inheriting operand type. |
| `EspCreateClientFilter` | `HRESULT` | Constructs client-scoped property filter (Type 2). |
| `EspCreateEventFilter` | `HRESULT` | Constructs event metadata filter (Type 3). |
| `EspCreateThreadFilter` | `HRESULT` | Constructs execution thread attribute filter (Type 4). |
| `EspCreateProcessFilter` | `HRESULT` | Constructs process attribute and image name filter (Type 5). |
| `EspCreateFileFilter` | `HRESULT` | Constructs physical file identity filter (Type 6). |
| `EspCreateFileObjectFilter` | `HRESULT` | Constructs transient file object handle filter (Type 7). |
| `EspCreateFileStreamFilter` | `HRESULT` | Constructs file data stream filter (Type 8). |
| `EspCreateVolumeFilter` | `HRESULT` | Constructs volume attribute filter (Type 9). |
| `EspCreateDiskFilter` | `HRESULT` | Constructs physical disk device filter (Type 10). |
| `EspCreateRegistryKeyFilter` | `HRESULT` | Constructs registry key path filter (Type 11). |
| `EspCreateRegistryKeyObjectFilter` | `HRESULT` | Constructs registry key object filter (Type 12). |
| `EspCreateDesktopFilter` | `HRESULT` | Constructs desktop object filter (Type 14). |
| `EspCreateKtmTransactionFilter` | `HRESULT` | Constructs Kernel Transaction Manager filter (Type 15). |
| `EspCreatePipeFilter` | `HRESULT` | Constructs named pipe endpoint filter (Type 16). |
| `EspCreateMailslotFilter` | `HRESULT` | Constructs mailslot endpoint filter (Type 17). |
| `EspCreateTokenFilter` | `HRESULT` | Constructs security token and privilege filter (Type 18). |
| `EspCloseFilter` | `HRESULT` | Decrements strong reference counter on filter handle and frees handle object. |

### Rules and updates

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspCreateRule` | `HRESULT` | Validates the descriptor and creates a local rule handle without sending a request. |
| `EspUpdateRules` | `HRESULT` | Compiles the filters and submits a converted batch through kind 0. |
| `EspCloseRule` | `HRESULT` | Releases the local rule handle. Installed policy has a separate lifetime. |
| `EspGetRuleId` | `HRESULT` | Retrieves 16-byte rule GUID from rule handle body. |
| `EspEnumerateRuleIds` | `HRESULT` | Enumerates top-level rules for the selected lifetime through kind 11. Disabled rules can remain installed. |
| `EspEnumerateAllRulesForClient` | `HRESULT` | Enumerates top-level rule IDs across all lifetimes through kind 11. |
| `EspRemoveAllRulesForClient` | `HRESULT` | Transmits Kind 12 message deleting every rule belonging to client and updating event counters. |
| `EspRemoveRulesForClient` | `HRESULT` | Transmits Kind 13 message deleting rules filtered by lifetime category. |

### Collection management

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspCreateCollection` | `HRESULT` | Allocates client-scoped collection (Type 1 Integer, Type 2 String, Type 3 Binary) via Kind 17. |
| `EspOpenCollection` | `HRESULT` | Binds to existing client collection by GUID via Kind 18. |
| `EspCloseCollection` | `HRESULT` | Release the collection handle. The last reference sends kind 19. |
| `EspUpdateCollection` | `HRESULT` | Sends additions or removals for a collection through kind 20. |
| `EspGetCollectionId` | `HRESULT` | Retrieves 16-byte collection GUID from collection handle. |
| `EspGetCollectionType` | `HRESULT` | Queries collection data type code (1, 2, or 3). |
| `EspEnumerateCollectionIds` | `HRESULT` | Lists collection GUIDs belonging to client via Kind 21. |
| `EspEnumerateCollectionEntries` | `HRESULT` | Retrieves stored entry data from collection via Kind 22. |

### Context operations

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspSetClientContextKey` | `HRESULT` | Updates client context through kind 14. A removal has no value payload. The lifetime is limited to the client session or boot. |
| `EspEnumerateAllClientContextKeys` | `HRESULT` | Retrieves all context keys defined on client object via Kind 15. |
| `EspSetEventObjectContextKey` | `HRESULT` | Attaches correlation key to specific kernel event object via Kind 1 (Full Trust only). |
| `EspEnumerateAllEventObjectContextKeys` | `HRESULT` | Retrieves all context keys defined on event object via Kind 16. |

### Object references, views, and property queries

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspCreateProcessReference` | `HRESULT` | References process object by 32-bit PID via Kind 3 (encoded selector 1, Size 4). The reply occupies 32 bytes. |
| `EspCreateThreadReference` | `HRESULT` | References thread object by 32-bit TID via Kind 3 (encoded selector 2, Size 4). The reply occupies 32 bytes. |
| `EspCreateProcessTokenReference` | `HRESULT` | References primary token of process via Kind 3 (encoded selector 12, Size 4). |
| `EspCreateThreadTokenReference` | `HRESULT` | References impersonation token of thread via Kind 3 (encoded selector 13, Size 4). Fails if no impersonation token. |
| `EspCreateFileReferenceByPath` | `HRESULT` | References physical file from a 24-byte `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (encoded selector 3, 16-byte encoded `UNICODE_STRING`). |
| `EspCreateFileReferenceById` | `HRESULT` | References physical file by `GUID*` and `FILE_ID_DESCRIPTOR*` (non-null pointers, `Type == 2`, non-null `VolumeGuid`, does not check `dwSize >= 24`) via Kind 3 (encoded selector 4, 32 bytes). |
| `EspCreateFileStreamReferenceByPath` | `HRESULT` | References file stream from a 24-byte `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (encoded selector 5, 16-byte encoded `UNICODE_STRING`). |
| `EspCreateFileStreamReferenceById` | `HRESULT` | References a stream by volume GUID, extended file ID, and stream name. See the build-specific behavior table. |
| `EspCreatePipeReference` | `HRESULT` | References named pipe endpoint from a 24-byte `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (encoded selector 9, 16-byte encoded `UNICODE_STRING`). |
| `EspCreateMailslotReference` | `HRESULT` | References mailslot endpoint from a 24-byte `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (encoded selector 10, 16-byte encoded `UNICODE_STRING`). |
| `EspCreateVolumeReference` | `HRESULT` | References mounted volume by 16-byte `GUID*` via Kind 3 (encoded selector 7, 16 bytes). |
| `EspCreateDiskReference` | `HRESULT` | References a disk through a mounted volume path. |
| `EspCreateRegistryKeyReference` | `HRESULT` | Creates a reference for a 24-byte `ESP_PATH` (`2=NT` `\REGISTRY\...` or `1=DOS` restricted to `HKLM`/`HKU` during path conversion) via Kind 3 (encoded selector 11, 16-byte encoded `UNICODE_STRING`) without opening key handle. |
| `EspCreateDesktopReference` | `HRESULT` | Opens a desktop by name, uses the handle for the reference, and calls `CloseDesktop`. |
| `EspCreateEventObjectReference` | `HRESULT` | Promotes a non-owning `ESP_EVENT_OBJECT` view into an owning reference via Kind 3 (encoded selector 0, Size 8). |
| `EspCreateEventObjectReferenceById` | `HRESULT` | References any active kernel event object directly by 64-bit `EventObjectId` via Kind 3 (encoded selector 0, Size 8). |
| `EspDuplicateEventObjectReference` | `HRESULT` | Creates a second reference to the same object with an independent close key. |
| `EspCloseEventObjectReference` | `HRESULT` | Releases one reference by close key through kind 4. |
| `EspGetEventObjectFromReference` | `HRESULT` | Returns a borrowed `ESP_EVENT_OBJECT` view. The reference must outlive the view. |
| `EspGetEventObjectId` | `HRESULT` | Returns the 64-bit object ID from a view. |
| `EspGetEventObjectType` | `HRESULT` | Returns the object type from a view. |
| `EspQueryClientProperties` | `HRESULT` | Queries the `ESP_CLIENT` session handle directly (wire selector `12`). |
| `EspQueryProcessProperties` | `HRESULT` | Queries the `Process` view (wire selector `1`, `Process:22..23` Tier 0 only). |
| `EspQueryThreadProperties` | `HRESULT` | Queries the `Thread` view (wire selector `2`, 24-byte entries). |
| `EspQueryTokenProperties` | `HRESULT` | Queries the `Token` view (wire selector `13`, includes `Token:1` `DEFAULT_DACL`). |
| `EspQueryFileProperties` | `HRESULT` | Queries the `File` view (wire selector `7`). |
| `EspQueryFileObjectProperties` | `HRESULT` | Queries the `FileObject` view (wire selector `5`). |
| `EspQueryFileStreamProperties` | `HRESULT` | Queries the `FileStream` view (wire selector `6`). |
| `EspQueryPipeProperties` | `HRESULT` | Queries the `Pipe` view (wire selector `8`). |
| `EspQueryMailslotProperties` | `HRESULT` | Queries the `Mailslot` view (wire selector `9`). |
| `EspQueryVolumeProperties` | `HRESULT` | Queries the `Volume` view (wire selector `10`). |
| `EspQueryDiskProperties` | `HRESULT` | Queries the `Disk` view (wire selector `11`). |
| `EspQueryRegistryKeyProperties` | `HRESULT` | Queries the `RegistryKey` view (wire selector `3`). |
| `EspQueryRegistryKeyObjectProperties` | `HRESULT` | Queries the `RegistryKeyObject` view (wire selector `4`). |
| `EspQueryDesktopProperties` | `HRESULT` | Queries the `Desktop` view (wire selector `15`). |
| `EspQueryKtmTransactionProperties` | `HRESULT` | Queries the `KtmTransaction` view (wire selector `14`). |
| `EspIsClientPropertySupported` | `HRESULT` | Probes `ESP_CLIENT_PROPERTY_ID` (`1`). |
| `EspIsProcessPropertySupported` | `HRESULT` | Probes `ESP_PROCESS_PROPERTY_ID` (`1..23`). |
| `EspIsThreadPropertySupported` | `HRESULT` | Probes `ESP_THREAD_PROPERTY_ID` (`1..11`). |
| `EspIsTokenPropertySupported` | `HRESULT` | Probes `ESP_TOKEN_PROPERTY_ID` (`1..12`, including query-only `Token:1`). |
| `EspIsFilePropertySupported` | `HRESULT` | Probes `ESP_FILE_PROPERTY_ID` (`1..18`). |
| `EspIsFileObjectPropertySupported` | `HRESULT` | Probes `ESP_FILE_OBJECT_PROPERTY_ID` (`1..28`). |
| `EspIsFileStreamPropertySupported` | `HRESULT` | Probes `ESP_FILE_STREAM_PROPERTY_ID` (`1..4`). |
| `EspIsPipePropertySupported` | `HRESULT` | Probes `ESP_PIPE_PROPERTY_ID` (`1..2`). |
| `EspIsMailslotPropertySupported` | `HRESULT` | Probes `ESP_MAILSLOT_PROPERTY_ID` (`1..2`). |
| `EspIsVolumePropertySupported` | `HRESULT` | Probes `ESP_VOLUME_PROPERTY_ID` (`1..16`). |
| `EspIsDiskPropertySupported` | `HRESULT` | Probes `ESP_DISK_PROPERTY_ID` (`1..13`). |
| `EspIsRegistryKeyPropertySupported` | `HRESULT` | Probes `ESP_REGISTRY_KEY_PROPERTY_ID` (`1..4`). |
| `EspIsRegistryKeyObjectPropertySupported` | `HRESULT` | Probes `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID` (`1..2`). |
| `EspIsDesktopPropertySupported` | `HRESULT` | Probes `ESP_DESKTOP_PROPERTY_ID` (`1`). |
| `EspIsKtmTransactionPropertySupported` | `HRESULT` | Probes `ESP_KTM_TRANSACTION_PROPERTY_ID` (`1..3`). |
| `EspIsEventPropertySupported` | `HRESULT` | Probes `ESP_EVENT_PROPERTY_ID` (`1..3`). |

### Utilities and capabilities

| Function | Return type | Behavior |
| --- | --- | --- |
| `EspGetEventCapabilities` | `HRESULT` | Queries the 4-byte `ESP_EVENT_CAPABILITIES` bitmask for an `ESP_EVENT_TYPE` via Kind 10 (`Cookie 1` session). |
| `EspInitUnicodeString` | `HRESULT` | Initializes a 16-byte `ESP_UNICODE_STRING` from a wide string of at most 32,767 code units. An empty input can leave a non-null buffer. |
| `EspStringMatchesPattern` | `HRESULT` | Executes case-sensitive wildcard matching (`*`, `*{N}`, `?`, `\|` escape) across `(String, Pattern, &IsMatch)`. |
| `EspFreeMemory` | `VOID` | Releases heap allocations returned by `EspQueryClientDescriptor`, `EspEnumerate*`, and `EspQuery*Properties` via `operator delete`. |

<a id="official-msdn-documentation-vs-build-100297121013-comparison-matrix"></a>

## Build-specific behavior

The SDK describes the public types in its [rule management](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-rule-management) and [execution property](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-execution-property-ids) references. The following distinctions affect callers on this build.

| Area | Behavior observed in this build | Implication |
| --- | --- | --- |
| Client identity | The process token is checked independently of the registration descriptor. | Treat registration, session creation, and request authorization as separate results. |
| Client GUID | The first 32 bits of the GUID participate in the check for full and restricted registrations. | An arbitrary GUID can fail the identity check even when its format is valid. |
| File stream by ID | The stream constructor can substitute a zero identifier for an unexpected descriptor type. It adds a colon before a supplied stream name. | Supply `ExtendedFileIdType`, a descriptor size of at least 24, and a stream name without a leading colon. |
| Unicode strings | `EspInitUnicodeString` can represent an empty string with a non-null buffer. Standalone pattern matching and context updates reject this combination. A literal string comparison requires a non-null buffer. | Apply the empty-string convention of the receiving operation. |
| Disk references | The lookup starts at a mounted volume. | A raw physical device path is not equivalent to a mounted volume path. |
| Token default DACL | Token property 1 is valid for a live query. `EspCreateTokenFilter` returns `E_NOTIMPL` for that property. | Property support and filter support differ. |
| Restricted properties | Process properties 22 and 23 and context keys require full access. | A support check cannot substitute for a permission check. |
| Allow | The static mask advertises allow only on 9000. Full-access validation does not require that bit. | Distinguish the advertised mask from the rule installation result. |
| Queue for an action | Actions 1 and 2 require a queue. Actions 5 and 6 can carry one. Action 8 reads no queue. | Continuing to the next rule does not send a notification. |
| Pattern matching | A vertical bar escapes a character. The standalone matcher is case sensitive. | An escaped wildcard matches the literal character. |
| Volume mount | Event 4000 has no target file object. | Leave the target file object inclusion flag at operation offset 960 clear. |
| Transaction and registry | Event 3010 is monitor-only. Registry events 7000 and 7001 support blocking but lack modification types. | Check the event and requested modification together. Context keys have session or boot lifetime. |

## Sizes and limits

The limits below use binary units. A MiB is 1,048,576 bytes. A timeout applies to the operation in its row.

| Resource | Value | Scope |
| --- | --- | --- |
| Filter Manager connections | 512 | Shared across roles on the port |
| Client request | 64 bytes | Fixed part of a request |
| Rule descriptor | 1,128 bytes | Local SDK representation |
| Rule configuration | 1,048 bytes | Starts at descriptor offset 40 |
| Rule update | 24 bytes | Public array element |
| Compiled decision | 32 bytes | Evaluator node |
| Stored decision | 22 bytes | Nonterminal element including length and tag |
| Predicate | 272 bytes | Evaluator stride |
| Receive buffer | 4,112 bytes | Filter Manager header and inline region |
| Public notification | 32 bytes | Application envelope |
| Version 1 notification data | 168 bytes | Excludes referenced objects |
| Relocation record | 24 bytes | One pointer slot |
| Default event queue capacity | 100 MiB | Queue accounting |
| Collection payload | 100 MiB | Per collection |
| Single string | 32,767 UTF-16 code units | String collection entry |
| Single binary value | 1 MiB | Binary collection entry |
| File I/O buffer capture | 1 MiB | Captured data |
| Early event section | 64 MiB | Includes the 32-byte header |
| State message timeout | 30 seconds | State channel send |
| Conditional drain wait | 5 minutes | Outstanding listener work. Expiry triggers fail-fast termination. |
| Variable query attempts | 10 | Includes the first request |

## Status and recovery

The SDK returns `HRESULT` values. Driver callbacks can produce `NTSTATUS` values. Filter Manager translates port results before returning to the application. A library check can also return an error before a request reaches the driver.

| Caller result | Possible source | Distinguishing evidence |
| --- | --- | --- |
| `S_OK` | Success | Check the requested operation and any per-property statuses. |
| `0x80070057` | `STATUS_INVALID_PARAMETER` (`0xC000000D`) or invalid local input | Check the descriptor, event, lifetime, flags, and object type. |
| `0x8007007A` | `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) or insufficient local capacity | Check the returned size and whether this operation supports retry. |
| `0x80070005` | `STATUS_ACCESS_DENIED` (`0xC0000022`) | Identify whether the failure occurred at port access, registration, session creation, or request validation. |
| `0x80070006` | `STATUS_INVALID_PORT_HANDLE` or `STATUS_PORT_DISCONNECTED` | Check the connection role and whether the session remains connected. |
| `0x8007000E` | `STATUS_NO_MEMORY` or a failed local allocation | Identify which stage needed an allocation. |
| `0x800705B4` | Query retry limit | Ten consecutive sizing responses exhaust the library retry loop. |
| `0x800700B7` | `STATUS_OBJECT_NAME_COLLISION` (`0xC0000035`) | Check both the client ID and altitude. |
| `0x80070490` | `STATUS_NOT_FOUND` (`0xC0000225`) | Check the rule GUID, object ID, or context key. |
| `0x8007139F` | Invalid state (`0xC000A003`) | An active session can prevent unregistration. A child rule cannot be enabled independently. |

An unmapped native error can retain the native status with the `FACILITY_NT` bit set. A property error can occupy one result even when the enclosing request succeeds. Record the operation and status together.

### Delivery failures

A connected session alone cannot receive notifications. The application needs a matching rule, a queue associated with that rule, an active listener, and a posted receive. A full queue can reject new events with `STATUS_QUOTA_EXCEEDED`. Reducing the number of outstanding notifications releases quota when the driver processes their acknowledgments.

A disconnect during overflow retrieval can prevent a complete public notification from reaching the application. After reconnecting, distinguish registered identities from active sessions. Check which rules and queues survived under their respective lifetimes before installing replacements.

For command syntax and output, see the [esptool technical reference](esptool_tech_reference.md). The [documentation index](../README.md#documentation) links the implementation guides.
