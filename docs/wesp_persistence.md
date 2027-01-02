# WESP policy persistence

A registered client can have active rules before its service starts. On Windows x64 build `10.0.29712.1013`, the Windows Endpoint Security Platform (WESP) stores client definitions and policy in the registry. The drivers reconstruct queues, collections, and rules from these records.

A queue definition can survive a restart. The delivery connection, pending receives, and application buffers belong to the running process. Early boot notifications reach the runtime driver through a separate shared memory section.

## Policy lifetimes

A lifetime limits how long an object can remain available. The object can disappear sooner if the client removes it or releases the last reference that keeps it alive. The numbers below are public SDK values.

| Lifetime | Value | Rules | Queues and collections | Context key values |
|---|---:|---|---|---|
| Client session | 1 | End when the session disconnects | Available during the session | End with the session |
| Boot session | 2 | Can remain active after disconnect until the next boot | Can outlive the session during this boot | Can outlive the session during this boot |
| Persisted | 3 | A committed definition can load on a later boot | The driver can reconstruct a retained object from the store | Unavailable |
| Persisted early boot | 4 | Eligible rules can run during early launch | Use a persisted queue or collection | Unavailable |

A rule can describe future context key updates. The driver saves the update instructions with the rule. The current values attached to a client or event object still have session or boot lifetimes.

### Queue dependencies

The driver checks the lifetime of a queue when a rule action refers to one. The table describes the lifetime check alone. The queue must also exist and belong to the client.

| Rule | Client-session queue | Boot-session queue | Persisted queue |
|---|---|---|---|
| Client session | Accepted | Accepted | Accepted |
| Boot session | Rejected | Accepted | Accepted |
| Persisted | Rejected | Rejected | Accepted |
| Persisted early boot | Rejected | Rejected | Accepted |

For example, a persisted file-read rule that requests notification needs a persisted queue. A queue that ends with the client session cannot serve that rule after the next boot. The [rule engine](wesp_rule_engine.md) describes how the driver validates and evaluates actions.

### Registration and session lifetime

`EspRegisterClient` establishes an identity. Full-access registration can persist the client name and altitude. Restricted registration uses an in-memory definition and a generated altitude. Restricted clients can create session rules, queues, and collections. The [security model](wesp_security_model.md) describes the authorization checks.

`EspConnectClient` opens a session for a registered identity. A disconnect ends the session and releases session resources. The registration can remain visible to `EspEnumerateRegisteredClients` after it leaves the results of `EspEnumerateConnectedClients`.

`EspUnregisterClient` removes the registration. For a stored client, removal covers the client's entire registry subtree. An active session can prevent unregistration.

## Registry organization

The driver uses three areas under `HKLM\SYSTEM\Wesp`. The names describe the registry layout observed in this build. Applications manage policy through the SDK.

| Area | Purpose |
|---|---|
| `Policy` | Configuration that the runtime driver opens during initialization |
| `Boot` | Boot progress information and volatile markers for driver startup |
| `PersistedStore` | The storage format version and the client definitions |

A new store has a four-byte `REG_DWORD` value named `Version` with value 0. When the driver opens an existing store, it checks the type, size, and version. This version describes the store layout. Each versioned binary record also carries its own format tag.

### Client and object identities

The `Clients` key contains a subkey for each persisted client. A GUID name uses 36 characters with four hyphens and no braces. The table gives locations relative to one client key. The bracketed terms represent GUID names.

| Location | Registry representation | Contents |
|---|---|---|
| `Data` | Binary value | Client name and altitude |
| `EventQueues` | Key | One binary value per queue. The queue GUID names the value. |
| `Collections\<collection GUID>` | Key | A `Data` header and numbered values for collection entries |
| `Rules\<rule GUID>` | Key | A `Data` header and the associated rule components |

The runtime driver enumerates values under `EventQueues`. It enumerates child keys under `Collections` and `Rules`. The client GUID selects the parent for all three lookups.

### Queues and references

The queue record contains three fields. Field 1 identifies the queue type, field 2 holds a 32-bit capacity in bytes, and field 3 identifies the notification version. The reader checks for all three. A capacity of zero selects the default of 100 MiB when the driver constructs the queue.

The queue record contains no notification backlog. The client opens the reconstructed queue by GUID and establishes a delivery connection. A separate connection reports queue usage transitions. Both connections need new listeners after a restart.

An open handle and a rule can each retain a queue. Closing the handle releases one reference. When the queue is destroyed, the driver can remove the corresponding value from the store. A collection has a similar release path that can remove its subtree. A persisted lifetime alone does not guarantee that an unused object remains available.

### Collection headers and regions

A collection has one entry type. The `Data` record contains the collection kind in field 1 and a 32-bit region count in field 2. Field 3 can hold a vector of 32-bit indices. These indices identify regions that hold a single large entry without a length prefix.

Region names start at `Region000` and use three decimal digits. The reader checks that the count does not exceed 1,000. It expects one header plus the declared number of region values. With a count of three, the expected values are `Data`, `Region000`, `Region001`, and `Region002`.

| Entry type | Normal representation in a region | Checks during reconstruction |
|---|---|---|
| Integer | Consecutive unsigned 64-bit values | The region length must be divisible by eight. A region for a single unprefixed entry is invalid. |
| String | A sequence of length-prefixed UTF-16 strings | String data must contain whole UTF-16 code units. |
| Binary | A sequence of length-prefixed byte strings | Each length must fit the remaining region. |

Each region holds from one byte through 1 MiB. For a normal string or binary entry, the four-byte length counts the data bytes. An entry that fits in 1 MiB but leaves fewer than four bytes for its prefix can occupy a region by itself. The reader checks the corresponding index and length before interpreting the whole region as one entry.

For example, a binary entry of 1,048,576 bytes occupies a single marked region. Adding a four-byte length would exceed the region limit. This storage limit differs from the aggregate collection limit described in the [SDK reference](wesp_re_tech_reference.md#collections).

## Rule records

The driver reads the components of a stored rule from the same GUID key. Each component has a separate decoder.

| Value | Meaning |
|---|---|
| `Data` | Rule header, including the event type, action, ordering information, and rule settings |
| `Filters` | The rule's filters, including their decision diagrams and predicates |
| `Notification` | The configuration for data to collect when the rule requests a notification |
| `ContextKeyUpdates` | Instructions for updates to client and event object context |

The rule header uses the following field tags. The stored lifetime has two values because the driver saves only the two persisted rule lifetimes.

| Tag | Field | Representation |
|---:|---|---|
| 1 | Event type | WESP event number |
| 2 | Persisted lifetime | A 16-bit value of 1 for persisted or 2 for persisted early boot |
| 3 | Action | A tagged action and any associated data |
| 4 | Order group | Unsigned 64-bit value |
| 5 | Rule flags | Unsigned 32-bit value |
| 6 | Enabled state | Boolean. The loader reconstructs the disabled flag from the inverse of this value. |
| 7 | Top-level membership | Boolean. The writer can record a rule that exists only as a subrule. |
| 8 | Modification | A tagged modification when present |

The public `ESP_RULE_DESCRIPTOR` contains pointers to other structures. The client library converts the descriptor and compiles the filters before submission. The driver stores the resulting policy in records that it can reconstruct in another process and on another boot.

### Tagged fields and vectors

WESP uses a tag, length, and value (TLV) encoding. The tag identifies a field or a variant within the enclosing type. Numbers use little-endian byte order.

| Byte offset | Width | Meaning |
|---:|---:|---|
| 0 | 2 | Unsigned tag |
| 2 | 4 | Unsigned payload length in bytes |
| 6 | Payload length | Field contents |

The length excludes the six-byte header. The next field starts immediately after the payload. A versioned record with tag 0 encloses the fields for version zero. For example, the client record places the name in field 1 and the altitude in field 2. Both fields contain UTF-16 data.

The node and predicate vectors use a four-byte length before each element. That length covers the element's own tagged record. The reader checks the enclosing length, the element length, and the nested payload length separately. An incomplete header, an unknown variant, or a length that exceeds the enclosing data can stop decoding.

### Decision diagrams

A stored filter has three fields. Field 1 holds a binary decision diagram. Field 2 holds a vector of predicates. Field 3 holds filter options, including process-chain matching information.

The diagram contains the node vector in field 1 and a 32-bit root index in field 2. A terminal gives a Boolean result. A decision identifies a predicate and two possible child nodes.

| Node | Tag | Payload | Bytes in the node vector |
|---|---:|---|---:|
| Terminal | 1 | One Boolean byte | 11 |
| Decision | 2 | Three 32-bit values for the predicate and children | 22 |

A filter with one comparison can use one decision and two terminals. Each terminal occupies four bytes for the element length, six for the tag and length, and one for the Boolean. The decision uses the same ten bytes of framing and twelve bytes of data. The node vector payload occupies 44 bytes. Its enclosing field adds six bytes. The root field adds another ten, so the two fields together occupy 60 bytes.

The decoder builds 16-byte node entries. The evaluator uses 32-byte nodes and a 272-byte stride between predicates. These sizes apply at different stages. A 44-byte vector payload can therefore represent three nodes that occupy 96 bytes during evaluation.

### Predicate types

The predicate tag selects a decoder for the operands and operator. The table lists stored tags in decimal. The SDK uses separate comparison type numbers.

| Tag | Comparison family | Tag | Comparison family |
|---:|---|---:|---|
| 1 | Numeric | 9 | String list |
| 2 | String | 10 | Context key |
| 3 | Boolean | 11 | IP address |
| 4 | Binary | 12 | Security descriptor |
| 5 | Path | 13 | Token groups |
| 6 | Security identifier | 14 | Token privileges |
| 7 | Byte range | 15 | Extra create parameter list |
| 8 | Basic memory address information | 16 | Extended attribute list |

Within a numeric predicate, field 1 identifies the operator. Fields 2 and 3 describe the two operands. Fields 4 and 5 carry the corresponding transform lists. The string predicate uses fields 2 and 3 for string operands and field 6 for a Boolean option. Its writer can emit field 6 before fields 2 and 3. The field tags identify their meaning independently of their position.

## Transactions and publication

The runtime driver uses a registry transaction for a persisted change. The driver opens the store through a transacted key handle. A successful commit makes the stored changes available to a later load. Publication makes the replacement rules available for evaluation in the running driver.

The following sequence describes a successful persisted rule update. The client has already registered and created the objects that its rules reference.

```mermaid
sequenceDiagram
	participant C as Client library
	participant D as Runtime driver
	participant R as Registry
	participant E as Event callbacks
	C->>D: Submit a rule update
	D->>D: Prepare a candidate rule set
	D->>R: Start a transaction and open the store
	D->>R: Write or remove the affected rule records
	D->>D: Resolve subrules
	D->>R: Commit the registry transaction
	R-->>D: Return the commit result
	D->>D: Compare active event types and publish the replacement set
	D->>D: Apply event counter changes
	D-->>C: Return the update result
	E->>D: Evaluate a later event against active policy
```

A failed conversion can discard a proposed rule before publication. If the registry commit fails, the update path releases the proposed collection before the replacement step. During a successful update, the driver compares the old and new active event types. Removing one of two active rules for the same event can leave the client's contribution to the event count unchanged.

Registration, queue creation, collection updates, and rule updates have separate transaction boundaries. A collection update can replace the stored collection subtree within its own transaction. Success in one call gives no guarantee about a later call. The registry transaction also does not cover delivery or acknowledgment of a notification.

## Startup and recovery

The runtime driver opens boot state and checks recovery before it reads the client catalog. The early launch driver performs its own recovery check. Both drivers can make startup decisions before a user-mode service has a session.

### Boot progress and storage recovery

The runtime driver records a boot identifier in the `boot_id` value under `Boot` when Windows reports the expected startup progress. The recovery check compares that value with the current identifier. A difference of four or more selects recovery. The check treats a value ahead of the current identifier as zero for this calculation. Some read failures also select recovery.

The runtime driver can reinitialize the store when recovery is requested or when it encounters an unusable layout. That path can discard stored policy. A successful commit on an earlier boot therefore cannot guarantee that a later boot will load the record. The early launch driver stops initialization if its recovery check requests recovery.

The drivers use separate volatile keys, `BootMarker` and `ElamMarker`, under `Boot`. The runtime driver distinguishes a newly created marker from an existing one. With a new marker, a failed client scan or an empty catalog can end startup before filesystem registration. The early launch driver requires a new marker and a nonempty client catalog on its successful path.

### Reconstructing policy

The runtime driver rebuilds a client's policy in dependency order.

1. Enumerate the client keys and convert their names to GUIDs. Read each client definition.
2. Decode the client's queue records, collection headers and regions, and rule components.
3. Register the client in memory. Create the queues and collections that the rules can reference.
4. Convert the stored rules into runtime rules. Resolve the references and apply the rule set.
5. Apply the changes to the counts of active event types.

Reading a client definition proves neither that all its resources loaded nor that a particular rule became active. The loader can record a client failure and continue to another client. It can also continue after a queue or collection fails to load. A rule that depends on a missing object can fail later during reconstruction.

### From early launch to a connected client

Persisted early boot rules can apply to eligible registry operations and boot-driver loads. During early launch, the driver can classify a boot image before any service connects. It places requested notifications in a shared section. The runtime driver later looks up each destination by client GUID and queue GUID.

The shared section carries events from this boot. The registry supplies the identities and policy that allow both drivers to interpret them. Completion of the import can release waiting queue connections even if a particular record had no matching destination. The [early boot architecture](wesp_elam_architecture.md) describes the handoff.

## Worked example of a service restart

A service has a stored registration, a persisted queue, and a persisted rule that requests a notification on a matching file read. A second rule monitors the same event for the current client session. Both rules refer to the same queue.

| Transition | Policy and delivery state |
|---|---|
| Both updates succeed | The driver can evaluate both rules. A connected listener with an armed receive can obtain a notification. |
| The service disconnects | The session rule ends. The persisted rule can keep the queue alive. The client registration remains. |
| The service reconnects during the same boot | The service can reopen the retained queue and establish a new listener. The expired session rule remains absent. |
| Windows restarts and successfully reloads the store | The driver reconstructs the registration, queue, and persisted rule. The previous listener and its pending receives are gone. |
| The service starts after the reboot | A new session can open the queue, connect delivery, and post receives for this boot. |

The [event model](wesp_event_model.md) describes the event data available to the rule. The [communication guide](wesp_filter_communication.md) explains how the service receives and acknowledges each notification. The [runtime driver architecture](wesp_driver_architecture.md) covers callback registration and activation.
