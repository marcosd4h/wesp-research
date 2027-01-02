# WESP runtime driver architecture

The Windows Endpoint Security Platform (WESP) runtime driver, `wesp.sys`, evaluates policy in Windows callbacks. A callback can change the outcome of an operation before a client reads any notification. A separate worker delivers queued notifications to `espclient.dll`.

On Windows x64 build `10.0.29712.1013`, callback registration, rule activation, and notification delivery have separate lifetimes. A filter can be attached to a volume with no active rules for reads. A read rule can also match while the client has no receive pending.

## From a rule to a notification

A file read illustrates where the work takes place. In this example, the client already has a session and a connected queue. It builds a local rule, submits an update, and prepares a queue receive. Windows later invokes a registered callback on the read path.

```mermaid
sequenceDiagram
	participant A as Application
	participant C as WESP client library
	participant D as Runtime driver
	participant F as Filter Manager
	participant Q as Queue worker
	A->>C: Create a local rule for file reads
	A->>C: Submit a rule update
	C->>D: Send the rule and its compiled filters
	D->>D: Publish the rule set and update event counts
	D-->>C: Return the update result
	A->>C: Arm a receive
	C->>F: Post the receive
	F->>D: Invoke the read callback
	D->>D: Evaluate applicable rules
	opt A match requests delivery
		D->>Q: Queue a notification
	end
	D-->>F: Return the operation result
	opt A queued notification and a receive are available
		Q->>F: Send the notification
		F-->>C: Complete the receive
		C-->>A: Deliver the notification
		A->>C: Complete the notification
	end
```

The diagram shows one ordering. The queue can hold an item before the client arms a receive. The application can also arm a receive before it installs a rule. Completion of an application notification releases queue resources. The operating system receives the callback result independently.

## Startup and shared state

The successful startup path establishes policy state before it starts filtering. Each stage makes different resources available.

| Stage | Work | Result |
|---|---|---|
| Environment | Check the Windows safe boot setting, register Event Tracing for Windows (ETW), and open policy storage. | The driver can report initialization activity and read configuration. |
| State changes | Subscribe to Windows Notification Facility (WNF) changes and query the current state. | The driver has an initial value and a subscription for later updates. |
| Recovery and policy | Check recovery state, initialize shared services, claim the boot marker, and read persisted clients. | The driver can reconstruct registered clients, queues, collections, and rules. |
| Filesystem | Call `FltRegisterFilter` with the operation and context tables. Initialize the filesystem provider with the returned filter. | Filter Manager has the registration. Instance setup occurs for individual volumes. |
| Registry and connections | Register the registry callback, publish protected driver state, and create the Filter Manager communication port. | The driver can accept client connections. |
| Other callbacks | Register process, thread, image, and object notifications. | Windows can call the corresponding handlers. |
| Filtering | Call `FltStartFiltering`. | Filter Manager can dispatch the selected operations. |
| Early boot import | Create the system thread that imports notifications from the early driver. | Boot import can progress concurrently with the rest of startup. |

### Publication and rundown protection

The driver publishes the shared policy services and the state used by registry and filter callbacks separately. A publisher first claims the publication slot. It installs the reference and rundown protection, marks the slot ready, and wakes blocked readers.

A callback can wait for publication, then acquire rundown protection for the duration of its work. Once cleanup starts rundown, it can wait for existing users before releasing the protected state. Reference counts separately keep individual objects alive across lock releases.

The boot completion flag has another purpose. Startup clears the flag before it creates the communication port. A queue connection can see published state and still wait for the boot worker. A wake causes the waiting path to check the flag again.

### Worker roles

The runtime driver creates workers for different kinds of work. Their lifetimes determine whether two activities can overlap.

| Worker | Lifetime and responsibility |
|---|---|
| Boot import | Reads the [ELAM handoff](wesp_elam_architecture.md) once, publishes completion when possible, and exits. |
| Queue delivery | Serves a connected queue and sends notifications through Filter Manager. |
| Queue state | Sends usage transitions over a separate connection. |
| Disk identity | Obtains and caches a disk instance identifier on demand. |

## Filesystem registration

The x64 `FLT_REGISTRATION` has size `0x70`, version `0x0203`, and flags `0x7`. The flags cover service-stop restrictions, support for named pipes and mailslots, and support for direct access volumes.

The driver examines 50 candidate operation descriptors. It emits 18 registrations, each with a pre-operation and a post-operation callback. An end marker follows the last entry. The table shows the major function numbers in signed decimal form. Negative values identify Filter Manager operations.

| Major function | Operation | Registration flags |
|---:|---|---:|
| -20 | Volume dismount | 0 |
| -19 | Volume mount | 0 |
| -7 | Query open | 0 |
| -1 | Acquire for section synchronization | 0 |
| 0 | Create or open a file | 0 |
| 1 | Create a named pipe | 0 |
| 3 | Read | 1 |
| 4 | Write | 0 |
| 5 | Query file information | 0 |
| 6 | Set file information | 0 |
| 7 | Query extended attributes | 0 |
| 8 | Set extended attributes | 1 |
| 12 | Directory control | 0 |
| 13 | File system control | 0 |
| 17 | Lock control | 0 |
| 18 | Cleanup | 0 |
| 19 | Create a mailslot | 0 |
| 21 | Set security | 0 |

Each x64 `FLT_OPERATION_REGISTRATION` occupies 32 bytes. The major function starts at byte 0, the flags at 4, and the callback pointers at 8 and 16. The driver clears the reserved field at 24. The end marker uses major function `0x80`.

One operation can produce multiple WESP event types. For example, one create request can reach both the create and open checks. The [callback map](wesp_event_model.md#callback-map) relates Windows operations to WESP events. The [event catalog](wesp_re_tech_reference.md#event-catalog) lists their public IDs.

### Contexts and volume attachment

Filter Manager associates context with objects of different lifetimes. The sizes below cover the context payloads in this build.

| Context | Type | Bytes | Scope |
|---|---:|---:|---|
| Instance | `0x02` | 368 | One filter attachment to a volume |
| Stream | `0x08` | 112 | A file stream that several opens can share |
| Stream handle | `0x10` | 24 | An individual open |
| Transaction | `0x20` | 176 | State associated with a filesystem transaction |
| Section | `0x40` | 8 | A section associated with the instance |

Instance setup can obtain the disk device, the volume name, and volume properties. Installation preserves an existing instance context when another caller has already installed one. The driver releases its local context references after setup.

The driver resolves the Filter Manager data scan routines during filesystem initialization. For eligible filesystem types, it can call `FltRegisterForDataScan` on the instance. Stream and stream-handle setup occur later, after a create, when the filesystem supports the corresponding context.

### Filesystem transactions

The driver looks for an existing transaction context. When it needs a new one, the driver obtains the instance context and installs the transaction context with keep-if-present semantics. It can then call `FltEnlistInTransaction` with mask `0x4000000C`.

The pre-commit path evaluates the transaction event. The commit path releases entries in the protected list. The rollback path evaluates a rollback event and enters the common cleanup. Savepoint processing has separate callbacks. These operations concern filesystem transactions. WESP policy persistence uses a registry transaction.

## Other Windows callbacks

The runtime driver uses the Windows registration interfaces below. A single registration can cover several event types.

| Registration | Work in the callback |
|---|---|
| `CmRegisterCallbackEx` at altitude `1000001` | Handle registry key, value, security, and hive operations. Coordinate with the end of early registry observation. |
| `PsSetCreateProcessNotifyRoutineEx2` | Distinguish creation and termination. At creation, obtain information about the image file and the creating thread. |
| `PsSetCreateThreadNotifyRoutineEx`, types 1 and 0 | Distinguish creation, start, and termination through two registrations. |
| `PsSetLoadImageNotifyRoutineEx` with flags 1 | Collect information about the image, the backing file, and the associated process when available. |
| `ObRegisterCallbacks` at altitude `1234` | Register pre-operation and post-operation callbacks for process, thread, and desktop handles. Each descriptor requests creation and duplication. |

The initiating thread, its current process, and the target object can have different identities. For example, a process can open a thread handle in another process. The callback supplies the immediate operation arguments. Policy determines which related objects the driver needs to resolve.

For a registry open relative to an existing key, the driver can query the root key before constructing the full path. A hive save can involve both a key object and a backing file. A process termination can remove the process mapping before the driver tests whether termination rules are active.

## Registered clients and sessions

A registration identifies a client by GUID. Its name and altitude remain separate. The driver uses the altitude to order clients and the GUID to find a specific registration. The altitude used for this ordering belongs to the client. The registry and object callback altitudes belong to Windows registrations.

| Public operation | Driver responsibility |
|---|---|
| `EspRegisterClient` | Prepare the registration, check its position in the client collection, and persist it when required. |
| `EspConnectClient` | Locate the registration, associate the session with the process, and establish connection state. |
| `EspCreateEventQueue` or `EspOpenEventQueue` | Create or acquire a queue owned by the registered client. |
| `EspDisconnectClient` | Drain active session users, release session resources, and retain policy whose lifetime extends beyond the session. |
| `EspUnregisterClient` | Remove the registration and its persisted state through a separate transition. |

One process can host several clients. The driver tracks a set of client GUIDs for each connected process. Removing one GUID leaves the process entry in place while other memberships remain. The last removal allows the driver to release the process reference.

The [security model](wesp_security_model.md) describes how caller identity and permitted operations relate to a connection. The [communication guide](wesp_filter_communication.md) covers the session, delivery, and queue-state connections.

## Rule installation and persistence

The client library creates a local rule with `EspCreateRule`. During `EspUpdateRules`, it constructs and serializes the decision diagram. The driver receives the compiled filter and typed rule data. The [client architecture](wesp_client_architecture.md) covers the work before submission.

### Publishing a rule update

The driver prepares the replacement before it publishes the new rule collection.

1. Acquire protected access to the client's rules and clone the state needed for the update.
2. Convert the incoming rules. Resolve required queues and check the typed sources used by the predicates.
3. Group rules by order and use each rule GUID to select the entry to insert or replace. Multiple rules can share one order value.
4. Resolve parent and subrule links. Check that the resulting relationships are consistent.
5. For a persistent update, write the changes and commit the registry transaction before publication.
6. Compare the old and new sets of active event types. Replace the collection under the rules lock, release the lock, and drop the previous reference.

A failure during preparation can discard the proposed collection before publication. A caller that receives an update error cannot infer that a new rule has become active.

### Event counters

The driver maps the sparse public event numbers to a compact set of counters. The update path examines 47 positions, covering the 46 active types and the reserved entry. For each position, a client can become active, become inactive, or stay in its previous state.

For example, suppose a client has two active file-read rules. Removing one keeps the client active for file reads. Removing the last one changes that client's contribution to the read counter. Neither change requires another call to `FltRegisterFilter`.

A callback can inspect both a common count and an event-specific count before constructing event arguments. A nonzero count indicates potential work. A rule must still match, and its action determines whether the driver requests delivery.

### What survives a disconnect

| Rule lifetime | Value | Scope |
|---|---:|---|
| Client session | 1 | Ends with the client session. |
| Boot session | 2 | Can outlive the client process during the current boot. |
| Persisted | 3 | A committed rule can be reconstructed on a later boot. |
| Persisted early boot | 4 | Makes policy available for early boot processing. |

The registry stores a client under a GUID-derived name. Its serialized value contains the name in field 1 and the altitude in field 2. Removal operates on the client's subtree. Startup reads client records and reconstructs the corresponding queues, collections, and rules.

Startup reconstructs the filter graph from the stored rule. The [persistence guide](wesp_persistence.md#decision-diagrams) describes the tagged fields and the encoded sizes of terminal and decision nodes.

## Event dispatch and evaluation

The dispatcher establishes the current thread and process context. Its thread lookup uses thread identity and creation time. A guard tracks the active dispatch and releases the association when processing ends.

The driver can take a direct evaluation path or request more kernel stack space. In the file cleanup callback, the direct path requires at least 16 KiB of available stack. The alternate path requests 24 KiB through `KeExpandKernelStackAndCalloutEx`.

### Filters and predicates

A binary decision diagram (BDD) represents a Boolean expression as a graph. Each nonterminal selects a predicate and has two child nodes. A terminal contains the result. The evaluator starts at the designated node and follows one child per Boolean comparison.

The driver uses 32-byte nodes and 272-byte predicates in memory. Byte 0 distinguishes terminals from decisions. Offset 8 holds the Boolean result or predicate index. A decision stores its false and true child indices at offsets 16 and 24. See [node layouts](wesp_rule_engine.md#what-crosses-the-client-boundary) for the other representations.

For a file write, the driver evaluates the filters in order. A false result skips the rule. A true result advances to the next filter. A rule without filters proceeds directly to action selection. A comparison that fails to produce a Boolean result has a separate error path.

A predicate can compare an event field, a related object's property, a stored context value, or a literal. The resolver obtains the requested type before the comparison. String operations include Unicode comparison, case conversion, pattern matching, and collection membership. An update to a string collection can compile a set of patterns for reuse.

### Actions and operation results

A rule can request notification immediately or at completion. Other actions control whether evaluation proceeds to another rule or a subrule. An allow or block result can affect the operation directly where the callback supports that action. A blocking rule can also request asynchronous notification.

The Windows callback interface determines how the result takes effect. The operation and its notification have separate completion paths.

| Operation | Example of the result |
|---|---|
| File create | Complete the operation with a failure status, continue without a post-operation callback, or retain context for completion. |
| Open of an existing file | A post-create decision can clear the returned information, set a failure status, and call `FltCancelFileOpen`. |
| Handle creation or duplication | A pre-operation rule can change the requested access mask before the handle is granted. |
| Boot image initialization | The [early driver](wesp_elam_architecture.md) can supply a Windows image classification. |

### Following a create through completion

The create callback allocates a request record and clears 248 bytes. For a potential remote open, it can collect remote client information from the extra create parameter supplied by the server. The event processing path constructs the file object argument and evaluates the applicable policy.

A rule that modifies access can update the requested and remaining access masks. The driver marks the callback data dirty so Filter Manager sees the change. When the operation needs a second phase, the driver saves correlation state under the event ID.

The create callback preserves its completion context for `FLT_PREOP_SUCCESS_WITH_CALLBACK` and `FLT_PREOP_SYNCHRONIZE`. The other return paths clear that context. When completing a request directly, the driver supplies the final status through the callback data.

The correlation store uses two maps. When the selected map reaches 1,024 entries, a successful rotation changes the active map. The post-operation path can check the other map if the first lookup misses. A successful removal consumes the saved record. The driver can then reconstruct the event arguments and process completion.

A failed create or a reparse still requires cleanup. Releasing saved state and completing a client notification are separate operations. The 1,024-entry threshold applies to the correlation map and has no role in queue accounting.

## Event objects and properties

An event ID identifies an occurrence. An event object ID identifies an object associated with that occurrence. A notification ID identifies one queued item. Several notifications can refer to the same event or object.

The object manager supports lookup by ID and by an object-specific key. File identity, a stream, and an individual file object have different keys and lifetimes. A registry key and an open key object also have separate representations. A volume can lead to the disk device that backs it.

Weak entries support lookup without keeping every object alive indefinitely. A lookup can acquire a strong reference while a strong owner remains. On release, the driver checks that a key still maps to the expected entry before removing the association. This protects a newer mapping for the same key.

An authorized client that needs an object after it completes a notification can create an event object reference while the notification is valid. The client releases the reference with `EspCloseEventObjectReference`. The reference preserves the association. The object's properties can still change.

### Property values and context

Property IDs have meaning within an object family. The public catalog has 143 standard identifiers across 16 families. Fifteen families provide live query functions. The Event family describes the occurrence itself.

A notification can include property values collected during evaluation. A live query reads the referenced object later. For example, a registry key's security descriptor can change between the original event and a call to `EspQueryRegistryKeyProperties`. Registry value data belongs to the event parameters.

The driver serializes each property with a 32-bit ID, a 32-bit variant type, and an eight-byte value slot. Variable data can reside elsewhere in the returned allocation. The client releases a live query result with `EspFreeMemory`. Notification fields remain subject to the notification lifetime.

Context keys attach client-defined values to a client or an event object. Client context and object context use separate operations. Updating a named collection changes the set available to comparisons. Updating a context key changes a value associated with a particular owner.

## Queue ownership and pressure

A queued notification can carry the main event data, related object references, and additional payloads. The queue accounts for an initial 4,096 bytes plus 65,536 bytes per additional payload entry. Two additional entries therefore cost 135,168 bytes, even if the final entry is only partly full.

The enqueue path checks the proposed charge against capacity. A total equal to capacity fits. A larger total fails the capacity check. The number of bytes that Filter Manager transfers can be smaller than the charge.

Usage reporting has its own lock and connection. With nonzero capacity, the driver calculates the integer percentage of capacity in use. It distinguishes a full queue, the upper threshold, and recovery after a high or full state. Repeated reports of the same state do not generate duplicate transitions.

The delivery worker can send an item when the queue has work and the client has an armed receive. The client library retrieves any additional payload and resolves the notification's pointers. The [communication guide](wesp_filter_communication.md) describes the buffer layout, callback delivery, completion ports, and acknowledgment.

## Cleanup and failure boundaries

A connection can close while the driver continues to filter operations. During session disconnect, the driver releases session references and waits for protected work to finish. It updates the queues, collections, and rules that belong to the session, then wakes waiters. Unregistration can wait for a concurrent disconnect before removing the registered client.

Driver initialization has separate cleanup paths. The resources held at failure determine what the driver releases.

| Failure point | Cleanup |
|---|---|
| Filesystem provider initialization | Release partially initialized provider resources and unregister the filter. |
| Driver state or registry setup | Release acquired state, uninitialize the provider, and unregister the filter. |
| Communication port creation | Release the published state guard and the filesystem resources. |
| Process, thread, image, or object registration | Remove the registrations that succeeded and close the port. |
| Boot worker creation | Release tracing state, unregister the object callbacks, and continue cleanup of earlier stages. |

During state replacement the driver can join an outstanding boot worker before it removes callback registrations. It closes the communication port, releases the protected state, unregisters the filter, and releases filesystem and tracing resources. The final reference to shared registry state controls removal of the registry callback.

These cleanup branches describe startup and state replacement. They do not establish a general service-stop interface. The [WESP technical reference](wesp_re_tech_reference.md) covers the public operations and event types. The [esptool reference](esptool_tech_reference.md) describes how the command-line client expresses those operations.
