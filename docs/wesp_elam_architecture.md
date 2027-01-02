# WESP early boot architecture

On Windows x64 build `10.0.29712.1013`, the Windows Endpoint Security Platform (WESP) uses two drivers during startup. The Early Launch Anti-Malware (ELAM) driver, `wesp_elam.sys`, evaluates early boot policy. The [runtime driver](wesp_driver_architecture.md), `wesp.sys`, imports the resulting notifications into client queues.

A boot image can receive a classification before a client process starts. Windows receives that classification during the boot callback. A client receives the notification later, through the ordinary WESP queue interface.

## Two drivers and three completion points

The two drivers share a memory section and several synchronization events. Three points in the sequence have different meanings.

| Completion point | What has happened | What can still be pending |
|---|---|---|
| The image callback returns | Windows has the classification for this invocation. | Other boot callbacks and the transfer to the runtime driver. |
| The runtime driver publishes completion | Queue connections waiting for the import can proceed. | Delivery of individual notifications. An import attempt can also end without records. |
| The client completes a notification | The client releases the delivered item through `EspCompleteEventNotification`. | Other items on the same queue. |

The registry callback has a separate end point. The runtime driver can synchronize registry processing with the end of the early registry watch, independently of the section transfer.

## Policy before client startup

The early driver needs persisted client and queue identities because a user-mode client session might not exist. The public rule lifetime for persisted early boot policy is 4. A client-session rule has lifetime 1 and belongs to the session that created it.

On the successful startup path the early driver performs these steps in order.

1. Install the unload routine and initialize the registry and rule-processing state.
2. Create a shared section, obtain a reference to the section object, and map it into system space.
3. Read the [persisted client records](wesp_persistence.md#registry-organization) and load the recovered policy into the early driver.
4. Create four named notification events, initially clear.
5. Register the Configuration Manager callback. Publish the shared state under rundown protection so that cleanup can wait for active callback users.
6. Register the boot-driver callback with `IoRegisterBootDriverCallback`.
7. Create an unnamed shutdown event and start a worker that manages the lifetime of the registry registration.

The worker handles coordination. The boot and registry callbacks evaluate policy on the thread handling each operation. If worker setup fails after callback registration, cleanup can remove the boot callback and release the published state.

## Boot image classification

Windows reports image initialization through `BdCbInitializeImage`. The early driver handles that callback as `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` (9000). An ordinary runtime image-load event has type 1002. The two events have different inputs and occur at different points in the image lifetime.

The callback acquires protected state and enters the dispatcher. If the dispatcher supplies no context, the callback releases its protection and returns. Otherwise, the driver collects the image information, current thread, current process, and a nonzero event identifier.

The rule engine evaluates the event on the current kernel stack when the stack check finds at least 16 KiB available. The alternate path uses `KeExpandKernelStackAndCalloutEx`. Both paths return to the callback that handles the classification.

### What Windows receives

The output field is `BDCB_IMAGE_INFORMATION.Classification`. The callback can leave the incoming value intact or store a `BDCB_CLASSIFICATION` value. The following table describes the observable results.

| Policy result | Callback effect |
|---|---|
| No classification supplied | Leave the incoming field unchanged. An incoming unknown classification stays unknown. |
| Allow | Store `BdCbClassificationKnownGoodImage` (1). |
| Block as a bad image | Store `BdCbClassificationBadImage` (2). |
| Block as a bad boot-critical image | Store `BdCbClassificationBadCriticalImage` (3). |

The WESP block reason and the Windows classification use different numbers. For example, the WESP bad boot-critical image reason is 5. The corresponding Windows classification is 3. A notification acknowledgment cannot change the classification that Windows already received.

### What the client receives

For a rule that requests delivery, the driver reserves the common `ESP_EVENT_NOTIFICATION_DATA_V1` record. That record contains the event ID, rule ID, action, flags, event type, and a pointer to the event parameters. The driver can also add thread information, a process chain, and property results.

The x64 configuration occupies 224 bytes. The corresponding parameter structure occupies 128 bytes. The table uses byte offsets from the start of each structure. The first column uses the public parameter names. The corresponding configuration members add the suffix `Config`.

| Field | `ESP_BOOT_LOAD_DRIVER_CONFIG` | `ESP_BOOT_LOAD_DRIVER_PARAMETERS` |
|---|---:|---:|
| `ImageFlags` | 0 | 0 |
| `ImagePath` | 16 | 8 |
| `RegistryPath` | 40 | 32 |
| `CertificatePublisher` | 64 | 56 |
| `CertificateIssuer` | 88 | 72 |
| `ImageHashSize` | 112 | 88 |
| `ImageHash` | 128 | 96 |
| `CertificateThumbprintSize` | 152 | 104 |
| `CertificateThumbprint` | 168 | 112 |
| `ImageHashAlgorithm` | 192 | 120 |
| `ThumbprintHashAlgorithm` | 208 | 124 |

The two paths contain counted strings. The publisher and issuer use counted Unicode strings directly. Each binary field has a companion size. The algorithm fields describe the two hashes separately.

The 128 bytes cover the fixed parameters. A notification can also carry backing storage for strings, binary data, and related records. Consequently, two notifications for type 9000 can occupy different amounts of section space.

## Registry observation

The two drivers register separate Configuration Manager callbacks with `CmRegisterCallbackEx`. The early driver uses altitude `1000000`. The runtime driver uses `1000001`. Each registration has its own cookie for removal.

The early callback dispatches the following operation families to the rule engine.

| Family | Operations |
|---|---|
| Key lifetime | Create, open, delete, and rename a key |
| Enumeration and query | Enumerate keys or values and query a key or value |
| Changes | Set a value, delete a value, and set key security |
| Hive operations | Load and replace a hive |

The runtime callback also dispatches save and restore operations. Registration alone does not imply delivery. The event must reach an applicable rule that requests a notification.

A startup signal from the runtime driver or the unnamed shutdown event can wake the early registry worker. The worker takes ownership of the registration cookie under an exclusive lock. It releases the lock before calling `CmUnRegisterCallback`. The worker then signals that the early watch has stopped, including when no cookie remains.

## Shared memory

The early driver creates a 64 MiB section. Both drivers map the section in system space. The producer appends records at the current end of the occupied region. The consumer opens the section after the producer signals that the records are ready.

### Section header

The section begins with four 64-bit fields. Offsets are decimal byte offsets from the mapped base.

| Offset | Initial value | Meaning after a successful append |
|---:|---:|---|
| 0 | 67,108,864 | Capacity in bytes |
| 8 | 32 | Offset of the first byte beyond the occupied region, including the header |
| 16 | 0 | Number of committed records |
| 24 | 0 | `EventId` copied from the last committed record |

After the producer finishes a record, it advances the occupied length, increments the count, and copies the record's event ID into header byte 24. Multiple notifications can describe one event. The last event ID therefore cannot substitute for a count or serve as the next write offset.

### Record layout

The first record begins at section byte 32. Each record starts with an 80-byte fixed part. The offsets below start at the record itself.

| Offset | Bytes | Meaning |
|---:|---:|---|
| 0 | 8 | Total aligned record length |
| 8 | 8 | Notification ID |
| 16 | 8 | Event ID, also carried by the common notification data |
| 24 | 16 | Registered client GUID |
| 40 | 16 | Destination queue GUID |
| 56 | 8 | Number of related object entries |
| 64 | 8 | Length of the first variable region, in bytes |
| 72 | 8 | Length of the second variable region, in bytes |

Each related object entry occupies 24 bytes. The first region follows the entries and contains the notification bytes. The producer rounds the end of each region up to an eight-byte boundary.

The second region can hold registry paths. Each path starts on an eight-byte boundary with a 64-bit count of UTF-16 code units. The runtime driver reads twice that many bytes of text.

For example, two related objects require 48 bytes after the 80-byte fixed part. The first region starts at record byte 128. With 304 bytes in the first region and 24 in the second, the record occupies 456 bytes. As the first record in an empty section, it moves the occupied length from 32 to 488.

Before an append, the producer checks the proposed end against the section capacity and the mapped view size. A record that does not fit cannot advance the committed count. The producer retains references to kernel objects that the runtime driver needs during import.

## Transfer to the runtime driver

The runtime driver starts an import worker after `FltStartFiltering` succeeds. Filtering can therefore begin while boot notifications still reside in the shared section.

The following sequence shows a successful transfer. The names describe each signal's purpose. Clients do not open these events.

```mermaid
sequenceDiagram
	participant E as Early driver
	participant W as Early registry worker
	participant G as Runtime registry callback
	participant R as Runtime import worker
	participant Q as Runtime queues
	R->>R: Open events and save the registry stop handle
	R->>W: Signal runtime startup
	W->>W: Remove the early registry callback
	W-->>G: Signal that registry observation has stopped
	E->>W: Signal shutdown and join the worker
	E->>E: Remove the boot callback
	E->>R: Signal that the section is ready
	R->>R: Map the section and read the records
	loop Each record selected for delivery
		R->>Q: Enqueue a notification
	end
	R->>R: Release the view and wake queue connections
	R-->>E: Acknowledge the transfer
```

### Separate waits for registry and queue work

The runtime worker saves the registry stop handle before it signals startup. A runtime registry callback can wait for that signal when the handle is available. The import worker itself waits for section readiness.

During unload, the early driver signals shutdown. If it holds a worker handle, it joins the worker without a timeout. The driver unregisters the boot callback when present and signals section readiness. A separate wait for the runtime acknowledgment has a 120-second timeout.

The readiness signal permits the runtime driver to read the section. The acknowledgment runs in the opposite direction. A successful acknowledgment allows the early driver to release the kernel object references retained for transfer.

### Record import

The consumer checks that the occupied length fits the mapped view and includes the section header. It uses the record count to allocate a list of views into the section. The first pass advances by each record's declared length. It accounts for the objects, both variable regions, and alignment before accepting the list.

The consumer builds the list in section order, then visits the views from the last entry toward the first. This traversal alone does not specify application delivery order. Different records can target different queues.

The runtime driver reconstructs the related objects using the entry kind.

| Kind | Object restored during import |
|---:|---|
| 0 | Thread |
| 1 | Process |
| 2 | Open registry key object |
| 3 | Token |
| 4 | Registry key identified by its path |

For each eligible record the runtime driver looks up the client GUID, then opens that client's queue by its GUID. Both identities must resolve before the driver can enqueue the notification. The runtime driver releases temporary references as it processes each record.

### Completion and failure

On normal completion the runtime driver releases the section view, object reference, and handle. With protected state available, it marks the import complete and wakes waiting queue connections. It then signals the acknowledgment event.

| Condition | Effect |
|---|---|
| The runtime driver cannot open the producer events. | A common exit can release waiting connections without an import. |
| The wait for section readiness fails. | The failure branch can signal the acknowledgment before cleanup. |
| The section cannot be opened. | The worker can reach completion without reading a record. |
| The section contains only its 32-byte header. | An empty import can complete successfully. |
| A client or queue no longer exists. | The record has no matching delivery target. |
| A record enters a runtime queue. | A client still needs a delivery connection and an armed receive. |

The acknowledgment establishes progress through the handoff. A count of delivered notifications requires evidence from the destination queues.

## Related references

The [runtime driver architecture](wesp_driver_architecture.md) explains rule activation and object lifetime. The [communication guide](wesp_filter_communication.md) describes the transition from a queued item to an armed receive. The [client architecture](wesp_client_architecture.md) covers data ownership after delivery. The [WESP technical reference](wesp_re_tech_reference.md) lists the event and rule types.
