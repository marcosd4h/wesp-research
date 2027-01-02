# Receive a process creation notification with the WESP SDK

Use the Windows Endpoint Security Platform (WESP) SDK to receive one process creation notification on Windows x64 build `10.0.29712.1013`. The example records the event ID, rule GUID, and event time. It uses one callback, one receive buffer, and a ten-second wait.

Use the WESP SDK declarations for the functions and types in the [public API catalog](wesp_re_tech_reference.md#public-c-api-catalog). Start with an authorized, registered client identity under your control. Confirm that no other session is connected for that identity. The application owns the session it opens and leaves the existing registration in place. Both the rule and the queue use the client-session lifetime.

## Open the session

For every SDK call that returns an `HRESULT`, check `FAILED` before using any output. On failure, preserve the first error and follow [cleanup after partial setup](#cleanup-after-partial-setup). Record cleanup errors separately.

1. Call `EspConnectClient` with the address of the registered GUID and an output location for the `ESP_CLIENT` handle.
2. Call `EspGetEventCapabilities` with the client, `ESP_EVENT_TYPE_PROCESS_CREATE` (1000), and an output mask. Check for `ESP_EVENT_CAPABILITIES_MONITOR` (bit `0x01`).
3. Call `EspIsEventPropertySupported` with the client, `ESP_EVENT_PROPERTY_ID_EVENT_TIME` (3), and a Boolean output. Stop if the output is false.

The mask describes the event. The Boolean indicates whether the library recognizes the property. The driver checks the client's permissions when it receives the rule. See [client admission and authorization](wesp_security_model.md).

## Prepare the queue and callback

1. Zero-initialize an `ESP_EVENT_QUEUE_DESCRIPTOR`. Set `QueueType` to `ESP_EVENT_QUEUE_TYPE_ASYNC`, `Lifetime` to 1, and `NotificationVersion` to `ESP_EVENT_NOTIFICATION_VERSION_1`. Leave `QueueId` zero for a generated GUID and `MaxCapacityBytes` zero for the default capacity.
2. Call `EspCreateEventQueue` with the client, the descriptor address, and an output location for the queue handle.
3. Prepare a callback context with storage for the copied result, the completion status, and a signal for the waiting thread. Keep the context alive until delivery disconnects and callbacks drain.
4. Call `EspConnectEventQueueWithCallback` with the queue, a worker limit of one, the callback, and the context. The callback receives an `ESP_EVENT_NOTIFICATION` pointer followed by the context.
5. Call `EspAllocateEventNotification` with no arguments. Check the returned pointer for null. This call returns the buffer directly.

Connecting the callback establishes delivery. The application must also post a receive. Prepare the rule and save its identity before posting the first receive.

## Install one session rule

Zero-initialize an `ESP_RULE_DESCRIPTOR`. Use the [rule layout](wesp_re_tech_reference.md#rule-layout) to locate the fields.

1. Leave `RuleId` zero to generate a GUID. Set `OrderGroup` to 100, `Lifetime` to `ESP_RULE_LIFETIME_CLIENT_SESSION`, and `EventType` to `ESP_EVENT_TYPE_PROCESS_CREATE`.
2. In `RuleConfig.EventConfig`, set `PropertiesCount` to one. Point `Properties` at an array containing `ESP_EVENT_PROPERTY_ID_EVENT_TIME`. Leave `EventTypeConfig` null. The timestamp belongs to the common event data.
3. Set `Action` to `ESP_RULE_ACTION_NOTIFY`. Assign the queue handle to `u.Notify.AsyncEventQueue`. Leave filters, flags, and modifications zero.
4. Call `EspCreateRule` with the descriptor address and an output location for the local rule handle. Keep the property array valid through construction.
5. Call `EspGetRuleId` with the rule handle and an output GUID. Save the GUID in the callback context.
6. Prepare one `ESP_RULE_UPDATE_ENTRY` with operation `ESP_RULE_UPDATE_TYPE_ADD` and the local rule handle. Call `EspUpdateRules` with the client, `ESP_RULE_UPDATE_FLAGS_NONE`, a count of one, and the entry address.

A successful update installs the rule. Closing the local handle leaves the installed rule active. Keep the handle for the [shutdown sequence](#stop-delivery-and-close-the-session).

## Post the receive

Finish all callback setup before calling `EspArmEventNotification`. A notification can arrive while the control thread is still returning from the call.

1. Pass the queue handle first and the allocated notification pointer second. A pending receive counts as a successful arm.
2. Leave the armed buffer untouched. Wait on the control thread for the callback signal for up to ten seconds.
3. During the wait, start Notepad from a separate command window. This rule has no target filter. An unrelated process creation can arrive first.
4. On timeout, begin shutdown. A timeout ends the application's wait. The receive can still be pending, or a callback can already be running.

The ten-second limit applies to the wait for a result. Disconnect has a separate [drain procedure](wesp_client_architecture.md#disconnect-and-drain).

## Handle the delivery

Use one completion path for every delivered item. Even a notification with an unreadable payload needs acknowledgment.

1. Check the notification version and `NotificationData` pointer. If the version differs from 1 or the pointer is null, record a decode failure and go to step 4.
2. Read the `ESP_EVENT_NOTIFICATION_DATA_V1` record. Check the event type and saved rule GUID. On a mismatch, record the discrepancy and go to step 4.
3. Copy the event ID and rule GUID. Find property 3 in the event property results. For `ESP_VARIANT_TYPE_FILETIME`, use `EspGetPropertyFileTime` and check its result. For `ESP_VARIANT_TYPE_ERROR`, check the result of `EspGetPropertyError`. Record the property error from its output. Report a missing property or unexpected type separately.
4. Call `EspCompleteEventNotification` once with the delivered pointer. Record its `HRESULT` separately from the decode result.
5. Signal the control thread and return. Leave the buffer unarmed.

For example, suppose the callback receives event type 1000 with the saved rule GUID and a valid `FILETIME`. The timestamp describes when the driver observed process creation. A successful acknowledgment lets the application report the copied record. If the property holds an error, report the event ID and the property error.

Finish all reads before acknowledgment. The notification owns the property records. If a later query needs an independent reference, [retain the object](wesp_client_architecture.md#retaining-an-object) before completing the item. Creating that reference requires [full access](wesp_security_model.md#full-and-restricted-access).

## Stop delivery and close the session

Run shutdown on the control thread. The DLL waits for callbacks during disconnect. Calling disconnect from inside the callback would make shutdown wait for the callback that initiated it.

1. Remove this rule with a single `ESP_RULE_UPDATE_TYPE_REMOVE` entry carrying the saved GUID. Pass the same client, batch flags, and count to `EspUpdateRules`. If removal fails, preserve the error and continue shutdown. Session rules expire on disconnect.
2. Call `EspDisconnectEventQueue`. The DLL cancels outstanding receives and waits for callbacks. Keep the callback context and buffer valid throughout the call. A delivery that races with timeout can still reach the callback.
3. After a successful drain, inspect the final callback result. If the wait expired and no callback ran, report that no delivery arrived during the wait. A canceled receive needs no acknowledgment from the application.
4. Release the idle buffer with `EspFreeEventNotification`. This function returns `VOID`. Release the callback context.
5. Call `EspCloseRule`, then `EspCloseEventQueue`. End the session with `EspDisconnectClient`. Leave the original registration in place.

### Cleanup after partial setup

Track each successful acquisition. Skip cleanup for anything the application never acquired.

- **Session only.** Disconnect the client if a capability check fails or queue creation fails.
- **Queue created, callback connection failed.** Close the queue and disconnect the client.
- **Callback connected, setup incomplete.** Start at the delivery disconnect step. Release any idle allocation and any local rule handle after the drain.
- **Rule installed, receive failed.** Start at rule removal. An unsuccessful arm creates no delivery to acknowledge.
- **Disconnect failed.** Preserve the buffer and callback context until the listener has demonstrably drained. Keep the queue and session available to the shutdown owner. A failed disconnect alone cannot establish that the callback has returned.

For a continuous listener, rearm an idle buffer only after successful acknowledgment and while the listener accepts more work. The [notification lifecycle](wesp_client_architecture.md#notification-lifetime) covers buffer reuse. The [event model](wesp_event_model.md) explains how to distinguish the creating thread, the new process, and its parent.
