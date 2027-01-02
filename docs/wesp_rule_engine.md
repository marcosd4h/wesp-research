# WESP rule engine

A Windows Endpoint Security Platform (WESP) rule selects an event, tests conditions, and specifies what happens on a match. The client library compiles the conditions when the application submits an update. The driver evaluates the installed rules when Windows reports an operation.

On Windows x64 build `10.0.29712.1013`, three different kinds of order affect the result. Client altitude determines which client runs first. The order group determines which of that client's top-level rules runs first. Within a filter, the compiled decision diagram determines which comparison runs next.

## From an application rule to an installed rule

Consider a client that wants notifications for file writes of a particular size. The application chooses `ESP_EVENT_TYPE_FO_WRITE` (2003), configures an integer comparison on the write buffer size, and selects a destination queue.

| Stage | What the application supplies | What changes |
|---|---|---|
| Construct a filter | A comparison type and its data | The DLL creates a local filter handle. |
| Construct a rule | An `ESP_RULE_DESCRIPTOR` with the filter in its configuration | The DLL creates a local rule and assigns its identity. |
| Submit an update | A client session, batch flags, and update entries | The DLL resolves the rule handles, compiles the conditions, and sends an update. |
| Install the change | The driver receives the rule descriptions and identifiers. | The driver validates the rules, resolves dependencies, and publishes a replacement collection. |
| Process a write | Windows supplies operation data. | The driver tests the applicable rules and applies the selected actions. |

A successful `EspCreateRule` establishes local ownership. A successful `EspUpdateRules` establishes the installed change. Closing a local handle with `EspCloseRule` leaves an installed rule in place. Removal requires another policy operation or expiration of the rule's lifetime.

### The descriptor separates conditions from effects

An `ESP_RULE_DESCRIPTOR` occupies 1,128 bytes on x64. A zero `RuleId` requests a generated GUID. The application can retrieve the identifier with `EspGetRuleId` and later use it to disable, enable, or remove the rule.

The rule configuration has separate sections for the event, the client, the current thread, and the current process. The event section can point to an event-specific configuration. For a file write, `WriteBufferSizeConfig` is part of `ESP_FO_WRITE_CONFIG`.

A configuration can test a property, bind its value, or request data for the notification. These choices have different effects. A comparison on the write size needs the size. It does not require the driver to copy the write buffer into the notification.

The descriptor also carries a lifetime, flags, an optional event modification, and an action. The action selects the meaning of the final 16 bytes. For example, a notify action carries a queue handle. A subrule action carries a count and an array of rule handles.

### Local validation

The client library checks the event type, lifetime, action, and nested configuration. It converts each supplied comparison according to its type. The following dependencies matter even when the outer descriptor has the correct size.

- A notify action requires a queue. A block or allow action can omit the queue.
- A subrule list requires at least one child and a valid handle for each child.
- A nonzero modification requires a compatible event and a payload of the expected size.
- A comparison requires a compatible property or field and a value source of the expected type.

The driver performs additional checks against the client, event capabilities, referenced objects, and other rules in the update. A locally valid rule can therefore fail installation.

## Composing filters

A predicate is one comparison against a value. A filter can contain one predicate or a Boolean combination of predicates. The constructor determines where the comparison gets its input.

| Input | Constructor | Example |
|---|---|---|
| Value supplied by a configuration field | `EspCreateFilter` | Compare a write buffer size with 4,096. |
| Event property | `EspCreateEventFilter` | Test whether the previous processor mode was kernel mode. |
| Thread property | `EspCreateThreadFilter` | Test whether the current thread is a system thread. |
| Process property | `EspCreateProcessFilter` | Compare the current process command line with a pattern. |

A typed constructor takes a property ID relative to its family. Property 1 denotes the thread ID in the thread family and the command line in the process family. A field filter takes its subject from the configuration slot where the application places it.

### Boolean operators

The four composition functions return new filter handles.

| Function | Operands | Match condition |
|---|---:|---|
| `EspCreateAndFilter` | 2 | Both inputs match. |
| `EspCreateOrFilter` | 2 | At least one input matches. |
| `EspCreateXorFilter` | 2 | Exactly one input matches. |
| `EspCreateNotFilter` | 1 | The input produces a false Boolean result. |

A binary operator requires two filters from the same object family. For two field filters, the comparison types must also agree. A composite retains its inputs. The caller releases each filter handle it owns with `EspCloseFilter`.

Conditions on different subjects belong in separate slots. For example, a file write rule can require a particular buffer size and a connected client. The event-specific size filter and the client property filter both have to pass. The driver can skip the rule as soon as one filter returns false.

## How the DLL compiles a filter

During `EspUpdateRules`, the DLL visits the configured subjects and collects their filters. It resolves references to bound values and groups compatible conditions for serialization. The result can include several filters for one rule.

The compiler represents Boolean expressions as reduced ordered binary decision diagrams (ROBDDs). A decision node names a predicate and has one successor for false and another for true. A terminal holds the result. Two decisions can point to the same successor.

### Combining diagrams

The compiler applies a Boolean operator to a pair of input diagrams. The following steps describe one combination.

1. Look up the pair of input nodes in a table of computed results. An existing entry supplies the result immediately.
2. For two terminals, apply the operator to their Boolean values. Otherwise, select the next predicate in the compiler's ordering.
3. Form the false and true input pairs. If both nodes test the same predicate, advance both inputs along the corresponding branch. If only one input tests it, keep the other input unchanged.
4. Compute the two successor results. If both results identify the same node, use that node directly. The current test cannot change the answer.
5. Otherwise, look up the predicate and its two successors together. Reuse an existing node for that combination or create a new one. Record the result for the input pair.

The first table avoids repeating work on an input pair. The second prevents duplicate output nodes. Negation can invert the terminal values while preserving the decisions.

For example, a size test combined with itself by exclusive OR always produces false for Boolean inputs. Both branches give the same result. Reduction can replace the test with a false terminal.

### What crosses the client boundary

The application supplies SDK structures. The DLL and the driver each build a representation suited to the next step. The following sizes describe this x64 build.

| Representation | Size | Contents |
|---|---:|---|
| Working node in the DLL | 24 bytes | Predicate reference and two successors, or a terminal value |
| Node in the update | 32 bytes | Node kind, result or predicate index, and two successor slots |
| Predicate in the update | 304 bytes | Typed comparison description, including references to its operands |
| Node during driver evaluation | 32 bytes | Terminal or decision with indexed successors |
| Predicate during driver evaluation | 272 bytes | Converted comparison and its data sources |

The serializer remaps node indices and writes the predicate records separately. It also remaps the root. An application cannot infer the first comparison from the order of its constructor calls.

The update uses the following node layout. Offsets are relative to a node and measured in bytes.

| Offset | Terminal | Decision |
|---:|---|---|
| 0 | Kind 0 | Kind 1 |
| 8 | Boolean result | Predicate index |
| 16 | Unused | Successor when false |
| 24 | Unused | Successor when true |

The driver checks that the root identifies a node and every decision identifies a predicate. Both successors must fall within the node array and have higher indices than their parent. A traversal therefore advances through the array and cannot return to an earlier test.

The driver also checks the event fields used by predicates and context updates. A field must exist for the event and supply the kind of value required by the comparison. The driver then converts the predicates into their runtime form.

## Installing a batch

`EspUpdateRules` takes a nonempty array of 24-byte `ESP_RULE_UPDATE_ENTRY` records. The first two operations take a local handle. The remaining operations take a GUID.

| Operation | Value | Effect |
|---|---:|---|
| Add | 1 | Install a new rule. |
| Add or replace | 2 | Install a new rule or replace the existing rule with that identity. |
| Remove | 3 | Remove the identified rule. |
| Enable | 4 | Make the identified rule eligible for evaluation. |
| Disable | 5 | Keep the identified rule installed and exclude it from evaluation. |

Batch flag `ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING` requests replacement of the existing set. Its value is 1. The same numeric value in `RuleFlags` means that one rule starts disabled.

The driver prepares changes against a copy of the client's rules. It resolves queues and subrules and checks the resulting relationships before publication. When the update uses a registry transaction, the driver commits the transaction before replacing the active collection.

The driver compares the active event types in the old and new collections. The difference determines which event counters change. A client with three active write rules contributes once to the write count. Disabling one of those rules leaves the client's contribution in place while another write rule remains active.

The top-level lifetime can cover the client session, the boot session, subsequent boots, or eligible early boot processing. Persisting a parent includes its subrules. A rule that persists with a queue needs a persisted queue. The [persistence guide](wesp_persistence.md) describes storage and restoration.

## Evaluation order

The driver visits clients in descending altitude order. It compares registered altitude strings with `RtlCompareAltitudes`. These altitudes belong to WESP clients. The altitudes used to register Windows callbacks serve a separate purpose.

Within one client, the driver selects the rules for the current event and operation phase. It visits top-level rules in ascending `OrderGroup` order. The group is an unsigned 64-bit value. Multiple rules can share a group, and the rule GUID distinguishes them. Policies that depend on precedence should use distinct groups.

### Traversing a filter

The driver begins at the root of a compiled filter. At a decision it resolves the operands for the current event and performs the comparison. False selects the successor at byte 16. True selects the successor at byte 24. A terminal returns its stored Boolean value.

A rule with no filters proceeds directly to action selection. Otherwise, every required filter must pass. A comparison can also return a diagnostic result, for example when the required data cannot be resolved. That result follows a separate path. Negating a predicate does not guarantee a match when its input is unavailable.

### Worked example with a file write

A monitoring client wants a notification for writes from 4 KiB through 64 KiB whose sizes are multiples of 4 KiB. Its first rule has order group 10 and action `NOTIFY`. A second rule in group 20 uses `NO_NOTIFY` with no filters or updates. Assume both rules are enabled and the destination queue exists.

The first rule combines three integer comparisons with `EspCreateAndFilter` and places the result in `WriteBufferSizeConfig.Filter`. The last comparison applies a remainder transform to the input before comparing it with zero.

The diagram shows one valid predicate order. The actual compiler can choose another order with the same Boolean result.

```mermaid
flowchart TD
	A{"Size at least 4,096 bytes?"} -->|Yes| B{"Size at most 65,536 bytes?"}
	A -->|No| F["False terminal"]
	B -->|Yes| C{"Remainder after division by 4,096 is zero?"}
	B -->|No| F
	C -->|No| F
	C -->|Yes| T["True terminal"]
	T --> N["Group 10 queues a notification"]
	F --> Q["Group 20 ends this client's evaluation quietly"]
```

| Write size | Evaluation in the diagram | Result for this client |
|---:|---|---|
| 2,048 bytes | The lower bound fails. | Group 20 ends evaluation without a notification. |
| 6,144 bytes | Both bounds pass. The remainder is 2,048. | Group 20 ends evaluation without a notification. |
| 8,192 bytes | Both bounds pass. The remainder is zero. | Group 10 requests a notification. Group 20 does not run. |
| 65,536 bytes | The upper bound includes equality. The remainder is zero. | Group 10 requests a notification. |
| 69,632 bytes | The upper bound fails. | Group 20 ends evaluation without a notification. |

Three different failed tests share the false terminal. A successful test sequence selects a notification action. The queue worker can deliver the item later, independently of the file write callback.

## Comparison semantics

The event and property determine the available data. The comparison determines how the engine interprets that data. A literal supplies a fixed value. A binding supplies a value from a configured source. A collection supplies a membership test.

### Integers and transforms

An integer comparison can transform the left input and the right value source separately. Each list runs in order. A transform consumes the current result and a 64-bit operand. Each `ESP_NUMERICAL_TRANSFORM` occupies 16 bytes on x64.

| Public type | Operation | Semantics |
|---|---|---|
| 1, 2, 3 | Add, subtract, multiply | Keep the low 64 bits of the result. |
| 4, 5 | Divide, remainder | Use unsigned arithmetic with a nonzero divisor. |
| 6, 7, 8 | AND, OR, XOR | Combine the current value with the operand bit by bit. |
| 9 | Complement | Invert all 64 bits of the current value. |

Order matters. Adding 4 to 12 and then dividing by 4 gives 4. Dividing 12 by 4 and then adding 4 gives 7. The transforms affect the value under comparison. The write size in the worked example remains unchanged.

The integer operators include equality, inequality, unsigned ordering, four mask tests, and collection membership. With an input of `0x05` and a mask of `0x03`, one selected bit is set and one is clear.

| Operator | Test | Result for the example | Result for a zero mask |
|---:|---|---|---|
| 7 | All selected bits are set. | False | True |
| 8 | All selected bits are clear. | False | True |
| 9 | At least one selected bit is set. | True | False |
| 10 | At least one selected bit is clear. | True | False |

### Strings, paths, and patterns

A string comparison can test equality, inequality, a pattern, or collection membership. The rule's string source selects case sensitivity. The standalone `EspStringMatchesPattern` function compares case sensitively.

A pattern operates on UTF-16 code units. A supplementary character occupies two units. Both the backslash and the forward slash count as separators.

| Pattern | Meaning | Example |
|---|---|---|
| `*` | Zero or more units, including separators | `logs\*.txt` matches `logs\daily\a.txt`. |
| `*{0}` | Zero or more units within one component | `logs\*{0}.txt` matches `logs\a.txt` and excludes `logs\daily\a.txt`. |
| `*{1}` | Cross at most one separator | `logs\*{1}.txt` also matches `logs\daily\a.txt`. |
| `?` | One unit, including a separator | `a?c` matches `abc`. |

A bounded wildcard takes one to five decimal digits. Its maximum value is 65,535. A vertical bar escapes the next pattern character. For example, `|*` matches a literal asterisk and `||` matches a vertical bar. An incomplete escape or malformed bound is invalid.

The pattern compiler builds a trie and a nondeterministic finite automaton. The matcher uses temporary storage to track the active states as it consumes text. A string collection can compile its pattern set during an update. Literal equality can use a direct Unicode comparison.

### Other comparison data

A binary comparison can select a range on each side. Each range has an offset and a length. A zero length selects the remaining bytes. Equality compares the selected lengths and data. A binary collection tests membership of the selected input.

A byte range describes a position and an extent. A path comparison has a path format. Security identifiers, token groups, token privileges, and security descriptors have their own comparison records. The [comparison layouts](wesp_re_tech_reference.md#comparison-layouts) list the supported operators and data forms.

## Bindings and context

A binding key identifies a value source within a rule. A context key identifies stored state on a target. A rule can use both when it needs to retain an event value.

| Mechanism | Identity | Use |
|---|---|---|
| Binding | Nonzero 64-bit key in the rule configuration | Supply the value of a configured field or property to another comparison or a context update. |
| Event context | Key on the current event | Associate state with processing of that event. |
| Client context | Key on the client | Retain state for that client across operations. |
| Object context | Key on a particular event object for the client | Retain state associated with that object. |

During compilation the DLL builds a map from binding keys to typed sources. Zero leaves the source unbound. A duplicate key in the same map conflicts with the existing definition. A consumer needs a compatible source. For example, an integer comparison can refer to another integer field through a binding.

Consider a client that needs the size of the last matching write. The rule binds the write buffer size to key 17. A client context update uses that binding as the value for context key 3. On a match, a create-or-replace update stores the size. A later rule can compare client context key 3 with a threshold. Binding 17 alone retains no history.

An `ESP_CONTEXT_KEY_UPDATE` selects create, create or replace, create if absent, remove, or modify. Modify applies a numerical transform to an integer. The configured value can refer to a binding in a rule. A standalone context update has no rule from which to resolve that binding.

The driver resolves each update against the specified target. It prepares and commits updates for event, client, and object context through separate paths. Context keys support client-session and boot-session lifetimes. The target's lifetime also limits how long the value remains available.

## Actions and continuation

A filter result determines whether the rule matches. Its action determines how far evaluation continues. The names below use the suffix of `ESP_RULE_ACTION` constants.

| Value | Action | Queue | Effect of a match |
|---:|---|---|---|
| 1 | `NOTIFY` | Required | Request a notification and end evaluation for this client. |
| 2 | `NOTIFY_ON_COMPLETION` | Required | Request a notification during eligible completion processing. |
| 3 | `NO_NOTIFY` | None | Apply configured updates and permitted modifications, then finish this client without a notification. |
| 4 | `IGNORE` | None | Finish this client without applying context updates or requesting a notification. |
| 5 | `BLOCK` | Optional | Select a block reason and stop evaluation across clients. |
| 6 | `ALLOW` | Optional | Finish this client with an allow result. A lower-altitude client can still block. |
| 7 | `MATCH_SUBRULES` | None | Enter the parent's child list. |
| 8 | `CONTINUE_MATCHING_NEXT_RULE` | None | Apply configured effects and resume at the next top-level rule for this client. |
| 9 | `CONTINUE_MATCHING_NEXT_SUBRULE` | None | Apply configured effects and resume at the next sibling in the child list. |

`NO_NOTIFY` and `IGNORE` differ when a rule carries context updates. For example, `NO_NOTIFY` can record the write size from the previous example without producing an item for the client. `IGNORE` skips that update.

### Subrules

A parent can place a common condition before a series of narrower conditions. The parent supplies the top-level order. The driver resolves the child identifiers and checks that each child has the same event type and effective lifetime as its parent. These checks precede publication of the rule collection.

When the parent matches, the driver evaluates children in array order. The child's `OrderGroup` does not sort this array. A child used as a subrule cannot also serve as an independent top-level rule. A completion notification belongs at the top level. The next-subrule action belongs inside a child list.

For example, a parent can select file writes from one process. The first child can update client context and continue to the next sibling. The second child can request a notification only for large writes. Using the next-rule action in the first child would instead resume at the next top-level rule.

### Completion notifications

A pre-operation rule with `ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION` (bit `0x2`) records the matching client for a later callback. The event must support completion. A matching `NOTIFY_ON_COMPLETION` rule for that client supplies the destination queue during completion.

The flag and the action have separate roles. The first selects the client for a later phase. The second selects what to deliver in that phase. Completion of the Windows operation also differs from `EspCompleteEventNotification`, which releases a delivered item.

## Dispositions and modifications

The event capabilities and the client's permissions limit the available actions. A monitor action can produce a notification without changing the operation's disposition. An allow or block action can select a disposition without requesting a notification.

For a runtime block, the public reason selects an initial status. The Windows callback determines how to report the result. For example, a file read can complete with failure before the read proceeds. A section synchronization callback uses `STATUS_INSUFFICIENT_RESOURCES` for a block.

| Reason | Runtime status or boot classification |
|---|---|
| 1, virus infected | `STATUS_VIRUS_INFECTED` |
| 2, access denied | `STATUS_ACCESS_DENIED` |
| 3, not found | `STATUS_NOT_FOUND` |
| 4, bad image | `BdCbClassificationBadImage` |
| 5, bad boot-critical image | `BdCbClassificationBadCriticalImage` |

Reasons 4 and 5 apply to boot-driver load. Windows uses the classification when it applies boot policy. The [early launch guide](wesp_elam_architecture.md) explains this decision.

### Changing an operation

`ESP_EVENT_MODIFY` supplies a type, a data size, and a pointer. Type 0 requests no change. The following nonzero types have specific event and size requirements.

| Type | Event | Data size on x64 | Effect |
|---:|---|---:|---|
| 1 | Handle creation, 8000 | 16 bytes | Adjust requested handle access. |
| 2 | Handle duplication, 8001 | 16 bytes | Adjust requested handle access. |
| 3 | File creation, 2000 | 16 bytes | Adjust requested file access. |
| 4 | Query open, 3007 | 4 bytes | Request a veto of binding during query open. |

The 16-byte access payload is a list descriptor. Each entry occupies another eight bytes and contains two 32-bit masks. The driver processes entries in order. It sets the bits from the first mask and then clears the bits from the second. A later entry operates on the previous result.

Changing requested access does not grant an operation that a callback blocks. A query-open veto concerns binding for that request. A later file creation has its own evaluation.

## Related references

The [event model](wesp_event_model.md) describes the data available to predicates and notifications. The [SDK reference](wesp_re_tech_reference.md#rule-layout) lists descriptor offsets, action data, and comparison structures. The [security model](wesp_security_model.md) explains permissions and capabilities.

The [client architecture](wesp_client_architecture.md) covers handle ownership. The [runtime driver architecture](wesp_driver_architecture.md) describes callbacks and queue workers. The [communication guide](wesp_filter_communication.md) follows an update through the client connection.
