# XML rules for esptool

This reference describes the XML format that `esptool` reads on Windows x64 build `10.0.29712.1013`. The tool converts the document into WESP API calls.

| Task | Start here |
| --- | --- |
| Write and test a process filter | [Write an XML rule with esptool](../docs/wesp_rule_authoring_guide.md) |
| Install a rule or receive notifications | [Use a rule document](#use-a-rule-document) |
| Choose an action or change a request | [Rule settings](#rule-settings) |
| Match an object, field or collection | [Filters](#filters) and [collections and literals](#collections-and-literals) |
| Include data or save state | [Notifications and context](#notifications-and-context) |
| Look up an event, field or property | [Event fields](#event-fields) and [property names](#property-names) |
| Investigate a rejected document | [Parser diagnostics](#parser-diagnostics) |
| Find a complete example | [Rule inventory](#rule-inventory) |

## Use a rule document

Start with [monitor_process_create.xml](monitor_process_create.xml). It requests a notification for each process creation that matches while the rule is active.

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
  <client name="esptool-mon-proc" altitude="385000"/>
  <rules>
    <rule name="process-create" event="ProcessCreate" eventType="1000"
          lifetime="transient" action="0"/>
  </rules>
</esptool>
```

The XML shorthand `action="0"` selects `notify`.

Check the document from the repository root before installation. Both commands run without a WESP connection.

```powershell
.\esptool\build\bin\Release\esptool.exe validate --rules rules\monitor_process_create.xml --json
.\esptool\build\bin\Release\esptool.exe plan --rules rules\monitor_process_create.xml --json
```

`validate` checks XML structure, effective client settings, typed values, event compatibility, filter targets, and subrule references. A valid document returns exit code 0 with `data.offline` and `data.valid` set to `true`. An invalid document returns 2 with a diagnostic in `data.error`.

`plan` adds the client identity, cleanup and replacement settings, queue requirements, collections, and rules in document order. Each rule lists its effective action, lifetime, targets, and children. The preview uses the XML lifetimes before any `persist-rules` promotion. Pass the same identity and queue options as the planned installation. If `data.queue_required` is false, omit queue options, including `--max-workers 0`. Only documents that require a queue work with `monitor` or `--from-notify`. Authorization, existing objects, and driver acceptance require a live check.

> **Check [startup cleanup and rule replacement](../docs/esptool_tech_reference.md#startup-cleanup-and-rule-replacement) first.** By default, the monitor removes existing rules for the selected client before installation. Only `--fresh` requests cleanup of disconnected clients across registrations. `--no-provision` controls token provisioning separately.

Run the command from the repository root with an authorized client.

```powershell
.\esptool\build\bin\Release\esptool.exe monitor --rules rules\monitor_process_create.xml --duration 10000 --max 5 --no-provision
```

The monitor waits up to ten seconds for at most five notifications. A successful receive loop with zero notifications returns exit code 1 by default. For a narrower match, [filter_process_create_process_ntpath.xml](filter_process_create_process_ntpath.xml) adds a comparison against process property 20, the NT image path.

| Command | How it uses the document |
| --- | --- |
| `validate`, `plan` | Check the effective document locally. `plan` also reports the proposed installation. |
| `rules` | Builds and submits the rules. A client-session rule ends when the client disconnects. |
| `monitor` | Keeps the session open to receive notifications. |
| `persist-rules` | Promotes ordinary lifetimes to 3 and preserves 4. An explicit `modifier` must select 3 or 4. See [how the command checks persistence](../docs/esptool_tech_reference.md#persist-rules). |
| `query --from-notify`, `refs --from-notify` | Wait for a [matching notification](../docs/esptool_tech_reference.md#notification-queries) from a rule committed by this request or one of its descendants. |
| `ipc` commands that accept rules | Send the document to the service. The service runs the platform operation in its own process. |

See the [command reference](../docs/esptool_tech_reference.md#rules-and-monitoring) for arguments and the [security model](../docs/wesp_security_model.md) for authorization.

### Installation results

For `rules`, `monitor`, and `persist-rules`, inspect `data.rule_results` in the JSON response. Each top-level rule has a result. Child rules belong to the parent update. A failed update can leave other rules installed.

| Field | Meaning |
| --- | --- |
| `id`, `name`, `event_type`, `lifetime` | Identity and effective settings of the rule. |
| `submitted` | The tool attempted the update. |
| `committed` | The update succeeded. |
| `verified` | A persistence check found the exact rule GUID under the expected lifetime. This field stays false when no check ran. |
| `hresult` | Status of the rule operation, including any persistence check. |

`--add-or-replace` updates matching IDs and preserves other rules. `--replace-all` clears prior rules on the first successful update. The default plan reports `remove-before-install`. Check the overall command result as well as individual rows.

A new registration stays in place after the first commit with lifetime 3 or 4, even on partial failure. If no such commit occurred, a direct or temporary service session attempts to remove its new registration at disconnect. Closing a reattached session leaves its registration in place.

### Document structure

- Use one `<esptool>` root and at least one rule. Put client settings in `<client>`, collections in `<collections>` and rules in `<rules>`. A `<collection>` or `<rule>` can also appear directly under the root.
- Put each `<entry>` inside its collection. Put filters, Boolean expressions, queries, bindings, context writes, value requests, modifications and subrule references inside a rule. Define child rules separately and refer to them by name.
- The parser folds ASCII case in element and attribute names. Short event names ignore case, hyphens and underscores. Keep literal text in its intended case. Unknown elements and unrecognized attributes produce [diagnostics](#parser-diagnostics).
- Limit the file to 64 MiB and Boolean nesting to 16 levels. A counted Unicode comparison string can hold at most 32,767 UTF-16 code units. Escape XML metacharacters in attribute values, including `&lt;` for a less-than sign.

### Client settings

`<client>` accepts `name`, `altitude`, and `guid`. Apply the command-line overrides before checking the effective settings.

| Attribute | Default and validation |
| --- | --- |
| `name` | Defaults to `esptool`. `--client-name` overrides the XML name. An explicit empty name fails validation. |
| `altitude` | Defaults to `385000`. A nonempty `--altitude` overrides the XML value. The tool trims surrounding whitespace and uses the default if the result is empty. |
| `guid` | Omit for automatic generation. Use a stable nonzero GUID to address the same registration across sessions. `--guid` overrides a valid XML GUID. An all-zero XML GUID is invalid even with an override. |

The effective name and altitude must each contain 1 to 256 UTF-16 code units. A character represented by a surrogate pair counts as two units. A rule's `id` identifies that rule within the client. Boolean attributes accept `true` or `1` and `false` or `0`.

## Rule settings

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `name` | `""` | Use a unique, case-sensitive name for diagnostics and subrule references. A name that parses as a GUID must not identify a different rule. |
| `id` | Unset | Use a unique rule GUID. Supply a stable ID to address the rule later. |
| `orderGroup` | `100` | Order within this client. Lower groups run first. |
| `eventType` | From `event` | Numeric event ID. Takes precedence over `event`, even if invalid. |
| `event` | `""` | Event name. See [event fields](#event-fields). |
| `lifetime` | `client-session` (`1`) | Select how long the rule remains active. |
| `flags` | `0` | Initial mask for the two Boolean settings below. |
| `disabled` | From `flags`, initially clear | Set or clear bit 0 after reading `flags`. |
| `notifyOnCompletion` | From `flags`, initially clear | Set or clear bit 1 to request completion processing. |
| `action` | `1` (`notify`) | Select the result of a match. |
| `notify` | `false` | Attach a notification queue to a block or allow action. |
| `subrule` | `false` | Mark a child rule to exclude it from the top-level update. |
| `blockReason` / `disposition` / `reason` | `3` (or `4` on `9000`) | Block reason. The parser checks the attributes in the order shown. |
| `selector` | Unset | Override a numeric action. A named action must agree. |
| `modifier` | Unset | Override the lifetime with a number from 1 through 4. The event must support that lifetime. |
| `modifyKind` | Unset | Check the modification type. A nonzero code requires a matching `<modify>` element. |

### Lifetimes

The [persistence guide](../docs/wesp_persistence.md) describes registration, storage and recovery. Lifetime 4 is available for registry events 7000 through 7014 and the boot driver event 9000. A top-level rule for event 9000 requires lifetime 4.

| Lifetime | XML values |
| --- | --- |
| `1` | `1`, `client-session`, `client_session`, `transient`, `connection` |
| `2` | `2`, `boot-session`, `boot_session` |
| `3` | `3`, `persisted`, `persistent` |
| `4` | `4`, `persisted-early-boot`, `persisted_early_boot`, `early-boot`, `early_boot`, `boot` |

### Actions

Numeric `action` values must fall between 0 and 9, even with a `selector` override. If `action` is absent or zero, the default is 1. The installer accepts explicit `selector` values from 1 through 9. It rejects `selector="0"`. [Action data](../docs/esptool_tech_reference.md#actions) describes the SDK representation.

Use an action that the [event supports](../docs/esptool_tech_reference.md#event-matrix). See the [rule engine](../docs/wesp_rule_engine.md) for how multiple matches interact.

| Code | XML values | Effect |
| --- | --- | --- |
| `1` | `0`, `1`, `notify` | Send a notification to the queue. |
| `2` | `2`, `notify-on-completion`, `notify_on_completion`, `notifyOnCompletion` | Send a notification during completion processing. |
| `3` | `3`, `no-notify`, `no_notify`, `noNotify` | Apply configured effects without a notification. |
| `4` | `4`, `ignore`, `suppress` | Ignore the match without blocking the operation. |
| `5` | `5`, `block`, `deny` | Block the operation. Use `notify="true"` to request a notification too. |
| `6` | `6`, `allow` | Allow at this client. The queue is optional. |
| `7` | `7`, `match-subrules`, `match_subrules`, `matchSubrules` | Evaluate the referenced child rules. |
| `8` | `8`, `continue-rule`, `continue_rule`, `continueMatchingNextRule` | Continue with the next top-level rule. |
| `9` | `9`, `continue-subrule`, `continue_subrule`, `continueMatchingNextSubrule` | Continue with the next child of the same parent. Valid only on a child rule. |

For action 7, define each child before the parent. Use the same event and effective lifetime. Add a `<subrule ref="child-name"/>` inside the parent for each child. The reference can match the child's name or explicit GUID. List each child only once per parent. Each explicit child must have a parent. A child cannot use action 2. Referenced children are excluded from the top-level update. Without explicit references, the installer tries the immediately preceding rule. The [continuation example](action_continue_rule_and_subrule.xml) shows how to order children.

For action 2, a separate matching pre-operation rule must request completion for the client. The `notifyOnCompletion` attribute controls that request. See [completion correlation](../docs/wesp_event_model.md#pre-operation-and-completion-correlation).

### Block reasons and modifications

With action 5, choose a reason from 1 through 3 for a runtime event or 4 through 5 for event 9000. The defaults are 3 and 4 respectively. The [enforcement reference](../docs/wesp_re_tech_reference.md#enforcement-and-dispositions) explains the resulting status.

| Reason | XML values |
| --- | --- |
| `1` | `1`, `virus`, `virus_infected`, `virus-infected` |
| `2` | `2`, `access_denied`, `access-denied`, `denied`, `accessdenied` |
| `3` | `3`, `not_found`, `not-found`, `notfound` |
| `4` | `4`, `bad_image`, `bad-image`, `badimage` |
| `5` | `5`, `bad_image_boot_critical`, `bad-image-boot-critical`, `badimagebootcritical` |

A `<modify>` element changes the operation. It has its own `type` and does not specify the block reason. Types 1 through 3 accept `accessToSet` and `accessToClear` as disjoint 32-bit masks. Type 4 accepts `shouldVetoBinding`, which defaults to `true`.

| Code | XML values for `type` | Event |
| --- | --- | --- |
| `1` | `1`, `ob-create`, `ob_create`, `ob-create-handle`, `ob_create_handle` | `8000` (`ObCreateHandle`) |
| `2` | `2`, `ob-duplicate`, `ob_duplicate`, `ob-duplicate-handle`, `ob_duplicate_handle` | `8001` (`ObDuplicateHandle`) |
| `3` | `3`, `fo-create`, `fo_create` | `2000` (`FoCreate`) |
| `4` | `4`, `fs-query-open`, `fs_query_open`, `fs-query-open-file`, `fs_query_open_file` | `3007` (`FsQueryOpenFile`) |

## Filters

Omit the filter to leave the rule without a filter condition. An explicit `<filter/>` is invalid. Each leaf needs an object type, a field, or a comparison type. A standalone comparison without a field must resolve to one event field. Name the field if several accept the same type.

For an object property, choose a `type` and a `property` from the [property table](#property-names). For a standalone event value, use `type="0"` and a `field` from [event fields](#event-fields). Set `scope` when the event has more than one object of the same kind.

For example, this filter selects the process being created for event 1000. The same property with `scope="actor"` would test the current process.

```xml
<filter type="process" scope="target" property="imageFileNtPath"
        op="eq" value="$nt:C:\Windows\System32\cmd.exe"/>
```

### Boolean expressions

`<and>`, `<or>` and `<xor>` each take at least two children. The builder combines additional children from left to right. `<not>` takes one child. Keep one object type and compatible scope throughout an expression. For standalone values, keep the same field and comparison type. Children inherit the field of the enclosing expression unless they specify one. A conflicting field fails validation.

Put independent expressions next to one another under `<rule>` to filter different objects. Conditions on the same destination combine with AND. See [filter evaluation](../docs/wesp_rule_engine.md) for how a missing value affects a match.

### Filter types

| Type | XML values | SDK filter constructor |
| --- | --- | --- |
| `0` | `0`, `untyped`, `value` | `EspCreateFilter` |
| `1` | `1`, `client` | `EspCreateClientFilter` |
| `2` | `2`, `desktop` | `EspCreateDesktopFilter` |
| `3` | `3`, `disk` | `EspCreateDiskFilter` |
| `4` | `4`, `event` | `EspCreateEventFilter` |
| `5` | `5`, `file` | `EspCreateFileFilter` |
| `6` | `6`, `fileobject`, `fo` | `EspCreateFileObjectFilter` |
| `7` | `7`, `filestream`, `stream` | `EspCreateFileStreamFilter` |
| `8` | `8`, `registrykey`, `registry_key`, `registry` | `EspCreateRegistryKeyFilter` |
| `9` | `9`, `registrykeyobject`, `registry_key_object`, `regkeyobject` | `EspCreateRegistryKeyObjectFilter` |
| `10` | `10`, `process` | `EspCreateProcessFilter` |
| `11` | `11`, `thread` | `EspCreateThreadFilter` |
| `12` | `12`, `token`, `processtoken`, `threadtoken` | `EspCreateTokenFilter` |
| `13` | `13`, `volume` | `EspCreateVolumeFilter` |
| `14` | `14`, `pipe` | `EspCreatePipeFilter` |
| `15` | `15`, `mailslot` | `EspCreateMailslotFilter` |
| `16` | `16`, `ktm`, `ktmtransaction`, `transaction` | `EspCreateKtmTransactionFilter` |

### Filter attributes

The comparison type selects the input format. The operator specifies how to compare the values. A numeric `comparand` selects an operator within a comparison type. A symbolic `comparand` names a comparison type. Prefer `comparisonType` with `op` when both need to be explicit. For integer, string and binary comparisons, `op` takes precedence over a numeric `comparand`. If neither is set, a collection selects membership with operator 11 for integers, 4 for strings or 3 for binary data. Without a collection, these comparisons default to equality (1).

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `type` | `0` | Select a standalone value or an object family. |
| `scope` | `""` | Choose the object within the event. |
| `skipIfAbsent` / `objectFlags` / `processFlags` | `0` | Control how the object is evaluated. See [object flags](../docs/esptool_tech_reference.md#event-configuration). |
| `parentFlags` / `parentDepth` | `0` (`0x08` on `ancestors`) / `1` | Select the parent process chain. Depth ranges from 1 through 8. Bits `0x08` and `0x10` cannot both be set. |
| `field` | `""` | Name the standalone value. Omit only when the comparison resolves to one location. |
| `property` | `0` | Use a positive property ID or name for an object. Omit for a standalone field. |
| `operand` | `0` | Supply an unsigned 32-bit property ID when `property` is absent or zero. |
| `comparisonType` | Schema default | Select a comparison compatible with the field or property. |
| `comparand` | Depends on comparison | Use an operator number other than zero or a comparison type name. |
| `op` | `""` | Name the operation, such as `eq`, `lt` or `in_collection`. |
| `value` | `""` | Supply the literal to compare. See [literals](#collections-and-literals). |
| `collection` | `""` | Refer to a named collection or an existing collection GUID. |
| `caseSensitive` / `caseInsensitive` | `false` / `true` | Matching ignores case by default. If both appear, `caseInsensitive` takes precedence. |
| `bindingKey` | Unset | Read a bound value for a Boolean, integer, string, binary, SID or token group comparison. |
| `lhsTransforms` / `lhsTransform` | `""` | Transform the observed integer before comparing it. |
| `rhsTransforms` / `rhsTransform` | `""` | Transform the comparison integer before comparing it. |
| `lhsOffset`, `lhsLength`, `rhsOffset`, `rhsLength` | `0` | Select byte ranges within the two binary operands. |
| `listOp` | `1` (`contains`) | Select membership (1) or absence (2) for a list. |
| `contextOp` | Auto-inferred | Test a context key for existence (1), absence (2), integer (3), string (4) or binary (5). |
| `regDataType` | Auto-inferred | Interpret registry data as an integer (1), string (2) or binary (3). |
| `eaName`, `eaValue` | `""` | Compare an extended attribute name and value. |
| `ecpGuid`, `ecpIsFromUserMode`, `ecpContents` | Unset | Compare a create parameter identifier, origin and contents. |
| `rangeOffset` (`offset`), `rangeLength` (`length`) | `0` | Select a nonempty byte range whose end does not overflow. |
| `sidFormat` | `3` (`sddl`) | Supply a binding key (1), raw SID (2) or SDDL string (3). |
| `tokenAttributes` (`attributes`) | `""` | Compare group or privilege attributes. |
| `sdOwner` (`ownerSid`), `sdGroup` (`groupSid`), `sdRaw` | `""` | Compare the owner SID, group SID or descriptor data. |
| `format` | Auto (`1` or `2`) | Choose DOS (1) or NT (2) path format. |
| `ipEnd` (`endValue`), `prefixLength` | Unset | Specify the end of an address span or the prefix length of a subnet. |
| `portStart`, `portEnd` | Unset | Select the inclusive bounds of a port range. |
| `mbiField` or `baseAddress`, `allocationBase`, `allocationProtect`, `partitionId`, `regionSize`, `state`, `protect`, `memType` (`mbi*` aliases) | `""` | Select one or more memory region attributes. Each accepts an integer or an operator and operand. |
| `<prefix>{Op,Collection,CaseSensitive,CaseInsensitive,BindingKey,LhsTransforms,RhsTransforms,LhsOffset,LhsLength,RhsOffset,RhsLength}` | Unset | Customize a component of a structured comparison. For example, `eaNameOp` applies to the name. |
| `propertyName` | `""` | Add a descriptive label. Use `property` to select the property. |

### Comparison types

The [comparison layouts](../docs/esptool_tech_reference.md#comparison-data) give the binary representation for each type. Sizes below are in bytes on x64.

| Code | Comparison and XML names | Bytes |
| --- | --- | --- |
| `1` | `CONTEXT_KEY` (`contextkey`, `context_key`) | 64 |
| `2` | `BOOL` (`bool`, `boolean`) | 16 |
| `3` | `INTEGER` (`integer`, `numeric`) | 56 |
| `4` | `STRING` (`string`) | 32 |
| `5` | `STRING_LIST` (`stringlist`, `string_list`) | 40 |
| `6` | `BINARY` (`binary`) | 48 |
| `7` | `EA_LIST` (`ealist`, `ea_list`) | 104 |
| `8` | `ECP_LIST` (`ecplist`, `ecp_list`) | 120 |
| `9` | `BYTE_RANGE` (`byterange`, `byte_range`) | 24 |
| `10` | `REG_DATA` (`regdata`, `reg_data`) | 64 |
| `11` | `SID` (`sid`) | 16 |
| `12` | `TOKEN_GROUPS` (`tokengroups`, `token_groups`) | 80 |
| `13` | `TOKEN_PRIVILEGES` (`tokenprivileges`, `token_privileges`) | 112 |
| `14` | `PATH` (`path`) | 40 |
| `15` | `NETWORK_IP_ADDRESS` (`networkipaddress`, `ipaddress`, `ip`) | 56 |
| `16` | `NETWORK_PORT` (`networkport`, `port`) | 16 |
| `17` | `MEMORY_ADDRESS_BASIC` (`memoryaddressbasic`, `mbi`) | 448 |
| `18` | `SECURITY_DESCRIPTOR` (`securitydescriptor`, `sd`) | 80 |

### Integer operators

| Code | XML values for `op` | Test |
| --- | --- | --- |
| `1` | `eq`, `equals`, `==` | Equal |
| `2` | `ne`, `not_equals`, `not-equals`, `!=` | Unequal |
| `3` | `lt`, `less_than`, `<` | Less than |
| `4` | `le`, `lte`, `less_than_or_equals`, `<=` | Less than or equal |
| `5` | `gt`, `greater_than`, `>` | Greater than |
| `6` | `ge`, `gte`, `greater_than_or_equals`, `>=` | Greater than or equal |
| `7` | `all_bits_set`, `has_all_bits`, `are_all_flags_set` | All selected bits set |
| `8` | `no_bits_set`, `lacks_any_bit`, `are_all_flags_clear` | All selected bits clear |
| `9` | `any_bit_set`, `has_any_bit`, `is_any_flag_set` | At least one selected bit set |
| `10` | `not_all_bits_set`, `lacks_all_bits`, `is_any_flag_clear` | At least one selected bit clear |
| `11` | `in_collection`, `is_in_collection`, `in` | Member of the collection |

To transform integers, supply a comma-separated list such as `lhsTransforms="bitand:255,add:1"`. Operations run in list order. The codes are 1 `add`, 2 `sub`, 3 `mul`, 4 `div`, 5 `mod`, 6 `bitand`, 7 `bitor`, 8 `bitxor` and 9 `bitnot`. For division and remainder, the parser rejects zero and operands with a leading minus sign.

## Collections and literals

Give each collection a unique, nonempty name and refer to its `name` in a filter. For example, this collection holds two integer values.

```xml
<collections>
  <collection name="levels" type="integer">
    <entry>12288</entry>
    <entry>16384</entry>
  </collection>
</collections>
```

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `<collection name="...">` | Required | Use this name in the filter collection attribute. |
| `<collection type="...">` | `string` (`2`) | Choose `integer` (1), `string` (2) or `binary` (3). |
| `<collection lifetime="...">` | `client-session` (`1`) | Choose client session (1), boot session (2) or persisted (3). |
| `<collection caseSensitive="...">` | `false` | Set bit 0 for case-sensitive string matching. |
| `<collection supportPatternMatch="...">` | `true` | Set bit 1 to support patterns in string collections. |
| `<collection stringFlags="...">` | `2` (or `0` non-string) | Specify the string flags as a mask. Use zero for other types. |
| `<collection removeAllExisting="...">` | `false` | Clear existing entries as part of the update. |
| `<collection open="...">` | `false` | Open an existing collection by GUID. |
| `<collection guid="...">` | Unset | Identify the collection. Required when opening one. |
| `<entry [op="add\|remove"] [value="..."]>` | `op="add"` | Supply text, including CDATA, or a `value` attribute. Use `add` (1) or `remove` (2). |

See [collection lifetimes](../docs/wesp_re_tech_reference.md#collections) before sharing a collection between rules.

### Binary values and paths

- Use hexadecimal byte pairs for binary data. A bare 32-digit hex string preserves byte order. A `guid:` prefix or a conventional hyphenated GUID selects Windows GUID byte order. The `ascii:` prefix selects literal bytes. Binary collection entries also support IPv4 and IPv6 addresses.
- Use `$nt:` to resolve a Windows path to an NT path. A drive path uses the system's device mapping. UNC, named pipe and mailslot names use `\Device\Mup`, `\Device\NamedPipe` and `\Device\Mailslot` respectively. Resolution can depend on the executing account and the files present.
- Use `$reg:` for a registry path. `HKLM` expands to `\Registry\Machine` and `HKU` to `\Registry\User`. `HKCU` selects the current user's SID, with `.DEFAULT` as the fallback. `HKCR` selects the machine classes branch and `HKCC` the current hardware profile. An existing `\Registry\` prefix is preserved.

### String patterns

For an image path pattern, use `*{0}` to keep a wildcard within one path component. Use `*` to let it cross directories. The [pattern reference](../docs/wesp_rule_engine.md#strings-paths-and-patterns) explains `?`, separator limits and literal escapes.

For strings and paths, `op="contains"` escapes the literal operand and surrounds it with wildcards. For a list, `listOp="contains"` asks whether an element matches. The inner comparison still determines which elements qualify. Use [match-pattern](../docs/esptool_tech_reference.md#match-pattern) to test a pattern without opening a client session.

## Notifications and context

### Query object properties

Use `<query>` to identify an object and its requested properties. Repeated requests for the same event object merge property lists and remove duplicate IDs. Distinct object scopes keep separate lists. Some targets are mutually exclusive. For example, an `ObCreateHandle` rule can request a target process or a target thread. Use separate rules to bind or update both kinds. A notification can also supply a reference for subsequent queries. The [client architecture](../docs/wesp_client_architecture.md) describes how long those references remain valid.

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `kind` | Required | Select an object family, such as `process`, `thread`, `fileobject` or `registry`. |
| `scope` | `""` | Select the object within the event. |
| `properties` | `""` | List property names, IDs or `context:<key>` values separated by commas. |
| `context` | `""` | Use `set`, `enum` or `set,enum` for context operations on the reference. |
| `skipIfAbsent` / `objectFlags` / `processFlags` / `parentFlags` / `parentDepth` | `0` / `1` | Apply object or parent-chain options as for filters. |

### Include event values

Use `<include-value>` to request a field directly. The [registry example](monitor_include_value_reg_olddata.xml) requests data associated with an earlier value.

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `field` | Required | Select an event value, including a composite field such as `RemoteClient` or `EcpList`. |
| `include` | `true` | Request the value in the notification. |
| `format` | `nt` (`2`) | Select `dos` (1) or `nt` (2) for paths. |
| `includeEaBuffers` | `false` | Request extended attribute value buffers as well as names. |
| `ecpGuid` / `ecp` | Unset | Identify the create parameter to include for `EcpList`. |
| `includeEcpContext` | `false` | Include the create parameter context. |

### Bind a value

Use `<bind-property>` to associate a value with a key. The [process binding example](filter_bind_property_process_self.xml) binds the current process image path to key 101.

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `target` (or `kind`) | Object form | Identify the object family for a property binding. |
| `scope` | Optional | Choose the source object. |
| `property` | Object form | Select a property by ID, name or `context:<key>`. |
| `field` | Value form | Identify a standalone value instead of an object property. |
| `key` (or `bindingKey`) | Required (unless `ByteRange` `lengthKey` is set) | Assign a nonzero binding key. For a byte range this binds the offset. |
| `lengthKey` | Optional | Bind the length of a byte range independently. |
| `dataType` | Optional | Select integer (1), string (2) or binary (3) for registry data. |

### Write context

Use `<context-write>` to create, change or remove data on a match. The [context example](monitor_context_ops_1_to_5.xml) uses all five operations.

| Attribute | Default or requirement | Use |
| --- | --- | --- |
| `target` (or `kind`) | `client` | Choose the object that receives the write. |
| `scope` | `""` | Select the destination within the event. |
| `key` | Required | Specify a context key from 0 through `0x7FFFFFFF`. |
| `lifetime` | `1` | Choose client session (1) or boot session (2). |
| `op` | `2` | Choose `create` (1), `create-or-replace` (2), `create-if-not-found` (3), `remove` (4) or `modify` (5). |
| `transform` | None | Select an [integer transform](#integer-operators) when modifying a value. |
| `valueType` | `1` | Choose integer (1), string (2), binary (3) or a binding key (4). |
| `value` | `""` | Supply a literal or a binding key as appropriate for the operation. |

Use `context:<key>` in place of a property name to reference a context key. The property ID reserves the high bit for [context keys](../docs/wesp_re_tech_reference.md#context-keys).

## Event fields

The table lists the names that `esptool` recognizes. Event 0 (`None`) is a schema placeholder. The [event model](../docs/wesp_event_model.md) covers the 46 active events. Use the [event matrix](../docs/esptool_tech_reference.md#event-matrix) to check sizes, capabilities and modification support.

Each field is followed by its [comparison type](#comparison-types) number. A dash means there are no event-specific fields. An asterisk marks a completion-only field. A field name describes a place in the configuration. The operation and its phase determine whether a value is available.

| ID | Event names | Event fields and comparison types |
| --- | --- | --- |
| 0 | `None`, `none` | - |
| 1 | `ThreadCreate`, `thread_create` | `Flags` 3 |
| 2 | `ThreadStart`, `thread_start` | - |
| 3 | `ThreadTerminate`, `thread_terminate` | - |
| 1000 | `ProcessCreate`, `process_create` | `OriginalCommandLine` 4 |
| 1001 | `ProcessTerminate`, `process_terminate` | - |
| 1002 | `ProcessLoadImage`, `process_load_image`, `loadimage`, `imageload` | `ImageBase` 3, `ImageBaseBasic` 17, `ImageBaseMappedFilePath` 14, `ImagePath` 14, `ImageSize` 3, `Properties` 3 |
| 2000 | `FoCreate`, `fo_create`, `filecreate` | `IoFlags` 3, `DesiredAccess` 3, `CreateOptions` 3, `CreateDisposition` 3, `FileAttributes` 3, `ShareAccess` 3, `AllocationSize` 3, `EcpList` 8, `RemoteClient.IsPresent` 2, `RemoteClient.ShareName` 4, `RemoteClient.UserSid` 11, `RemoteClient.IpAddress` 15, `RemoteClient.Port` 16, `AccessState.Flags` 3, `AccessState.RemainingDesiredAccess` 3, `AccessState.PreviouslyGrantedAccess` 3, `AccessState.OriginalGrantedAccess` 3, `AccessState.SecurityDescriptor` 18, `CreateOutcome` 3 (*) |
| 2001 | `FoOpen`, `fo_open`, `fileopen` | `DesiredAccess` 3, `CreateOptions` 3, `CreateDisposition` 3, `FileAttributes` 3, `ShareAccess` 3, `EcpList` 8, `RemoteClient.IsPresent` 2, `RemoteClient.ShareName` 4, `RemoteClient.UserSid` 11, `RemoteClient.IpAddress` 15, `RemoteClient.Port` 16, `AccessState.Flags` 3, `AccessState.RemainingDesiredAccess` 3, `AccessState.PreviouslyGrantedAccess` 3, `AccessState.OriginalGrantedAccess` 3, `AccessState.SecurityDescriptor` 18 |
| 2002 | `FoRead`, `fo_read`, `fileread` | `ReadRange` 9 |
| 2003 | `FoWrite`, `fo_write`, `filewrite` | `WriteRange` 9, `WriteBufferSize` 3, `WriteBuffer` 6 |
| 2004 | `FoCleanup`, `fo_cleanup`, `filecleanup` | `IoFlags` 3, `IrpFlags` 3, `OperationFlags` 3, `RequestorModeIsKernelMode` 2, `IoPriorityHint` 3 |
| 3000 | `FsCreateFileSection`, `fs_create_file_section` | `PageProtection` 3, `Flags` 3, `DesiredReadAlignment` 3 |
| 3001 | `FsQueryFileInformation`, `fs_query_file_information` | `InformationClass` 3 |
| 3002 | `FsSetFileInformation`, `fs_set_file_information` | `InformationClass` 3, `ReplaceIfExists` 2, `AdvanceOnly` 2, `InformationBufferSize` 3, `InformationBuffer` 6 |
| 3003 | `FsSetFileSecurity`, `fs_set_file_security` | `SecurityInformation` 3, `SecurityDescriptor` 18 |
| 3004 | `FsQueryDirectoryInformation`, `fs_query_directory_information` | `FileNameMatch` 4, `SearchPattern` 4, `InformationClass` 3 |
| 3005 | `FsFsctlFile`, `fs_fsctl_file` | `ControlCode` 3, `InputBufferSize` 3, `InputBuffer` 6 |
| 3006 | `FsSetEa`, `fs_set_ea` | `ExtendedAttributes` 7, `EaFilter` 7 |
| 3007 | `FsQueryOpenFile`, `fs_query_open_file`, `fsqueryopen`, `filequeryopen` | `InformationClass` 3, `IsBindLink` 2 |
| 3008 | `FsLockFile`, `fs_lock_file`, `fslock`, `filelock` | `LockRange` 9, `Key` 3, `FailImmediately` 2, `ExclusiveLock` 2 |
| 3009 | `FsUnlockFile`, `fs_unlock_file`, `fsunlock`, `fileunlock` | `UnlockType` 3, `LockRange` 9, `Key` 3 |
| 3010 | `KtmTransactionCommit`, `ktm_transaction_commit`, `ktmcommit` | - |
| 3011 | `KtmTransactionRollback`, `ktm_transaction_rollback`, `ktmrollback` | - |
| 4000 | `VolumeMount`, `volume_mount` | `DeviceType` 3 |
| 4001 | `VolumeDismount`, `volume_dismount` | - |
| 4002 | `VolumeFsctl`, `volume_fsctl` | `ControlCode` 3, `InputBufferSize` 3, `InputBuffer` 6 |
| 5000 | `PipeCreate`, `pipe_create` | `DesiredAccess` 3, `CreateOptions` 3, `ShareAccess` 3, `NamedPipeType` 3, `ReadMode` 3, `AccessState.Flags` 3, `AccessState.RemainingDesiredAccess` 3, `AccessState.PreviouslyGrantedAccess` 3, `AccessState.OriginalGrantedAccess` 3, `AccessState.SecurityDescriptor` 18 |
| 6000 | `MailslotCreate`, `mailslot_create` | `DesiredAccess` 3, `CreateOptions` 3, `ShareAccess` 3, `AccessState.Flags` 3, `AccessState.RemainingDesiredAccess` 3, `AccessState.PreviouslyGrantedAccess` 3, `AccessState.OriginalGrantedAccess` 3, `AccessState.SecurityDescriptor` 18 |
| 7000 | `RegCreateKey`, `reg_create_key` | `CreateOptions` 3, `Class` 4, `SecurityDescriptor` 18, `DesiredAccess` 3, `GrantedAccess` 3 (*), `Wow64Flags` 3, `Attributes` 3 |
| 7001 | `RegOpenKey`, `reg_open_key` | `Options` 3, `DesiredAccess` 3, `GrantedAccess` 3 (*), `Wow64Flags` 3, `Attributes` 3 |
| 7002 | `RegDeleteKey`, `reg_delete_key` | - |
| 7003 | `RegSetValueKey`, `reg_set_value_key` | `ValueName` 4, `OldData.DataType` 3, `OldData.DataSize` 3, `OldData.Data` 10, `NewData.DataType` 3, `NewData.DataSize` 3, `NewData.Data` 10, `NewData` 10 |
| 7004 | `RegDeleteValueKey`, `reg_delete_value_key` | `ValueName` 4, `Data.DataType` 3, `Data.DataSize` 3, `Data` 10 |
| 7005 | `RegRenameKey`, `reg_rename_key` | `NewName` 4 |
| 7006 | `RegReplaceKey`, `reg_replace_key` | `OldFilePath` 14, `NewFilePath` 14 |
| 7007 | `RegRestoreKey`, `reg_restore_key` | `Flags` 3, `Format` 3 |
| 7008 | `RegSetKeySecurity`, `reg_set_key_security` | `SecurityInformation` 3, `SecurityDescriptor` 18 |
| 7009 | `RegQueryKey`, `reg_query_key` | `InformationClass` 3 |
| 7010 | `RegQueryValueKey`, `reg_query_value_key` | `ValueName` 4, `InformationClass` 3 |
| 7011 | `RegSaveKey`, `reg_save_key` | `Flags` 3, `Format` 3 |
| 7012 | `RegLoadKey`, `reg_load_key` | `RootKeyName` 4, `SourceFilePath` 14, `DesiredAccess` 3 |
| 7013 | `RegEnumKey`, `reg_enum_key` | `Index` 3, `InformationClass` 3 |
| 7014 | `RegEnumValueKey`, `reg_enum_value_key` | `Index` 3, `InformationClass` 3 |
| 8000 | `ObCreateHandle`, `ob_create_handle` | `KernelHandle` 2, `DesiredAccess` 3, `OriginalDesiredAccess` 3 |
| 8001 | `ObDuplicateHandle`, `ob_duplicate_handle` | `KernelHandle` 2, `DesiredAccess` 3, `OriginalDesiredAccess` 3 |
| 9000 | `BootLoadDriver`, `boot_load_driver` | `ImageFlags` 3, `ImagePath` 14, `RegistryPath` 14, `CertificatePublisher` 4, `CertificateIssuer` 4, `ImageHashSize` 3, `ImageHash` 6, `CertificateThumbprintSize` 3, `CertificateThumbprint` 6, `ImageHashAlgorithm` 3, `ThumbprintHashAlgorithm` 3 |

Events 2000 through 2004, 3000 through 3009, 4000, 4002, 5000 and 6000 also accept the following named I/O fields. Specify the field explicitly for these shared values.

`IoFlags` 3, `IrpFlags` 3, `OperationFlags` 3, `RequestorModeIsKernelMode` 2, `IoPriorityHint` 3.

### Object scopes

Each row pairs a `scope` with the object kinds the schema exposes. Use the actor rows for the current execution context. For example, `scope="target"` on process creation identifies the new process. The same scope on a file operation identifies objects involved in that request.

The available objects depend on the target type. A file stream and a pipe cannot occupy the same target at once. Volume mount has no target file object. The `result` scope for registry creation and open is available only at completion. Some object kinds or fields can be absent even when the schema accepts the setting.

| Event IDs | Scope | Object kinds |
| --- | --- | --- |
| Common | `actor` | `event`, `client`, `thread`, `thread-token`, `process`, `token` |
| Common | `actor-image` | `filestream`, `file`, `volume`, `disk` |
| Common | `actor-thread-process` | `process`, `token` |
| Common | `actor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 1, 2, 3 | `target` | `thread`, `token`, `process` |
| 1, 2, 3 | `owning-process` | `token`, `filestream`, `file`, `volume`, `disk` |
| 1000 | `target` | `process`, `token`, `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk` |
| 1000 | `creator` | `thread`, `token`, `process` |
| 1000 | `process-image` | `filestream`, `file`, `volume`, `disk` |
| 1000 | `creator-process` | `token` |
| 1000 | `creator-image` | `filestream`, `file`, `volume`, `disk` |
| 1001 | `target` | `process`, `token`, `filestream`, `file`, `volume`, `disk` |
| 1002 | `target` | `process`, `token`, `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk` |
| 1002 | `process-image` | `filestream`, `file`, `volume`, `disk` |
| 2000 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 2000 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 2000 | `fileobject-volume` | `volume`, `disk` |
| 2000 | `requestor-thread-process` | `process`, `token` |
| 2000 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 2000 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 2000 | `subject` | `token` |
| 2001 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 2001 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 2001 | `fileobject-volume` | `volume`, `disk` |
| 2001 | `requestor-thread-process` | `process`, `token` |
| 2001 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 2001 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 2001 | `subject` | `token` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `fileobject-volume` | `volume`, `disk` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `requestor-thread-process` | `process`, `token` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 2002, 2003, 2004, 3000, 3001, 3003, 3004, 3005, 3006, 3007 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 3002 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 3002 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 3002 | `fileobject-volume` | `volume`, `disk` |
| 3002 | `requestor-thread-process` | `process`, `token` |
| 3002 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 3002 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 3002 | `parent` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk` |
| 3008 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 3008 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 3008 | `fileobject-volume` | `volume`, `disk` |
| 3008 | `requestor-thread-process` | `process`, `token` |
| 3008 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 3008 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 3008 | `lock-owner` | `process`, `token` |
| 3008 | `lock-owner-image` | `filestream`, `file`, `volume`, `disk` |
| 3009 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 3009 | `target` | `fileobject`, `ktm`, `filestream`, `file`, `volume`, `disk`, `pipe`, `mailslot` |
| 3009 | `fileobject-volume` | `volume`, `disk` |
| 3009 | `requestor-thread-process` | `process`, `token` |
| 3009 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 3009 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 3009 | `lock-owner` | `process`, `token` |
| 3009 | `lock-owner-image` | `filestream`, `file`, `volume`, `disk` |
| 3010, 3011 | `target` | `ktm` |
| 4000, 4002 | `target` | `volume`, `disk`, `fileobject`, `ktm` |
| 4000, 4002 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 4000, 4002 | `fileobject-volume` | `volume`, `disk` |
| 4000, 4002 | `requestor-thread-process` | `process`, `token` |
| 4000, 4002 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 4000, 4002 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 4001 | `target` | `volume`, `disk` |
| 5000 | `target` | `pipe`, `fileobject`, `ktm` |
| 5000 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 5000 | `requestor-thread-process` | `process`, `token` |
| 5000 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 5000 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 5000 | `subject` | `token` |
| 6000 | `target` | `mailslot`, `fileobject`, `ktm` |
| 6000 | `requestor` | `thread`, `thread-token`, `process`, `token` |
| 6000 | `requestor-thread-process` | `process`, `token` |
| 6000 | `requestor-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 6000 | `requestor-image` | `filestream`, `file`, `volume`, `disk` |
| 6000 | `subject` | `token` |
| 7000 | `target` | `registry` |
| 7000 | `result` | `registry-key-object`, `registry`, `ktm` |
| 7001 | `target` | `registry` |
| 7001 | `result` | `registry-key-object`, `registry`, `ktm` |
| 7002, 7003, 7004, 7005, 7006, 7008, 7009, 7010, 7013, 7014 | `target` | `registry-key-object`, `registry`, `ktm` |
| 7007, 7011 | `target` | `registry-key-object`, `registry`, `ktm`, `fileobject`, `filestream`, `file`, `volume`, `disk` |
| 7007, 7011 | `file-ktm` | `ktm` |
| 7007, 7011 | `fileobject-volume` | `volume`, `disk` |
| 7012 | `target` | `registry-key-object`, `registry`, `ktm`, `token` |
| 8000 | `target` | `thread`, `process`, `desktop`, `token`, `filestream`, `file`, `volume`, `disk` |
| 8000 | `target-thread` | `thread-token` |
| 8000 | `target-thread-process` | `process`, `token` |
| 8000 | `target-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 8001 | `target` | `thread`, `process`, `desktop`, `token`, `filestream`, `file`, `volume`, `disk` |
| 8001 | `source` | `process`, `token` |
| 8001 | `target-process` | `process`, `token` |
| 8001 | `target-thread` | `thread-token` |
| 8001 | `target-thread-process` | `process`, `token` |
| 8001 | `target-thread-image` | `filestream`, `file`, `volume`, `disk` |
| 8001 | `source-image` | `filestream`, `file`, `volume`, `disk` |
| 8001 | `target-process-image` | `filestream`, `file`, `volume`, `disk` |

## Property names

Find the filter `type` first. Property IDs are local to that family. Use either spelling in the `property` attribute. The variant describes the returned value. The comparison column gives the [comparison type](#comparison-types) used to construct a filter. The [platform property catalog](../docs/wesp_re_tech_reference.md#property-catalog) explains each value.

Token property 1 supports queries only. Event property 2 requires completion for filtering. Process properties 22 and 23 require [full access](../docs/wesp_security_model.md).

| Type | ID | Property names | Variant | Comparison |
| --- | --- | --- | --- | --- |
| 1 `client` | 1 | `IS_CONNECTED`, `isConnected` | 2 | 2 |
| 2 `desktop` | 1 | `NAME`, `name` | 8 | 4 |
| 3 `disk` | 1 | `NT_PATH`, `ntPath` | 8 | 4 |
| 3 `disk` | 2 | `DOS_PATH`, `dosPath` | 8 | 4 |
| 3 `disk` | 3 | `SERIAL_NUMBER`, `serialNumber` | 8 | 4 |
| 3 `disk` | 4 | `BUS_TYPE`, `busType` | 29 | 3 |
| 3 `disk` | 5 | `VENDOR_ID`, `vendorId` | 8 | 4 |
| 3 `disk` | 6 | `PRODUCT_ID`, `productId` | 8 | 4 |
| 3 `disk` | 7 | `DISK_NUMBER`, `diskNumber` | 5 | 3 |
| 3 `disk` | 8 | `INSTANCE_ID`, `instanceId` | 8 | 4 |
| 3 `disk` | 9 | `IS_DEVICE_HOTPLUG`, `isDeviceHotplug` | 2 | 2 |
| 3 `disk` | 10 | `IS_MEDIA_HOTPLUG`, `isMediaHotplug` | 2 | 2 |
| 3 `disk` | 11 | `IS_MEDIA_REMOVABLE`, `isMediaRemovable` | 2 | 2 |
| 3 `disk` | 12 | `DEVICE_CHARACTERISTICS`, `deviceCharacteristics` | 5 | 3 |
| 3 `disk` | 13 | `DEVICE_FLAGS`, `deviceFlags` | 5 | 3 |
| 4 `event` | 1 | `PREVIOUS_MODE_IS_KERNEL_MODE`, `previousModeIsKernelMode` | 2 | 2 |
| 4 `event` | 2 | `NTSTATUS`, `ntstatus` | 9 | 3 |
| 4 `event` | 3 | `EVENT_TIME`, `eventTime` | 10 | 3 |
| 5 `file` | 1 | `FILE_ID_128`, `fileId128` | 12 | 6 |
| 5 `file` | 2 | `ATTRIBUTES`, `attributes` | 5 | 3 |
| 5 `file` | 3 | `CREATION_TIME`, `creationTime` | 10 | 3 |
| 5 `file` | 4 | `LAST_ACCESS_TIME`, `lastAccessTime` | 10 | 3 |
| 5 `file` | 5 | `LAST_WRITE_TIME`, `lastWriteTime` | 10 | 3 |
| 5 `file` | 6 | `CHANGE_TIME`, `changeTime` | 10 | 3 |
| 5 `file` | 7 | `EA_LIST`, `eaList` | 15 | 7 |
| 5 `file` | 8 | `IS_REPARSE_POINT`, `isReparsePoint` | 2 | 2 |
| 5 `file` | 9 | `IS_SYMLINK`, `isSymlink` | 2 | 2 |
| 5 `file` | 10 | `IS_DIRECTORY`, `isDirectory` | 2 | 2 |
| 5 `file` | 11 | `IS_DIRECTORY_CASE_SENSITIVE`, `isDirectoryCaseSensitive` | 2 | 2 |
| 5 `file` | 12 | `SECURITY_DESCRIPTOR`, `securityDescriptor` | 16 | 18 |
| 5 `file` | 13 | `NUMBER_OF_LINKS`, `numberOfLinks` | 5 | 3 |
| 5 `file` | 14 | `REPARSE_TAG`, `reparseTag` | 5 | 3 |
| 5 `file` | 15 | `REPARSE_BUFFER`, `reparseBuffer` | 17 | 6 |
| 5 `file` | 16 | `CACHED_SIGNING_LEVEL`, `cachedSigningLevel` | 14 | 3 |
| 5 `file` | 17 | `ADS_NAMES`, `adsNames` | 18 | 5 |
| 5 `file` | 18 | `USN`, `usn` | 13 | 3 |
| 6 `fileobject` | 1 | `NORMALIZED_NT_PATH`, `normalizedNtPath` | 8 | 4 |
| 6 `fileobject` | 2 | `NORMALIZED_DOS_PATH`, `normalizedDosPath` | 8 | 4 |
| 6 `fileobject` | 3 | `LOCAL_LOOPBACK_NT_PATH`, `localLoopbackNtPath` | 8 | 4 |
| 6 `fileobject` | 4 | `LOCAL_LOOPBACK_DOS_PATH`, `localLoopbackDosPath` | 8 | 4 |
| 6 `fileobject` | 5 | `EXTENSION`, `extension` | 8 | 4 |
| 6 `fileobject` | 6 | `FINAL_COMPONENT`, `finalComponent` | 8 | 4 |
| 6 `fileobject` | 7 | `RELATIVE_PATH`, `relativePath` | 8 | 4 |
| 6 `fileobject` | 8 | `FILE_NAME`, `fileName` | 8 | 4 |
| 6 `fileobject` | 9 | `OPENED_NT_NAME`, `openedNtName` | 8 | 4 |
| 6 `fileobject` | 10 | `OPENED_DOS_NAME`, `openedDosName` | 8 | 4 |
| 6 `fileobject` | 11 | `IS_TRANSACTED`, `isTransacted` | 2 | 2 |
| 6 `fileobject` | 12 | `READ_ACCESS`, `readAccess` | 2 | 2 |
| 6 `fileobject` | 13 | `WRITE_ACCESS`, `writeAccess` | 2 | 2 |
| 6 `fileobject` | 14 | `DELETE_ACCESS`, `deleteAccess` | 2 | 2 |
| 6 `fileobject` | 15 | `SHARED_READ_ACCESS`, `sharedReadAccess` | 2 | 2 |
| 6 `fileobject` | 16 | `SHARED_WRITE_ACCESS`, `sharedWriteAccess` | 2 | 2 |
| 6 `fileobject` | 17 | `SHARED_DELETE_ACCESS`, `sharedDeleteAccess` | 2 | 2 |
| 6 `fileobject` | 18 | `FLAGS`, `flags` | 5 | 3 |
| 6 `fileobject` | 19 | `LOCK_OPERATION`, `lockOperation` | 2 | 2 |
| 6 `fileobject` | 20 | `DELETE_PENDING`, `deletePending` | 2 | 2 |
| 6 `fileobject` | 21 | `IS_ATTACHED_TO_HOST_SILO`, `isAttachedToHostSilo` | 2 | 2 |
| 6 `fileobject` | 22 | `IS_PAGING_FILE`, `isPagingFile` | 2 | 2 |
| 6 `fileobject` | 23 | `IS_SYSTEM_PAGING_FILE`, `isSystemPagingFile` | 2 | 2 |
| 6 `fileobject` | 24 | `IS_IGNORING_SHARING`, `isIgnoringSharing` | 2 | 2 |
| 6 `fileobject` | 25 | `HAS_USER_WRITABLE_REFERENCES`, `hasUserWritableReferences` | 2 | 2 |
| 6 `fileobject` | 26 | `WAS_OPENED_AS_COPY_SOURCE`, `wasOpenedAsCopySource` | 2 | 2 |
| 6 `fileobject` | 27 | `WAS_OPENED_AS_COPY_DESTINATION`, `wasOpenedAsCopyDestination` | 2 | 2 |
| 6 `fileobject` | 28 | `TARGET_OBJECT_TYPE`, `targetObjectType` | 32 | 3 |
| 7 `filestream` | 1 | `NAME`, `name` | 8 | 4 |
| 7 `filestream` | 2 | `SIZE`, `size` | 6 | 3 |
| 7 `filestream` | 3 | `ALLOCATION_SIZE`, `allocationSize` | 6 | 3 |
| 7 `filestream` | 4 | `IS_ADS`, `isAds` | 2 | 2 |
| 8 `registrykey` | 1 | `NT_PATH`, `ntPath` | 8 | 4 |
| 8 `registrykey` | 2 | `DOS_PATH`, `dosPath` | 8 | 4 |
| 8 `registrykey` | 3 | `IS_SYMLINK`, `isSymlink` | 2 | 2 |
| 8 `registrykey` | 4 | `SECURITY_DESCRIPTOR`, `securityDescriptor` | 16 | 18 |
| 9 `registrykeyobject` | 1 | `IS_TRANSACTED`, `isTransacted` | 2 | 2 |
| 9 `registrykeyobject` | 2 | `OBJECT_ID`, `objectId` | 6 | 3 |
| 10 `process` | 1 | `COMMAND_LINE`, `commandLine` | 8 | 4 |
| 10 `process` | 2 | `CREATE_TIME`, `createTime` | 10 | 3 |
| 10 `process` | 3 | `IS_SYSTEM_PROCESS`, `isSystemProcess` | 2 | 2 |
| 10 `process` | 4 | `IS_CRITICAL`, `isCritical` | 2 | 2 |
| 10 `process` | 5 | `IS_DEBUGGED`, `isDebugged` | 2 | 2 |
| 10 `process` | 6 | `PID`, `pid`, `Id`, `ProcessId` | 5 | 3 |
| 10 `process` | 7 | `PROTECTION_LEVEL`, `protectionLevel` | 3 | 3 |
| 10 `process` | 8 | `PROTECTION_TYPE`, `protectionType` | 3 | 3 |
| 10 `process` | 9 | `PROTECTION_SIGNER`, `protectionSigner` | 3 | 3 |
| 10 `process` | 10 | `ARCHITECTURE`, `architecture` | 4 | 3 |
| 10 `process` | 11 | `IS_WOW64`, `isWow64` | 2 | 2 |
| 10 `process` | 12 | `SUBSYSTEM_TYPE`, `subsystemType` | 31 | 3 |
| 10 `process` | 13 | `SESSION_ID`, `sessionId` | 5 | 3 |
| 10 `process` | 14 | `SIGNATURE_LEVEL`, `signatureLevel` | 14 | 3 |
| 10 `process` | 15 | `SECTION_SIGNATURE_LEVEL`, `sectionSignatureLevel` | 14 | 3 |
| 10 `process` | 16 | `EXTENDED_INFO_FLAGS`, `extendedInfoFlags` | 5 | 3 |
| 10 `process` | 17 | `START_KEY`, `startKey` | 6 | 3 |
| 10 `process` | 18 | `PACKAGE_FAMILY_NAME`, `packageFamilyName` | 8 | 4 |
| 10 `process` | 19 | `EXIT_STATUS`, `exitStatus` | 9 | 3 |
| 10 `process` | 20 | `IMAGE_FILE_NT_PATH`, `imageFileNtPath` | 8 | 4 |
| 10 `process` | 21 | `IMAGE_FILE_DOS_PATH`, `imageFileDosPath` | 8 | 4 |
| 10 `process` | 22 | `IS_WESP_CLIENT`, `isWespClient` | 2 | 2 |
| 10 `process` | 23 | `IS_WESP_CLIENT_SELF`, `isWespClientSelf` | 2 | 2 |
| 11 `thread` | 1 | `TID`, `tid`, `Id`, `ThreadId` | 5 | 3 |
| 11 `thread` | 2 | `CREATE_TIME`, `createTime` | 10 | 3 |
| 11 `thread` | 3 | `IS_SYSTEM_THREAD`, `isSystemThread` | 2 | 2 |
| 11 `thread` | 4 | `IS_ATTACHED_TO_HOST_SILO`, `isAttachedToHostSilo` | 2 | 2 |
| 11 `thread` | 5 | `BASE_PRIORITY`, `basePriority` | 7 | 3 |
| 11 `thread` | 6 | `START_ADDRESS_BASIC`, `startAddressBasic` | 11 | 17 |
| 11 `thread` | 7 | `START_ADDRESS_MAPPED_FILE_NT_PATH`, `startAddressMappedFileNtPath` | 8 | 4 |
| 11 `thread` | 8 | `START_ADDRESS_MAPPED_FILE_DOS_PATH`, `startAddressMappedFileDosPath` | 8 | 4 |
| 11 `thread` | 9 | `WIN32_START_ADDRESS_BASIC`, `win32StartAddressBasic` | 11 | 17 |
| 11 `thread` | 10 | `WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH`, `win32StartAddressMappedFileNtPath` | 8 | 4 |
| 11 `thread` | 11 | `WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH`, `win32StartAddressMappedFileDosPath` | 8 | 4 |
| 12 `token` | 1 | `DEFAULT_DACL`, `defaultDacl` | 20 | Query only |
| 12 `token` | 2 | `IS_IMPERSONATING`, `isImpersonating` | 2 | 2 |
| 12 `token` | 3 | `IMPERSONATION_LEVEL`, `impersonationLevel` | 22 | 3 |
| 12 `token` | 4 | `GROUPS`, `groups` | 24 | 12 |
| 12 `token` | 5 | `OWNER`, `owner` | 21 | 11 |
| 12 `token` | 6 | `PRIMARY_GROUP`, `primaryGroup` | 21 | 11 |
| 12 `token` | 7 | `PRIVILEGES`, `privileges` | 23 | 13 |
| 12 `token` | 8 | `SESSION_ID`, `sessionId` | 5 | 3 |
| 12 `token` | 9 | `TOKEN_TYPE`, `tokenType` | 25 | 3 |
| 12 `token` | 10 | `USER_SID`, `userSid` | 21 | 11 |
| 12 `token` | 11 | `INTEGRITY_LEVEL`, `integrityLevel` | 5 | 3 |
| 12 `token` | 12 | `ELEVATION_TYPE`, `elevationType` | 26 | 3 |
| 13 `volume` | 1 | `NT_PATH`, `ntPath` | 8 | 4 |
| 13 `volume` | 2 | `DOS_PATH`, `dosPath` | 8 | 4 |
| 13 `volume` | 3 | `FILESYSTEM_TYPE`, `filesystemType` | 5 | 3 |
| 13 `volume` | 4 | `DEVICE_TYPE`, `deviceType` | 30 | 3 |
| 13 `volume` | 5 | `SERIAL_NUMBER`, `serialNumber` | 5 | 3 |
| 13 `volume` | 6 | `GUID`, `guid` | 19 | 6 |
| 13 `volume` | 7 | `LABEL`, `label` | 8 | 4 |
| 13 `volume` | 8 | `IS_SNAPSHOT_VOLUME`, `isSnapshotVolume` | 2 | 2 |
| 13 `volume` | 9 | `IS_READ_ONLY_VOLUME`, `isReadOnlyVolume` | 2 | 2 |
| 13 `volume` | 10 | `IS_SYSTEM_VOLUME`, `isSystemVolume` | 2 | 2 |
| 13 `volume` | 11 | `IS_DEV_VOLUME`, `isDevVolume` | 2 | 2 |
| 13 `volume` | 12 | `IS_TRUSTED_VOLUME`, `isTrustedVolume` | 2 | 2 |
| 13 `volume` | 13 | `DEVICE_CHARACTERISTICS`, `deviceCharacteristics` | 5 | 3 |
| 13 `volume` | 14 | `DEVICE_FLAGS`, `deviceFlags` | 5 | 3 |
| 13 `volume` | 15 | `FILESYSTEM_ATTRIBUTES`, `filesystemAttributes` | 5 | 3 |
| 13 `volume` | 16 | `FILESYSTEM_NAME`, `filesystemName` | 8 | 4 |
| 14 `pipe` | 1 | `NT_PATH`, `ntPath` | 8 | 4 |
| 14 `pipe` | 2 | `DOS_PATH`, `dosPath` | 8 | 4 |
| 15 `mailslot` | 1 | `NT_PATH`, `ntPath` | 8 | 4 |
| 15 `mailslot` | 2 | `DOS_PATH`, `dosPath` | 8 | 4 |
| 16 `ktm` | 1 | `TRANSACTION_ID`, `transactionId` | 19 | 6 |
| 16 `ktm` | 2 | `STATE`, `state` | 28 | 3 |
| 16 `ktm` | 3 | `OUTCOME`, `outcome` | 27 | 3 |

## Parser diagnostics

Check the reported line first. The parser may append a line number and substitute the actual element, attribute or error code in a message. The examples for `and` also apply to `or`, `xor` and `not`. For compound attributes, `<prefix>` stands for the component name.

A document can pass parsing and still fail semantic validation. A message such as `rule 1 (process-create): invalid event type` identifies the rule by position and label. Authorization and installation can fail after validation. Check the [command result](../docs/esptool_tech_reference.md#results-and-exit-codes) before changing the XML.

### File and XML input

| Message | What to check |
| --- | --- |
| `rule file path is empty` | Supply the path to an XML document. |
| `could not open the rule file: <Win32ErrorCode>` | Check the path and read access. |
| `rule file size is out of bounds` | Check that the file size is available and at most 64 MiB. |
| `could not read the rule file: <Win32ErrorCode>` | Check the reported Windows error code. |
| `COM initialization failed` | The process could not initialize COM for parsing. |
| `could not create an input stream for the rule document` | The reader could not create an in-memory stream. |
| `could not create the XML reader` | The process could not initialize XmlLite. |
| `could not bind the rule document to the XML reader` | The XML reader could not use the input stream. |
| `the rule document is empty` | The document contains no root element. |
| `the XML document is not well formed` | Check XML syntax and character encoding. |

### Element placement

| Message | What to check |
| --- | --- |
| `root element must be <esptool>` | First element is not `<esptool>` |
| `the <esptool> root element is not closed` | Reader reached EOF before `</esptool>` |
| `unexpected element <{name}> after </esptool>` | Element encountered after `</esptool>` |
| `<{leaf}> cannot contain child element <{name}>` | Child element nested inside a leaf tag (`<client>`, `<filter>`, `<query>`, `<subrule>`, `<modify>`, `<bind-property>`, `<context-write>`, `<include-value>`) |
| `<entry> cannot contain child element <{name}>` | Child element nested inside `<entry>` |
| `<client> must be a direct child of <esptool>` | `<client>` placed inside `<rule>`, `<rules>`, `<collections>`, or `<collection>` |
| `<rules> must be a direct child of <esptool>` | `<rules>` nested inside `<rule>`, `<rules>`, `<collections>`, or `<collection>` |
| `unterminated <rule> element` | Document ended while a `<rule>` remained open |
| `<rule> cannot be nested` | `<rule>` encountered inside an open `<rule>` |
| `<rule> cannot appear inside <collections> or <collection>` | `<rule>` encountered inside `<collections>` or `<collection>` |
| `<collections> cannot appear inside <rule>` | `<collections>` encountered inside `<rule>` |
| `<collections> must be a direct child of <esptool>` | `<collections>` nested inside `<collections>`, `<collection>`, or `<rules>` |
| `<collection> cannot appear inside <rule>` | `<collection>` encountered inside `<rule>` |
| `<collection> cannot be nested` | `<collection>` nested inside another `<collection>` |
| `<collection> cannot appear inside <rules>` | `<collection>` encountered inside `<rules>` |
| `<entry> must appear inside <collection>` | `<entry>` encountered outside `<collection>` |
| `unexpected text outside <entry>` | Put literal element text or CDATA inside an entry. Elsewhere, use attributes for values. |
| `<entry> cannot specify both value attribute and element text` | `<entry value="...">text</entry>` sets both value sources |
| `<query> must appear inside <rule>` | `<query>` encountered outside `<rule>` |
| `<subrule> must appear inside <rule>` | `<subrule>` encountered outside `<rule>` |
| `<subrule> requires ref` | `<subrule>` omits `ref` or sets whitespace-only `ref` |
| `<modify> must appear inside <rule>` | `<modify>` encountered outside `<rule>` |
| `<bind-property> must appear inside <rule>` | `<bind-property>` encountered outside `<rule>` |
| `<context-write> must appear inside <rule>` | `<context-write>` encountered outside `<rule>` |
| `<include-value> must appear inside <rule>` | `<include-value>` encountered outside `<rule>` |
| `<filter> must appear inside <rule>` | `<filter>` encountered outside `<rule>` |
| `<and> must appear inside <rule>` | `<and>` encountered outside `<rule>` (same pattern for `<or>`, `<xor>`, `<not>`) |
| `filter nesting is too deep` | Use at most 16 levels of Boolean expressions. |
| `mismatched </and>` | Closing combinator tag encountered with an empty combinator stack (same pattern for `</or>`, `</xor>`, `</not>`) |

### Client and rule attributes

| Message | What to check |
| --- | --- |
| `client guid is not a valid GUID` | `<client guid="...">` is not 32 hexadecimal digits (with optional braces and hyphens) |
| `rule id is not a valid GUID` | `<rule id="...">` is not a valid GUID |
| `rule orderGroup is not a number` | `<rule orderGroup="...">` is not a `UINT64` integer |
| `rule eventType is not a number` | `<rule eventType="...">` is not a `UINT32` decimal or `0x` hex integer |
| `unknown rule event name: <name>` | Choose a recognized event name or supply a valid numeric event ID. |
| `rule lifetime must be client-session (transient), boot-session, persisted (persistent), or persisted-early-boot` | `<rule lifetime="...">` is outside `1..4` and known lifetime tokens |
| `rule flags is not a number` | `<rule flags="...">` is not a `UINT32` integer |
| `rule disabled must be true or false` | `<rule disabled="...">` is not `true`, `false`, `1`, or `0` |
| `rule notifyOnCompletion must be true or false` | `<rule notifyOnCompletion="...">` is not boolean |
| `rule notify must be true or false` | `<rule notify="...">` is not boolean |
| `rule subrule must be true or false` | `<rule subrule="...">` is not boolean |
| `rule action must be 0 through 9` | Choose an action from the [action table](#actions). |
| `rule action is not a number or a known action name` | `<rule action="...">` is neither an unsigned integer nor a recognized `ESP_RULE_ACTION` token |
| `rule selector is not a number` | `<rule selector="...">` is not a `UINT32` integer |
| `rule modifier is not a number` | `<rule modifier="...">` is not a `UINT32` integer |
| `rule modifyKind is not a number` | `<rule modifyKind="...">` is not a `UINT32` integer |
| `rule disposition must be access_denied, not_found, virus, bad_image, bad_image_boot_critical, or a number 1..5` | `<rule disposition="...">` or `<rule reason="...">` is outside `1..5` and known block-reason tokens |

### Filter expressions

| Message | What to check |
| --- | --- |
| `filter requires an object type, field or comparison type` | Specify a target for the filter or remove the empty element. |
| `filter type is not a number` | `<filter type="...">` is neither an `INT32` integer nor a recognized constructor name |
| `filter comparand 0 (NONE) is not valid` | Choose a nonzero operator for the comparison. |
| `filter comparand is not a number` | `<filter comparand="...">` is neither an `INT32` integer nor a recognized `ESP_COMPARISON_TYPE` name |
| `filter comparisonType must be 1..18` | Numeric `<filter comparisonType="...">` is `0` or `> 18` |
| `filter comparisonType is not recognized` | Symbolic `<filter comparisonType="...">` does not match `ESP_COMPARISON_TYPE` `1..18` |
| `filter operand is not a number` | `<filter operand="...">` must be an unsigned 32-bit integer. |
| `filter property is not a number` | `<filter property="...">` is not an integer, `context:<key>` (`0..0x7FFFFFFF`), or a valid symbolic property name for `type` |
| `filter caseSensitive must be true or false` | `<filter caseSensitive="...">` is not boolean |
| `filter caseInsensitive must be true or false` | `<filter caseInsensitive="...">` is not boolean |
| `filter bindingKey is not a number` | `<filter bindingKey="...">` is not a `UINT64` integer |
| `filter lhsTransforms is invalid` | Check each left-hand transform and operand. |
| `filter rhsTransforms is invalid` | Check each right-hand transform and operand. |
| `filter lhsOffset is not a number` | `<filter lhsOffset="...">` is not a `UINT32` integer |
| `filter lhsLength is not a number` | `<filter lhsLength="...">` is not a `UINT32` integer |
| `filter rhsOffset is not a number` | `<filter rhsOffset="...">` is not a `UINT32` integer |
| `filter rhsLength is not a number` | `<filter rhsLength="...">` is not a `UINT32` integer |
| `filter listOp must be contains or does_not_contain` | `<filter listOp="...">` is not `1`, `2`, `contains`, `does_not_contain`, or `does-not-contain` |
| `filter contextOp is invalid` | `<filter contextOp="...">` is not `1..5` or `exists`, `not_found`, `integer`, `string`, `binary` |
| `filter regDataType must be integer, string, or binary` | `<filter regDataType="...">` is not `1..3` or `integer`, `string`, `binary` |
| `filter ecpIsFromUserMode must be true or false` | `<filter ecpIsFromUserMode="...">` is not boolean |
| `filter ecpGuid is not a valid GUID` | Non-collection `<filter ecpGuid="...">` is not a valid GUID |
| `filter byte range offset/length must be numbers` | `<filter rangeOffset="...">` / `offset` or `rangeLength` / `length` is not `UINT64` |
| `filter sidFormat must be binding-key, raw, or sddl` | `<filter sidFormat="...">` is not `1..3` or `binding-key`, `raw`, `sddl` |
| `filter format must be dos (1) or nt (2)` | `<filter format="...">` is not `1`, `2`, `dos`, or `nt` |
| `filter prefixLength must be 0..128` | `<filter prefixLength="...">` is not an integer in `0..128` |
| `filter portStart/portEnd must be 0..65535` | `portStart` or `portEnd` is missing its pair or outside `0..65535` |
| `filter mbiField is not recognized` | `<filter mbiField="...">` does not name one of the 8 `ESP_MEMORY_ADDRESS_BASIC` slots |

### Queries, modifications and bindings

| Message | What to check |
| --- | --- |
| `query kind is required` | `<query>` omits `kind` |
| `query kind is not recognized` | Choose an object kind that supports the requested query. |
| `query properties must be unsigned integers` | `<query properties="...">` contains `0` or an unrecognized token |
| `query context must be set, enum, or both` | `<query context="...">` contains a token other than `set` or `enum` |
| `modify type must be ob-create, ob-duplicate, fo-create, or fs-query-open` | `<modify type="...">` does not resolve to `ESP_EVENT_MODIFY_TYPE` `1..4` |
| `modify shouldVetoBinding must be true or false` | `<modify shouldVetoBinding="...">` is not boolean |
| `modify accessToSet is not a number` | `<modify accessToSet="...">` is not `UINT32` |
| `modify accessToClear is not a number` | `<modify accessToClear="...">` is not `UINT32` |
| `modify accessToSet and accessToClear bits must be disjoint` | A bit cannot be set and cleared in the same modification. |
| `bind-property requires a numeric key` | `<bind-property>` omits both a valid `UINT64` `key`/`bindingKey` and (for `ByteRange`) `lengthKey` |
| `bind-property lengthKey is not a number` | `<bind-property lengthKey="...">` is not `UINT64` |
| `bind-property lengthKey requires field` | `<bind-property lengthKey="...">` omits `field` |
| `bind-property cannot specify both field and property` | `<bind-property>` specifies both `field` and `property` |
| `bind-property dataType must be integer, string, or binary` | `<bind-property dataType="...">` is not `1..3` or `integer`, `string`, `binary` |
| `bind-property property is invalid` | Select a valid nonzero property for the binding. |
| `bind-property requires property or field` | `<bind-property>` omits both `property` and `field` |

### Context and value inclusion

| Message | What to check |
| --- | --- |
| `context-write requires key in 0..0x7FFFFFFF` | `<context-write key="...">` is missing or `> 0x7FFFFFFF` |
| `context-write lifetime must be client-session (1) or boot-session (2)` | `<context-write lifetime="...">` is outside `1..2` |
| `context-write op is not recognized` | `<context-write op="...">` is outside `1..5` and known operation names |
| `context-write transform is invalid` | `<context-write transform="...">` does not resolve to `ESP_NUMERICAL_TRANSFORM_TYPE` `1..9` |
| `context-write valueType is not recognized` | `<context-write valueType="...">` is outside `1..4` and known value-type names |
| `include-value requires field` | `<include-value>` omits `field` |
| `include-value include must be true or false` | `<include-value include="...">` is not boolean |
| `include-value format must be dos (1) or nt (2)` | `<include-value format="...">` is not `1`, `2`, `dos`, or `nt` |
| `include-value includeEaBuffers must be true or false` | `<include-value includeEaBuffers="...">` is not boolean |
| `include-value includeEcpContext must be true or false` | `<include-value includeEcpContext="...">` is not boolean |
| `include-value ecpGuid is not a valid GUID` | `<include-value ecpGuid="...">` is not a valid GUID |

### Object flags and component comparisons

| Message | What to check |
| --- | --- |
| `objectFlags is not a valid flag mask` | `objectFlags` is neither a `UINT32` mask nor valid symbolic object flag tokens |
| `objectFlags must be < 0x20 and cannot set both 0x08 and 0x10` | `objectFlags` exceeds `0x1F` or combines mutually exclusive `0x08` and `0x10` |
| `processFlags is not a valid flag mask` | `processFlags` is neither a `UINT32` mask nor valid symbolic `ESP_PROCESS_CONFIG_FLAGS` tokens |
| `processFlags must be < 0x20 and cannot set both 0x08 and 0x10` | `processFlags` exceeds `0x1F` or combines mutually exclusive `0x08` and `0x10` |
| `processFlags combined with objectFlags cannot set both 0x08 and 0x10` | Merged `objectFlags \| processFlags` sets both `0x08` and `0x10` |
| `skipIfAbsent must be true or false` | `skipIfAbsent` is not boolean |
| `filter parentFlags is not a number` | `parentFlags` is neither a valid `UINT32` mask nor symbolic parent-chain flag tokens |
| `filter parentFlags must be < 0x20 and cannot set both 0x08 and 0x10` | `parentFlags` exceeds `0x1F` or combines mutually exclusive `0x08` (`ANY`) and `0x10` (`ALL`) |
| `filter parentDepth must be 1..8` | `parentDepth` is outside `1..8` |
| `<prefix>CaseSensitive / <prefix>CaseInsensitive must be true or false` | Composite sub-predicate case-sensitivity attribute is not boolean |
| `<prefix>BindingKey / LhsOffset / LhsLength / RhsOffset / RhsLength is not a number` | Composite sub-predicate numeric binding or byte-slice attribute is malformed |
| `<prefix>LhsTransforms / <prefix>RhsTransforms is invalid` | Check the transform list for the named component. |

### Collections and unknown names

| Message | What to check |
| --- | --- |
| `collection type must be integer, string, or binary` | `<collection type="...">` is not `1..3` or `integer`, `string`, `binary` |
| `collection lifetime must be 1..3` | `<collection lifetime="...">` is outside `1..3` and known lifetime names |
| `collection caseSensitive must be true or false` | `<collection caseSensitive="...">` is not boolean |
| `collection supportPatternMatch must be true or false` | `<collection supportPatternMatch="...">` is not boolean |
| `collection stringFlags must be 0..3` | `<collection stringFlags="...">` is outside `0..3` |
| `collection removeAllExisting must be true or false` | `<collection removeAllExisting="...">` is not boolean |
| `<entry> op must be add (1) or remove (2)` | `<entry op="...">` is not `1`, `2`, `add`, `remove`, or `delete` |
| `collection guid is not a valid GUID` | `<collection guid="...">` is not a valid GUID |
| `collection open must be true or false` | `<collection open="...">` is not boolean |
| `open="true" requires guid` | `<collection open="true">` omits `guid` |
| `unknown XML element <name>` | Element name is not part of the `<esptool>` schema |
| `unknown attribute '<attr>' on <element>` | Unrecognized attribute on any `<esptool>` schema element |

## Rule inventory

The [manifest](../smoke/rules.manifest.json) records 177 XML files. Each row below links to a source document and lists its event selections, actions and filter types. The action column preserves numeric zero to show where the example uses the notification default. Some examples deliberately contain invalid input. Check the rule and the [integration checks](../smoke/README.md) before using an example as policy.

The manifest hashes each XML file with LF line endings. Git enforces LF on checkout for these files.

The manifest stores a filename, SHA-256 digest, event IDs, constructor codes, comparison information, actions, a test category (`tier`) and a negative control flag. The category describes the test suite. It does not grant a WESP permission. The `event_types` list records distinct numeric IDs. For example, `monitor_create_trio_named.xml` has four rules and three IDs. `FileCreate` and `fo_create` both resolve to 2000.

Offline validation accepts all 172 `tier1` documents. Five negative fixtures fail validation. The independent `negative_control` flag describes a test condition. Use `tier` to distinguish valid documents from rejection cases.

| Fixture | First rejection |
| --- | --- |
| [fixture_collection_open_missing_guid.xml](fixture_collection_open_missing_guid.xml) | Opening an existing collection requires a GUID. |
| [fixture_process_create_process_bad_eventtype.xml](fixture_process_create_process_bad_eventtype.xml) | The numeric event attribute contains text. |
| [fixture_combinator_invalid_eventtype.xml](fixture_combinator_invalid_eventtype.xml) | The first event ID is unsupported. |
| [fixture_skip_if_absent_pipe_rejected.xml](fixture_skip_if_absent_pipe_rejected.xml) | The pipe filter does not support the requested object flags. |
| [deny_registry_object.xml](deny_registry_object.xml) | The selected event does not support the block action. |

To reproduce the inventory counts from the repository root, group the rows by test category.

```powershell
(Get-Content -Raw .\smoke\rules.manifest.json | ConvertFrom-Json).rules | Group-Object tier
```

### Action selection

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [action_allow_with_notify_queue.xml](action_allow_with_notify_queue.xml) | `2000` | `allow`, `block` | `6` |
| [action_block_with_notify_queue.xml](action_block_with_notify_queue.xml) | `2000` | `block` | `6` |
| [action_continue_rule_and_subrule.xml](action_continue_rule_and_subrule.xml) | `1000` | `continue-subrule`, `notify`, `continue-rule`, `match-subrules` | `10` |
| [action_ignore_process_create.xml](action_ignore_process_create.xml) | `1000` | `ignore`, `notify` | `10` |
| [action_no_notify_context_write.xml](action_no_notify_context_write.xml) | `2000` | `no-notify`, `notify` | `6`, `1` |

### Denial cases

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [deny_boot_load_driver_9000.xml](deny_boot_load_driver_9000.xml) | `9000` | `block` | `0` |
| [deny_file_create.xml](deny_file_create.xml) | `2000` | `deny` | `6` |
| [deny_file_create_virus.xml](deny_file_create_virus.xml) | `2000` | `deny` | `6` |
| [deny_fo_io_matrix.xml](deny_fo_io_matrix.xml) | `2002`, `2003` | `block` | `6` |
| [deny_fo_open_fileobject_deny.xml](deny_fo_open_fileobject_deny.xml) | `2001` | `deny` | `6` |
| [deny_fs_io_matrix.xml](deny_fs_io_matrix.xml) | `3000`, `3001`, `3002`, `3003`, `3004`, `3005`, `3006`, `3008` | `block` | `6` |
| [deny_ipc_vol_regcreate_accept.xml](deny_ipc_vol_regcreate_accept.xml) | `4000`, `4002`, `5000`, `6000`, `7000`, `7001` | `block` | `10`, `14`, `15`, `8` |
| [deny_multi_dll_load.xml](deny_multi_dll_load.xml) | `2000`, `2001`, `3000` | `block` | `6` |
| [deny_process_create.xml](deny_process_create.xml) | `1000` | `block` | `10` |
| [deny_reg_handle_matrix.xml](deny_reg_handle_matrix.xml) | `7002`, `7003`, `7004`, `7005`, `7006`, `7007`, `7008`, `7009`, `7010`, `7011`, `7012`, `7013`, `7014` | `block` | `8`, `0` |
| [deny_registry_create.xml](deny_registry_create.xml) | `7000` | `suppress` | `8` |
| [deny_registry_object.xml](deny_registry_object.xml) | `8000` | `deny` | `2` |

### Enforcement cases

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [enforce_fo_create_empty_cancel.xml](enforce_fo_create_empty_cancel.xml) | `2000` | `allow` | `6` |
| [enforce_fo_create_empty_rewrite.xml](enforce_fo_create_empty_rewrite.xml) | `2000` | `1` | `6` |
| [enforce_fo_create_fileobject_deny.xml](enforce_fo_create_fileobject_deny.xml) | `2000` | `deny` | `6` |
| [enforce_process_create_empty_queue_subrules.xml](enforce_process_create_empty_queue_subrules.xml) | `1000` | `1`, `match-subrules` | `10` |
| [enforce_process_create_process_deny.xml](enforce_process_create_process_deny.xml) | `1000` | `deny` | `10` |

### Property and value filters

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [filter_bind_property_process_self.xml](filter_bind_property_process_self.xml) | `1000` | `notify` | `10` |
| [filter_collection_signed_int64_and_literal_string.xml](filter_collection_signed_int64_and_literal_string.xml) | `1000` | `notify` | `10` |
| [filter_comparand_binary_writebuffer.xml](filter_comparand_binary_writebuffer.xml) | `2003` | `1` | `0`, `6` |
| [filter_comparand_byte_range.xml](filter_comparand_byte_range.xml) | `2003` | `1` | `0`, `6` |
| [filter_comparand_ea_list.xml](filter_comparand_ea_list.xml) | `3006` | `1` | `0`, `6` |
| [filter_comparand_ea_list_subop.xml](filter_comparand_ea_list_subop.xml) | `3006` | `notify` | `0`, `6` |
| [filter_comparand_ecp_list.xml](filter_comparand_ecp_list.xml) | `2000` | `1` | `0`, `6` |
| [filter_comparand_ecp_list_subop.xml](filter_comparand_ecp_list_subop.xml) | `2000` | `notify` | `0`, `6` |
| [filter_comparand_integer_transforms.xml](filter_comparand_integer_transforms.xml) | `1000` | `1` | `10` |
| [filter_comparand_mbi_subops.xml](filter_comparand_mbi_subops.xml) | `1002` | `notify` | `0`, `10` |
| [filter_comparand_memory_basic.xml](filter_comparand_memory_basic.xml) | `1002` | `1` | `0`, `10` |
| [filter_comparand_network_ip.xml](filter_comparand_network_ip.xml) | `2000` | `1` | `0`, `6` |
| [filter_comparand_network_port.xml](filter_comparand_network_port.xml) | `2000` | `1` | `0`, `6` |
| [filter_comparand_path_loadimage_1002.xml](filter_comparand_path_loadimage_1002.xml) | `1002` | `1` | `0`, `10` |
| [filter_comparand_reg_data.xml](filter_comparand_reg_data.xml) | `7003` | `1` | `0`, `8` |
| [filter_comparand_sd_subops.xml](filter_comparand_sd_subops.xml) | `2001` | `notify` | `5`, `6` |
| [filter_comparand_security_descriptor.xml](filter_comparand_security_descriptor.xml) | `2001` | `1` | `5`, `6` |
| [filter_comparand_sid.xml](filter_comparand_sid.xml) | `1000` | `1` | `12`, `10` |
| [filter_comparand_token_groups.xml](filter_comparand_token_groups.xml) | `1000` | `1` | `12`, `10` |
| [filter_comparand_token_privileges.xml](filter_comparand_token_privileges.xml) | `1000` | `1` | `12`, `10` |
| [filter_comparand_token_subops.xml](filter_comparand_token_subops.xml) | `1000` | `notify` | `12`, `10` |
| [filter_file_attributes_bitwise_ops.xml](filter_file_attributes_bitwise_ops.xml) | `2001` | `notify` | `6`, `5` |
| [filter_fo_create_access_state_subject_token.xml](filter_fo_create_access_state_subject_token.xml) | `2000` | `notify` | `0`, `12`, `6` |
| [filter_fo_create_file.xml](filter_fo_create_file.xml) | `2001` | `1` | `5`, `6` |
| [filter_fo_create_file_prop17.xml](filter_fo_create_file_prop17.xml) | `2001` | `1` | `5`, `6` |
| [filter_fo_create_fileobject_equals.xml](filter_fo_create_fileobject_equals.xml) | `2000` | `1` | `6` |
| [filter_fo_create_filestream.xml](filter_fo_create_filestream.xml) | `2000` | `1` | `7` |
| [filter_fo_open_io_base_slots.xml](filter_fo_open_io_base_slots.xml) | `2001` | `notify` | `0`, `6` |
| [filter_fo_open_skip_if_absent.xml](filter_fo_open_skip_if_absent.xml) | `2001` | `notify` | `6`, `16` |
| [filter_fo_write_byterange_bind_ops.xml](filter_fo_write_byterange_bind_ops.xml) | `2003` | `notify` | `0`, `6` |
| [filter_fo_write_io_base_slots.xml](filter_fo_write_io_base_slots.xml) | `2003` | `notify` | `0`, `6` |
| [filter_ktm_commit_ktm.xml](filter_ktm_commit_ktm.xml) | `3010` | `1` | `16` |
| [filter_mailslot_create_mailslot.xml](filter_mailslot_create_mailslot.xml) | `6000` | `1` | `15` |
| [filter_multi_process_or_registry_key_not_process.xml](filter_multi_process_or_registry_key_not_process.xml) | `1000`, `7000` | `1` | `10`, `8` |
| [filter_ob_create_desktop.xml](filter_ob_create_desktop.xml) | `8000` | `1` | `2` |
| [filter_ob_create_process_parent.xml](filter_ob_create_process_parent.xml) | `8000` | `notify` | `10` |
| [filter_ob_dup_process_parent.xml](filter_ob_dup_process_parent.xml) | `8001` | `notify` | `10` |
| [filter_pipe_create_access_state_subject_token.xml](filter_pipe_create_access_state_subject_token.xml) | `5000` | `notify` | `0`, `12`, `14` |
| [filter_pipe_create_pipe.xml](filter_pipe_create_pipe.xml) | `5000` | `1` | `14` |
| [filter_process_create_ancestors.xml](filter_process_create_ancestors.xml) | `1000` | `notify` | `10` |
| [filter_process_create_and3_process.xml](filter_process_create_and3_process.xml) | `1000` | `1` | `10` |
| [filter_process_create_and_process.xml](filter_process_create_and_process.xml) | `1000` | `1` | `10` |
| [filter_process_create_client_bool.xml](filter_process_create_client_bool.xml) | `1000` | `1` | `1`, `10` |
| [filter_process_create_command_line.xml](filter_process_create_command_line.xml) | `1000` | `1` | `10` |
| [filter_process_create_event.xml](filter_process_create_event.xml) | `2000` | `no-notify`, `notify-on-completion` | `6`, `4` |
| [filter_process_create_event_bool.xml](filter_process_create_event_bool.xml) | `1000` | `1` | `4`, `10` |
| [filter_process_create_event_time.xml](filter_process_create_event_time.xml) | `1000` | `1` | `4`, `10` |
| [filter_process_create_not_process.xml](filter_process_create_not_process.xml) | `1000` | `1` | `10` |
| [filter_process_create_parent_chain.xml](filter_process_create_parent_chain.xml) | `1000` | `notify` | `10` |
| [filter_process_create_parent_depth2.xml](filter_process_create_parent_depth2.xml) | `1000` | `notify` | `10` |
| [filter_process_create_process_collection.xml](filter_process_create_process_collection.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_collection_binary.xml](filter_process_create_process_collection_binary.xml) | `1000` | `continue-rule`, `1` | `10` |
| [filter_process_create_process_collection_integer.xml](filter_process_create_process_collection_integer.xml) | `1000` | `1` | `10`, `12` |
| [filter_process_create_process_collection_named.xml](filter_process_create_process_collection_named.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_implicit_and.xml](filter_process_create_process_implicit_and.xml) | `1000` | `1` | `10`, `1` |
| [filter_process_create_process_ntpath.xml](filter_process_create_process_ntpath.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_ntpath_labeled.xml](filter_process_create_process_ntpath_labeled.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_ntpath_ne.xml](filter_process_create_process_ntpath_ne.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_ntpath_neg.xml](filter_process_create_process_ntpath_neg.xml) | `1000` | `1` | `10` |
| [filter_process_create_process_pattern.xml](filter_process_create_process_pattern.xml) | `1000` | `1` | `10` |
| [filter_process_create_token.xml](filter_process_create_token.xml) | `1000` | `1` | `12`, `10` |
| [filter_process_create_xor_process.xml](filter_process_create_xor_process.xml) | `1000` | `1` | `10` |
| [filter_reg_create_or3_registry_key.xml](filter_reg_create_or3_registry_key.xml) | `7000` | `1` | `8` |
| [filter_reg_create_or_registry_key.xml](filter_reg_create_or_registry_key.xml) | `7000` | `1` | `8` |
| [filter_reg_create_registry_key_ntpath.xml](filter_reg_create_registry_key_ntpath.xml) | `7000` | `1` | `8` |
| [filter_reg_delete_registry_key_object.xml](filter_reg_delete_registry_key_object.xml) | `7002` | `1` | `9`, `8` |
| [filter_reg_open_actor_parent.xml](filter_reg_open_actor_parent.xml) | `7001` | `notify` | `8`, `10` |
| [filter_thread_create_thread.xml](filter_thread_create_thread.xml) | `1` | `1` | `11`, `10` |
| [filter_vol_fsctl_disk.xml](filter_vol_fsctl_disk.xml) | `4002` | `1` | `3`, `10` |
| [filter_vol_fsctl_volume.xml](filter_vol_fsctl_volume.xml) | `4002` | `1` | `13`, `10` |

### Invalid inputs and rejection cases

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [fixture_collection_open_missing_guid.xml](fixture_collection_open_missing_guid.xml) | `1000` | `1` | - |
| [fixture_combinator_invalid_eventtype.xml](fixture_combinator_invalid_eventtype.xml) | `12`, `30`, `1` | `0`, `default` | `5`, `10`, `9` |
| [fixture_process_create_process_bad_eventtype.xml](fixture_process_create_process_bad_eventtype.xml) | `not-a-number` | `1` | `10` |
| [fixture_skip_if_absent_pipe_rejected.xml](fixture_skip_if_absent_pipe_rejected.xml) | `5000` | `notify` | `14` |

### Event modifications

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [modify_fs_query_open_veto_binding.xml](modify_fs_query_open_veto_binding.xml) | `3007` | `1` | `6` |
| [modify_ob_create_handle_strip_access.xml](modify_ob_create_handle_strip_access.xml) | `8000` | `1` | `2` |
| [modify_ob_duplicate_handle_strip_access.xml](modify_ob_duplicate_handle_strip_access.xml) | `8001` | `1` | `2` |

### Notification and query examples

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [monitor_boot_load_driver.xml](monitor_boot_load_driver.xml) | `9000` | `1` | `0` |
| [monitor_context_ops_1_to_5.xml](monitor_context_ops_1_to_5.xml) | `2000` | `no-notify`, `notify` | `6`, `1` |
| [monitor_context_transforms_and_types.xml](monitor_context_transforms_and_types.xml) | `2000` | `no-notify`, `notify` | `6`, `1` |
| [monitor_create_trio.xml](monitor_create_trio.xml) | `1000`, `2000`, `7000` | `1` | - |
| [monitor_create_trio_action0.xml](monitor_create_trio_action0.xml) | `1000`, `2000`, `7000` | `0` | - |
| [monitor_create_trio_named.xml](monitor_create_trio_named.xml) | `ProcessCreate`, `FileCreate`, `fo_create`, `RegCreateKey` | `0` | - |
| [monitor_file_create_notify.xml](monitor_file_create_notify.xml) | `2000` | `0` | - |
| [monitor_fo_cleanup.xml](monitor_fo_cleanup.xml) | `2004` | `1` | - |
| [monitor_fo_create.xml](monitor_fo_create.xml) | `2000` | `0` | - |
| [monitor_fo_create_query_file.xml](monitor_fo_create_query_file.xml) | `2001` | `0` | - |
| [monitor_fo_create_query_fileobject.xml](monitor_fo_create_query_fileobject.xml) | `2000` | `0` | - |
| [monitor_fo_create_query_filestream.xml](monitor_fo_create_query_filestream.xml) | `2001` | `0` | - |
| [monitor_fo_create_query_stream.xml](monitor_fo_create_query_stream.xml) | `2001` | `0` | - |
| [monitor_fo_open.xml](monitor_fo_open.xml) | `2001` | `1` | - |
| [monitor_fo_read.xml](monitor_fo_read.xml) | `2002` | `1` | - |
| [monitor_fo_write.xml](monitor_fo_write.xml) | `2003` | `1` | - |
| [monitor_fs_dir.xml](monitor_fs_dir.xml) | `3004` | `1` | - |
| [monitor_fs_fsctl.xml](monitor_fs_fsctl.xml) | `3005` | `1` | - |
| [monitor_fs_ktm.xml](monitor_fs_ktm.xml) | `3000`, `3001`, `3002`, `3003`, `3004`, `3005`, `3006`, `3007`, `3008`, `3009`, `3010`, `3011` | `0` | `6` |
| [monitor_fs_lock.xml](monitor_fs_lock.xml) | `3008` | `1` | - |
| [monitor_fs_queryinfo.xml](monitor_fs_queryinfo.xml) | `3001` | `1` | - |
| [monitor_fs_queryopen.xml](monitor_fs_queryopen.xml) | `3007` | `1` | - |
| [monitor_fs_section.xml](monitor_fs_section.xml) | `3000` | `1` | - |
| [monitor_fs_security.xml](monitor_fs_security.xml) | `3003` | `1` | - |
| [monitor_fs_setea.xml](monitor_fs_setea.xml) | `3006` | `1` | - |
| [monitor_fs_setinfo.xml](monitor_fs_setinfo.xml) | `3002` | `1` | - |
| [monitor_fs_unlock.xml](monitor_fs_unlock.xml) | `3009` | `1` | - |
| [monitor_include_value_ecp_remoteclient.xml](monitor_include_value_ecp_remoteclient.xml) | `2000` | `notify` | `6` |
| [monitor_include_value_reg_olddata.xml](monitor_include_value_reg_olddata.xml) | `7003` | `notify` | `8` |
| [monitor_ktm_commit.xml](monitor_ktm_commit.xml) | `3010` | `1` | - |
| [monitor_ktm_commit_query_ktm.xml](monitor_ktm_commit_query_ktm.xml) | `3010` | `0` | - |
| [monitor_ktm_rollback.xml](monitor_ktm_rollback.xml) | `3011` | `1` | - |
| [monitor_leftover_families.xml](monitor_leftover_families.xml) | `2001`, `3006`, `5000` | `1`, `0` | - |
| [monitor_mailslot_create_query_mailslot.xml](monitor_mailslot_create_query_mailslot.xml) | `6000` | `0` | - |
| [monitor_ob_create_query_desktop.xml](monitor_ob_create_query_desktop.xml) | `8000` | `0` | - |
| [monitor_ob_dup.xml](monitor_ob_dup.xml) | `8001` | `1` | - |
| [monitor_pipe_create_query_pipe.xml](monitor_pipe_create_query_pipe.xml) | `5000` | `0` | - |
| [monitor_pipe_mailslot.xml](monitor_pipe_mailslot.xml) | `5000`, `6000` | `0` | - |
| [monitor_process_create.xml](monitor_process_create.xml) | `1000` | `0` | - |
| [monitor_process_create_query_client.xml](monitor_process_create_query_client.xml) | `1000` | `0` | - |
| [monitor_process_create_query_event.xml](monitor_process_create_query_event.xml) | `1000` | `0` | - |
| [monitor_process_create_query_process.xml](monitor_process_create_query_process.xml) | `1000` | `0` | - |
| [monitor_process_create_query_process_token.xml](monitor_process_create_query_process_token.xml) | `1000` | `0` | - |
| [monitor_process_create_query_token.xml](monitor_process_create_query_token.xml) | `1000` | `0` | - |
| [monitor_process_create_type0.xml](monitor_process_create_type0.xml) | `1000` | `1` | `0` |
| [monitor_process_fo_reg_mixed.xml](monitor_process_fo_reg_mixed.xml) | `1001`, `1002`, `2001`, `2003`, `2004`, `7001`, `7003`, `7010` | `0` | `10`, `6`, `8` |
| [monitor_process_loadimage.xml](monitor_process_loadimage.xml) | `1002` | `1` | - |
| [monitor_process_terminate.xml](monitor_process_terminate.xml) | `1001` | `1` | - |
| [monitor_reg_create.xml](monitor_reg_create.xml) | `7000` | `0` | - |
| [monitor_reg_create_query_registry.xml](monitor_reg_create_query_registry.xml) | `7000` | `0` | - |
| [monitor_reg_delete.xml](monitor_reg_delete.xml) | `7002` | `1` | - |
| [monitor_reg_delete_query_registry_key_object.xml](monitor_reg_delete_query_registry_key_object.xml) | `7002` | `0` | - |
| [monitor_reg_deletevalue.xml](monitor_reg_deletevalue.xml) | `7004` | `1` | - |
| [monitor_reg_enumkey.xml](monitor_reg_enumkey.xml) | `7013` | `1` | - |
| [monitor_reg_enumvalue.xml](monitor_reg_enumvalue.xml) | `7014` | `1` | - |
| [monitor_reg_load.xml](monitor_reg_load.xml) | `7012` | `1` | - |
| [monitor_reg_open.xml](monitor_reg_open.xml) | `7001` | `1` | - |
| [monitor_reg_querykey.xml](monitor_reg_querykey.xml) | `7009` | `1` | - |
| [monitor_reg_queryvalue.xml](monitor_reg_queryvalue.xml) | `7010` | `1` | - |
| [monitor_reg_remainder.xml](monitor_reg_remainder.xml) | `7002`, `7004`, `7005`, `7006`, `7007`, `7008`, `7009`, `7010`, `7011`, `7012`, `7013`, `7014` | `1` | `8` |
| [monitor_reg_rename.xml](monitor_reg_rename.xml) | `7005` | `1` | - |
| [monitor_reg_replace.xml](monitor_reg_replace.xml) | `7006` | `1` | - |
| [monitor_reg_restore.xml](monitor_reg_restore.xml) | `7007` | `1` | - |
| [monitor_reg_save.xml](monitor_reg_save.xml) | `7011` | `1` | - |
| [monitor_reg_setsec.xml](monitor_reg_setsec.xml) | `7008` | `1` | - |
| [monitor_reg_setvalue.xml](monitor_reg_setvalue.xml) | `7003` | `1` | - |
| [monitor_thread_handle.xml](monitor_thread_handle.xml) | `1`, `2`, `3`, `8000`, `8001` | `0` | - |
| [monitor_thread_start.xml](monitor_thread_start.xml) | `2` | `1` | - |
| [monitor_thread_start_query_thread.xml](monitor_thread_start_query_thread.xml) | `2` | `0` | - |
| [monitor_thread_terminate.xml](monitor_thread_terminate.xml) | `3` | `1` | - |
| [monitor_vol_dismount.xml](monitor_vol_dismount.xml) | `4001` | `1` | - |
| [monitor_vol_fsctl_query_disk.xml](monitor_vol_fsctl_query_disk.xml) | `4002` | `0` | - |
| [monitor_vol_fsctl_query_volume.xml](monitor_vol_fsctl_query_volume.xml) | `4002` | `0` | - |
| [monitor_vol_mount.xml](monitor_vol_mount.xml) | `4000` | `1` | - |
| [monitor_volume_set.xml](monitor_volume_set.xml) | `4000`, `4001`, `4002` | `0` | - |

### Persistent rules

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [persist_boot_session_notify.xml](persist_boot_session_notify.xml) | `1000` | `no-notify` | `10` |
| [persist_process_create_empty_deny.xml](persist_process_create_empty_deny.xml) | `1000` | `block` | `10` |

### Query recipes

| File | Event | Action | Filter type |
| --- | --- | --- | --- |
| [recipe_mprtp_pipe_create_empty_fo_open_fileobject_pipe.xml](recipe_mprtp_pipe_create_empty_fo_open_fileobject_pipe.xml) | `5000`, `2001` | `1` | `14`, `6` |
