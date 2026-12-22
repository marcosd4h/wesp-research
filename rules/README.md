# Esptool XML Rule Document Specification and Reference

`rules/` contains 177 UTF-8 XML rule documents consumed by `esptool`. `EspSession::InstallRules` (`esptool/src/esp/EspRuleInstall.cpp`) compiles rule descriptors from XML elements and attributes rather than from file names. Leaf file names encode the role, event domain, filter constructor, and qualifier for test automation and lookup.

`smoke/rules.manifest.json` indexes all 177 XML files (`"count": 177`) with SHA-256 digests, event IDs, filter constructors, comparison types, actions, permission tiers, and negative-control flags. Both `esptool_tests.exe` (`*CorpusXmlValidation*` and `*ManifestSha256*`) and `smoke/Run-EsptoolSmoke.ps1` validate 100% of the corpus against this manifest.

## Consumption Model and CLI Session Contracts

`ParseRuleFile` and `ParseRuleText` (`esptool/src/model/RuleParser.cpp`) parse UTF-8 XML via Windows XmlLite (`IXmlReader`) inside a multithreaded COM apartment (`COINIT_MULTITHREADED`, managed by `UniqueComApartment` in `esptool/src/util/UniqueWin.h`, which also accepts `RPC_E_CHANGED_MODE` when the calling thread already owns a COM apartment). Static CLI and XML grammar validation runs in `ValidateUsageBeforeHop` (`esptool/src/cli/Commands.cpp`) before any worker process launch, returning exit code `2` on invalid flags, malformed GUIDs, or XML parse errors.

Commands that consume XML rule documents:

| Command | Rule Input Form | Queue Allocation and Delivery | Installation and Exit Contract |
|---|---|---|---|
| `rules` | `--rules <path>` | Allocates a queue via `DocumentRequiredQueueLifetime` only when at least one rule requires one (`Action 1`, `Action 2`, `Action 5` or `6` with `notify="true"`, or `Action 7` referencing a queued subrule) | Submits top-level rules via `EspUpdateRules`, holds for `--duration <ms>`, and exits `0` only on `InstallStatus::Complete` |
| `monitor` | `--rules <path>` | Same queue allocation and `--iocp` / `--state-callback <memPct:recPct>` / `--clear-queue` options as `rules` | Requires `InstallStatus::Complete`; pumps notifications and exits `0` on `>= 1` notification by default (`1` on timeout or error) |
| `persist-rules` | `--rules <path>` | Allocates an `ESP_EVENT_QUEUE_LIFETIME_PERSISTED` (`3`) queue when any rule is queue-backed | Requires Tier 0 permission; promotes rules with lifetime `< 4` to `ESP_RULE_LIFETIME_PERSISTED` (`3`) while preserving `ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` (`4`), leaves the client registered on disconnect, and exits `0` when `>= 1` persisted or early-boot rule ID is enumerated |
| `query --from-notify` | Optional `--rules <path>` | Auto-generates a scoped notification rule when `--rules` is omitted | Installs the rule document, triggers or awaits a matching event, and decodes queried `ESP_PROPERTY` entries (33 `ESP_VARIANT_TYPE` layouts) from the notification |
| `refs <kind> --from-notify` | Optional `--rules <path>` | Same notification-driven session preparation as `query --from-notify` | Extracts the live `ESP_EVENT_OBJECT` from a delivered notification, mints an `ESP_EVENT_OBJECT_REFERENCE` via `EspCreateEventObjectReference`, and runs optional `--duplicate`, `--properties`, `--supported`, `--context-set`, and `--context-enum` operations |
| `ipc rules`, `ipc persist-rules`, `ipc monitor` | `--rules <path>` or positional `<path>` | Executed inside the protected service hosting `\\.\pipe\esptool` (or `--pipe <name>`) | Reads and pre-validates the XML file locally via `ParseRuleText`, transmits raw UTF-8 XML bytes over the byte-mode named pipe, and compiles and installs the document inside the `ProtectedService` context |

Flag-specific installation and exit-code behavior:

- **`rules` submission flags**: Uses `ADD = 1` by default, or `ADD_OR_REPLACE = 2` with `--add-or-replace`, plus flag `0x1` (`REMOVE_ALL_EXISTING`) when `--replace-all` is set. During `--duration <ms>`, notifications pump via callback or via the 3-argument `EspConnectEventQueueWithIocp` when `--iocp` is set.
- **`monitor` notification count flags**: `--expect-zero` exits `0` only when zero notifications arrive (`1` otherwise); `--allow-zero` exits `0` unconditionally after a clean pump. `--expect-zero` and `--allow-zero` are mutually exclusive.

Standalone rule-ID lifecycle mutations do not require an XML file: `rules --guid <client-guid> --remove-rule|--enable-rule|--disable-rule <rule-guid[,...]>`, `delete-rule`, `enable-rule`, `disable-rule`, and `remove-rules [--guid <client-guid>] [--lifetime 1..4]` reattach to an existing client via `EspConnectClient` and submit 24-byte `ESP_RULE_UPDATE_ENTRY` records (`UpdateType 3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE`).

Token security attribute mutation (`WESP://Permission`, `WESP_CLAIMS_V1`, `Flags = 0x41`) requires `NT AUTHORITY\SYSTEM` with `SeTcbPrivilege` only when stamping or clearing token claims. On test-signing Insider builds (Build 29712), non-PPL sessions default to `--no-provision` unless provisioning is explicitly requested. On retail (`!testsigning`) hosts, `wesp.sys` (`ClientManager::handle_connect_request`) and `ValidateRetailMviGate` enforce `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`. Retail **Tier 0** (`Full`, `Permissions == 2`) sessions require the Microsoft Virus Initiative client GUID prefix (`--mvi-guid`), while retail **Tier 1** (`Restricted`, `Permissions == 1`) and unattributed sessions forbid it.

When `<client>` is omitted, `esptool` defaults to client name `esptool`, Filter Manager altitude `385000` (`esptool/src/esp/EspCore.h`), and a fresh random `GUID` (`CoCreateGuid`). When `EspRegisterClient` returns `0x800700B7` (`ERROR_ALREADY_EXISTS`), `EspSession` retries up to 32 times, incrementing the numeric altitude by 10 per attempt (probing `385010` through `385310`).

## XmlLite Parser Architecture and Grammar Rules

`DocumentParser` in `esptool/src/model/RuleParser.cpp` validates structure, numeric ranges, and symbolic tokens strictly, rejecting unknown tokens and invalid combinations without silent fallback.

### Document Boundaries and Resource Ceilings

- **Root element**: The first element must be `<esptool>`. Any other root element fails with `"root element must be <esptool> (line N)"`.
- **File size ceiling**: `ParseRuleFile` rejects files exceeding 64 MiB (67,108,864 bytes) with `"rule file size is out of bounds"`.
- **Combinator nesting ceiling**: Boolean combinator recursion (`<and>`, `<or>`, `<xor>`, `<not>`) is bounded to a maximum nesting depth of 16. Exceeding 16 nested combinators fails with `"filter nesting is too deep (line N)"`.
- **UTF-16 string ceiling**: Filter string values and context-key string payloads are bounded to `0x7FFF` wide characters (65,534 UTF-16 bytes) by `ComparandArena::TryStoreUnicodeString` (`esptool/src/esp/EspComparandEncode.h`).

### Identifier Normalization and Case Rules

- **Element and attribute names**: XmlLite local names are converted to ASCII lowercase (`text::ToLowerAscii`). Attribute names are case-insensitive (`eventType` and `eventtype`, `notifyOnCompletion` and `notifyoncompletion`, `comparisonType` and `comparisontype` parse identically).
- **Normalized symbolic tokens**: Symbolic lookups for `event`, `action`, `type` (filter constructor), `property`, `comparisonType` / `comparand`, `field`, and `scope` use `EqualsIdentifierNormalized` (`esptool/src/esp/EspFilterSchema.h`), which strips ASCII underscores (`_`) and hyphens (`-`) and compares alphanumeric characters case-insensitively. As a result, `IMAGE_FILE_NT_PATH`, `image_file_nt_path`, `image-file-nt-path`, and `imageFileNtPath` resolve to the same property ID.
- **Literal operand preservation**: `<filter value="...">`, `<context-write value="...">`, and `<entry>` text preserve original character casing so case-sensitive comparisons (`caseSensitive="true"`) and binary/SDDL decoders receive unmodified text.
- **Self-closing tags**: XmlLite reports `IsEmptyElement() == TRUE` on self-closing elements (`<rule .../>`, `<filter .../>`, `<collection .../>`, `<entry/>`) without emitting `XmlNodeType_EndElement`; `DocumentParser` finalizes self-closing nodes immediately.

### Element Hierarchy Constraints

- `<esptool>` is the document root and may contain `<client>`, `<collections>`, `<collection>`, `<rules>` (optional grouping wrapper), and `<rule>`.
- `<rule>` cannot nest inside `<rule>`.
- `<collections>` and `<collection>` must appear outside `<rule>`.
- `<entry>` must appear directly inside `<collection>`.
- `<subrule>`, `<modify>`, `<bind-property>`, `<context-write>`, `<include-value>`, `<query>`, `<filter>`, `<and>`, `<or>`, `<xor>`, and `<not>` must appear inside `<rule>`.
- Unknown XML elements and unrecognized XML attributes are rejected (`unknown XML element <name>` and `unknown attribute '<attr>' on <element>`).

### Complete Parser Error Catalog

Element and attribute validation failures append `" (line N)"` via `MakeError`. File I/O, COM, stream, and EOF checks emit unnumbered messages. Every error string produced by `esptool/src/model/RuleParser.cpp` is listed below:

| Error String | Trigger Condition |
|---|---|
| `rule file path is empty` | `ParseRuleFile` received an empty path string |
| `could not open the rule file: <Win32ErrorCode>` | `CreateFileW` failed to open the XML path |
| `rule file size is out of bounds` | `GetFileSizeEx` failed, returned a negative size, or exceeded 64 MiB |
| `could not read the rule file: <Win32ErrorCode>` | `ReadFile` failed while reading the XML file |
| `COM initialization failed` | `CoInitializeEx(nullptr, COINIT_MULTITHREADED)` failed with an HRESULT other than `RPC_E_CHANGED_MODE` |
| `could not create an input stream for the rule document` | `SHCreateMemStream` returned `NULL` |
| `could not create the XML reader` | `CreateXmlReader` failed to instantiate `IXmlReader` |
| `could not bind the rule document to the XML reader` | `IXmlReader::SetInput` failed |
| `the rule document is empty` | Reader reached EOF without encountering any root element |
| `the XML document is not well formed` | `IXmlReader::Read` terminated with an XML syntax error (`HRESULT != S_FALSE`) |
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
| `filter nesting is too deep` | Combinator stack depth reached 16 |
| `mismatched </and>` | Closing combinator tag encountered with an empty combinator stack (same pattern for `</or>`, `</xor>`, `</not>`) |
| `client guid is not a valid GUID` | `<client guid="...">` is not 32 hexadecimal digits (with optional braces and hyphens) |
| `rule id is not a valid GUID` | `<rule id="...">` is not a valid GUID |
| `rule orderGroup is not a number` | `<rule orderGroup="...">` is not a `UINT64` integer |
| `rule eventType is not a number` | `<rule eventType="...">` is not a `UINT32` decimal or `0x` hex integer |
| `unknown rule event name: <name>` | `<rule event="...">` (with `eventType` omitted) does not match any of the 47 `EventSchema` names or corpus aliases |
| `rule lifetime must be client-session (transient), boot-session, persisted (persistent), or persisted-early-boot` | `<rule lifetime="...">` is outside `1..4` and known lifetime tokens |
| `rule flags is not a number` | `<rule flags="...">` is not a `UINT32` integer |
| `rule disabled must be true or false` | `<rule disabled="...">` is not `true`, `false`, `1`, or `0` |
| `rule notifyOnCompletion must be true or false` | `<rule notifyOnCompletion="...">` is not boolean |
| `rule notify must be true or false` | `<rule notify="...">` is not boolean |
| `rule subrule must be true or false` | `<rule subrule="...">` is not boolean |
| `rule action is not a number or a known action name` | `<rule action="...">` is neither an unsigned integer nor a recognized `ESP_RULE_ACTION` token |
| `rule selector is not a number` | `<rule selector="...">` is not a `UINT32` integer |
| `rule modifier is not a number` | `<rule modifier="...">` is not a `UINT32` integer |
| `rule modifyKind is not a number` | `<rule modifyKind="...">` is not a `UINT32` integer |
| `rule disposition must be access_denied, not_found, virus, bad_image, bad_image_boot_critical, or a number 1..5` | `<rule disposition="...">` or `<rule reason="...">` is outside `1..5` and known block-reason tokens |
| `filter type is not a number` | `<filter type="...">` is neither an `INT32` integer nor a recognized constructor name |
| `filter comparand 0 (NONE) is not valid` | `<filter comparand="0">` specified (`ESP_COMPARISON_TYPE_NONE` / operator `0` is invalid) |
| `filter comparand is not a number` | `<filter comparand="...">` is neither an `INT32` integer nor a recognized `ESP_COMPARISON_TYPE` name |
| `filter comparisonType must be 1..18` | Numeric `<filter comparisonType="...">` is `0` or `> 18` |
| `filter comparisonType is not recognized` | Symbolic `<filter comparisonType="...">` does not match `ESP_COMPARISON_TYPE` `1..18` |
| `filter operand is not a number` | `<filter operand="...">` is not a `UINT64` integer |
| `filter property is not a number` | `<filter property="...">` is not an integer, `context:<key>` (`0..0x7FFFFFFF`), or a valid symbolic property name for `type` |
| `filter caseSensitive must be true or false` | `<filter caseSensitive="...">` is not boolean |
| `filter caseInsensitive must be true or false` | `<filter caseInsensitive="...">` is not boolean |
| `filter bindingKey is not a number` | `<filter bindingKey="...">` is not a `UINT64` integer |
| `filter lhsTransforms is invalid` | `<filter lhsTransforms="...">` or `lhsTransform` failed `ParseNumericalTransformSpecs` |
| `filter rhsTransforms is invalid` | `<filter rhsTransforms="...">` or `rhsTransform` failed `ParseNumericalTransformSpecs` |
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
| `query kind is required` | `<query>` omits `kind` |
| `query kind is not recognized` | `<query kind="...">` is rejected by `SupportExportForKind` |
| `query properties must be unsigned integers` | `<query properties="...">` contains `0` or an unrecognized token |
| `query context must be set, enum, or both` | `<query context="...">` contains a token other than `set` or `enum` |
| `modify type must be ob-create, ob-duplicate, fo-create, or fs-query-open` | `<modify type="...">` does not resolve to `ESP_EVENT_MODIFY_TYPE` `1..4` |
| `modify shouldVetoBinding must be true or false` | `<modify shouldVetoBinding="...">` is not boolean |
| `modify accessToSet is not a number` | `<modify accessToSet="...">` is not `UINT32` |
| `modify accessToClear is not a number` | `<modify accessToClear="...">` is not `UINT32` |
| `modify accessToSet and accessToClear bits must be disjoint` | `(accessToSet & accessToClear) != 0` |
| `bind-property requires a numeric key` | `<bind-property>` omits both a valid `UINT64` `key`/`bindingKey` and (for `ByteRange`) `lengthKey` |
| `bind-property lengthKey is not a number` | `<bind-property lengthKey="...">` is not `UINT64` |
| `bind-property lengthKey requires field` | `<bind-property lengthKey="...">` omits `field` |
| `bind-property cannot specify both field and property` | `<bind-property>` specifies both `field` and `property` |
| `bind-property dataType must be integer, string, or binary` | `<bind-property dataType="...">` is not `1..3` or `integer`, `string`, `binary` |
| `bind-property property is invalid` | `<bind-property property="...">` is `0` or fails `ParsePropertyToken` |
| `bind-property requires property or field` | `<bind-property>` omits both `property` and `field` |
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
| `<prefix>LhsTransforms / <prefix>RhsTransforms is invalid` | Composite sub-predicate numerical transform list failed `ParseNumericalTransformSpecs` |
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

## Rule Descriptor ABI and Core Rule Schema

### Document Root and Client Element (`<esptool>`, `<client>`)

```xml
<?xml version="1.0" encoding="utf-8"?>
<esptool>
	<client name="esptool-example" altitude="385000" guid="{a1b2c3d4-e5f6-7890-1234-56789abcdef0}"/>
	<collections>
		<!-- Optional collection definitions -->
	</collections>
	<rules>
		<!-- Rule definitions -->
	</rules>
</esptool>
```

`<client>` populates the 32-byte `ClientRegisterDescriptor` (`+0 GUID id`, `+16 const wchar_t* name`, `+24 const wchar_t* altitude`) passed to `EspRegisterClient`:

| Attribute | Type | Default | Semantics |
|---|---|---|---|
| `name` | String | `esptool` | Client name registered with `wesp.sys` (non-empty required for persisted clients) |
| `altitude` | String | `385000` | Filter Manager altitude string (`328000` in Microsoft Defender `MpRtp` parity recipes) |
| `guid` | GUID | `GUID_NULL` | Explicit 16-byte client `GUID`; when omitted, `esptool` generates a random `GUID` via `CoCreateGuid` (or stamps `Data1 = 0x4D564900` when `--mvi-guid` is requested) |

### Binary `ESP_RULE_DESCRIPTOR` Layout (1,128-Byte ABI)

Each `<rule>` compiles into an `ESP_RULE_DESCRIPTOR` (1,128 ABI bytes; `RuleDescriptor` in `esptool/src/esp/EspRuleAbi.h` allocates 1,152 zero-initialized bytes) passed to `EspCreateRule`:

| Offset | Size | Official `esptypes.h` Field | XML Source and Constraints |
|---|---|---|---|
| `+0` | 16 | `GUID RuleId` | `id="{...}"`; `GUID_NULL` auto-generates a random `GUID` via `UuidCreate` inside `espclient.dll` (retrievable via `EspGetRuleId` after `EspCreateRule`) |
| `+16` | 8 | `UINT64 OrderGroup` | `orderGroup="..."` (default `100`); ascending intra-client evaluation precedence (lower `OrderGroup` runs first; ignored on subrules) |
| `+24` | 4 | `ESP_RULE_LIFETIME Lifetime` | `lifetime="..."` or `modifier="..."` (`1..4`) |
| `+28` | 4 | `ESP_RULE_FLAGS RuleFlags` | `flags="..."`, `disabled="true"` (`0x1`), `notifyOnCompletion="true"` (`0x2`) |
| `+32` | 4 | `ESP_EVENT_TYPE EventType` | `eventType="..."` or `event="..."` (`+36..+39` is 4 bytes of alignment padding) |
| `+40` | 64 | `RuleConfig.EventConfig` | `+40 Filter`, `+48 ContextConfig` (16B), `+64 PropertiesCount`, `+72 Properties`, `+80 BindingsCount`, `+88 Bindings`, `+96 EventTypeConfig*` (`ESP_<EVENT>_CONFIG*`) |
| `+104` | 56 | `RuleConfig.ClientConfig` | `+104 Filter`, `+112 ContextConfig` (16B), `+128 PropertiesCount`, `+136 Properties`, `+144 BindingsCount`, `+152 Bindings` |
| `+160` | 520 | `RuleConfig.CurrentThreadConfig` | Actor `ESP_THREAD_CONFIG` (`PsGetCurrentThread`, including nested thread `TokenConfig` at `+224`) |
| `+680` | 392 | `RuleConfig.CurrentProcessConfig` | Actor `ESP_PROCESS_CONFIG` (`PsGetCurrentProcess`, including nested primary `TokenConfig` at `+744` and `ParentProcessConfig*` at `+1064`) |
| `+1072` | 16 | `RuleConfig.ExtensionsCount` / `Extensions` | `0` (`+1072`) and `nullptr` (`+1080`) on Build 29712 |
| `+1088` | 16 | `ESP_EVENT_MODIFY EventModify` | `+1088 Type` (`0..4`), `+1092 DataSize` (`0`, `4`, or `16`), `+1096 Data` (`const void*`) |
| `+1104` | 4 | `ESP_RULE_ACTION Action` | `action="..."` or `selector="..."` (`1..9`; XML `action="0"` normalizes to `1` before `EspCreateRule`, while raw `0` or `>= 10` is rejected with `0x80070057`; `+1108` is 4B pad) |
| `+1112` | 16 | `u` (`Notify`, `NotifyOnCompletion`, `Allow`, `Block`, `MatchSubrules`) | `Action 1, 2`: mandatory `ESP_EVENT_QUEUE` at `+1112`; `Action 6`: optional `ESP_EVENT_QUEUE` at `+1112`; `Action 5`: `ESP_BLOCK_REASON` (`1..5`) at `+1112` and optional `ESP_EVENT_QUEUE` at `+1120`; `Action 7`: `UINT32 SubrulesCount` (`>= 1`) at `+1112` and `ESP_RULE* Subrules` at `+1120` |

### `<rule>` Attributes (Symbolic and Numeric)

```xml
<rule name="block-with-notify" id="{70200001-0000-4000-8000-000000000001}"
	orderGroup="10" event="FoCreate" eventType="2000"
	lifetime="client-session" disabled="false" notifyOnCompletion="false"
	action="block" notify="true" disposition="access_denied">
	<filter type="fileobject" property="NORMALIZED_NT_PATH" op="eq"
		value="$nt:C:\tools\esptool-deny\target.txt"/>
</rule>
```

| Attribute | Type | Default | Semantics |
|---|---|---|---|
| `name` | String | `""` | Diagnostic step label and `<subrule ref="...">` lookup target |
| `id` | GUID | `GUID_NULL` | Explicit `RuleId` written at `+0`; enables deterministic `--remove-rule`, `--enable-rule`, and `--disable-rule` updates |
| `orderGroup` | `UINT64` | `100` | Intra-client evaluation order written at `+16` |
| `eventType` | `UINT32` | From `event` | Sparse `ESP_EVENT_TYPE` integer; takes precedence when both `eventType` and `event` are present |
| `event` | String | `""` | Symbolic event name resolved across all 47 `EventSchema` entries and 15 corpus aliases (across 11 events) when `eventType` is omitted |
| `lifetime` | Token or `1..4` | `client-session` (`1`) | `ESP_RULE_LIFETIME` (`1..4`); see [Rule Lifetimes](#rule-lifetimes-esp_rule_lifetime-14-and-queue-escalation) below |
| `flags` | `UINT32` | `0` | Raw `ESP_RULE_FLAGS` bitmask at `+28` |
| `disabled` | Boolean | `false` | Sets or clears `0x1` (`ESP_RULE_FLAGS_DISABLED`) in `flags` |
| `notifyOnCompletion` | Boolean | `false` | Sets or clears `0x2` (`ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION`) in `flags` |
| `action` | Token or `UINT32` | `1` (`notify`) | `ESP_RULE_ACTION` (`1..9`); numeric `0` normalizes to `1` (`NOTIFY`) |
| `notify` | Boolean | `false` | Attaches the session `ESP_EVENT_QUEUE` to `u.Block.AsyncEventQueue` (`+1120` on `Action 5`) or `u.Allow.AsyncEventQueue` (`+1112` on `Action 6`) |
| `subrule` | Boolean | `false` | Marks the rule as a child subrule excluded from top-level `EspUpdateRules` `ADD` entries |
| `blockReason` / `disposition` / `reason` | Token or `1..5` | `3` (or `4` on `9000`) | `ESP_BLOCK_REASON` (`1..5`) written to `+1112` on `Action 5` (precedence: `blockReason` > `disposition` > `reason`) |
| `selector` | `UINT32` | Unset | Low-level action selector override; if paired with a symbolic `action`, both must resolve to the same `1..9` code or installation returns an error |
| `modifier` | `UINT32` | Unset | Low-level override for `RuleDescriptor.lifetime` (`+24`) |
| `modifyKind` | `UINT32` | Unset | Low-level numeric override for `EventModify.Type` (`+1088`) |

### Symbolic Event Resolution (`event`)

When `eventType` is omitted, `ResolveEventTypeByName` (`esptool/src/esp/EspEventSchema.h`) resolves `event` strictly across:

- Official SDK enumerators (`ESP_EVENT_TYPE_PROCESS_CREATE`, `ESP_EVENT_TYPE_FO_CREATE`, through `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`, plus `ESP_EVENT_TYPE_NONE` resolving to `0`).
- Canonical `PascalCase` and `snake_case` names for all 46 active events (`ThreadCreate` / `thread_create` through `BootLoadDriver` / `boot_load_driver`, normalized across `_` and `-`).
- Corpus shorthand aliases: `LoadImage` and `ImageLoad` (`1002`), `FileCreate` (`2000`), `FileOpen` (`2001`), `FileRead` (`2002`), `FileWrite` (`2003`), `FileCleanup` (`2004`), `FsQueryOpen` and `FileQueryOpen` (`3007`), `FsLock` and `FileLock` (`3008`), `FsUnlock` and `FileUnlock` (`3009`), `KtmCommit` (`3010`), and `KtmRollback` (`3011`).

Unknown `event` strings never fall back to `0`; `RuleParser` aborts immediately with `"unknown rule event name: <name> (line N)"`.

### Rule Lifetimes (`ESP_RULE_LIFETIME` 1..4) and Queue Escalation

| Code | Official Constant | Accepted XML Tokens | Kernel Retention and Constraints |
|---|---|---|---|
| `1` | `ESP_RULE_LIFETIME_CLIENT_SESSION` | `1`, `client-session`, `client_session`, `transient`, `connection` | Active while the client session remains connected; removed automatically on client disconnect |
| `2` | `ESP_RULE_LIFETIME_BOOT_SESSION` | `2`, `boot-session`, `boot_session` | Survives client disconnect until OS reboot; escalates any required event queue to `ESP_EVENT_QUEUE_LIFETIME_BOOT_SESSION` (`2`) |
| `3` | `ESP_RULE_LIFETIME_PERSISTED` | `3`, `persisted`, `persistent` | Stored in the kernel `PersistedStore` across reboots (requires Tier 0 full permission and non-empty client name); escalates any required event queue to `ESP_EVENT_QUEUE_LIFETIME_PERSISTED` (`3`) |
| `4` | `ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` | `4`, `persisted-early-boot`, `persisted_early_boot`, `early-boot`, `early_boot`, `boot` | Evaluated during early boot (`wesp_elam.sys` and boot-time registry callbacks); valid only on `7000..7014` (without filesystem object configs) and mandatory on top-level `9000` (`BootLoadDriver`); escalates any required event queue to `PERSISTED` (`3`) |

### Rule Actions (`ESP_RULE_ACTION` 1..9) and Completion Contract

| Code | Official Constant | Accepted XML `action` Tokens | Queue Slot | Kernel Dispatch Semantics |
|---|---|---|---|---|
| `1` | `ESP_RULE_ACTION_NOTIFY` | `0`, `1`, `notify` | Mandatory at `+1112` | Enqueues an asynchronous `ESP_EVENT_NOTIFICATION` into `u.Notify.AsyncEventQueue` and stops rule evaluation for the current client |
| `2` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `2`, `notify-on-completion`, `notify_on_completion`, `notifyOnCompletion` | Mandatory at `+1112` | Evaluates during post-operation and enqueues into `u.NotifyOnCompletion.AsyncEventQueue`; requires event capability `0x08` and a pre-operation rule match with `notifyOnCompletion="true"` |
| `3` | `ESP_RULE_ACTION_NO_NOTIFY` | `3`, `no-notify`, `no_notify`, `noNotify` | None (`nullptr`) | Applies `<context-write>`, `<modify>`, and `notifyOnCompletion="true"` side effects silently and stops rule evaluation for the current client |
| `4` | `ESP_RULE_ACTION_IGNORE` | `4`, `ignore`, `suppress` | None (`nullptr`) | Skips `<context-write>` and notification queuing and terminates top-level rule evaluation for the current client, while still applying `<modify>` and `notifyOnCompletion="true"` (`RuleFlags & 0x2`) if present on the rule |
| `5` | `ESP_RULE_ACTION_BLOCK` | `5`, `block`, `deny` | Optional at `+1120` (`notify="true"`) | Denies the operation in pre-operation with `ESP_BLOCK_REASON` (`1..5` at `+1112`) and halts evaluation across all clients; requires event capability `0x02` |
| `6` | `ESP_RULE_ACTION_ALLOW` | `6`, `allow` | Optional at `+1112` (`notify="true"`) | Permits the operation for the current client (overriding higher-`OrderGroup` `BLOCK` rules in the same client) while allowing lower-altitude clients to evaluate; requires Tier 0 (`Full`) permission (`Rule::build` rejects `ALLOW` for Tier 1) |
| `7` | `ESP_RULE_ACTION_MATCH_SUBRULES` | `7`, `match-subrules`, `match_subrules`, `matchSubrules` | Inherited from child subrules | Evaluates the linked `Subrules` array (`+1112` count, `+1120` `ESP_RULE*` array) when the parent rule matches |
| `8` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `8`, `continue-rule`, `continue_rule`, `continueMatchingNextRule` | None (`nullptr`) | Applies `<context-write>` and `<modify>` side effects, then continues evaluating subsequent top-level rules in ascending `OrderGroup` order |
| `9` | `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `9`, `continue-subrule`, `continue_subrule`, `continueMatchingNextSubrule` | None (`nullptr`) | Valid strictly on rules with `subrule="true"`; applies side effects and continues to the next sibling subrule in the parent `Subrules` list |

In the static capability table, bit `0x04` (`ALLOW`) appears only on `9000` (`BootLoadDriver`), whereas `wesp.sys` `RuleAction::from_incoming` does not check capability bit `0x04` and accepts `ALLOW` across all 46 active events.

#### Two-Rule `NOTIFY_ON_COMPLETION` (`RuleFlags 0x2` + `Action 2`) Contract

In `wesp.sys`, post-operation rule evaluation runs for a client only when that client was recorded in the per-operation `PostOperationClientMap` during pre-operation. Recording occurs only when a pre-operation rule carrying `ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION` (`0x2`, `notifyOnCompletion="true"`) matches the operation. Post-operation completion rules (`action="notify-on-completion"`, `Action = 2`) and completion-only predicates such as `Event:2` (`ESP_EVENT_PROPERTY_ID_NTSTATUS`), `FoCreate` `CreateOutcome`, `RegCreateKey` / `RegOpenKey` `GrantedAccess`, and `scope="result"` slots therefore require a paired two-rule sequence on an event exposing `ESP_EVENT_CAPABILITY_NOTIFY_ON_COMPLETION` (`0x08`, 35 events):

```xml
<rule name="ev-pre-arm" orderGroup="1" event="FoCreate" eventType="2000"
	lifetime="transient" notifyOnCompletion="true" action="no-notify">
	<filter type="6" comparand="1" property="1"
		value="$nt:C:\tools\esptool_ev_ntstatus.txt"/>
</rule>
<rule name="ev-post-ntstatus" orderGroup="2" event="FoCreate" eventType="2000"
	lifetime="transient" action="notify-on-completion">
	<filter type="4" comparand="1" property="2" value="0"/>
	<filter type="6" comparand="1" property="1"
		value="$nt:C:\tools\esptool_ev_ntstatus.txt"/>
</rule>
```

### `Action = 5` (`BLOCK`) and `ESP_BLOCK_REASON` (`1..5`)

`Action = 5` (`ESP_RULE_ACTION_BLOCK`) denies matching pre-operation events across all 33 events whose static capability bitmask includes `ESP_EVENT_CAPABILITY_BLOCK` (`0x02`), writing `ESP_BLOCK_REASON` (`1..5`) at `+1112`. Because `BLOCK` rules carry `EventModify.Type = 0` (`ESP_EVENT_MODIFY_TYPE_NONE` at `+1088`), `EncodeRuleEventModify` rejects combining `<modify>` with `Action = 5`; the legacy `--enforce-compat` CLI flag is retained only as a deprecated no-op.

- **33 `BLOCK`-capable events**:
  - 32 runtime events (`disposition` `1..3`): `1000` `ProcessCreate`; `2000..2003` `FoCreate`, `FoOpen`, `FoRead`, `FoWrite`; `3000..3006` `FsCreateFileSection`, `FsQueryFileInformation`, `FsSetFileInformation`, `FsSetFileSecurity`, `FsQueryDirectoryInformation`, `FsFsctlFile`, `FsSetEa`; `3008` `FsLockFile`; `4000` `VolumeMount`, `4002` `VolumeFsctl`; `5000` `PipeCreate`; `6000` `MailslotCreate`; and `7000..7014` (all 15 registry events).
  - 1 early-boot event (`disposition` `4..5`, `lifetime="persisted-early-boot"`): `9000` `BootLoadDriver`.
- **13 active events without `0x02` (`BLOCK` rejected)**:
  - 10 non-modifiable events: `1..3` `ThreadCreate`, `ThreadStart`, `ThreadTerminate`; `1001` `ProcessTerminate`, `1002` `ProcessLoadImage`; `2004` `FoCleanup`; `3009` `FsUnlockFile`; `3010..3011` `KtmTransactionCommit`, `KtmTransactionRollback`; and `4001` `VolumeDismount`.
  - 3 modify-capable events (capability mask `0x19`): `3007` `FsQueryOpenFile` vetoes bind-link resolution via `<modify type="fs-query-open"/>`, while `8000` `ObCreateHandle` and `8001` `ObDuplicateHandle` strip handle access via `<modify type="ob-create"/>` and `<modify type="ob-duplicate"/>`.

`ESP_BLOCK_REASON` codes written at `+1112` (`u.Block.Reason`):

| Code | Official Constant | Accepted XML `disposition` / `reason` Tokens | Valid Event Set | Kernel Status Returned |
|---|---|---|---|---|
| `1` | `ESP_BLOCK_REASON_VIRUS_INFECTED` | `1`, `virus`, `virus_infected`, `virus-infected` | 32 runtime `0x02` events | `STATUS_VIRUS_INFECTED` (`0xC0000906` / Win32 `0x800700E1`) |
| `2` | `ESP_BLOCK_REASON_ACCESS_DENIED` | `2`, `access_denied`, `access-denied`, `denied`, `accessdenied` | 32 runtime `0x02` events | `STATUS_ACCESS_DENIED` (`0xC0000022` / Win32 `0x80070005`) |
| `3` | `ESP_BLOCK_REASON_NOT_FOUND` | `3`, `not_found`, `not-found`, `notfound` | 32 runtime `0x02` events (default) | `STATUS_NOT_FOUND` (`0xC0000225` / Win32 `0x80070490` `ERROR_NOT_FOUND`) |
| `4` | `ESP_BLOCK_REASON_BAD_IMAGE` | `4`, `bad_image`, `bad-image`, `badimage` | `9000` `BootLoadDriver` (default) | Writes `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`) in `wesp_elam.sys` (blocked by default under ELAM policy `3`) |
| `5` | `ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL` | `5`, `bad_image_boot_critical`, `bad-image-boot-critical`, `badimagebootcritical` | `9000` `BootLoadDriver` | Writes `BDCB_CLASSIFICATION = 3` (`BdCbClassificationBadCriticalImage`) in `wesp_elam.sys` (allowed by default for boot-start drivers under ELAM policy `3` unless bit `0x2` is cleared; blocked for non-critical drivers) |

When `notify="true"` is set on an `Action = 5` rule, `esptool` writes the `ESP_BLOCK_REASON` DWORD to `+1112` and writes the `ESP_EVENT_QUEUE` ABI pointer to `+1120` (`u.Block.AsyncEventQueue`), delivering an asynchronous notification alongside the kernel block.

### Parent-Only Subrule Chaining (`subrule="true"`, `<subrule ref="..."/>`)

Subrules are declared before their parent `action="match-subrules"` (`Action = 7`) rule in document order, share the parent rule's `eventType`, and are linked via `<subrule ref="<name|guid>"/>` (or implicitly bind the immediately preceding rule when `<subrule>` children are omitted):

```xml
<rule name="sub-step1" id="{70400001-0000-4000-8000-000000000001}"
	event="ProcessCreate" eventType="1000"
	subrule="true" lifetime="transient" action="continue-subrule">
	<context-write target="process" key="9" lifetime="client-session"
		op="create-or-replace" valueType="integer" value="10"/>
</rule>
<rule name="sub-step2" id="{70400002-0000-4000-8000-000000000002}"
	event="ProcessCreate" eventType="1000"
	subrule="true" lifetime="transient" action="notify">
	<filter type="10" comparisonType="1" property="context:9"
		contextOp="integer" comparand="1" value="10"/>
</rule>
<rule name="top-match-sub" id="{70400004-0000-4000-8000-000000000004}"
	event="ProcessCreate" eventType="1000"
	lifetime="transient" action="match-subrules">
	<subrule ref="sub-step1"/>
	<subrule ref="sub-step2"/>
	<filter type="10" comparand="1" property="20"
		value="$nt:C:\Windows\System32\cmd.exe"/>
</rule>
```

`EspSession::InstallRules` builds each subrule handle via `EspCreateRule`, writes `SubrulesCount` (`+1112`) and `ESP_RULE* Subrules` (`+1120`) into the parent rule descriptor, and **omits subrules from top-level `EspUpdateRules` `ADD` / `ADD_OR_REPLACE` entries**. `espclient.dll` (`EspRsSendUpdateRules`) automatically serializes referenced subrules as `EnsureSubrule` entries; submitting a subrule as a top-level `ADD` entry would register a duplicate standalone rule. Unreferenced or orphaned subrules whose parent rule is refused are closed cleanly via `EspCloseRule`.

### Rule-Time Event Modifications (`<modify>`)

`<modify>` populates `RuleDescriptor.EventModify` (16 bytes at `+1088`: `Type`, `DataSize`, `Data`) on events carrying `ESP_EVENT_CAPABILITY_MODIFY` (`0x10`), paired with non-`BLOCK` pre-op actions (`Action 1`, `3`, `4`, `6`, `7`, `8`, or `9`). All four non-zero `ESP_EVENT_MODIFY_TYPE` variants (`1..4`) require **Tier 0 (`Full`)** permission (`wesp.sys` `Rule::build` rejects all four for Tier 1 clients):

```xml
<modify type="ob-create" accessToSet="0x0" accessToClear="0x0100"/>
<modify type="fo-create" accessToSet="0x80" accessToClear="0x2"/>
<modify type="fs-query-open" shouldVetoBinding="true"/>
```

| `ESP_EVENT_MODIFY_TYPE` | Accepted XML `type` Tokens | Required `eventType` | `DataSize` and ABI Payload | Semantics and Constraints |
|---|---|---|---|---|
| `1` | `1`, `ob-create`, `ob_create`, `ob-create-handle`, `ob_create_handle` | `8000` (`ObCreateHandle`) | 16B `ESP_ACCESS_MASK_MODIFICATION_LIST` (`{count, pad, items*}`) of 8B `ESP_ACCESS_MASK_MODIFICATION` (`{accessToSet, accessToClear}`) | Rewrites handle `DesiredAccess` as `(mask \| accessToSet) & ~accessToClear`; requires `(accessToSet & accessToClear) == 0` |
| `2` | `2`, `ob-duplicate`, `ob_duplicate`, `ob-duplicate-handle`, `ob_duplicate_handle` | `8001` (`ObDuplicateHandle`) | 16B `ESP_ACCESS_MASK_MODIFICATION_LIST` | Rewrites duplicated handle `DesiredAccess` with disjoint `accessToSet` and `accessToClear` bits |
| `3` | `3`, `fo-create`, `fo_create` | `2000` (`FoCreate`) | 16B `ESP_ACCESS_MASK_MODIFICATION_LIST` | Rewrites `IRP_MJ_CREATE` `DesiredAccess` in place (`AccessToSet` and `AccessToClear` disjoint) |
| `4` | `4`, `fs-query-open`, `fs_query_open`, `fs-query-open-file`, `fs_query_open_file` | `3007` (`FsQueryOpenFile`) | 4B `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`{BOOL ShouldVetoBinding}`) | `shouldVetoBinding` (`true` by default; single `<modify>` element required) vetoes `bindflt` bind-link resolution |

Multiple `<modify>` elements on `8000`, `8001`, or `2000` are packed sequentially into a single `ESP_ACCESS_MASK_MODIFICATION_LIST`.

### Rule-Time Context Key Mutations (`<context-write>`)

`<context-write>` compiles into a 40-byte `ESP_CONTEXT_KEY_UPDATE` structure grouped per resolved `EventConfig`, `ClientConfig`, or `ESP_<DOMAIN>_CONFIG` object slot (16-byte `ESP_CONTEXT_KEY_CONFIG` `{UpdatesCount, pad, Updates*}`; Tier 0 full permission required):

```xml
<context-write target="client" key="55" lifetime="client-session"
	op="create-or-replace" valueType="integer" value="10"/>
<context-write target="process" scope="target" key="55" lifetime="client-session"
	op="modify" transform="add" valueType="integer" value="5"/>
<context-write target="client" key="56" op="remove"/>
```

| Attribute | Type | Default | Accepted Values and Constraints |
|---|---|---|---|
| `target` (or `kind`) | String | `client` | Slot family (`client`, `event`, `process`, `thread`, `token`, `thread-token`, `file`, `fileobject`, `filestream`, `volume`, `disk`, `registry`, `registry-key-object`, `desktop`, `ktm`, `pipe`, `mailslot`) |
| `scope` | String | `""` | Optional slot disambiguator across the 24 event scopes, top-level actor scopes, and parent-chain scopes (see [Scope Routing](#scope-routing-and-top-level-fallback-slots)) |
| `key` | `UINT32` | Required | Context key ID in `0..0x7FFFFFFF` (high bit `0x80000000` is reserved for filter/query `CONTEXT_KEY` property IDs; `wesp.sys` stores client and event context-key maps dynamically in kernel pool with no hardcoded per-object key cap) |
| `lifetime` | Token or `1..2` | `1` | `1` (`client-session`, `transient`) or `2` (`boot-session`) |
| `op` | Token or `1..5` | `2` | `ESP_CONTEXT_KEY_OPERATION`: `1` (`create`), `2` (`create-or-replace`, `create_or_replace`), `3` (`create-if-not-found`, `create_if_not_found`), `4` (`remove`), `5` (`modify`) |
| `transform` | Token or `1..9` | None | Required when `op="modify"` (`5`): `1=add`, `2=sub`/`subtract`, `3=mul`/`multiply`, `4=div`/`divide` (non-zero), `5=mod`/`modulo` (non-zero), `6=bitand`, `7=bitor`, `8=bitxor`, `9=bitnot` |
| `valueType` | Token or `1..4` | `1` | `1` (`integer`), `2` (`string`, `$nt:`/`$reg:`-expanded UTF-16), `3` (`binary`, hex/GUID bytes), `4` (`binding-key`, `UINT64` binding key); ignored when `op="remove"` |
| `value` | String | `""` | Immediate operand or binding key number (optional when `op="remove"` or `op="modify"` with `transform="bitnot"`) |

### Property and Value Bindings (`<bind-property>`)

`<bind-property>` binds runtime object properties or standalone event value fields to a non-zero `UINT64` `BindingKey` so another filter or `<context-write valueType="binding-key"/>` on the same rule can compare against or store the live runtime value:

```xml
<bind-property target="process" scope="actor" property="PID" key="1"/>
<bind-property field="WriteRange" key="2" lengthKey="3"/>
<bind-property field="NewData.Data" key="4" dataType="string"/>
```

| Attribute | Type | Required | Semantics |
|---|---|---|---|
| `target` (or `kind`) | String | Object form | Object slot kind when binding an object property (16-byte `ESP_PROPERTY_BINDING` `{PropertyId, pad, BindingKey}`) |
| `scope` | String | Optional | Object slot disambiguator |
| `property` | Token or `UINT32` | Object form | Numeric property ID, symbolic property name, or `context:<key>` (`!= 0`) |
| `field` | String | Value form | Standalone value-slot name (writes `BindingKey` directly at slot base `+8`) |
| `key` (or `bindingKey`) | `UINT64` | Required (unless `ByteRange` `lengthKey` is set) | Non-zero `UINT64` binding key identifier (`OffsetBindingKey` on `ESP_BYTE_RANGE_CONFIG`; may be omitted on `ByteRange` when `lengthKey` alone is bound) |
| `lengthKey` | `UINT64` | Optional | `ESP_BYTE_RANGE_CONFIG.LengthBindingKey` written at slot base `+16` (usable standalone or paired with `key`) |
| `dataType` | Token or `1..3` | Optional | `ESP_REG_DATA_CONFIG.BindingKeyDataType` (`1=integer`, `2=string` default, `3=binary`) written at slot base `+16` |

### Standalone Value Notification Inclusion (`<include-value>`)

Scalar integer and boolean `ESP_*_CONFIG` fields are always present in event notifications, whereas variable-length, ECP, composite, or pointer-backed value slots require explicit `IncludeInNotification = 1`. `<include-value>` configures those flags on per-event `ValueSlotSpec` entries:

```xml
<include-value field="ImagePath" include="true" format="nt"/>
<include-value field="ExtendedAttributes" include="true" includeEaBuffers="true"/>
<include-value field="EcpList" ecpGuid="{e1777b21-847e-4837-aa4a-6433a9271001}" includeEcpContext="true"/>
<include-value field="RemoteClient" include="true"/>
<include-value field="OldData" include="true"/>
```

| Attribute | Type | Default | Semantics |
|---|---|---|---|
| `field` | String | Required | Standalone `ValueSlotSpec` field name on the rule's `EventSchema` (including composite parent names `RemoteClient`, `OldData`, `NewData`, `Data`, and `EcpList`) |
| `include` | Boolean | `true` | Writes `IncludeInNotification` (`1` or `0`) at `+16` (`STRING`, `BINARY`, `PATH`, `SID`, `SECURITY_DESCRIPTOR`, `MEMORY_ADDRESS_BASIC`), `+8` (`EA_LIST`), or `+20` (`REG_DATA`). Sets `IncludeInNotification` directly on standalone parent configs (`RemoteClient` `+80`, `OldData`/`NewData`/`Data` `ESP_REG_VALUE_QUERY_CONFIG +56`), and propagates `1` to that enclosing parent offset when targeting a child field |
| `format` | Token or `1..2` | `nt` (`2`) | `ESP_PATH_FORMAT` written at `ESP_PATH_CONFIG + 20`: `1` (`dos`) or `2` (`nt`) when `include="true"`, or `0` (`NONE`) when `include="false"` |
| `includeEaBuffers` | Boolean | `false` | Sets `ESP_EA_LIST_CONFIG.IncludeEaValueBuffers` (`+12`) and forces `IncludeInNotification = 1` (`+8`) |
| `ecpGuid` / `ecp` | GUID | Unset | Required when `field="EcpList"`; appends a 24-byte `ESP_ECP_DESCRIPTOR_CONFIG` (`+0 GUID Ecp`, `+16 IncludeInNotification`, `+20 IncludeEcpContext`) to `ESP_ECP_LIST_CONFIG.Descriptors[]` (multiple `<include-value field="EcpList"/>` entries accumulate on the same rule) |
| `includeEcpContext` | Boolean | `false` | Sets `ESP_ECP_DESCRIPTOR_CONFIG.IncludeEcpContext` (`+20`) on `EcpList` entries |

### Rule-Time and Post-Notification Queries (`<query>`)

`<query>` performs two coordinated actions. During `AttachFilterToDescriptor`, it writes `IncludeInNotification = 1`, `PropertiesCount`, and the `INT32* Properties` array into the resolved `EventConfig` / `RuleDescriptor` object slot (propagating `IncludeInNotification = 1` up nested parent configs). On notification arrival, it invokes the live `EspQuery<Family>Properties` and context-key exports when an object handle is available:

```xml
<query kind="process" scope="target" properties="PID,SESSION_ID,CREATE_TIME"/>
<query kind="fileobject" properties="9" context="set,enum"/>
<query kind="client" properties="context:55"/>
```

| Attribute | Type | Default | Semantics |
|---|---|---|---|
| `kind` | String | Required | Canonical kinds: `client`, `desktop`, `disk`, `event`, `file`, `fileobject`, `filestream`, `ktm`, `mailslot`, `pipe`, `process`, `registry`, `registry-key-object`, `thread`, `token`, `volume`; aliases: `fo` (`fileobject`), `stream` (`filestream`), `registry-key` (`registry`), `reg-key-object` (`registry-key-object`), `ktm-transaction` and `transaction` (`ktm`), `process-token` (`token`), `thread-token` (`thread-token`) |
| `scope` | String | `""` | Optional slot disambiguator across the 24 event scopes, top-level actor scopes, and parent-chain scopes (see [Scope Routing](#scope-routing-and-top-level-fallback-slots)) |
| `properties` | CSV | `""` | Comma-separated positive property IDs, symbolic property names, or `context:<key>` tokens (includes query-only `Token:1`) |
| `context` | CSV | `""` | Post-notification live context-key actions on the minted object reference: `set`, `enum`, or `set,enum` |
| `skipIfAbsent` / `objectFlags` / `processFlags` / `parentFlags` / `parentDepth` | Bool / Mask / `1..8` | `0` / `1` | Optional object config `Flags` (`+0`) and parent-chain depth/walk flags on `<query>` (validated via `IsValidDomainObjectFlags`) |

## Event Configuration Schema and Filter Attachment

### Rule Value and Domain Object Config Structures (19 Value/Composite + 14 Domain Configs)

`esptool/src/esp/EspEventConfigAbi.h` and `EspIoConfigAbi.h` define all 33 `ESP_*_CONFIG` structures (15 scalar/pointer value configs, 4 composite sub-configs, and 14 domain object configs). `espclient.dll` coerces all `BOOL` fields via `!= 0`.

**Scalar and pointer value configs (15):**

| Config Structure | Size | Extra Fields / Notes |
|---|---|---|
| `ESP_NETWORK_IP_ADDRESS_CONFIG`, `ESP_NETWORK_PORT_CONFIG` | 8B | Filter pointer only |
| `ESP_INTEGER_CONFIG`, `ESP_BOOL_CONFIG`, `ESP_EA_LIST_CONFIG` | 16B | Scalar filter + binding/notification fields |
| `ESP_STRING_CONFIG`, `ESP_BINARY_CONFIG`, `ESP_SID_CONFIG`, `ESP_SECURITY_DESCRIPTOR_CONFIG`, `ESP_MEMORY_ADDRESS_BASIC_CONFIG`, `ESP_ECP_DESCRIPTOR_CONFIG`, `ESP_ECP_LIST_CONFIG` | 24B | Pointer-backed value/ECP configs |
| `ESP_PATH_CONFIG` | 24B | `+20 NotificationFormat` (`1=DOS`, `2=NT`) |
| `ESP_BYTE_RANGE_CONFIG` | 24B | `+8 OffsetBindingKey`, `+16 LengthBindingKey` |
| `ESP_REG_DATA_CONFIG` | 24B | `+16 BindingKeyDataType` (`1..3`) |

**Composite sub-configs (4):** `ESP_REG_VALUE_QUERY_CONFIG` (64B), `ESP_REMOTE_CLIENT_CONFIG` (88B), `ESP_ACCESS_STATE_CONFIG` (152B), and `ESP_IO_OPERATION_CONFIG` (1,384B, embedded at `+0` of all 19 minifilter I/O events: `2000..2004`, `3000..3009`, `4000`, `4002`, `5000`, and `6000`).

**Domain object configs (14):** Every `ESP_<DOMAIN>_CONFIG` begins with a 64-byte common header (`+0 Flags`, `+8 Filter`, `+16/+24 ContextConfig`, `+32 IncludeInNotification`, `+36/+40 Bindings`, `+48/+56 Properties`):

| Domain Config Structure(s) | Size | Nested Fields | Valid `Flags` (`+0`) |
|---|---|---|---|
| `ESP_TOKEN_CONFIG`, `ESP_DISK_CONFIG`, `ESP_KTM_TRANSACTION_CONFIG` | 64B | None (leaf) | `0x00` or `0x01` (`< 2`, `SKIP_IF_OBJECT_ABSENT`) |
| `ESP_REGISTRY_KEY_CONFIG`, `ESP_DESKTOP_CONFIG`, `ESP_PIPE_CONFIG`, `ESP_MAILSLOT_CONFIG` | 64B | None (leaf) | `0x00` only |
| `ESP_VOLUME_CONFIG` | 128B | `+64 Disk` | `0x00` only |
| `ESP_FILE_CONFIG` | 192B | `+64 Volume` | `0x00` only |
| `ESP_REGISTRY_KEY_OBJECT_CONFIG` | 192B | `+64 RegistryKey`, `+128 KtmTransaction` | `0x00` only |
| `ESP_FILE_STREAM_CONFIG` | 256B | `+64 File` | `0x00` or `0x01` (`< 2`, `SKIP_IF_OBJECT_ABSENT`) |
| `ESP_FILE_OBJECT_CONFIG` | 392B | `+64 KtmTransaction`, `+128 TargetObjectType` (`1=FileStream`, `2=Volume`, `3=Pipe`, `4=Mailslot`), `+136` union | `0x00` or `0x01` (`< 2`, `SKIP_IF_OBJECT_ABSENT`) |
| `ESP_PROCESS_CONFIG` | 392B | `+64 Token`, `+128 ImageFileStream`, `+384 ParentProcessConfig*` | `< 0x20` (`0x01`, `0x02`, `0x04`, `0x08`, `0x10`; `0x08` and `0x10` mutually exclusive) |
| `ESP_THREAD_CONFIG` | 520B | `+64 Token`, `+128 OwningProcess` | `0x00` or `0x01` (`< 2`, `SKIP_IF_OBJECT_ABSENT`) |

`SKIP_IF_OBJECT_ABSENT` (`0x01`) is valid on 7 configs (`Thread`, `Process`, `Token`, `FileStream`, `FileObject`, `Disk`, and `KtmTransaction`), while the other 7 configs require `Flags == 0`. `ESP_PROCESS_CONFIG` additionally supports `0x02 = INCLUDE_EVENT_OBJECT_PARENT_CHAIN`, `0x04 = QUERY_PROPERTIES_PARENT_CHAIN`, `0x08 = FILTER_MATCH_ANY_PARENT`, and `0x10 = FILTER_MATCH_ALL_PARENTS` (`0x08` and `0x10` are mutually exclusive).

### Scope Routing and Top-Level Fallback Slots

`ResolveEventFilterSlot` and `ResolveEventObjectSlotByKind` (`esptool/src/esp/EspFilterAttach.h`) resolve `(eventType, ctor/kind, scope, field)` for `scope="..."` attributes in five steps:

1. **Explicit actor scopes**: If `scope` is `actor`, `current`, `acting`, `actor-thread`, `current-thread`, `thread-token` (for `Token`), `actor-image`, `actor-thread-process`, or `actor-thread-image`, routing binds directly to the 16 top-level `RuleDescriptor` slots:
   - `event` (`+40`), `client` (`+104`), `thread` (`+160`), and `thread-token` (`+224`).
   - `CurrentThread.OwningProcess` with nested `Token` (`actor-thread-process`) and `ImageFile` (`actor-thread-image`) at `+288..+608`.
   - `CurrentProcess` (`+680`), `CurrentProcess.Token` (`+744`), and `CurrentProcess.ImageFile` `FileStream`/`File`/`Volume`/`Disk` (`actor-image`, `kRuleDescriptorFallbackSlots[6..9]`) at `+808..+1000`.
2. **Per-event object-slot table**: Otherwise, `esptool` searches the target event's object-slot table in order; across all 47 events, `EspEventSchema.h` defines 24 canonical `ObjectSlotSpec` scope names:
   `creator`, `creator-image`, `creator-process`, `file-ktm`, `fileobject-volume`, `lock-owner`, `lock-owner-image`, `owning-process`, `parent`, `process-image`, `requestor`, `requestor-image`, `requestor-thread-image`, `requestor-thread-process`, `result`, `source`, `source-image`, `subject`, `target`, `target-process`, `target-process-image`, `target-thread`, `target-thread-image`, and `target-thread-process`.
   These scopes cover `scope="subject"` (`AccessState.SubjectToken` on `2000`, `2001`, `5000`, `6000`), nested I/O requestor/volume slots, and nested `OwningProcess`, `ImageFile`, `Token`, `ResultObject.RegistryKey`, and `File.Transaction` (`file-ktm`) slots. See the [EventSchema Catalog](#complete-47-entry-eventschema-catalog) below for per-event offsets and union tags. When `scope` is empty or `"target"`, `esptool` selects the first matching non-completion-only slot on that event (or a completion-only slot when completion rules are permitted). When an explicit event scope is specified, only an exact match in the target event's table succeeds; if that event does not define the scope, attachment returns `E_INVALIDARG` (`0x80070057`) instead of falling back to a global top-level slot.
3. **Parent-chain `Process` scopes (`parent`, `ancestors`, `*-parent`, `*-ancestors`)**: Targets `ESP_PROCESS_CONFIG.ParentProcessConfig` (`+384`) on either the event-specific config blob or top-level `RuleDescriptor` (`CurrentProcessConfig +1064`, `CurrentThread.OwningProcess +672`). Supported qualified scopes are `actor-parent`, `actor-thread-parent`, `requestor-parent`, `source-parent`, `target-process-parent`, `lock-owner-parent`, `creator-parent`, `target-parent`, and their `-ancestors` counterparts. On `8000`/`8001`, attaching a target parent-chain scope automatically sets the `Process` union tag (`TargetObjectType = 2`) in the same attachment step. `scope="ancestors"` defaults `parentFlags` to `0x08` (`FILTER_MATCH_ANY_PARENT`) at depth 1; `parentDepth="1..8"` places the filter at exact depth `N`.
4. **Global top-level fallback**: When `scope` is empty and the target event's object-slot table has no matching slot for `ctor` (for example, `Client` or `Event` on any event, or `Process` on `7000` `RegCreateKey`), routing falls back to the top-level `RuleDescriptor` actor slots. Domain-specific constructors lacking a top-level slot (`Desktop`, `Disk`, `File`, `FileObject`, `FileStream`, `RegistryKey`, `RegistryKeyObject`, `Volume`, `Pipe`, `Mailslot`, `KtmTransaction`) are rejected if the target `eventType` does not expose that domain slot.
5. **Union-tag conflict checks**: Conflicting union tags on the same rule (such as `Desktop` tag `10` and `Thread` tag `1` simultaneously at `+0` of `8000` `ObCreateHandle`, or `Pipe` tag `3` and `Mailslot` tag `4` at `+1056` of `2001` `FoOpen`) are rejected in `ApplyUnionTag`.

### Complete 47-Entry `EventSchema` Catalog

Capability bitmask flags (`ESP_EVENT_CAPABILITIES`): `0x01 = MONITOR`, `0x02 = BLOCK`, `0x04 = ALLOW`, `0x08 = NOTIFY_ON_COMPLETION`, `0x10 = MODIFY`. Table shorthands for the 19 minifilter I/O events (`ESP_IO_OPERATION_CONFIG`):

- **`IoRequestor`**: `thread/thread-token/process/token [requestor] @16/80/536/600`, `process/token [requestor-thread-process] @144/208`, `filestream/file/volume/disk [requestor-thread-image] @272..464`, `filestream/file/volume/disk [requestor-image] @664..856`, and `fileobject/ktm [target] @928/992`.
- **`IoCommon`**: `IoRequestor` + `filestream/file/volume/disk [target, tag +1056=1] @1064..1256`, `pipe/mailslot [target, tag +1056=3/4] @1064`, and `volume/disk [fileobject-volume, tag +1056=2] @1064/1128`.
- **`IoBase`**: The 5 `ESP_IO_OPERATION_CONFIG` base value slots: `IoFlags` (`+0`), `IrpFlags` (`+1320`), `OperationFlags` (`+1336`), `RequestorModeIsKernelMode` (`+1352`, `BOOL`), and `IoPriorityHint` (`+1368`).

| ID | Official `ESP_EVENT_TYPE_*` (`event` Aliases) | Blob Size | Caps | `Modify` | Event-Specific Object Slots (`kind [scope] @base`) | Standalone `FFI 3` Value Slots (`type="0" field="..."`) |
|---|---|---|---|---|---|---|
| `0` | `ESP_EVENT_TYPE_NONE` (`None`, `none`) | 0B | `0x00` | `0` | Top-level fallback schema inspection only | None |
| `1` | `ESP_EVENT_TYPE_THREAD_CREATE` (`ThreadCreate`, `thread_create`) | 536B | `0x01` | `0` | `thread [target] @0`, `token [target] @64`, `process [target] @128` | `Flags` (`+520`, `INTEGER`) |
| `2` | `ESP_EVENT_TYPE_THREAD_START` (`ThreadStart`, `thread_start`) | 520B | `0x01` | `0` | `thread [target] @0`, `token [target] @64`, `process [target] @128` | None |
| `3` | `ESP_EVENT_TYPE_THREAD_TERMINATE` (`ThreadTerminate`, `thread_terminate`) | 520B | `0x01` | `0` | `thread [target] @0`, `token [target] @64`, `process [target] @128` | None |
| `1000` | `ESP_EVENT_TYPE_PROCESS_CREATE` (`ProcessCreate`, `process_create`) | 1,328B | `0x03` | `0` | `process [target] @0`, `token [target] @64`, `fileobject [target] @392`, `ktm [target] @456`, `filestream/file/volume/disk [target, tag +520=1] @528..720`, `thread [creator] @808` | `OriginalCommandLine` (`+784`, `STRING`) |
| `1001` | `ESP_EVENT_TYPE_PROCESS_TERMINATE` (`ProcessTerminate`, `process_terminate`) | 392B | `0x01` | `0` | `process [target] @0`, `token [target] @64`, `filestream/file/volume/disk [target] @128..320` | None |
| `1002` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE` (`ProcessLoadImage`, `process_load_image`, `LoadImage`, `ImageLoad`) | 880B | `0x01` | `0` | `process [target] @0`, `token [target] @64`, `fileobject [target] @392`, `ktm [target] @456`, `filestream/file/volume/disk [target, tag +520=1] @528..720` | `ImageBase` (`+784`, `INTEGER`), `ImageBaseBasic` (`+800`, `MEMORY_ADDRESS_BASIC`), `ImageBaseMappedFilePath` / `ImagePath` (`+824`, `PATH`), `ImageSize` (`+848`, `INTEGER`), `Properties` (`+864`, `INTEGER`) |
| `2000` | `ESP_EVENT_TYPE_FO_CREATE` (`FoCreate`, `fo_create`, `FileCreate`) | 1,760B | `0x1B` | `3` | `IoCommon` + `token [subject] @1680` (`AccessState.SubjectToken`) | `IoBase` + `DesiredAccess` (`+1384`), `CreateOptions` (`+1400`), `CreateDisposition` (`+1416`), `FileAttributes` (`+1432`), `ShareAccess` (`+1448`), `AllocationSize` (`+1464`), `EcpList` (`+1480`, `ECP_LIST`), `RemoteClient.*` (`+1504..+1576`, plus standalone `RemoteClient`), `AccessState.{Flags,RemainingDesiredAccess,PreviouslyGrantedAccess,OriginalGrantedAccess,SecurityDescriptor}` (`+1592..+1656`), `CreateOutcome` (`+1744`, `INTEGER`, completion-only) |
| `2001` | `ESP_EVENT_TYPE_FO_OPEN` (`FoOpen`, `fo_open`, `FileOpen`) | 1,728B | `0x03` | `0` | `IoCommon` + `token [subject] @1664` | `IoBase` + `DesiredAccess` (`+1384`), `CreateOptions` (`+1400`), `CreateDisposition` (`+1416`), `FileAttributes` (`+1432`), `ShareAccess` (`+1448`), `EcpList` (`+1464`), `RemoteClient.*` (`+1488..+1560`), `AccessState.*` (`+1576..+1640`) |
| `2002` | `ESP_EVENT_TYPE_FO_READ` (`FoRead`, `fo_read`, `FileRead`) | 1,408B | `0x0B` | `0` | `IoCommon` | `IoBase` + `ReadRange` (`+1384`, `BYTE_RANGE`) |
| `2003` | `ESP_EVENT_TYPE_FO_WRITE` (`FoWrite`, `fo_write`, `FileWrite`) | 1,448B | `0x0B` | `0` | `IoCommon` | `IoBase` + `WriteRange` (`+1384`, `BYTE_RANGE`), `WriteBufferSize` (`+1408`, `INTEGER`), `WriteBuffer` (`+1424`, `BINARY`) |
| `2004` | `ESP_EVENT_TYPE_FO_CLEANUP` (`FoCleanup`, `fo_cleanup`, `FileCleanup`) | 1,384B | `0x09` | `0` | `IoCommon` | `IoBase` |
| `3000` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION` (`FsCreateFileSection`, `fs_create_file_section`) | 1,432B | `0x0B` | `0` | `IoCommon` | `IoBase` + `PageProtection` (`+1384`), `Flags` (`+1400`), `DesiredReadAlignment` (`+1416`) |
| `3001` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION` (`FsQueryFileInformation`, `fs_query_file_information`) | 1,400B | `0x0B` | `0` | `IoCommon` | `IoBase` + `InformationClass` (`+1384`, `INTEGER`) |
| `3002` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION` (`FsSetFileInformation`, `fs_set_file_information`) | 1,864B | `0x0B` | `0` | `IoCommon` + `fileobject/ktm [parent] @1400/1464`, `filestream/file/volume/disk [parent, tag +1528=1] @1536..1728` | `IoBase` + `InformationClass` (`+1384`), `ReplaceIfExists` (`+1792`, `BOOL`), `AdvanceOnly` (`+1808`, `BOOL`), `InformationBufferSize` (`+1824`), `InformationBuffer` (`+1840`, `BINARY`) |
| `3003` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY` (`FsSetFileSecurity`, `fs_set_file_security`) | 1,424B | `0x0B` | `0` | `IoCommon` | `IoBase` + `SecurityInformation` (`+1384`), `SecurityDescriptor` (`+1400`, `SECURITY_DESCRIPTOR`) |
| `3004` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` (`FsQueryDirectoryInformation`, `fs_query_directory_information`) | 1,424B | `0x0B` | `0` | `IoCommon` | `IoBase` + `FileNameMatch` / `SearchPattern` (`+1384`, `STRING`), `InformationClass` (`+1408`) |
| `3005` | `ESP_EVENT_TYPE_FS_FSCTL_FILE` (`FsFsctlFile`, `fs_fsctl_file`) | 1,440B | `0x0B` | `0` | `IoCommon` | `IoBase` + `ControlCode` (`+1384`), `InputBufferSize` (`+1400`), `InputBuffer` (`+1416`, `BINARY`) |
| `3006` | `ESP_EVENT_TYPE_FS_SET_EA` (`FsSetEa`, `fs_set_ea`) | 1,400B | `0x0B` | `0` | `IoCommon` | `IoBase` + `ExtendedAttributes` / `EaFilter` (`+1384`, `EA_LIST`) |
| `3007` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE` (`FsQueryOpenFile`, `fs_query_open_file`, `FsQueryOpen`, `FileQueryOpen`) | 1,416B | `0x19` | `4` | `IoCommon` | `IoBase` + `InformationClass` (`+1384`), `IsBindLink` (`+1400`, `BOOL`) |
| `3008` | `ESP_EVENT_TYPE_FS_LOCK_FILE` (`FsLockFile`, `fs_lock_file`, `FsLock`, `FileLock`) | 1,848B | `0x0B` | `0` | `IoCommon` + `process/token [lock-owner] @1424/1488`, `filestream..disk [lock-owner-image] @1552..1744` | `IoBase` + `LockRange` (`+1384`, `BYTE_RANGE`), `Key` (`+1408`), `FailImmediately` (`+1816`, `BOOL`), `ExclusiveLock` (`+1832`, `BOOL`) |
| `3009` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE` (`FsUnlockFile`, `fs_unlock_file`, `FsUnlock`, `FileUnlock`) | 1,832B | `0x09` | `0` | `IoCommon` + `process/token [lock-owner] @1440/1504`, `filestream..disk [lock-owner-image] @1568..1760` | `IoBase` + `UnlockType` (`+1384`), `LockRange` (`+1400`, `BYTE_RANGE`), `Key` (`+1424`) |
| `3010` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT` (`KtmTransactionCommit`, `ktm_transaction_commit`, `KtmCommit`) | 64B | `0x01` | `0` | `ktm [target] @0` | None |
| `3011` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK` (`KtmTransactionRollback`, `ktm_transaction_rollback`, `KtmRollback`) | 64B | `0x01` | `0` | `ktm [target] @0` | None |
| `4000` | `ESP_EVENT_TYPE_VOLUME_MOUNT` (`VolumeMount`, `volume_mount`) | 1,528B | `0x0B` | `0` | `IoRequestor` + `volume/disk [target] @1384/1448`, `volume/disk [fileobject-volume, tag +1056=2] @1064/1128` | `IoBase` + `DeviceType` (`+1512`, `INTEGER`) |
| `4001` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT` (`VolumeDismount`, `volume_dismount`) | 128B | `0x01` | `0` | `volume [target] @0`, `disk [target] @64` | None |
| `4002` | `ESP_EVENT_TYPE_VOLUME_FSCTL` (`VolumeFsctl`, `volume_fsctl`) | 1,568B | `0x0B` | `0` | `IoRequestor` + `volume/disk [target] @1384/1448`, `volume/disk [fileobject-volume, tag +1056=2] @1064/1128` | `IoBase` + `ControlCode` (`+1512`), `InputBufferSize` (`+1528`), `InputBuffer` (`+1544`, `BINARY`) |
| `5000` | `ESP_EVENT_TYPE_PIPE_CREATE` (`PipeCreate`, `pipe_create`) | 1,680B | `0x0B` | `0` | `IoRequestor` + `pipe [target] @1384` (`+1056=3`), `token [subject] @1616` | `IoBase` + `DesiredAccess` (`+1448`), `CreateOptions` (`+1464`), `ShareAccess` (`+1480`), `NamedPipeType` (`+1496`), `ReadMode` (`+1512`), `AccessState.*` (`+1528..+1592`) |
| `6000` | `ESP_EVENT_TYPE_MAILSLOT_CREATE` (`MailslotCreate`, `mailslot_create`) | 1,648B | `0x0B` | `0` | `IoRequestor` + `mailslot [target] @1384` (`+1056=4`), `token [subject] @1584` | `IoBase` + `DesiredAccess` (`+1448`), `CreateOptions` (`+1464`), `ShareAccess` (`+1480`), `AccessState.*` (`+1496..+1560`) |
| `7000` | `ESP_EVENT_TYPE_REG_CREATE_KEY` (`RegCreateKey`, `reg_create_key`; early-boot capable) | 384B | `0x1B` | `0` | `registry [target] @0`, `registry-key-object [result, completion-only] @192`, `ktm [result, completion-only] @320` | `CreateOptions` (`+64`), `Class` (`+80`, `STRING`), `SecurityDescriptor` (`+104`, `SECURITY_DESCRIPTOR`), `DesiredAccess` (`+128`), `GrantedAccess` (`+144`, completion-only), `Wow64Flags` (`+160`), `Attributes` (`+176`) |
| `7001` | `ESP_EVENT_TYPE_REG_OPEN_KEY` (`RegOpenKey`, `reg_open_key`; early-boot capable) | 336B | `0x1B` | `0` | `registry [target] @0`, `registry-key-object [result, completion-only] @144`, `ktm [result, completion-only] @272` | `Options` (`+64`), `DesiredAccess` (`+80`), `GrantedAccess` (`+96`, completion-only), `Wow64Flags` (`+112`), `Attributes` (`+128`) |
| `7002` | `ESP_EVENT_TYPE_REG_DELETE_KEY` (`RegDeleteKey`, `reg_delete_key`; early-boot capable) | 192B | `0x0B` | `0` | `RegHandleCommon`: `registry-key-object [target] @0`, `registry [target] @64`, `ktm [target] @128` | None |
| `7003` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY` (`RegSetValueKey`, `reg_set_value_key`; early-boot capable) | 344B | `0x0B` | `0` | `RegHandleCommon` | `ValueName` (`+192`, `STRING`), `OldData.DataType` (`+216`), `OldData.DataSize` (`+232`), `OldData.Data` (`+248`, `REG_DATA`), `NewData.DataType` (`+280`), `NewData.DataSize` (`+296`), `NewData.Data` / `NewData` (`+312`, `REG_DATA`) |
| `7004` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY` (`RegDeleteValueKey`, `reg_delete_value_key`; early-boot capable) | 280B | `0x0B` | `0` | `RegHandleCommon` | `ValueName` (`+192`, `STRING`), `Data.DataType` (`+216`), `Data.DataSize` (`+232`), `Data` (`+248`, `REG_DATA`) |
| `7005` | `ESP_EVENT_TYPE_REG_RENAME_KEY` (`RegRenameKey`, `reg_rename_key`; early-boot capable) | 216B | `0x0B` | `0` | `RegHandleCommon` | `NewName` (`+192`, `STRING`) |
| `7006` | `ESP_EVENT_TYPE_REG_REPLACE_KEY` (`RegReplaceKey`, `reg_replace_key`; early-boot capable) | 240B | `0x0B` | `0` | `RegHandleCommon` | `OldFilePath` (`+192`, `PATH`), `NewFilePath` (`+216`, `PATH`) |
| `7007` | `ESP_EVENT_TYPE_REG_RESTORE_KEY` (`RegRestoreKey`, `reg_restore_key`; early-boot without FS slots) | 600B | `0x0B` | `0` | `RegHandleCommon` + `fileobject [target] @192`, `filestream/file/volume/disk [target, tag +320=1] @328..520`, `volume/disk [fileobject-volume, tag +320=2] @328/392` | `Flags` / `Format` (`+584`, `INTEGER`) |
| `7008` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY` (`RegSetKeySecurity`, `reg_set_key_security`; early-boot capable) | 232B | `0x0B` | `0` | `RegHandleCommon` | `SecurityInformation` (`+192`), `SecurityDescriptor` (`+208`, `SECURITY_DESCRIPTOR`) |
| `7009` | `ESP_EVENT_TYPE_REG_QUERY_KEY` (`RegQueryKey`, `reg_query_key`; early-boot capable) | 208B | `0x0B` | `0` | `RegHandleCommon` | `InformationClass` (`+192`, `INTEGER`) |
| `7010` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY` (`RegQueryValueKey`, `reg_query_value_key`; early-boot capable) | 232B | `0x0B` | `0` | `RegHandleCommon` | `ValueName` (`+192`, `STRING`), `InformationClass` (`+216`, `INTEGER`) |
| `7011` | `ESP_EVENT_TYPE_REG_SAVE_KEY` (`RegSaveKey`, `reg_save_key`; early-boot without FS slots) | 600B | `0x0B` | `0` | `RegHandleCommon` + `fileobject [target] @192`, `filestream/file/volume/disk [target, tag +320=1] @328..520`, `volume/disk [fileobject-volume, tag +320=2] @328/392` | `Flags` / `Format` (`+584`, `INTEGER`) |
| `7012` | `ESP_EVENT_TYPE_REG_LOAD_KEY` (`RegLoadKey`, `reg_load_key`; early-boot capable) | 320B | `0x0B` | `0` | `RegHandleCommon` + `token [target] @256` (`FileAccessToken`) | `RootKeyName` (`+192`, `STRING`), `SourceFilePath` (`+216`, `PATH`), `DesiredAccess` (`+240`) |
| `7013` | `ESP_EVENT_TYPE_REG_ENUM_KEY` (`RegEnumKey`, `reg_enum_key`; early-boot capable) | 224B | `0x0B` | `0` | `RegHandleCommon` | `Index` (`+192`, `INTEGER`), `InformationClass` (`+208`, `INTEGER`) |
| `7014` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY` (`RegEnumValueKey`, `reg_enum_value_key`; early-boot capable) | 224B | `0x0B` | `0` | `RegHandleCommon` | `Index` (`+192`, `INTEGER`), `InformationClass` (`+208`, `INTEGER`) |
| `8000` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE` (`ObCreateHandle`, `ob_create_handle`) | 576B | `0x19` | `1` | Union at `@8` (`TargetObjectType` at `+0`): `thread [target, tag=1]`, `process [target, tag=2]`, `desktop [target, tag=10]` | `KernelHandle` (`+528`, `BOOL`), `DesiredAccess` (`+544`), `OriginalDesiredAccess` (`+560`) |
| `8001` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE` (`ObDuplicateHandle`, `ob_duplicate_handle`) | 1,360B | `0x19` | `2` | Union at `@8` (`tag {1, 2, 10}` at `+0`) + `process [source] @528`, `process [target-process] @920` | `KernelHandle` (`+1312`, `BOOL`), `DesiredAccess` (`+1328`), `OriginalDesiredAccess` (`+1344`) |
| `9000` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` (`BootLoadDriver`, `boot_load_driver`; mandatory `lifetime="4"` on top-level rules) | 224B | `0x07` | `0` | None (top-level `RuleDescriptor` slots only) | `ImageFlags` (`+0`), `ImagePath` (`+16`, `PATH`), `RegistryPath` (`+40`, `PATH`), `CertificatePublisher` (`+64`, `STRING`), `CertificateIssuer` (`+88`, `STRING`), `ImageHashSize` (`+112`), `ImageHash` (`+128`, `BINARY`), `CertificateThumbprintSize` (`+152`), `CertificateThumbprint` (`+168`, `BINARY`), `ImageHashAlgorithm` (`+192`), `ThumbprintHashAlgorithm` (`+208`) |

Event-specific I/O notes:

- **`PipeCreate` (`5000`) and `MailslotCreate` (`6000`)**: Both use `IoRequestor` rather than `IoCommon` and do not expose `scope="fileobject-volume"` (union tag `2` at `+1056` applies only to the other 17 minifilter I/O events).
- **`VolumeMount` (`4000`) default notifications**: `PopulateDefaultNotificationQueries` keeps `TargetFileObject.IncludeInNotification` (`+960`) at `0` because `IRP_MJ_VOLUME_MOUNT` has no `TargetFileObject`.

### Multi-Slot `<filter>` Siblings Versus Homogeneous Boolean Combinators (`<and>`, `<or>`, `<xor>`, `<not>`)

WESP separates single-slot ROBDD boolean trees from cross-slot rule configuration conjunctions:

```xml
<!-- Homogeneous 3-ary <and> inside a single slot (Process @0 on 1000) -->
<rule name="proc-and3" event="ProcessCreate" eventType="1000" action="1">
	<and>
		<filter type="10" comparand="1" property="20" value="$nt:C:\Windows\System32\cmd.exe"/>
		<filter type="10" comparand="1" property="11" value="0"/>
		<filter type="10" comparand="3" property="1" op="contains" value="esptool-and3-pos"/>
	</and>
</rule>

<!-- Cross-family sibling <filter> nodes routed to distinct slots (Process @0 + Client @104) -->
<rule name="proc-implicit-and" event="ProcessCreate" eventType="1000" action="1">
	<filter type="10" comparand="1" property="20" value="$nt:C:\Windows\System32\cmd.exe"/>
	<filter type="1" comparand="1" property="1" value="1"/>
</rule>
```

| Combinator / Placement | Arity | DLL Constructor | Homogeneity and Slot Routing Rules |
|---|---|---|---|
| `<and>` | N-ary (`>= 2` children) | `EspCreateAndFilter` | All leaves must share the same `type`, compatible `scope`, and (when `type="0"`) identical `field` and `comparisonType`; `CreateFilterTree` left-folds 3+ children via `UniqueFilterHandle` |
| `<or>` | N-ary (`>= 2` children) | `EspCreateOrFilter` | Same homogeneity invariant and N-ary left-folding as `<and>` |
| `<xor>` | N-ary (`>= 2` children) | `EspCreateXorFilter` | Same homogeneity invariant and N-ary left-folding as `<and>` |
| `<not>` | Unary (1 child) | `EspCreateNotFilter` | `0` or `>= 2` children return `E_INVALIDARG`; inherits child slot target |
| Multiple top-level `<filter>` / combinator siblings on `<rule>` | `>= 2` roots | Per-slot routing + `EspCreateAndFilter` within same slot | `FinalizeRule` preserves all top-level roots in the parsed rule's filter list; `BuildAndAttachRuleConfig` groups roots by `(target, slot offset, ctor)`, writing distinct-slot roots into their respective `EventConfig` / `RuleDescriptor` slots (evaluated conjunctively by `wesp.sys`) and left-folding `>= 2` roots that map to the same slot via `EspCreateAndFilter` |

Placing cross-family leaves (such as `type="10"` `Process` and `type="1"` `Client`) inside an explicit `<and>`, `<or>`, or `<xor>` tag is rejected by `ValidateHomogeneousFilterCtor`, matching `espclient.dll` `Filter::new_composite`. Combinator tags also accept optional `scope="..."` and `field="..."` attributes, which propagate down to child leaves that omit them.

## Filter Leaves and Complete 18-Comparand Catalog

### `<filter>` Attribute Specification

A `<filter>` element compiles into a single WESP ROBDD predicate leaf via `EspSession::CreateLeafFilter` (`esptool/src/esp/EspFilterBuild.cpp`) and `EncodeFilterComparand` (`esptool/src/esp/EspComparandEncode.cpp`):

```xml
<filter type="process" property="IMAGE_FILE_NT_PATH" op="eq"
	caseSensitive="false" value="$nt:C:\Windows\System32\cmd.exe"/>

<filter type="0" field="WriteBuffer" comparisonType="6" op="eq"
	lhsOffset="0" lhsLength="3" value="65-73-70"/>
```

| Attribute | Type | Default | Semantics |
|---|---|---|---|
| `type` | `INT32` or Token | `0` | Filter constructor selector: `0` (`untyped`, `value`, `ffi3` calling `EspCreateFilter`) or `1..16` (`EspCreate<Family>Filter`) |
| `scope` | String | `""` | Slot routing disambiguator across the 24 event scopes, top-level actor scopes, and parent-chain scopes (see [Scope Routing](#scope-routing-and-top-level-fallback-slots)) |
| `skipIfAbsent` / `objectFlags` / `processFlags` | Bool / Mask | `0` | Domain object config `Flags` (`+0`): `skipIfAbsent="true"` (`0x01` on 7 supported configs); `processFlags` accepts `0x00..0x1F` or CSV tokens (`skipIfAbsent`, `includeParentChain`, `queryPropertiesParentChain`, `any`/`matchAnyParent`, `all`/`matchAllParents`) |
| `parentFlags` / `parentDepth` | Mask / `1..8` | `0` (`0x08` on `ancestors`) / `1` | `ESP_PROCESS_CONFIG` parent-chain walk flags (`0x00..0x1F`, `0x08` and `0x10` mutually exclusive) and ancestor depth (`1..8`); combinators propagate these attributes to child leaves |
| `field` | String | `""` | Standalone `ValueSlotSpec` name when `type="0"` (auto-infers `comparisonType` when `comparisonType` is omitted; also optional when an event has a unique value slot for `comparisonType`) |
| `property` | `UINT32` or Token | `0` | Property ID (`> 0` required when `type` is `1..16`; must be `0` or omitted when `type="0"`), symbolic property suffix/alias, or `context:<key>` (`0..0x7FFFFFFF`, setting `0x80000000`) |
| `operand` | `UINT64` | `0` | Fallback numeric `property` ID when `property` is omitted or `0` |
| `comparisonType` | `1..18` or Token | Schema default | Explicit `ESP_COMPARISON_TYPE` (`1..18`); must match the property schema's expected comparison type on standard properties (`1` on `context:<key>`) |
| `comparand` | `INT32` or Token | `1` (or `4` with `collection`) | When numeric (`!= 0`), selects the inner relational operator (`1..11` for `INTEGER`, `1..4` for `STRING`, `1..3` for `BINARY`, `1..2` for `BOOL`/`SID`); when symbolic, resolves `ESP_COMPARISON_TYPE` (`1..18`) |
| `op` | String | `""` | Symbolic inner operator (`eq`, `ne`, `lt`, `le`, `gt`, `ge`, `all_bits_set`, `no_bits_set`, `any_bit_set`, `not_all_bits_set`, `in_collection`, `match`, `contains`, `does_not_contain`, `subset`, `intersecting`, `disjoint`, `includes`, `range`, `exists`, `not_found`); takes precedence over numeric `comparand` |
| `value` | String | `""` | Immediate literal operand (UTF-16 string, integer, boolean, binary bytes, SDDL, LUID, IP address/range/CIDR, or port/range); binary values decode via [`ParseBinaryText`](#binary-and-guid-literal-decoding-parsebinarytext) |
| `collection` | String | `""` | Document `<collection name="...">` identifier or existing kernel collection `GUID` |
| `caseSensitive` / `caseInsensitive` | Boolean | `false` (`0`) | Sets `ESP_STRING_VALUE_SOURCE.CaseSensitive` (`+12` in `ESP_STRING_COMPARISON`: `1` sensitive, `0` insensitive) and inline string collection `StringFlags` |
| `bindingKey` | `UINT64` | Unset | Switches `SourceType` to `2` (`ESP_VALUE_SOURCE_TYPE_BINDING_KEY`) on `BOOL`, `INTEGER`, `STRING`, `BINARY`, `SID`, and `TOKEN_GROUPS` |
| `lhsTransforms` / `lhsTransform` | CSV | `""` | Left-hand `ESP_NUMERICAL_TRANSFORM_LIST` (`<op>:<val>,...`) on `INTEGER` (`3`) |
| `rhsTransforms` / `rhsTransform` | CSV | `""` | Right-hand `ESP_NUMERICAL_TRANSFORM_LIST` (`<op>:<val>,...`) on `INTEGER` (`3`) |
| `lhsOffset`, `lhsLength`, `rhsOffset`, `rhsLength` | `UINT32` | `0` | Byte slice bounds on `BINARY` (`6`) |
| `listOp` | Token or `1..2` | `1` (`contains`) | Outer list membership operator (`1 = CONTAINS`, `2 = DOES_NOT_CONTAIN`) on `STRING_LIST` (`5`), `EA_LIST` (`7`), `ECP_LIST` (`8`), `TOKEN_GROUPS` (`12`), and `TOKEN_PRIVILEGES` (`13`) |
| `contextOp` | Token or `1..5` | Auto-inferred | `ESP_CONTEXT_KEY_COMPARISON.ComparisonType`: `1=exists`, `2=not_found`, `3=integer`, `4=string`, `5=binary` |
| `regDataType` | Token or `1..3` | Auto-inferred | `ESP_REG_DATA_COMPARISON.ComparisonType`: `1=integer`, `2=string`, `3=binary` |
| `eaName`, `eaValue` | String | `""` | Extended attribute name and value (`ascii:`, hex, or raw ASCII) for `EA_LIST` (`7`) |
| `ecpGuid`, `ecpIsFromUserMode`, `ecpContents` | GUID / Bool / Hex | Unset | Sub-predicates for `ECP_LIST` (`8`) |
| `rangeOffset` (`offset`), `rangeLength` (`length`) | `UINT64` | `0` | Byte range bounds (`length > 0`, non-overflowing) for `BYTE_RANGE` (`9`) |
| `sidFormat` | Token or `1..3` | `3` (`sddl`) | `ESP_SID_COMPARISON.Format`: `1=binding-key`, `2=raw` (binary `PSID`), `3=sddl` (`PCWSTR`) |
| `tokenAttributes` (`attributes`) | `<op>:<val>` or Int | `""` | Group or privilege attribute integer comparison for `TOKEN_GROUPS` (`12`) and `TOKEN_PRIVILEGES` (`13`) |
| `sdOwner` (`ownerSid`), `sdGroup` (`groupSid`), `sdRaw` | SDDL / Hex | `""` | Owner SID, primary group SID, and raw/SDDL descriptor bytes for `SECURITY_DESCRIPTOR` (`18`) |
| `format` | Token or `1..2` | Auto (`1` or `2`) | `ESP_PATH_FORMAT` (`1 = dos`, `2 = nt`) at `+0` of `ESP_PATH_COMPARISON` (`14`, `type="0"` `FFI 3` only) |
| `ipEnd` (`endValue`), `prefixLength` | IP / `0..128` | Unset | Upper IP bound (`SPAN`) or CIDR prefix length (`SUBNET`) for `NETWORK_IP_ADDRESS` (`15`) |
| `portStart`, `portEnd` | `0..65535` | Unset | Inclusive port bounds for `NETWORK_PORT` (`16`) `RANGE` (`3`) |
| `mbiField` or `baseAddress`, `allocationBase`, `allocationProtect`, `partitionId`, `regionSize`, `state`, `protect`, `memType` (`mbi*` aliases) | `<op>:<val>` or Int | `""` | Per-slot `ESP_INTEGER_COMPARISON` expressions across the 8 slots of `MEMORY_ADDRESS_BASIC` (`17`) |
| `<prefix>{Op,Collection,CaseSensitive,CaseInsensitive,BindingKey,LhsTransforms,RhsTransforms,LhsOffset,LhsLength,RhsOffset,RhsLength}` | Various | Unset | Optional composite sub-predicate overrides for `eaName`, `eaValue`, `ecpGuid`, `ecpIsFromUserMode`, `ecpContents`, `tokenSid`, `tokenLuid`, `tokenAttributes`, `sdOwner`, `sdGroup`, `sdRaw`, and `mbi<Field>` (e.g., `eaValueOp="ne"`, `ecpContentsLhsOffset="4"`, `sdOwnerOp="ne"`, `tokenAttributesOp="any_bit_set"`) |
| `propertyName` | String | `""` | Optional human-readable annotation retained in the AST for diagnostics |

#### Empty Filter Representation

A `<rule>` with no `<filter>` or combinator children, or a `<filter type="0"/>` element with all value/field/comparand/collection/binding attributes unset (`EspSession::IsEmptyFilter`), installs an unfiltered rule for that `eventType` (still populating default notification `Properties` arrays on queue-backed rules).

### Filter Constructor Index (`type` `0..16`), Public `FilterType`, and `espclient.dll` Rust FFI Codes

`esptool` constructor indices `0..16` map onto 1 untyped export (`EspCreateFilter`) and 16 typed exports (`EspCreate<Family>Filter`). Inside `espclient.dll`, `Esp::Details::CreateFilterInternal` remaps public `Esp::FilterType` values (`1..12` and `14..18`; `13` is unused) to internal Rust FFI codes with five swaps (`{1->3, 3->1, 6->7, 7->8, 8->6}`, mirrored by `EspFilterTypeToFfiCode` in `EspFilterSchema.h`); all other families are identity-mapped, as tabulated below. WESP defines no `Handle` filter or property family (`8000` and `8001` filter target objects via `Thread`, `Process`, or `Desktop`, and handle masks via `FFI 3` `DesiredAccess`, `OriginalDesiredAccess`, and `KernelHandle`).

| `type` Index | Symbolic XML `type` Tokens | `espclient.dll` Export | Public `FilterType` | Rust `FFI` Code | Property Count | Live Query Export (`EspQuery*Properties`) |
|---|---|---|---|---|---|---|
| `0` | `0`, `untyped`, `value`, `ffi3` | `EspCreateFilter` | `1` | `3` (`PropertyId = 0`) | Standalone value slots | None (decoded from `ESP_<EVENT>_PARAMETERS`) |
| `1` | `1`, `client` | `EspCreateClientFilter` | `2` | `2` | 1 + `context:<key>` | `EspQueryClientProperties` |
| `2` | `2`, `desktop` | `EspCreateDesktopFilter` | `14` | `14` | 1 + `context:<key>` | `EspQueryDesktopProperties` |
| `3` | `3`, `disk` | `EspCreateDiskFilter` | `10` | `10` | 13 + `context:<key>` | `EspQueryDiskProperties` |
| `4` | `4`, `event` | `EspCreateEventFilter` | `3` | `1` | 3 + `context:<key>` | Notification `EventConfig` query array only (15 `EspQuery*` exports total) |
| `5` | `5`, `file` | `EspCreateFileFilter` | `6` | `7` | 18 + `context:<key>` | `EspQueryFileProperties` |
| `6` | `6`, `fileobject`, `fo` | `EspCreateFileObjectFilter` | `7` | `8` | 28 + `context:<key>` | `EspQueryFileObjectProperties` |
| `7` | `7`, `filestream`, `stream` | `EspCreateFileStreamFilter` | `8` | `6` | 4 + `context:<key>` | `EspQueryFileStreamProperties` |
| `8` | `8`, `registrykey`, `registry_key`, `registry` | `EspCreateRegistryKeyFilter` | `11` | `11` | 4 + `context:<key>` | `EspQueryRegistryKeyProperties` |
| `9` | `9`, `registrykeyobject`, `registry_key_object`, `regkeyobject` | `EspCreateRegistryKeyObjectFilter` | `12` | `12` | 2 + `context:<key>` | `EspQueryRegistryKeyObjectProperties` |
| `10` | `10`, `process` | `EspCreateProcessFilter` | `5` | `5` | 23 + `context:<key>` | `EspQueryProcessProperties` |
| `11` | `11`, `thread` | `EspCreateThreadFilter` | `4` | `4` | 11 + `context:<key>` | `EspQueryThreadProperties` |
| `12` | `12`, `token`, `processtoken`, `threadtoken` | `EspCreateTokenFilter` | `18` | `18` | 12 (11 filterable) + `context:<key>` | `EspQueryTokenProperties` |
| `13` | `13`, `volume` | `EspCreateVolumeFilter` | `9` | `9` | 16 + `context:<key>` | `EspQueryVolumeProperties` |
| `14` | `14`, `pipe` | `EspCreatePipeFilter` | `16` | `16` | 2 + `context:<key>` | `EspQueryPipeProperties` |
| `15` | `15`, `mailslot` | `EspCreateMailslotFilter` | `17` | `17` | 2 + `context:<key>` | `EspQueryMailslotProperties` |
| `16` | `16`, `ktm`, `ktmtransaction`, `transaction` | `EspCreateKtmTransactionFilter` | `15` | `15` | 3 + `context:<key>` | `EspQueryKtmTransactionProperties` |

### Complete 18 `ESP_COMPARISON_TYPE` Structures (`1..18`)

Every `ESP_*_COMPARISON` structure in `esptool/src/esp/EspComparandEncode.h` is 8-byte aligned (`alignas(8)`):

| Code | Official `ESP_COMPARISON_TYPE_*` (`comparisonType` Tokens) | Size | Binary Layout and Inner Operators |
|---|---|---|---|
| `1` | `CONTEXT_KEY` (`contextkey`, `context_key`) | 64B | `+0 ComparisonType`: `1=KEY_EXISTS` (`exists`), `2=KEY_NOT_FOUND` (`not_found`), `3=INTEGER` (`+8..+63 ESP_INTEGER_COMPARISON`), `4=STRING` (`+8..+39 ESP_STRING_COMPARISON`), `5=BINARY` (`+8..+55 ESP_BINARY_COMPARISON`); mandatory whenever `PropertyId & 0x80000000 != 0`, and returns `E_NOTIMPL` on `type="0"` `FFI 3` |
| `2` | `BOOL` (`bool`, `boolean`) | 16B | `+0 ComparisonType`: `1=EQUALS` (`eq`, `==`), `2=NOT_EQUALS` (`ne`, `!=`); `+4 SourceType` (`1=RAW BOOL`, `2=BINDING_KEY UINT64`); `+8 Raw/BindingKey` (`true` and `1` encode `1`; `false` and `0` encode `0`) |
| `3` | `INTEGER` (`integer`, `numeric`) | 56B | `+0 ComparisonType` (`1..11`), `+8..+23 LhsTransformList` (16B), `+24` `Collection*` (when `11`) or 32B `ESP_INTEGER_VALUE_SOURCE` (`+24 SourceType`, `+32..+47 RhsTransformList`, `+48 Raw/BindingKey`) |
| `4` | `STRING` (`string`) | 32B | `+0 ComparisonType`: `1=EQUALS` (`eq`), `2=NOT_EQUALS` (`ne`), `3=PATTERN_MATCH` (`match`, `pattern`, `wildcard`, or substring `contains`), `4=IS_IN_COLLECTION` (`in_collection`); `+8` `Collection*` or 24B `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, **`+12 BOOL CaseSensitive`**, `+16..+31 ESP_UNICODE_STRING` / `BindingKey`) |
| `5` | `STRING_LIST` (`stringlist`, `string_list`) | 40B | **`+0 ComparisonType` (`1=CONTAINS`, `2=DOES_NOT_CONTAIN`)** via `listOp` or `op`; `+8..+39 ESP_STRING_COMPARISON` (`File:17` `ADS_NAMES`) |
| `6` | `BINARY` (`binary`) | 48B | `+0 ComparisonType`: `1=EQUALS` (`eq`), `2=NOT_EQUALS` (`ne`), `3=IS_IN_COLLECTION` (`in_collection`); `+4 LhsOffset`, `+8 LhsLength`, `+16` `Collection*` or 32B `ESP_BINARY_VALUE_SOURCE` (`+16 SourceType`, `+20 RhsOffset`, `+24 RhsLength`, `+32..+47 ESP_BUFFER` / `BindingKey`) |
| `7` | `EA_LIST` (`ealist`, `ea_list`) | 104B | `+0 ComparisonType` (`1=CONTAINS`, `2=DOES_NOT_CONTAIN`); `+8..+55 EaName` (`ESP_BINARY_COMPARISON`), `+56..+103 EaValue` (`ESP_BINARY_COMPARISON`) |
| `8` | `ECP_LIST` (`ecplist`, `ecp_list`) | 120B | `+0 ComparisonType` (`1=CONTAINS`, `2=DOES_NOT_CONTAIN`); `+8..+55 Ecp` (16B `GUID` binary comparison), `+56..+71 IsFromUserMode` (`ESP_BOOL_COMPARISON`), `+72..+119 Contents` (`ESP_BINARY_COMPARISON`) |
| `9` | `BYTE_RANGE` (`byterange`, `byte_range`) | 24B | `+0 ComparisonType`: `1=SUBSET` (`subset`, `contained_in`), `2=INTERSECTING` (`intersecting`, `overlaps`, default), `3=DISJOINT` (`disjoint`); `+8 Offset` (`UINT64`), `+16 Length` (`UINT64 > 0`, `offset + length` checked against `UINT64_MAX`); accepts `rangeOffset`/`rangeLength` or `value="<offset>:<length>"` |
| `10` | `REG_DATA` (`regdata`, `reg_data`) | 64B | `+0 ComparisonType` (`regDataType`: `1=INTEGER`, `2=STRING`, `3=BINARY`); `+8..+63` union of `ESP_INTEGER_COMPARISON`, `ESP_STRING_COMPARISON`, or `ESP_BINARY_COMPARISON` |
| `11` | `SID` (`sid`) | 16B | `+0 ComparisonType`: `1=EQUALS` (`eq`), `2=NOT_EQUALS` (`ne`); `+4 Format` (`1=BINDING_KEY`, `2=RAW const SID*`, `3=SDDL PCWSTR` default, validated via `ConvertStringSidToSidW`); `+8 u` |
| `12` | `TOKEN_GROUPS` (`tokengroups`, `token_groups`) | 80B | `+0 ComparisonType` (`1=CONTAINS`, `2=DOES_NOT_CONTAIN`); `+8..+23 SidComparison` (`ESP_SID_COMPARISON`), `+24..+79 AttributesComparison` (`ESP_INTEGER_COMPARISON` via `tokenAttributes`) |
| `13` | `TOKEN_PRIVILEGES` (`tokenprivileges`, `token_privileges`) | 112B | `+0 ComparisonType` (`1=CONTAINS`, `2=DOES_NOT_CONTAIN`); `+8..+55 LuidComparison` (8B `LUID` resolved from privilege name via `LookupPrivilegeValueW`, `UINT64`, or 8-byte hex), `+56..+111 AttributesComparison` (`tokenAttributes`) |
| `14` | `PATH` (`path`) | 40B | **Restricted strictly to `type="0"` (`FFI 3` `EspCreateFilter` on `ESP_PATH_CONFIG` slots)**: **`+0 ESP_PATH_FORMAT Format` (`1=DOS`, `2=NT`)**, `+8..+39 ESP_STRING_COMPARISON` (auto-selects `2=NT` when `value` starts with `$nt:`, `$reg:`, `\Device\`, or a registry hive prefix, else `1=DOS`) |
| `15` | `NETWORK_IP_ADDRESS` (`networkipaddress`, `ipaddress`, `ip`) | 56B | `+0 ComparisonType`: `1=INCLUDES` (`includes`, `eq` encoding 20B `ESP_NETWORK_IP_ADDRESS` `{family 1=IPv4/2=IPv6, addr}`), `2=RANGE` (`range`, `subnet` encoding 44B `ESP_NETWORK_IP_ADDRESS_RANGE`: `range_type=1` `SPAN` via `start-end` or `ipEnd`, `range_type=2` `SUBNET` via `addr/prefix` or `prefixLength`), `3=IS_IN_COLLECTION` (**uses `ESP_COLLECTION_TYPE_BINARY = 3`**, 4B `IN_ADDR` or 16B `IN6_ADDR`) |
| `16` | `NETWORK_PORT` (`networkport`, `port`) | 16B | `+0 ComparisonType`: `1=EQUALS` (`eq`), `2=NOT_EQUALS` (`ne`), `3=RANGE` (`range` via `portStart`/`portEnd` or `start-end` in `0..65535`), `4=IS_IN_COLLECTION` (**uses `ESP_COLLECTION_TYPE_INTEGER = 1`**) |
| `17` | `MEMORY_ADDRESS_BASIC` (`memoryaddressbasic`, `mbi`) | 448B | 8 inline 56B `ESP_INTEGER_COMPARISON` slots: `+0 BaseAddress`, `+56 AllocationBase`, `+112 AllocationProtect`, **`+168 PartitionId`**, `+224 RegionSize`, `+280 State`, `+336 Protect`, `+392 Type` (`memType`); at least one slot must be populated |
| `18` | `SECURITY_DESCRIPTOR` (`securitydescriptor`, `sd`) | 80B | `+0..+15 Owner` (`sdOwner`), `+16..+31 PrimaryGroup` (`sdGroup`), `+32..+79 Raw` (`sdRaw` or `value` decoded from hex bytes or SDDL via `ConvertStringSecurityDescriptorToSecurityDescriptorW`) |

#### `ESP_INTEGER_COMPARISON` Operators (`1..11`) and `ESP_NUMERICAL_TRANSFORM_TYPE` (`1..9`)

| `comparand` Code | Official Constant | Accepted XML `op` Tokens | Evaluation Condition |
|---|---|---|---|
| `1` | `ESP_INTEGER_COMPARISON_TYPE_EQUALS` | `eq`, `equals`, `==` | `lhs == rhs` |
| `2` | `ESP_INTEGER_COMPARISON_TYPE_NOT_EQUALS` | `ne`, `not_equals`, `not-equals`, `!=` | `lhs != rhs` |
| `3` | `ESP_INTEGER_COMPARISON_TYPE_LESS_THAN` | `lt`, `less_than`, `<` | `lhs < rhs` |
| `4` | `ESP_INTEGER_COMPARISON_TYPE_LESS_THAN_OR_EQUALS` | `le`, `lte`, `less_than_or_equals`, `<=` | `lhs <= rhs` |
| `5` | `ESP_INTEGER_COMPARISON_TYPE_GREATER_THAN` | `gt`, `greater_than`, `>` | `lhs > rhs` |
| `6` | `ESP_INTEGER_COMPARISON_TYPE_GREATER_THAN_OR_EQUALS` | `ge`, `gte`, `greater_than_or_equals`, `>=` | `lhs >= rhs` |
| `7` | `ESP_INTEGER_COMPARISON_TYPE_ARE_ALL_FLAGS_SET` | `all_bits_set`, `has_all_bits`, `are_all_flags_set` | `(lhs & rhs) == rhs` |
| `8` | `ESP_INTEGER_COMPARISON_TYPE_ARE_ALL_FLAGS_CLEAR` | `no_bits_set`, `lacks_any_bit`, `are_all_flags_clear` | `(lhs & rhs) == 0` |
| `9` | `ESP_INTEGER_COMPARISON_TYPE_IS_ANY_FLAG_SET` | `any_bit_set`, `has_any_bit`, `is_any_flag_set` | `(lhs & rhs) != 0` |
| `10` | `ESP_INTEGER_COMPARISON_TYPE_IS_ANY_FLAG_CLEAR` | `not_all_bits_set`, `lacks_all_bits`, `is_any_flag_clear` | `(lhs & rhs) != rhs` |
| `11` | `ESP_INTEGER_COMPARISON_TYPE_IS_IN_COLLECTION` | `in_collection`, `is_in_collection`, `in` | Membership in an `ESP_COLLECTION_TYPE_INTEGER` (`1`) collection |

Because `wesp.sys` evaluates ordered integer comparisons (`lt`/`le`/`gt`/`ge`, ops `3..6`) as unsigned `UINT64`, `EncodeIntegerSub` rejects negative literals (leading `-`) on ops `3..6` to prevent silent wraparound; equality/bitmask ops (`1`, `2`, `7..10`) and integer collections (`11`) accept signed two's-complement negative inputs.

`lhsTransforms` and `rhsTransforms` accept comma-separated steps of 16-byte `ESP_NUMERICAL_TRANSFORM` (`{UINT32 Type, pad[4], UINT64 Value}`):

- `1`: `add` or `+` (`x + val`)
- `2`: `sub`, `subtract`, or `-` (`x - val`)
- `3`: `mul` or `multiply` (`x * val`)
- `4`: `div`, `divide`, or `/` (`x / val`; `val == 0` is rejected)
- `5`: `mod`, `modulo`, or `%` (`x % val`; `val == 0` is rejected)
- `6`: `bitand`, `bitwise_and`, or `and` (`x & val`)
- `7`: `bitor`, `bitwise_or`, or `or` (`x | val`)
- `8`: `bitxor`, `bitwise_xor`, or `xor` (`x ^ val`)
- `9`: `bitnot`, `bitwise_not`, `not`, or `~` (`~x`; operand stored as `0`)

#### String Substring `op="contains"` Versus List `listOp="contains"`

- On `STRING` (`4`) and `PATH` (`14`), `op="contains"` selects `ComparisonType = 3` (`PATTERN_MATCH`), escapes any literal `|`, `*`, and `?` characters in the expanded operand via `EscapeWespPatternLiteral`, and wraps the escaped literal as `*<escaped>*`. Empty string literals (`""`) store `{0, L""}` with a non-null 2-byte-aligned `wchar_t*` buffer as required by `espclient.dll` `StringComparison::try_from_raw`.
- On `STRING_LIST` (`5`), `EA_LIST` (`7`), `ECP_LIST` (`8`), `TOKEN_GROUPS` (`12`), and `TOKEN_PRIVILEGES` (`13`), `listOp="contains"` (or `op="contains"`) sets the outer list discriminant (`+0`) to `1 = CONTAINS` (`listOp="does_not_contain"` sets `2 = DOES_NOT_CONTAIN`). On `STRING_LIST` (`File:17` `ADS_NAMES`), the inner `ESP_STRING_COMPARISON` at `+8` uses `comparand="1"` (`EQUALS`) or `comparand="3"` (`PATTERN_MATCH`).

### In-Kernel Collections (`<collections>`, `<collection>`, `<entry>`)

`<collections>` declares 28-byte `ESP_COLLECTION_DESCRIPTOR` (`+0 GUID CollectionId`, `+16 ESP_COLLECTION_TYPE CollectionType`, `+20 ESP_COLLECTION_LIFETIME Lifetime`, `+24 ESP_STRING_COLLECTION_FLAGS StringFlags`) objects created via `EspCreateCollection` and populated via `EspUpdateCollection` before rule compilation:

```xml
<collections>
	<collection name="cmd-images" type="string" lifetime="client-session" caseSensitive="false">
		<entry>$nt:C:\Windows\System32\cmd.exe</entry>
	</collection>
	<collection name="token-levels" type="integer">
		<entry>12288</entry>
		<entry>16384</entry>
	</collection>
	<collection name="esp-bytes" type="binary">
		<entry>65-73-70</entry>
	</collection>
	<collection name="reopen" open="true" guid="{391d246d-f7bc-dd43-894a-0ab429fa8dad}"/>
</collections>
```

| Element / Attribute | Type | Default | Semantics |
|---|---|---|---|
| `<collection name="...">` | String | `""` | Symbolic identifier referenced by `<filter collection="...">` (filters may also pass a 32-hex `GUID` directly in `collection="..."` to open an existing kernel collection) |
| `<collection type="...">` | Token or `1..3` | `string` (`2`) | `ESP_COLLECTION_TYPE`: `1` (`integer`), `2` (`string`), `3` (`binary`) |
| `<collection lifetime="...">` | Token or `1..3` | `client-session` (`1`) | `ESP_COLLECTION_LIFETIME`: `1` (`client-session`, `transient`), `2` (`boot-session`), `3` (`persisted`, `persistent`) |
| `<collection caseSensitive="...">` | Boolean | `false` | Toggles `0x1` (`ESP_STRING_COLLECTION_FLAGS_CASE_SENSITIVE`) in `StringFlags` (`+24`; valid only when `type="string"`) |
| `<collection supportPatternMatch="...">` | Boolean | `true` | Toggles `0x2` (`ESP_STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH`) in `StringFlags` (`false` creates a literal-only string collection) |
| `<collection stringFlags="...">` | `0..3` | `2` (or `0` non-string) | Explicit `ESP_STRING_COLLECTION_FLAGS` bitmask (`0x1 = CASE_SENSITIVE`, `0x2 = SUPPORT_PATTERN_MATCH`) |
| `<collection removeAllExisting="...">` | Boolean | `false` | Passes `ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING` (`0x1`) to `EspUpdateCollection` (atomic replace on `open="true"` or newly created collections) |
| `<collection open="...">` | Boolean | `false` | Opens an existing kernel collection via `EspOpenCollection` instead of creating a new one (`guid` required; child `<entry>` additions/removals and `removeAllExisting` are applied) |
| `<collection guid="...">` | GUID | `GUID_NULL` | Explicit `CollectionId` (required when `open="true"`) |
| `<entry [op="add\|remove"] [value="..."]>` | Text | `op="add"` | Adds (`1`) or removes (`2`, `op="remove"`) an integer, string, or binary entry in the update batch (encoding rules below) |

Entry encoding by collection type:

- **`integer`**: Unsigned `UINT64` decimal or `0x` hex (matching `wesp.sys` `IntegerCollection`). `esptool` accepts `0..UINT64_MAX`, optional leading `+`, and signed negative two's-complement literals down to `INT64_MIN` (normalized to unsigned `UINT64`).
- **`string`**: `$nt:`/`$reg:`-expanded non-empty UTF-16 (`<= 65,534` bytes).
- **`binary`**: Decoded via [`ParseBinaryText`](#binary-and-guid-literal-decoding-parsebinarytext) (also accepts IPv4 and IPv6 literals).

When a `<filter>` selects `IS_IN_COLLECTION` (`comparand="4"` on `STRING`, `comparand="11"` on `INTEGER`, `comparand="3"` on `BINARY` or `NETWORK_IP_ADDRESS`, `comparand="4"` on `NETWORK_PORT`) without `collection="..."`, `EspSession::ResolveFilterCollection` automatically creates a single-entry collection of the required `ESP_COLLECTION_TYPE` from `value="..."`. `wesp.sys` enforces a 100 MiB (`0x6400000`-byte) memory cap **per collection** across string, binary, and integer collections (13,107,200 `UINT64` entries for integer collections), plus per-entry caps of 32,767 (`0x7FFF`) UTF-16 code units (65,534 bytes) per string entry and 1 MiB (`0x100000` bytes) per binary entry.

### Binary and GUID Literal Decoding (`ParseBinaryText`)

Binary filter operands (`<filter value="...">`) and binary collection `<entry>` values share `ParseBinaryText`:

- **GUID literals**: Explicit `guid:<value>` prefixes and canonical hyphenated or braced GUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` or `{...}`) encode in mixed-endian Windows `GUID` byte order (`Data1..3` little-endian).
- **Raw hex bytes**: Bare 32-hex strings without hyphens, `0x...` hex literals, and `-`/`:`/space-delimited hex byte pairs decode strictly as sequential raw bytes.
- **ASCII and IP literals**: `ascii:` encodes literal ASCII bytes. Binary collection entries also accept IPv4 and IPv6 literals (4-byte `IN_ADDR` or 16-byte `IN6_ADDR`).

### Path and Registry Prefix Expansion (`$nt:` and `$reg:`)

`ExpandFilterValue` (`esptool/src/esp/EspNtPath.cpp`) normalizes Win32 file paths and registry hive names before UTF-16 encoding:

- **`$nt:<Win32Path>`**:
  - **Prefix rewrites**: Expands `\\?\UNC\...` and `\\server\share...` to `\Device\Mup\...`, `\\.\pipe\...` and `\\?\pipe\...` to `\Device\NamedPipe\...`, and `\\.\mailslot\...` and `\\?\mailslot\...` to `\Device\Mailslot\...`; strips `\\?\` from `\\?\X:\...`.
  - **Existing literal drive targets**: Opens existing targets with `FILE_FLAG_BACKUP_SEMANTICS` to query `GetFinalPathNameByHandleW(..., VOLUME_NAME_NT)` and `NtQueryInformationFile` (`FileNameInformation`), and resolves the drive device prefix (`\Device\HarddiskVolumeN`) via `QueryDosDeviceW`.
  - **Non-existent leaves and wildcards**: Walks each path component with `FindFirstFileW` so on-disk directory and file casing is preserved even when the final leaf does not yet exist. When the input contains WESP wildcard or escape characters (`*`, `?`, or `|`), `ExpandWin32ToNtDevice` bypasses `CreateFileW` and skips `FindFirstFileW` probing from the first wildcard segment onward so glob patterns are preserved verbatim.
- **`$reg:<HivePath>` (and `$nt:<HivePath>` or unprefixed values on `RegistryKey:1` `NT_PATH` and `FFI 3` `RegistryPath` / `TargetKey`)**: `ExpandRegistryPath` rewrites Win32 hive prefixes case-insensitively into kernel Configuration Manager paths:
  - `HKLM` or `HKEY_LOCAL_MACHINE` expands to `\Registry\Machine`
  - `HKU` or `HKEY_USERS` expands to `\Registry\User`
  - `HKCU` or `HKEY_CURRENT_USER` expands to `\Registry\User\<CurrentUserSID>` (falling back to `\Registry\User\.DEFAULT`)
  - `HKCR` or `HKEY_CLASSES_ROOT` expands to `\Registry\Machine\Software\Classes`
  - `HKCC` or `HKEY_CURRENT_CONFIG` expands to `\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current`
  - Paths already starting with `\Registry\` are preserved unchanged.

### Wildcard Pattern Grammar and `|` Escape Rules

WESP pattern matching (`ESP_STRING_COMPARISON` operator `3 = PATTERN_MATCH`, string collections with `0x2 = SUPPORT_PATTERN_MATCH`, and `EspStringMatchesPattern` in `espclient.dll` / `wesp.sys`) implements the following exact grammar:

| Token | Matching Semantics |
|---|---|
| `*` | Matches 0 or more UTF-16 code units, crossing `\` and `/` path separators |
| `?` | Matches 1 UTF-16 code unit |
| `*{N}` | Bounded wildcard (`0 <= N <= 65535`): matches 0 or more UTF-16 code units while crossing at most `N` path separators (`\` or `/`) |
| `\|` | **Escape character (never alternation)**: `\|\|` matches literal `\|`, `\|*` matches literal `*`, `\|?` matches literal `?`, and `*\|{` matches `*` followed by literal `{` |

Patterns can be tested offline without a kernel session via `esptool match-pattern --pattern "<wesp_glob>" --input "<text>" [--ignore-case]`.

## Complete 16-Family, 143-Property, and Context-Key Catalog

`esptool/src/esp/EspFilterSchema.h` defines 143 positive standard property IDs across 16 families:

- **142 filterable + 1 query-only property**: Only `Token:1` (`ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL`) is query-only (see [Token](#token-type12-ffi-18-query-token--process-token--thread-token-12-properties)).
- **Permission tiers**: 141 standard properties are available to both Tier 0 and Tier 1 clients. Only 2 standard properties (`Process:22 = IS_WESP_CLIENT` and `Process:23 = IS_WESP_CLIENT_SELF`) plus all 16 `CONTEXT_KEY` (`0x80000000`) property macros require Tier 0. The tables below annotate only the two **Tier 0 only** properties; all other rows are Tier 1-allowed.
- **Stage constraints**: Only `Event:2` (`ESP_EVENT_PROPERTY_ID_NTSTATUS`) is completion-only in filters (requiring `Action = 2` or `notifyOnCompletion="true"`).
- **No `PATH` comparands on typed families**: `ESP_COMPARISON_TYPE_PATH` (`14`) is used exclusively on `type="0"` (`FFI 3` `EspCreateFilter`); all path-valued standard properties on `Process`, `Thread`, `FileObject`, `Volume`, `Disk`, `RegistryKey`, `Pipe`, and `Mailslot` use `ESP_COMPARISON_TYPE_STRING` (`4`).

### 16 `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` Macros (`0x80000000`)

Every one of the 16 families exposes an `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` macro computing `((UINT32)(key) | 0x80000000u)` (`0 <= key <= 0x7FFFFFFF`, Tier 0 only). In XML, both `<filter property="context:<key>" .../>` (paired with `comparisonType="1"` `CONTEXT_KEY`) and `<query kind="<family>" properties="context:<key>"/>` (decoded via `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO = 1`, 32 bytes) accept `context:<key>` across all 16 families.

### Client (`type="1"`, `FFI 2`, Query `client`, 1 Property)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_CLIENT_PROPERTY_ID_IS_CONNECTED` | `IS_CONNECTED`, `isConnected` | `2` (`BOOL`, 4B) | `2` (`BOOL`) | True while the WESP client holds an active port connection |

### Desktop (`type="2"`, `FFI 14`, Query `desktop`, 1 Property)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_DESKTOP_PROPERTY_ID_NAME` | `NAME`, `name` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Window station and desktop object name (`8000` / `8001` `TargetObjectType = 10` or `EspCreateDesktopReference`) |

### Disk (`type="3"`, `FFI 10`, Query `disk`, 13 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_DISK_PROPERTY_ID_NT_PATH` | `NT_PATH`, `ntPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Disk device NT path (for example, `\Device\Harddisk0\DR0`) |
| `2` | `ESP_DISK_PROPERTY_ID_DOS_PATH` | `DOS_PATH`, `dosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Disk DOS symbolic link path |
| `3` | `ESP_DISK_PROPERTY_ID_SERIAL_NUMBER` | `SERIAL_NUMBER`, `serialNumber` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Storage adapter/device serial string |
| `4` | `ESP_DISK_PROPERTY_ID_BUS_TYPE` | `BUS_TYPE`, `busType` | `29` (`STORAGE_BUS_TYPE`) | `3` (`INTEGER`) | `STORAGE_BUS_TYPE` enumeration value |
| `5` | `ESP_DISK_PROPERTY_ID_VENDOR_ID` | `VENDOR_ID`, `vendorId` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Storage descriptor vendor identifier |
| `6` | `ESP_DISK_PROPERTY_ID_PRODUCT_ID` | `PRODUCT_ID`, `productId` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Storage descriptor product identifier |
| `7` | `ESP_DISK_PROPERTY_ID_DISK_NUMBER` | `DISK_NUMBER`, `diskNumber` | `5` (`UINT32`) | `3` (`INTEGER`) | `STORAGE_DEVICE_NUMBER.DeviceNumber` |
| `8` | `ESP_DISK_PROPERTY_ID_INSTANCE_ID` | `INSTANCE_ID`, `instanceId` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | PnP device instance path |
| `9` | `ESP_DISK_PROPERTY_ID_IS_DEVICE_HOTPLUG` | `IS_DEVICE_HOTPLUG`, `isDeviceHotplug` | `2` (`BOOL`) | `2` (`BOOL`) | Hotplug device flag |
| `10` | `ESP_DISK_PROPERTY_ID_IS_MEDIA_HOTPLUG` | `IS_MEDIA_HOTPLUG`, `isMediaHotplug` | `2` (`BOOL`) | `2` (`BOOL`) | Hotplug media flag |
| `11` | `ESP_DISK_PROPERTY_ID_IS_MEDIA_REMOVABLE` | `IS_MEDIA_REMOVABLE`, `isMediaRemovable` | `2` (`BOOL`) | `2` (`BOOL`) | Removable media flag |
| `12` | `ESP_DISK_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `DEVICE_CHARACTERISTICS`, `deviceCharacteristics` | `5` (`UINT32`) | `3` (`INTEGER`) | `DEVICE_OBJECT.Characteristics` bitmask |
| `13` | `ESP_DISK_PROPERTY_ID_DEVICE_FLAGS` | `DEVICE_FLAGS`, `deviceFlags` | `5` (`UINT32`) | `3` (`INTEGER`) | `DEVICE_OBJECT.Flags` bitmask |

### Event (`type="4"`, Public `FilterType 3` / Rust `FFI 1`, Query `event`, 3 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Stage Constraints |
|---|---|---|---|---|---|
| `1` | `ESP_EVENT_PROPERTY_ID_PREVIOUS_MODE_IS_KERNEL_MODE` | `PREVIOUS_MODE_IS_KERNEL_MODE`, `previousModeIsKernelMode` | `2` (`BOOL`) | `2` (`BOOL`) | `0` (`FALSE`) for user-mode syscalls (`ExGetPreviousMode() == UserMode`), `1` (`TRUE`) for `KernelMode` callers |
| `2` | `ESP_EVENT_PROPERTY_ID_NTSTATUS` | `NTSTATUS`, `ntstatus` | `9` (`NTSTATUS`) | `3` (`INTEGER`) | **Completion-only filter** (rejected in pre-op unless `Action = 2` or `notifyOnCompletion="true"`) |
| `3` | `ESP_EVENT_PROPERTY_ID_EVENT_TIME` | `EVENT_TIME`, `eventTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | 64-bit `FILETIME` (100-ns ticks since `1601-01-01`) |

### File (`type="5"`, Public `FilterType 6` / Rust `FFI 7`, Query `file`, 18 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_FILE_PROPERTY_ID_FILE_ID_128` | `FILE_ID_128`, `fileId128` | `12` (`FILE_ID_128`) | `6` (`BINARY`) | 16-byte `FILE_ID_128` identifier |
| `2` | `ESP_FILE_PROPERTY_ID_ATTRIBUTES` | `ATTRIBUTES`, `attributes` | `5` (`UINT32`) | `3` (`INTEGER`) | `FILE_ATTRIBUTE_*` bitmask |
| `3` | `ESP_FILE_PROPERTY_ID_CREATION_TIME` | `CREATION_TIME`, `creationTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | File creation `FILETIME` |
| `4` | `ESP_FILE_PROPERTY_ID_LAST_ACCESS_TIME` | `LAST_ACCESS_TIME`, `lastAccessTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | Last access `FILETIME` |
| `5` | `ESP_FILE_PROPERTY_ID_LAST_WRITE_TIME` | `LAST_WRITE_TIME`, `lastWriteTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | Last write `FILETIME` |
| `6` | `ESP_FILE_PROPERTY_ID_CHANGE_TIME` | `CHANGE_TIME`, `changeTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | MFT/metadata change `FILETIME` |
| `7` | `ESP_FILE_PROPERTY_ID_EA_LIST` | `EA_LIST`, `eaList` | `15` (`EA_LIST`) | `7` (`EA_LIST`) | Extended attributes list (`eaName` / `eaValue` binary comparisons) |
| `8` | `ESP_FILE_PROPERTY_ID_IS_REPARSE_POINT` | `IS_REPARSE_POINT`, `isReparsePoint` | `2` (`BOOL`) | `2` (`BOOL`) | True when `FILE_ATTRIBUTE_REPARSE_POINT` is set |
| `9` | `ESP_FILE_PROPERTY_ID_IS_SYMLINK` | `IS_SYMLINK`, `isSymlink` | `2` (`BOOL`) | `2` (`BOOL`) | True when reparse tag is `IO_REPARSE_TAG_SYMLINK` |
| `10` | `ESP_FILE_PROPERTY_ID_IS_DIRECTORY` | `IS_DIRECTORY`, `isDirectory` | `2` (`BOOL`) | `2` (`BOOL`) | True for directory files |
| `11` | `ESP_FILE_PROPERTY_ID_IS_DIRECTORY_CASE_SENSITIVE` | `IS_DIRECTORY_CASE_SENSITIVE`, `isDirectoryCaseSensitive` | `2` (`BOOL`) | `2` (`BOOL`) | Per-directory case-sensitivity flag |
| `12` | `ESP_FILE_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR`, `securityDescriptor` | `16` (`SECURITY_DESCRIPTOR`, `T**`) | `18` (`SECURITY_DESCRIPTOR`) | File security descriptor (`sdOwner`, `sdGroup`, `sdRaw`) |
| `13` | `ESP_FILE_PROPERTY_ID_NUMBER_OF_LINKS` | `NUMBER_OF_LINKS`, `numberOfLinks` | `5` (`UINT32`) | `3` (`INTEGER`) | Hard link count |
| `14` | `ESP_FILE_PROPERTY_ID_REPARSE_TAG` | `REPARSE_TAG`, `reparseTag` | `5` (`UINT32`) | `3` (`INTEGER`) | `IO_REPARSE_TAG_*` value |
| `15` | `ESP_FILE_PROPERTY_ID_REPARSE_BUFFER` | `REPARSE_BUFFER`, `reparseBuffer` | `17` (`BUFFER`) | `6` (`BINARY`) | Raw reparse data buffer |
| `16` | `ESP_FILE_PROPERTY_ID_CACHED_SIGNING_LEVEL` | `CACHED_SIGNING_LEVEL`, `cachedSigningLevel` | `14` (`SIGNING_LEVEL`, 1B) | `3` (`INTEGER`) | Cached `SE_SIGNING_LEVEL` |
| `17` | `ESP_FILE_PROPERTY_ID_ADS_NAMES` | `ADS_NAMES`, `adsNames` | `18` (`STRING_LIST`) | `5` (`STRING_LIST`) | Alternate data stream names (`listOp="contains\|does_not_contain"` + inner `STRING` comparison) |
| `18` | `ESP_FILE_PROPERTY_ID_USN` | `USN`, `usn` | `13` (`USN`, `INT64`) | `3` (`INTEGER`) | NTFS/ReFS Update Sequence Number |

### FileObject (`type="6"`, Public `FilterType 7` / Rust `FFI 8`, Query `fileobject`, 28 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH` | `NORMALIZED_NT_PATH`, `normalizedNtPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Filter Manager normalized NT device path |
| `2` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_DOS_PATH` | `NORMALIZED_DOS_PATH`, `normalizedDosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Normalized Win32 DOS path |
| `3` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_NT_PATH` | `LOCAL_LOOPBACK_NT_PATH`, `localLoopbackNtPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Local backing NT path for loopback SMB shares |
| `4` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_DOS_PATH` | `LOCAL_LOOPBACK_DOS_PATH`, `localLoopbackDosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Local backing DOS path for loopback SMB shares |
| `5` | `ESP_FILE_OBJECT_PROPERTY_ID_EXTENSION` | `EXTENSION`, `extension` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Parsed file extension component |
| `6` | `ESP_FILE_OBJECT_PROPERTY_ID_FINAL_COMPONENT` | `FINAL_COMPONENT`, `finalComponent` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Final leaf component of the path |
| `7` | `ESP_FILE_OBJECT_PROPERTY_ID_RELATIVE_PATH` | `RELATIVE_PATH`, `relativePath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Volume-relative path without device prefix |
| `8` | `ESP_FILE_OBJECT_PROPERTY_ID_FILE_NAME` | `FILE_NAME`, `fileName` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | `FILE_OBJECT.FileName` |
| `9` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_NT_NAME` | `OPENED_NT_NAME`, `openedNtName` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Unnormalized opened NT name (`FLT_FILE_NAME_OPENED`) |
| `10` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_DOS_NAME` | `OPENED_DOS_NAME`, `openedDosName` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Unnormalized opened DOS name |
| `11` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `IS_TRANSACTED`, `isTransacted` | `2` (`BOOL`) | `2` (`BOOL`) | True when opened inside a TxF KTM transaction |
| `12` | `ESP_FILE_OBJECT_PROPERTY_ID_READ_ACCESS` | `READ_ACCESS`, `readAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.ReadAccess` |
| `13` | `ESP_FILE_OBJECT_PROPERTY_ID_WRITE_ACCESS` | `WRITE_ACCESS`, `writeAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.WriteAccess` |
| `14` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_ACCESS` | `DELETE_ACCESS`, `deleteAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.DeleteAccess` |
| `15` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_READ_ACCESS` | `SHARED_READ_ACCESS`, `sharedReadAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.SharedRead` |
| `16` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_WRITE_ACCESS` | `SHARED_WRITE_ACCESS`, `sharedWriteAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.SharedWrite` |
| `17` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_DELETE_ACCESS` | `SHARED_DELETE_ACCESS`, `sharedDeleteAccess` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.SharedDelete` |
| `18` | `ESP_FILE_OBJECT_PROPERTY_ID_FLAGS` | `FLAGS`, `flags` | `5` (`UINT32`) | `3` (`INTEGER`) | `FILE_OBJECT.Flags` (`FO_*`) |
| `19` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCK_OPERATION` | `LOCK_OPERATION`, `lockOperation` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.LockOperation` |
| `20` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_PENDING` | `DELETE_PENDING`, `deletePending` | `2` (`BOOL`) | `2` (`BOOL`) | `FILE_OBJECT.DeletePending` |
| `21` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `IS_ATTACHED_TO_HOST_SILO`, `isAttachedToHostSilo` | `2` (`BOOL`) | `2` (`BOOL`) | True when attached to the host server silo |
| `22` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_PAGING_FILE` | `IS_PAGING_FILE`, `isPagingFile` | `2` (`BOOL`) | `2` (`BOOL`) | `FsRtlIsPagingFile` |
| `23` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_SYSTEM_PAGING_FILE` | `IS_SYSTEM_PAGING_FILE`, `isSystemPagingFile` | `2` (`BOOL`) | `2` (`BOOL`) | `FsRtlIsSystemPagingFile` |
| `24` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_IGNORING_SHARING` | `IS_IGNORING_SHARING`, `isIgnoringSharing` | `2` (`BOOL`) | `2` (`BOOL`) | `IoIsFileObjectIgnoringSharing` |
| `25` | `ESP_FILE_OBJECT_PROPERTY_ID_HAS_USER_WRITABLE_REFERENCES` | `HAS_USER_WRITABLE_REFERENCES`, `hasUserWritableReferences` | `2` (`BOOL`) | `2` (`BOOL`) | `MmDoesFileHaveUserWritableReferences` |
| `26` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_SOURCE` | `WAS_OPENED_AS_COPY_SOURCE`, `wasOpenedAsCopySource` | `2` (`BOOL`) | `2` (`BOOL`) | Kernel copy-file source marker |
| `27` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_DESTINATION` | `WAS_OPENED_AS_COPY_DESTINATION`, `wasOpenedAsCopyDestination` | `2` (`BOOL`) | `2` (`BOOL`) | Kernel copy-file destination marker |
| `28` | `ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE` | `TARGET_OBJECT_TYPE`, `targetObjectType` | `32` (`FO_TARGET_OBJECT_TYPE`) | `3` (`INTEGER`) | `1 = FILE_STREAM`, `2 = VOLUME`, `3 = PIPE`, `4 = MAILSLOT` |

### FileStream (`type="7"`, Public `FilterType 8` / Rust `FFI 6`, Query `filestream` / `stream`, 4 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_FILE_STREAM_PROPERTY_ID_NAME` | `NAME`, `name` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Stream name (for example, `:$DATA` or `:stream_name:$DATA`) |
| `2` | `ESP_FILE_STREAM_PROPERTY_ID_SIZE` | `SIZE`, `size` | `6` (`UINT64`) | `3` (`INTEGER`) | Logical end-of-file byte length |
| `3` | `ESP_FILE_STREAM_PROPERTY_ID_ALLOCATION_SIZE` | `ALLOCATION_SIZE`, `allocationSize` | `6` (`UINT64`) | `3` (`INTEGER`) | Allocated byte size on disk |
| `4` | `ESP_FILE_STREAM_PROPERTY_ID_IS_ADS` | `IS_ADS`, `isAds` | `2` (`BOOL`) | `2` (`BOOL`) | True for named alternate data streams |

### RegistryKey (`type="8"`, `FFI 11`, Query `registry` / `registry-key`, 4 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH` | `NT_PATH`, `ntPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Kernel registry path (`\Registry\Machine\...`; automatically expands `HKLM`/`HKU`/`HKCU`/`HKCR`/`HKCC` prefixes) |
| `2` | `ESP_REGISTRY_KEY_PROPERTY_ID_DOS_PATH` | `DOS_PATH`, `dosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Win32-formatted registry key path |
| `3` | `ESP_REGISTRY_KEY_PROPERTY_ID_IS_SYMLINK` | `IS_SYMLINK`, `isSymlink` | `2` (`BOOL`) | `2` (`BOOL`) | True when `REG_OPTION_CREATE_LINK` symbolic link |
| `4` | `ESP_REGISTRY_KEY_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR`, `securityDescriptor` | `16` (`SECURITY_DESCRIPTOR`, `T**`) | `18` (`SECURITY_DESCRIPTOR`) | Key security descriptor |

### RegistryKeyObject (`type="9"`, `FFI 12`, Query `registry-key-object`, 2 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `IS_TRANSACTED`, `isTransacted` | `2` (`BOOL`) | `2` (`BOOL`) | True when key handle participates in a KTM registry transaction (`CreateKeyTransacted` / `OpenKeyTransacted`) |
| `2` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_OBJECT_ID` | `OBJECT_ID`, `objectId` | `6` (`UINT64`) | `3` (`INTEGER`) | Unique 64-bit Configuration Manager key-object cookie |

### Process (`type="10"`, `FFI 5`, Query `process`, 23 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_PROCESS_PROPERTY_ID_COMMAND_LINE` | `COMMAND_LINE`, `commandLine` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Full process command line (DOS command-line string) |
| `2` | `ESP_PROCESS_PROPERTY_ID_CREATE_TIME` | `CREATE_TIME`, `createTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | Process creation `FILETIME` |
| `3` | `ESP_PROCESS_PROPERTY_ID_IS_SYSTEM_PROCESS` | `IS_SYSTEM_PROCESS`, `isSystemProcess` | `2` (`BOOL`) | `2` (`BOOL`) | Kernel/system process flag |
| `4` | `ESP_PROCESS_PROPERTY_ID_IS_CRITICAL` | `IS_CRITICAL`, `isCritical` | `2` (`BOOL`) | `2` (`BOOL`) | `BreakOnTermination` critical process flag |
| `5` | `ESP_PROCESS_PROPERTY_ID_IS_DEBUGGED` | `IS_DEBUGGED`, `isDebugged` | `2` (`BOOL`) | `2` (`BOOL`) | User-mode `DebugPort` attached flag |
| `6` | `ESP_PROCESS_PROPERTY_ID_PID` | `PID`, `pid`, `Id`, `ProcessId` | `5` (`UINT32`) | `3` (`INTEGER`) | `UniqueProcessId` |
| `7` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_LEVEL` | `PROTECTION_LEVEL`, `protectionLevel` | `3` (`UINT8`) | `3` (`INTEGER`) | `PS_PROTECTION.Level` byte |
| `8` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_TYPE` | `PROTECTION_TYPE`, `protectionType` | `3` (`UINT8`) | `3` (`INTEGER`) | `PS_PROTECTION.Type` (`0=None`, `1=Light`, `2=Full`) |
| `9` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_SIGNER` | `PROTECTION_SIGNER`, `protectionSigner` | `3` (`UINT8`) | `3` (`INTEGER`) | `PS_PROTECTION.Signer` (`3=Antimalware`, `6=WinTcb`) |
| `10` | `ESP_PROCESS_PROPERTY_ID_ARCHITECTURE` | `ARCHITECTURE`, `architecture` | `4` (`UINT16`) | `3` (`INTEGER`) | `IMAGE_FILE_MACHINE_*` code |
| `11` | `ESP_PROCESS_PROPERTY_ID_IS_WOW64` | `IS_WOW64`, `isWow64` | `2` (`BOOL`) | `2` (`BOOL`) | 32-bit WoW64 process flag |
| `12` | `ESP_PROCESS_PROPERTY_ID_SUBSYSTEM_TYPE` | `SUBSYSTEM_TYPE`, `subsystemType` | `31` (`SUBSYSTEM_INFORMATION_TYPE`) | `3` (`INTEGER`) | `1 = WIN32`, `2 = WSL` |
| `13` | `ESP_PROCESS_PROPERTY_ID_SESSION_ID` | `SESSION_ID`, `sessionId` | `5` (`UINT32`) | `3` (`INTEGER`) | Terminal Services session ID |
| `14` | `ESP_PROCESS_PROPERTY_ID_SIGNATURE_LEVEL` | `SIGNATURE_LEVEL`, `signatureLevel` | `14` (`SIGNING_LEVEL`, 1B) | `3` (`INTEGER`) | Process `SE_SIGNING_LEVEL` |
| `15` | `ESP_PROCESS_PROPERTY_ID_SECTION_SIGNATURE_LEVEL` | `SECTION_SIGNATURE_LEVEL`, `sectionSignatureLevel` | `14` (`SIGNING_LEVEL`, 1B) | `3` (`INTEGER`) | Image section `SE_SIGNING_LEVEL` |
| `16` | `ESP_PROCESS_PROPERTY_ID_EXTENDED_INFO_FLAGS` | `EXTENDED_INFO_FLAGS`, `extendedInfoFlags` | `5` (`UINT32`) | `3` (`INTEGER`) | `PROCESS_EXTENDED_BASIC_INFORMATION` flags |
| `17` | `ESP_PROCESS_PROPERTY_ID_START_KEY` | `START_KEY`, `startKey` | `6` (`UINT64`) | `3` (`INTEGER`) | Monotonic 64-bit `PsGetProcessStartKey` identifier |
| `18` | `ESP_PROCESS_PROPERTY_ID_PACKAGE_FAMILY_NAME` | `PACKAGE_FAMILY_NAME`, `packageFamilyName` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Packaged AppX/MSIX family name |
| `19` | `ESP_PROCESS_PROPERTY_ID_EXIT_STATUS` | `EXIT_STATUS`, `exitStatus` | `9` (`NTSTATUS`) | `3` (`INTEGER`) | Termination `NTSTATUS` (`STATUS_PENDING` `0x103` while running) |
| `20` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH` | `IMAGE_FILE_NT_PATH`, `imageFileNtPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Primary executable NT device path (use `$nt:C:\...` here) |
| `21` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH` | `IMAGE_FILE_DOS_PATH`, `imageFileDosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Primary executable Win32 DOS path |
| `22` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT` | `IS_WESP_CLIENT`, `isWespClient` | `2` (`BOOL`) | `2` (`BOOL`) | **Tier 0 only**; true when target process holds an active WESP client connection |
| `23` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT_SELF` | `IS_WESP_CLIENT_SELF`, `isWespClientSelf` | `2` (`BOOL`) | `2` (`BOOL`) | **Tier 0 only**; true when target process owns the evaluating WESP client |

### Thread (`type="11"`, `FFI 4`, Query `thread`, 11 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_THREAD_PROPERTY_ID_TID` | `TID`, `tid`, `Id`, `ThreadId` | `5` (`UINT32`) | `3` (`INTEGER`) | `UniqueThread` ID |
| `2` | `ESP_THREAD_PROPERTY_ID_CREATE_TIME` | `CREATE_TIME`, `createTime` | `10` (`FILETIME`) | `3` (`INTEGER`) | Thread creation `FILETIME` |
| `3` | `ESP_THREAD_PROPERTY_ID_IS_SYSTEM_THREAD` | `IS_SYSTEM_THREAD`, `isSystemThread` | `2` (`BOOL`) | `2` (`BOOL`) | `PsIsSystemThread` (`0` for user-mode threads) |
| `4` | `ESP_THREAD_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `IS_ATTACHED_TO_HOST_SILO`, `isAttachedToHostSilo` | `2` (`BOOL`) | `2` (`BOOL`) | True when attached to the host server silo |
| `5` | `ESP_THREAD_PROPERTY_ID_BASE_PRIORITY` | `BASE_PRIORITY`, `basePriority` | `7` (`INT32`) | `3` (`INTEGER`) | Signed thread base scheduling priority |
| `6` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_BASIC` | `START_ADDRESS_BASIC`, `startAddressBasic` | `11` (`MEMORY_ADDRESS_BASIC`) | `17` (`MEMORY_ADDRESS_BASIC`) | 48B `MEMORY_BASIC_INFORMATION` of kernel start address |
| `7` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_NT_PATH` | `START_ADDRESS_MAPPED_FILE_NT_PATH`, `startAddressMappedFileNtPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Mapped image NT path for start address |
| `8` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `START_ADDRESS_MAPPED_FILE_DOS_PATH`, `startAddressMappedFileDosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Mapped image DOS path for start address |
| `9` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_BASIC` | `WIN32_START_ADDRESS_BASIC`, `win32StartAddressBasic` | `11` (`MEMORY_ADDRESS_BASIC`) | `17` (`MEMORY_ADDRESS_BASIC`) | 48B `MEMORY_BASIC_INFORMATION` of Win32 start address |
| `10` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH` | `WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH`, `win32StartAddressMappedFileNtPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Mapped image NT path for Win32 start address |
| `11` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH`, `win32StartAddressMappedFileDosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Mapped image DOS path for Win32 start address |

### Token (`type="12"`, `FFI 18`, Query `token` / `process-token` / `thread-token`, 12 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Filter and Query Constraints |
|---|---|---|---|---|---|
| `1` | `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` | `DEFAULT_DACL`, `defaultDacl` | `20` (`ACL`, `T**`, nullable) | `None` (**query-only**) | Supported in `<query>` / `EspQueryTokenProperties`; **returns `0x80004001` (`E_NOTIMPL`) in `<filter>` / `EspCreateTokenFilter`** |
| `2` | `ESP_TOKEN_PROPERTY_ID_IS_IMPERSONATING` | `IS_IMPERSONATING`, `isImpersonating` | `2` (`BOOL`) | `2` (`BOOL`) | True on impersonation tokens (`0` on primary process tokens) |
| `3` | `ESP_TOKEN_PROPERTY_ID_IMPERSONATION_LEVEL` | `IMPERSONATION_LEVEL`, `impersonationLevel` | `22` (`IMPERSONATION_LEVEL`) | `3` (`INTEGER`) | `SECURITY_IMPERSONATION_LEVEL` (valid only when `IS_IMPERSONATING == 1`; errors on primary tokens) |
| `4` | `ESP_TOKEN_PROPERTY_ID_GROUPS` | `GROUPS`, `groups` | `24` (`TOKEN_GROUPS`, `T**`) | `12` (`TOKEN_GROUPS`) | Group SIDs and attributes (`listOp` + `value` SID + `tokenAttributes`) |
| `5` | `ESP_TOKEN_PROPERTY_ID_OWNER` | `OWNER`, `owner` | `21` (`SID`, `T**`) | `11` (`SID`) | Default token owner SID |
| `6` | `ESP_TOKEN_PROPERTY_ID_PRIMARY_GROUP` | `PRIMARY_GROUP`, `primaryGroup` | `21` (`SID`, `T**`) | `11` (`SID`) | Primary group SID |
| `7` | `ESP_TOKEN_PROPERTY_ID_PRIVILEGES` | `PRIVILEGES`, `privileges` | `23` (`TOKEN_PRIVILEGES`, `T**`) | `13` (`TOKEN_PRIVILEGES`) | Privilege LUIDs and attributes (`listOp` + privilege name/LUID + `tokenAttributes`) |
| `8` | `ESP_TOKEN_PROPERTY_ID_SESSION_ID` | `SESSION_ID`, `sessionId` | `5` (`UINT32`) | `3` (`INTEGER`) | Token Terminal Services session ID |
| `9` | `ESP_TOKEN_PROPERTY_ID_TOKEN_TYPE` | `TOKEN_TYPE`, `tokenType` | `25` (`TOKEN_TYPE`) | `3` (`INTEGER`) | `1 = TokenPrimary`, `2 = TokenImpersonation` |
| `10` | `ESP_TOKEN_PROPERTY_ID_USER_SID` | `USER_SID`, `userSid` | `21` (`SID`, `T**`) | `11` (`SID`) | User account SID |
| `11` | `ESP_TOKEN_PROPERTY_ID_INTEGRITY_LEVEL` | `INTEGRITY_LEVEL`, `integrityLevel` | `5` (`UINT32`) | `3` (`INTEGER`) | Mandatory integrity RID (`0x1000=4096` Low, `0x2000=8192` Medium, `0x3000=12288` High, `0x4000=16384` System) |
| `12` | `ESP_TOKEN_PROPERTY_ID_ELEVATION_TYPE` | `ELEVATION_TYPE`, `elevationType` | `26` (`TOKEN_ELEVATION_TYPE`) | `3` (`INTEGER`) | `1 = Default`, `2 = Full`, `3 = Limited` |

### Volume (`type="13"`, `FFI 9`, Query `volume`, 16 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_VOLUME_PROPERTY_ID_NT_PATH` | `NT_PATH`, `ntPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Volume device NT path (for example, `\Device\HarddiskVolume3`) |
| `2` | `ESP_VOLUME_PROPERTY_ID_DOS_PATH` | `DOS_PATH`, `dosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Volume DOS drive/mount path |
| `3` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_TYPE` | `FILESYSTEM_TYPE`, `filesystemType` | `5` (`UINT32`) | `3` (`INTEGER`) | `FLT_FILESYSTEM_TYPE` integer |
| `4` | `ESP_VOLUME_PROPERTY_ID_DEVICE_TYPE` | `DEVICE_TYPE`, `deviceType` | `30` (`DEVICE_TYPE`) | `3` (`INTEGER`) | `FILE_DEVICE_*` volume device type |
| `5` | `ESP_VOLUME_PROPERTY_ID_SERIAL_NUMBER` | `SERIAL_NUMBER`, `serialNumber` | `5` (`UINT32`) | `3` (`INTEGER`) | Filesystem volume serial number |
| `6` | `ESP_VOLUME_PROPERTY_ID_GUID` | `GUID`, `guid` | `19` (`GUID`) | `6` (`BINARY`) | 16-byte volume `GUID` |
| `7` | `ESP_VOLUME_PROPERTY_ID_LABEL` | `LABEL`, `label` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Filesystem volume label |
| `8` | `ESP_VOLUME_PROPERTY_ID_IS_SNAPSHOT_VOLUME` | `IS_SNAPSHOT_VOLUME`, `isSnapshotVolume` | `2` (`BOOL`) | `2` (`BOOL`) | VSS snapshot volume flag |
| `9` | `ESP_VOLUME_PROPERTY_ID_IS_READ_ONLY_VOLUME` | `IS_READ_ONLY_VOLUME`, `isReadOnlyVolume` | `2` (`BOOL`) | `2` (`BOOL`) | Write-protected / read-only volume flag |
| `10` | `ESP_VOLUME_PROPERTY_ID_IS_SYSTEM_VOLUME` | `IS_SYSTEM_VOLUME`, `isSystemVolume` | `2` (`BOOL`) | `2` (`BOOL`) | OS boot/system volume flag |
| `11` | `ESP_VOLUME_PROPERTY_ID_IS_DEV_VOLUME` | `IS_DEV_VOLUME`, `isDevVolume` | `2` (`BOOL`) | `2` (`BOOL`) | Dev Drive (`ReFS` developer volume) flag |
| `12` | `ESP_VOLUME_PROPERTY_ID_IS_TRUSTED_VOLUME` | `IS_TRUSTED_VOLUME`, `isTrustedVolume` | `2` (`BOOL`) | `2` (`BOOL`) | Trusted volume flag |
| `13` | `ESP_VOLUME_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `DEVICE_CHARACTERISTICS`, `deviceCharacteristics` | `5` (`UINT32`) | `3` (`INTEGER`) | Volume `DEVICE_OBJECT.Characteristics` |
| `14` | `ESP_VOLUME_PROPERTY_ID_DEVICE_FLAGS` | `DEVICE_FLAGS`, `deviceFlags` | `5` (`UINT32`) | `3` (`INTEGER`) | Volume `DEVICE_OBJECT.Flags` |
| `15` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_ATTRIBUTES` | `FILESYSTEM_ATTRIBUTES`, `filesystemAttributes` | `5` (`UINT32`) | `3` (`INTEGER`) | `FileFsAttributeInformation.FileSystemAttributes` |
| `16` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_NAME` | `FILESYSTEM_NAME`, `filesystemName` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | Filesystem driver name (`NTFS`, `ReFS`, `FAT32`) |

### Pipe (`type="14"`, `FFI 16`, Query `pipe`, 2 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_PIPE_PROPERTY_ID_NT_PATH` | `NT_PATH`, `ntPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | `\Device\NamedPipe\...` path |
| `2` | `ESP_PIPE_PROPERTY_ID_DOS_PATH` | `DOS_PATH`, `dosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | `\\.\pipe\...` DOS path |

### Mailslot (`type="15"`, `FFI 17`, Query `mailslot`, 2 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_MAILSLOT_PROPERTY_ID_NT_PATH` | `NT_PATH`, `ntPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | `\Device\Mailslot\...` path |
| `2` | `ESP_MAILSLOT_PROPERTY_ID_DOS_PATH` | `DOS_PATH`, `dosPath` | `8` (`UNICODE_STRING`) | `4` (`STRING`) | `\\.\mailslot\...` DOS path |

### KtmTransaction (`type="16"`, `FFI 15`, Query `ktm`, 3 Properties)

| ID | Official `esptypes.h` Constant | Symbolic `property` Tokens | `ESP_VARIANT_TYPE` | `ESP_COMPARISON_TYPE` | Semantics |
|---|---|---|---|---|---|
| `1` | `ESP_KTM_TRANSACTION_PROPERTY_ID_TRANSACTION_ID` | `TRANSACTION_ID`, `transactionId` | `19` (`GUID`) | `6` (`BINARY`) | 16-byte KTM Unit-of-Work `GUID` |
| `2` | `ESP_KTM_TRANSACTION_PROPERTY_ID_STATE` | `STATE`, `state` | `28` (`TRANSACTION_STATE`) | `3` (`INTEGER`) | `TRANSACTION_STATE` (`1 = Normal`, `2 = Indoubt`, `3 = CommittedNotify`; `0` never matches) |
| `3` | `ESP_KTM_TRANSACTION_PROPERTY_ID_OUTCOME` | `OUTCOME`, `outcome` | `27` (`TRANSACTION_OUTCOME`) | `3` (`INTEGER`) | `TRANSACTION_OUTCOME` (`1 = Undetermined`, `2 = Committed`, `3 = Aborted`) |

## Corpus Naming Grammar, Manifest Schema, and 177-Document Inventory

### `smoke/rules.manifest.json` Schema (`count = 177`)

`smoke/rules.manifest.json` indexes every `rules/*.xml` file:

```json
{
	"count": 177,
	"rules": [
		{
			"file": "action_allow_with_notify_queue.xml",
			"sha256": "33510b6b17bc60f2161ba9e7314a34607de8a8ad45a2ee9f8b41c1ce84dc88bf",
			"event_types": [2000],
			"ctors": [6],
			"comparands": [4],
			"actions": [5, 6],
			"tier": "tier1",
			"negative_control": true
		}
	]
}
```

| Field | Type | Semantics |
|---|---|---|
| `count` | Integer | Total rule document count (177, matching `rules/*.xml` 1:1) |
| `file` | String | Sorted leaf XML filename in `rules/` |
| `sha256` | Hex String | Lowercase 64-character SHA-256 digest of the on-disk file bytes (enforced by `esptool_tests.exe` `*ManifestSha256*`) |
| `event_types` | `UINT32[]` | Sorted explicit numeric `eventType` values declared in the document (empty when `event=` is used without `eventType=` or on non-numeric negative fixtures) |
| `ctors` | `INT32[]` | Sorted filter constructor indices (`0..16`) invoked by `<filter>` leaves |
| `comparands` | `UINT32[]` | Sorted `ESP_COMPARISON_TYPE` discriminants (`1..18`) exercised by the document |
| `actions` | `UINT32[]` | Sorted resolved `ESP_RULE_ACTION` selectors (`1..9`) exercised by the document |
| `tier` | String | `"tier1"` (172 installable documents) or `"negative"` (5 intentional parser/ABI refusal fixtures) |
| `negative_control` | Boolean | `true` on 100 predicate, action, enforcement, modification, and refusal documents paired with non-matching negative-control triggers in `smoke/Run-EsptoolSmoke.ps1` |

Commands that verify corpus and manifest parity:

- Host unit verification: `.\esptool\build\bin\Release\esptool_tests.exe "--test-case=*CorpusXmlValidation*,*ManifestSha256*"`
- Live guest enforcement verification: `powershell -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1 -DenyOnly`
- Live guest full E2E verification: `powershell -ExecutionPolicy Bypass -File smoke\Run-EsptoolSmoke.ps1`

### File Naming Grammar and Role Breakdown (177 Documents)

Single-rule documents follow `{role}_{event}_{target_or_comparand}[_{qualifier}].xml`. Multi-rule documents follow `{role}_multi_{seg1}_{seg2}...xml` or `{role}_{domain}_matrix.xml`. Across `rules/`, the 177 XML files partition into 9 role prefixes:

| Role Prefix | Count | Primary Purpose |
|---|---|---|
| `action` | 5 | Dedicated `ESP_RULE_ACTION` (`3, 4, 5+queue, 6+queue, 7, 8, 9`) dispatch and intra-client `OrderGroup` semantics |
| `deny` | 12 | `Action = 5` (`BLOCK`) across all 33 `BLOCK`-capable events (32 runtime `0x02` + `9000` `BootLoadDriver`, including `disposition="virus"` `0x800700E1`), multi-event DLL load and image-section denial (`2000` + `2001` + `3000`), registry telemetry suppression (`Action = 4`), and `8000` intentional negative `BLOCK` refusal |
| `enforce` | 5 | Scoped `FoCreate` access-mask rewrite (`EventModify = 3`), `ALLOW` (`Action = 6`), `BLOCK` (`2000` and `1000`), and parent-only subrule chaining (`Action = 7`) |
| `modify` | 3 | Rule-time `ESP_EVENT_MODIFY` `1` (`8000` `ob-create`), `2` (`8001` `ob-duplicate`), and `4` (`3007` `fs-query-open` `shouldVetoBinding`) |
| `persist` | 2 | `ESP_RULE_LIFETIME_BOOT_SESSION` (`2`) and `ESP_RULE_LIFETIME_PERSISTED` (`3`) lifecycle rules with deterministic `RuleId` GUIDs |
| `recipe` | 1 | Microsoft Defender `MpRtp` (`altitude="328000"`) `PipeCreate` (`5000`) + `FoOpen` (`2001`, `FileObject:28 == 3`) parity recipe |
| `fixture` | 4 | Negative validation fixtures for parser, `objectFlags` (`skipIfAbsent`), and `EventSchema` (`tier = "negative"`) |
| `filter` | 70 | Typed object predicates (`1..16`), standalone `FFI 3` value predicates (`0`), all 18 `ESP_COMPARISON_TYPE` encoders and composite sub-predicates, parent-chain ancestry walks, `<bind-property>`, `IoOperationConfig` base slots, `AccessState` + `SubjectToken`, `skipIfAbsent`, bitwise flag ops, N-ary combinators, multi-slot siblings, `Event:2` `NOTIFY_ON_COMPLETION`, and integer/string/binary collections |
| `monitor` | 75 | Event coverage across active `ESP_EVENT_TYPE` IDs (43 single-event documents, 18 `<query>` documents, 2 `<context-write>` lifecycle/transform documents, 2 `<include-value>` ECP/RemoteClient/RegValueQuery documents, and 10 multi-event bundles) |

### Action Family (5 Documents)

| Document File | Event | Actions | Key Schema Features Exercised |
|---|---|---|---|
| `action_allow_with_notify_queue.xml` | `2000` | `6`, `5` | `orderGroup="1"` `action="allow" notify="true"` (`+1112` queue) overriding `orderGroup="2"` `action="block"` on `FoCreate` |
| `action_block_with_notify_queue.xml` | `2000` | `5` | `action="block" notify="true" disposition="access_denied"` (`+1112` reason `2` + `+1120` `u.Block.AsyncEventQueue`) |
| `action_continue_rule_and_subrule.xml` | `1000` | `8`, `7`, `9`, `1` | `action="continue-rule"` (`8`) + `<context-write>` feeding `action="match-subrules"` (`7`) with `subrule="true"` children using `action="continue-subrule"` (`9`) and `context:9` filter |
| `action_ignore_process_create.xml` | `1000` | `4`, `1` | `orderGroup="1"` `action="ignore"` (`4`) short-circuiting `orderGroup="2"` `action="notify"` (`1`) on matching `Process:1` command line |
| `action_no_notify_context_write.xml` | `2000` | `3`, `1` | `action="no-notify"` (`3`) silently writing `client` `key="42"` (`777`), checked by `orderGroup="2"` `property="context:42"` filter |

### Deny Family (12 Documents)

The 12 `deny_*.xml` documents comprise 10 `Action = 5` (`BLOCK`) suites, 1 `Action = 4` registry telemetry suppression rule, and 1 intentional negative `BLOCK`-refusal fixture (`8000`):

| Document File | Events | Action | Predicate and Enforcement Outcome |
|---|---|---|---|
| `deny_boot_load_driver_9000.xml` | `9000` | `5` (`block`) | `lifetime="persisted-early-boot"`, `disposition="bad_image"` (`4`), `type="0" field="ImagePath" comparisonType="14" format="nt"`; installs into early-boot store |
| `deny_file_create.xml` | `2000` | `5` (`deny`) | `FileObject:1` equals `$nt:C:\tools\esptool-deny\file_target.txt`; blocks file creation with `STATUS_ACCESS_DENIED` |
| `deny_file_create_virus.xml` | `2000` | `5` (`block`) | `FileObject:1` scoped `FoCreate` `BLOCK` with `disposition="virus"` (`1`), returning `STATUS_VIRUS_INFECTED` (`0x800700E1`) |
| `deny_fo_io_matrix.xml` | `2002`, `2003` | `5` (`block`) | Scoped `FileObject:1` `FoRead` and `FoWrite` pre-operation `STATUS_ACCESS_DENIED` |
| `deny_fo_open_fileobject_deny.xml` | `2001` | `5` (`deny`) | `FileObject:1` equals `$nt:C:\tools\esptool-deny\fo_open_target.txt`, `disposition="not_found"` (`3`) |
| `deny_fs_io_matrix.xml` | `3000..3006`, `3008` | `5` (`block`) | `BLOCK` (`disposition="access_denied"`) across all 8 blockable `FS_*` minifilter events |
| `deny_ipc_vol_regcreate_accept.xml` | `4000`, `4002`, `5000`, `6000`, `7000`, `7001` | `5` (`block`) | Scoped `BLOCK` across `VolumeMount`, `VolumeFsctl` (`scope="requestor"` `Process:1`), `PipeCreate`, `MailslotCreate`, `RegCreateKey`, and `RegOpenKey` |
| `deny_multi_dll_load.xml` | `2000`, `2001`, `3000` | `5` (`block`) | Combined DLL load block (`FoCreate`, `FoOpen`, and `FsCreateFileSection`) on `$nt:C:\tools\esptool-deny\dll_target.dll`; blocks `LoadLibrary` (`0x80070005`) and pre-opened handle `SEC_IMAGE` and `SEC_IMAGE_NO_EXECUTE` section creation (`0x800705AA`) |
| `deny_process_create.xml` | `1000` | `5` (`block`) | `Process:20` (`IMAGE_FILE_NT_PATH`) equals `$nt:C:\tools\esptool-deny\proc_target.exe`; sets `PS_CREATE_NOTIFY_INFO.CreationStatus = STATUS_ACCESS_DENIED` |
| `deny_reg_handle_matrix.xml` | `7002..7014` | `5` (`block`) | `BLOCK` across all 13 handle-based registry events (`RegistryKey:1` and `7012` `type="0" field="RootKeyName"`) |
| `deny_registry_create.xml` | `7000` | `4` (`suppress`) | `RegistryKey:1` `comparand="3" op="contains"` registry telemetry suppression (`Action = 4`) |
| `deny_registry_object.xml` | `8000` | `5` (`deny`) | **Intentional negative fixture (`tier = "negative"`)**: `8000` has capability mask `0x19` (`0x02` clear), so `InstallRules` rejects `BLOCK` |

### Enforce and Modify Families (8 Documents)

| Document File | Event | Action / Modify | Predicate and Semantics |
|---|---|---|---|
| `enforce_fo_create_empty_cancel.xml` | `2000` | `action="allow"` (`6`) | `FileObject:1` scoped `ESP_RULE_ACTION_ALLOW` rule |
| `enforce_fo_create_empty_rewrite.xml` | `2000` | `action="1"`, `<modify type="fo-create"/>` | `EventModify = 3` (`accessToSet="0x80" accessToClear="0x2"`) scoped to `$nt:C:\tools\esptool-gap\rewrite_create.txt` |
| `enforce_fo_create_fileobject_deny.xml` | `2000` | `action="deny"` (`5`) | `FoCreate` `BLOCK` (`disposition="access_denied"`) on `$nt:C:\tools\esptool-gap\deny_create.txt` |
| `enforce_process_create_empty_queue_subrules.xml` | `1000` | `1` (`subrule="true"`), `7` (`match-subrules`) | Parent-only `EspUpdateRules` submission with explicit `<subrule ref="sub-notify"/>` and `Process:20` filter |
| `enforce_process_create_process_deny.xml` | `1000` | `action="deny"` (`5`) | `ProcessCreate` `BLOCK` on `Process:20` (`$nt:C:\tools\esptool_deny_probe.exe`) |
| `modify_fs_query_open_veto_binding.xml` | `3007` | `action="1"`, `<modify type="fs-query-open"/>` | `EventModify = 4` (`shouldVetoBinding="true"`) on `FsQueryOpenFile` |
| `modify_ob_create_handle_strip_access.xml` | `8000` | `action="1"`, `<modify type="ob-create"/>` | `EventModify = 1` (`accessToSet="0x0" accessToClear="0x0100"`) stripping `DESKTOP_SWITCHDESKTOP` on `Desktop:1` |
| `modify_ob_duplicate_handle_strip_access.xml` | `8001` | `action="1"`, `<modify type="ob-duplicate"/>` | `EventModify = 2` (`accessToSet="0x0" accessToClear="0x0100"`) stripping `DESKTOP_SWITCHDESKTOP` on duplicated desktop handle |

### Persist, Recipe, and Negative Fixture Families (7 Documents)

| Document File | Event | Tier | Semantics |
|---|---|---|---|
| `persist_boot_session_notify.xml` | `1000` | `tier1` | `lifetime="boot-session"` (`2`), `action="no-notify"` (`3`), explicit `id` GUID, `Process:20` scoped |
| `persist_process_create_empty_deny.xml` | `1000` | `tier1` | `lifetime="persisted"` (`3`), `action="block"` (`5`), explicit `id` GUID, `Process:20` scoped |
| `recipe_mprtp_pipe_create_empty_fo_open_fileobject_pipe.xml` | `5000`, `2001` | `tier1` | `altitude="328000"` Defender `MpRtp` recipe: `PipeCreate` (`Pipe:1`) + `FoOpen` (`FileObject:28 == 3` + `Pipe:1`) |
| `fixture_collection_open_missing_guid.xml` | `1000` | `negative` | Parser negative fixture: `<collection name="reopen" open="true"/>` fails with `open="true" requires guid` (exit `2`) |
| `fixture_combinator_invalid_eventtype.xml` | `12`, `30`, `1` | `negative` | Valid XML AST with out-of-domain `eventType` values (`12`, `30`) and cross-family `<and>`, rejected during rule validation/install |
| `fixture_process_create_process_bad_eventtype.xml` | Invalid | `negative` | Parser negative fixture: `eventType="not-a-number"` fails with `rule eventType is not a number` (exit `2`) |
| `fixture_skip_if_absent_pipe_rejected.xml` | `5000` | `negative` | Semantic negative fixture: `skipIfAbsent="true"` on `Pipe` (`Flags == 0` required), rejected during rule installation (exit `1`) |

### Filter Family (70 Documents)

| Document File | Event | Ctors / Comparands | Predicate Summary |
|---|---|---|---|
| `filter_bind_property_process_self.xml` | `1000` | `10` / `4` | `<bind-property>` (`Process:20 IMAGE_FILE_NT_PATH`) paired with `<filter bindingKey="..."/>` self-equality predicate |
| `filter_collection_signed_int64_and_literal_string.xml` | `1000` | `10` / `3, 4` | Integer collection with negative two's-complement literals and `<entry op="remove"/>`, plus literal string collection (`supportPatternMatch="false"`, `removeAllExisting="true"`) |
| `filter_comparand_binary_writebuffer.xml` | `2003` | `0, 6` / `4, 6` | `FFI 3` `WriteBuffer` (`BINARY` slice `lhsOffset="0" lhsLength="3" value="65-73-70"`) + `FileObject:1` |
| `filter_comparand_byte_range.xml` | `2003` | `0, 6` / `4, 9` | `FFI 3` `WriteRange` (`BYTE_RANGE` `op="intersecting" rangeOffset="0" rangeLength="16"`) + `FileObject:1` |
| `filter_comparand_ea_list.xml` | `3006` | `0, 6` / `4, 7` | `FFI 3` `ExtendedAttributes` (`EA_LIST` `listOp="contains" eaName="WespSmokeEa" eaValue="1"`) + `FileObject:1` |
| `filter_comparand_ea_list_subop.xml` | `3006` | `0, 6` / `4, 7` | `FFI 3` `ExtendedAttributes` (`EA_LIST` with non-`EQUALS` `eaValueOp="ne"`) + `FileObject:1` |
| `filter_comparand_ecp_list.xml` | `2000` | `0, 6` / `4, 8` | `FFI 3` `EcpList` (`ECP_LIST` `listOp="does_not_contain" ecpGuid="{...}"`) + `FileObject:1` |
| `filter_comparand_ecp_list_subop.xml` | `2000` | `0, 6` / `4, 8` | `FFI 3` `EcpList` (`ECP_LIST` with `ecpGuidOp="ne"` + `ecpIsFromUserModeOp="ne"`) + `FileObject:1` |
| `filter_comparand_integer_transforms.xml` | `1000` | `10` / `3, 4` | `Process:6` (`PID`) with `lhsTransforms="bitand:0,add:7" comparand="1" value="7"` + `Process:1` |
| `filter_comparand_mbi_subops.xml` | `1002` | `0, 10` / `4, 14, 17` | `FFI 3` `ImageBaseBasic` (`MEMORY_ADDRESS_BASIC` with `mbi*` sub-predicate operators/transforms) + `FFI 3` `ImagePath` (`PATH`) + `Process:20` |
| `filter_comparand_memory_basic.xml` | `1002` | `0, 10` / `4, 14, 17` | `FFI 3` `ImageBaseBasic` (`MEMORY_ADDRESS_BASIC` `state="eq:4096"`) + `FFI 3` `ImagePath` (`PATH`) + `Process:20` |
| `filter_comparand_network_ip.xml` | `2000` | `0, 6` / `4, 15` | Homogeneous `<or>` of `FFI 3` `RemoteClient.IpAddress` (`127.0.0.1` and `::1`) + `FileObject:1` |
| `filter_comparand_network_port.xml` | `2000` | `0, 6` / `4, 16` | `FFI 3` `RemoteClient.Port` (`NETWORK_PORT` `op="range" portStart="1" portEnd="65535"`) + `FileObject:1` |
| `filter_comparand_path_loadimage_1002.xml` | `1002` | `0, 10` / `4, 14` | `FFI 3` `ImagePath` (`PATH` `format="nt" op="contains" value="kernel32.dll"`) + `Process:20` |
| `filter_comparand_reg_data.xml` | `7003` | `0, 8` / `4, 10` | `FFI 3` `NewData.Data` (`REG_DATA` `regDataType="string" op="contains"`) + `RegistryKey:1` |
| `filter_comparand_sd_subops.xml` | `2001` | `5, 6` / `4, 18` | `File:12` (`SECURITY_DESCRIPTOR` with `sdOwnerOp="ne"`) + `FileObject:1` |
| `filter_comparand_security_descriptor.xml` | `2001` | `5, 6` / `4, 18` | `File:12` (`SECURITY_DESCRIPTOR` `sdOwner="S-1-5-32-544"`) + `FileObject:1` |
| `filter_comparand_sid.xml` | `1000` | `10, 12` / `4, 11` | `Token:10` (`USER_SID` `op="ne" value="S-1-1-0"`) + `Process:1` |
| `filter_comparand_token_groups.xml` | `1000` | `10, 12` / `4, 12` | `Token:4` (`GROUPS` `listOp="contains" value="S-1-5-32-544"`) + `Process:1` |
| `filter_comparand_token_privileges.xml` | `1000` | `10, 12` / `4, 13` | `Token:7` (`PRIVILEGES` `listOp="contains" value="SeChangeNotifyPrivilege"`) + `Process:1` |
| `filter_comparand_token_subops.xml` | `1000` | `10, 12` / `4, 12, 13` | `Token:4`/`Token:7` with `tokenAttributesOp` and `does_not_contain` sub-predicates + `Process:1` |
| `filter_file_attributes_bitwise_ops.xml` | `2001` | `5, 6` / `3, 4` | `File:2` (`ATTRIBUTES`) exercising all 4 integer flag ops (`all_bits_set`, `no_bits_set`, `any_bit_set`, `not_all_bits_set`) |
| `filter_fo_create_access_state_subject_token.xml` | `2000` | `0, 6, 12` / `3, 4` | `FoCreate` `AccessState.*` value slots + `SubjectToken` (`scope="subject"`) filter & `<query>` |
| `filter_fo_create_file.xml` | `2001` | `5, 6` / `2, 4` | `File:10` (`IS_DIRECTORY == 0`) + `FileObject:1` on `FoOpen` |
| `filter_fo_create_file_prop17.xml` | `2001` | `5, 6` / `4, 5` | `File:17` (`ADS_NAMES`, `STRING_LIST` `listOp="contains" comparand="1"`) + `FileObject:1` |
| `filter_fo_create_fileobject_equals.xml` | `2000` | `6` / `4` | `FileObject:1` (`NORMALIZED_NT_PATH`) exact match |
| `filter_fo_create_filestream.xml` | `2000` | `7` / `4` | `FileStream:1` (`NAME`) wildcard match `*:esptool_ads_pos*` |
| `filter_fo_open_io_base_slots.xml` | `2001` | `0, 6` / `2, 3, 4` | `FoOpen` `IoOperationConfig` base value slots (`IrpFlags`, `RequestorModeIsKernelMode`, `lt`/`le`) + `FileObject:1` |
| `filter_fo_open_skip_if_absent.xml` | `2001` | `6, 16` / `3, 4` | `KtmTransaction` `skipIfAbsent="true"` (`Flags=0x01`) on non-transacted `FoOpen` + `FileObject:1` |
| `filter_fo_write_byterange_bind_ops.xml` | `2003` | `0, 6` / `3, 4, 9` | Standalone `ByteRange` `lengthKey` binding + `WriteBufferSize bindingKey` + `subset`/`disjoint` + `<include-value field="WriteBuffer"/>` |
| `filter_fo_write_io_base_slots.xml` | `2003` | `0, 6` / `2, 3, 4` | `FoWrite` `IoOperationConfig` base value slots (`RequestorModeIsKernelMode`/`IrpFlags`/`OperationFlags`/`IoPriorityHint`, `no_bits_set`) + `FileObject:1` |
| `filter_ktm_commit_ktm.xml` | `3010` | `16` / `3` | `KtmTransaction:2` (`STATE == 1`) and `KtmTransaction:3` (`OUTCOME == 2`) |
| `filter_mailslot_create_mailslot.xml` | `6000` | `15` / `4` | `Mailslot:1` (`NT_PATH`) wildcard match `*esptool_gap*` |
| `filter_multi_process_or_registry_key_not_process.xml` | `1000`, `7000` | `8, 10` / `4` | Multi-rule `Process:20` `contains`, `RegistryKey:1` `<or>`, and `Process:20` `<not>` + `Process:1` |
| `filter_ob_create_desktop.xml` | `8000` | `2` / `4` | `Desktop:1` (`NAME`) wildcard match `*esptool_desk_pos*` |
| `filter_ob_create_process_parent.xml` | `8000` | `10` / `4` | `ObCreateHandle` `Process` union tag (`+0 = 2`) + parent-chain filter and `<query kind="process" scope="parent"/>` |
| `filter_ob_dup_process_parent.xml` | `8001` | `10` / `4` | `ObDuplicateHandle` `Process` union tag (`+0 = 2`) + parent-chain filter |
| `filter_pipe_create_access_state_subject_token.xml` | `5000` | `0, 12, 14` / `3, 4` | `PipeCreate` `AccessState.*` value slots + `SubjectToken` (`scope="subject"`) + `Pipe:1` |
| `filter_pipe_create_pipe.xml` | `5000` | `14` / `4` | `Pipe:1` (`NT_PATH`) wildcard match `*esptool_gap*` |
| `filter_process_create_ancestors.xml` | `1000` | `10` / `4` | `ProcessCreate` `scope="ancestors"` (`parentFlags` default `0x08` `FILTER_MATCH_ANY_PARENT`) ancestry walk |
| `filter_process_create_and3_process.xml` | `1000` | `10` / `2, 4` | Homogeneous 3-child `<and>` (`Process:20`, `Process:11`, `Process:1`) |
| `filter_process_create_and_process.xml` | `1000` | `10` / `2, 4` | Homogeneous 2-child `<and>` (`Process:20` + `Process:11`) |
| `filter_process_create_client_bool.xml` | `1000` | `1, 10` / `2, 4` | Multi-slot `Client:1` (`IS_CONNECTED == 1`) + `Process:20` |
| `filter_process_create_command_line.xml` | `1000` | `10` / `4` | `Process:1` (`COMMAND_LINE`) `op="contains"` |
| `filter_process_create_event.xml` | `2000` | `4, 6` / `3, 4` | Two-rule completion pair: `notifyOnCompletion="true"` pre-op + `action="notify-on-completion"` filtering `Event:2` (`NTSTATUS == 0`) |
| `filter_process_create_event_bool.xml` | `1000` | `4, 10` / `2, 4` | `Event:1` (`PREVIOUS_MODE_IS_KERNEL_MODE == 0` for user mode) + `Process:20` |
| `filter_process_create_event_time.xml` | `1000` | `4, 10` / `3, 4` | `Event:3` (`EVENT_TIME > 0`) + `Process:20` |
| `filter_process_create_not_process.xml` | `1000` | `10` / `4` | `<not>` on `Process:20` (`csrss.exe`) paired with scoped `Process:1` |
| `filter_process_create_parent_chain.xml` | `1000` | `10` / `4` | `ProcessCreate` `scope="parent"` with `parentFlags="0x06"` (`INCLUDE_EVENT_OBJECT_PARENT_CHAIN \| QUERY_PROPERTIES_PARENT_CHAIN`) and parent `<query>` |
| `filter_process_create_parent_depth2.xml` | `1000` | `10` / `3, 4` | `<and scope="parent" parentDepth="2" parentFlags="0x01">` exact grandparent match (`Process:20` + `Process:6` `PID`) with combinator attribute propagation |
| `filter_process_create_process_collection.xml` | `1000` | `10` / `4` | Inline single-entry `STRING` collection (`comparand="4"`) on `Process:20` |
| `filter_process_create_process_collection_binary.xml` | `1000` | `10` / `1, 4` | Named `BINARY` collection `esp-bytes` (`65-73-70`) bound via `Process` `context:1` (`contextOp="binary" op="in_collection"`) |
| `filter_process_create_process_collection_integer.xml` | `1000` | `10, 12` / `3, 4` | Named `INTEGER` collection `token-levels` (`12288, 16384`) bound to `Token:11` (`INTEGRITY_LEVEL` `comparand="11"`) |
| `filter_process_create_process_collection_named.xml` | `1000` | `10` / `4` | Named `STRING` collection `cmd-images` bound to `Process:20` |
| `filter_process_create_process_implicit_and.xml` | `1000` | `1, 10` / `2, 4` | Cross-family multi-slot `<filter>` siblings (`Process:20` + `Client:1`) |
| `filter_process_create_process_ntpath.xml` | `1000` | `10` / `4` | `Process:20` (`IMAGE_FILE_NT_PATH`) `$nt:` exact match |
| `filter_process_create_process_ntpath_labeled.xml` | `1000` | `10` / `4` | `Process:20` exact match with explicit `operand="0"`, `propertyName="imageFileNtPath"`, and `op="equals"` |
| `filter_process_create_process_ntpath_ne.xml` | `1000` | `10` / `4` | `Process:20` `comparand="2"` (`NOT_EQUALS`) + scoped `Process:1` |
| `filter_process_create_process_ntpath_neg.xml` | `1000` | `10` / `4` | `Process:20` exact match against a non-existent binary path |
| `filter_process_create_process_pattern.xml` | `1000` | `10` / `4` | `Process:20` `comparand="3"` (`PATTERN_MATCH`) `*cmd.exe` |
| `filter_process_create_token.xml` | `1000` | `10, 12` / `3, 4` | `Token:11` (`INTEGRITY_LEVEL >= 12288`) + `Process:20` |
| `filter_process_create_xor_process.xml` | `1000` | `10` / `4` | Homogeneous `<xor>` across two `Process:20` `$nt:` paths |
| `filter_reg_create_or3_registry_key.xml` | `7000` | `8` / `4` | Homogeneous 3-child `<or>` on `RegistryKey:1` |
| `filter_reg_create_or_registry_key.xml` | `7000` | `8` / `4` | Homogeneous 2-child `<or>` on `RegistryKey:1` (`op="contains"`) |
| `filter_reg_create_registry_key_ntpath.xml` | `7000` | `8` / `4` | `RegistryKey:1` exact `\REGISTRY\MACHINE\SOFTWARE\esptool_gap_probe` match |
| `filter_reg_delete_registry_key_object.xml` | `7002` | `8, 9` / `2, 4` | `RegistryKeyObject:1` (`IS_TRANSACTED == 1`) + `RegistryKey:1` |
| `filter_reg_open_actor_parent.xml` | `7001` | `8, 10` / `4` | `RegOpenKey` `RuleDescriptor +680` `scope="actor-parent"` parent-chain filter + `RegistryKey:1` |
| `filter_thread_create_thread.xml` | `1` | `10, 11` / `2, 4` | `Thread:3` (`IS_SYSTEM_THREAD == 0`) + `Process:20` on `ThreadCreate` |
| `filter_vol_fsctl_disk.xml` | `4002` | `3, 10` / `4` | `Disk:1` (`NT_PATH`) + `Process:1` (`scope="requestor"`) on `VolumeFsctl` |
| `filter_vol_fsctl_volume.xml` | `4002` | `10, 13` / `4` | `Volume:1` (`NT_PATH`) + `Process:1` (`scope="requestor"`) on `VolumeFsctl` |

### Monitor Family (75 Documents)

#### Context-Key Lifecycle & Value-Include Monitors (4 Documents)

- `monitor_context_ops_1_to_5.xml` (`2000`): 3 ordered rules exercising all 5 `ESP_CONTEXT_KEY_OPERATION` values (`1=create`, `2=create-or-replace`, `3=create-if-not-found`, `4=remove`, `5=modify` with `transform="add"`) across `client` and `process` targets, checked via `<filter type="1" comparisonType="1" property="context:55"/>` and `<query kind="client|process" properties="context:55"/>`.
- `monitor_context_transforms_and_types.xml` (`2000`): Exercises `<context-write>` `modify` transforms (`sub`, `mul`, `div`, `mod`, `bitand`, `bitor`, `bitxor`, `bitnot`), `valueType="string"` and `"binding-key"`, and `ContextKey` `op="exists"` / `op="not_found"` predicates.
- `monitor_include_value_ecp_remoteclient.xml` (`2000`): Exercises `<include-value field="EcpList" ecpGuid="..." includeEcpContext="true"/>` (`ESP_ECP_DESCRIPTOR_CONFIG`) and standalone `<include-value field="RemoteClient" include="true"/>` on `FoCreate`.
- `monitor_include_value_reg_olddata.xml` (`7003`): Exercises standalone `RegValueQuery` `<include-value field="OldData"/>`, `NewData`, and `ValueName` on `RegSetValueKey`.

#### Single-Event Monitor Documents (43 Documents)

All 43 single-event monitors install an unfiltered rule unless noted.

| Document File | Event | Notes | Document File | Event | Notes |
|---|---|---|---|---|---|
| `monitor_boot_load_driver.xml` | `9000` | `lifetime="persisted-early-boot"`, `FFI 3` `ImagePath` (`PATH`) | `monitor_file_create_notify.xml` | `2000` | `action="0"` |
| `monitor_fo_cleanup.xml` | `2004` | — | `monitor_fo_create.xml` | `2000` | — |
| `monitor_fo_open.xml` | `2001` | — | `monitor_fo_read.xml` | `2002` | — |
| `monitor_fo_write.xml` | `2003` | — | `monitor_fs_dir.xml` | `3004` | — |
| `monitor_fs_fsctl.xml` | `3005` | — | `monitor_fs_lock.xml` | `3008` | — |
| `monitor_fs_queryinfo.xml` | `3001` | — | `monitor_fs_queryopen.xml` | `3007` | — |
| `monitor_fs_section.xml` | `3000` | — | `monitor_fs_security.xml` | `3003` | — |
| `monitor_fs_setea.xml` | `3006` | — | `monitor_fs_setinfo.xml` | `3002` | — |
| `monitor_fs_unlock.xml` | `3009` | — | `monitor_ktm_commit.xml` | `3010` | — |
| `monitor_ktm_rollback.xml` | `3011` | — | `monitor_ob_dup.xml` | `8001` | — |
| `monitor_process_create.xml` | `1000` | — | `monitor_process_create_type0.xml` | `1000` | `FFI 3` `type="0" field="OriginalCommandLine"` |
| `monitor_process_loadimage.xml` | `1002` | — | `monitor_process_terminate.xml` | `1001` | — |
| `monitor_reg_create.xml` | `7000` | — | `monitor_reg_delete.xml` | `7002` | — |
| `monitor_reg_deletevalue.xml` | `7004` | — | `monitor_reg_enumkey.xml` | `7013` | — |
| `monitor_reg_enumvalue.xml` | `7014` | — | `monitor_reg_load.xml` | `7012` | — |
| `monitor_reg_open.xml` | `7001` | — | `monitor_reg_querykey.xml` | `7009` | — |
| `monitor_reg_queryvalue.xml` | `7010` | — | `monitor_reg_rename.xml` | `7005` | — |
| `monitor_reg_replace.xml` | `7006` | — | `monitor_reg_restore.xml` | `7007` | — |
| `monitor_reg_save.xml` | `7011` | — | `monitor_reg_setsec.xml` | `7008` | — |
| `monitor_reg_setvalue.xml` | `7003` | — | `monitor_thread_start.xml` | `2` | — |
| `monitor_thread_terminate.xml` | `3` | — | `monitor_vol_dismount.xml` | `4001` | — |
| `monitor_vol_mount.xml` | `4000` | `TargetFileObject` omitted | | | |

#### Query Recipe Monitor Documents (18 Documents)

| Document File | Event | `<query>` Specification |
|---|---|---|
| `monitor_fo_create_query_file.xml` | `2001` | `kind="file" properties="17"` (`ADS_NAMES`) |
| `monitor_fo_create_query_fileobject.xml` | `2000` | `kind="fileobject" properties="9" context="set,enum"` (`OPENED_NT_NAME` + live context set/enum) |
| `monitor_fo_create_query_filestream.xml` | `2001` | `kind="filestream" properties="1"` (`NAME`) |
| `monitor_fo_create_query_stream.xml` | `2001` | `kind="stream" properties="1"` (`stream` alias for `filestream`) |
| `monitor_ktm_commit_query_ktm.xml` | `3010` | `kind="ktm" properties="1"` (`TRANSACTION_ID`) |
| `monitor_mailslot_create_query_mailslot.xml` | `6000` | `kind="mailslot" properties="1"` (`NT_PATH`) |
| `monitor_ob_create_query_desktop.xml` | `8000` | `kind="desktop" properties="1"` (`NAME`) |
| `monitor_pipe_create_query_pipe.xml` | `5000` | `kind="pipe" properties="1"` (`NT_PATH`) |
| `monitor_process_create_query_client.xml` | `1000` | `kind="client" properties="1"` (`IS_CONNECTED`) |
| `monitor_process_create_query_event.xml` | `1000` | `kind="event" properties="1"` (`PREVIOUS_MODE_IS_KERNEL_MODE`) |
| `monitor_process_create_query_process.xml` | `1000` | `kind="process" properties="6,13,2"` (`PID, SESSION_ID, CREATE_TIME`) + `kind="event" properties="1"` |
| `monitor_process_create_query_process_token.xml` | `1000` | `kind="process-token" properties="9,11"` + `kind="thread-token" properties="2,9"` |
| `monitor_process_create_query_token.xml` | `1000` | `kind="token" properties="9,11"` (`TOKEN_TYPE, INTEGRITY_LEVEL`) |
| `monitor_reg_create_query_registry.xml` | `7000` | `kind="registry" properties="1"` (`NT_PATH`) |
| `monitor_reg_delete_query_registry_key_object.xml` | `7002` | `kind="registry-key-object" properties="1"` (`IS_TRANSACTED`) |
| `monitor_thread_start_query_thread.xml` | `2` | `kind="thread" properties="1"` (`TID`) |
| `monitor_vol_fsctl_query_disk.xml` | `4002` | `kind="disk" properties="1"` (`NT_PATH`) |
| `monitor_vol_fsctl_query_volume.xml` | `4002` | `kind="volume" properties="1"` (`NT_PATH`) |

#### Multi-Event Bundle Monitor Documents (10 Documents)

| Document File | Event Types | Bundle Scope |
|---|---|---|
| `monitor_create_trio.xml` | `1000`, `2000`, `7000` | Unfiltered `ProcessCreate`, `FoCreate`, and `RegCreateKey` (`action="1"`) |
| `monitor_create_trio_action0.xml` | `1000`, `2000`, `7000` | Same trio with `action="0"` (normalizing to `ESP_RULE_ACTION_NOTIFY = 1`) |
| `monitor_create_trio_named.xml` | `1000`, `2000`, `2000`, `7000` | Symbolic `event="ProcessCreate"`, `"FileCreate"`, `"fo_create"`, and `"RegCreateKey"` with `eventType` omitted |
| `monitor_fs_ktm.xml` | `3000..3011` | Scoped `FileObject:1` `3000..3009` rules plus `3010` and `3011` KTM transaction rules |
| `monitor_leftover_families.xml` | `2001`, `3006`, `5000` | `FoOpen`, `FsSetEa`, and `PipeCreate` (`<query kind="pipe" properties="1"/>`) |
| `monitor_pipe_mailslot.xml` | `5000`, `6000` | `PipeCreate` and `MailslotCreate` bundle |
| `monitor_process_fo_reg_mixed.xml` | `1001`, `1002`, `2001`, `2003`, `2004`, `7001`, `7003`, `7010` | Scoped process, file-object, and registry lifecycle rules |
| `monitor_reg_remainder.xml` | `7002`, `7004..7014` | Scoped `RegistryKey:1` rules across 12 handle-based registry events |
| `monitor_thread_handle.xml` | `1`, `2`, `3`, `8000`, `8001` | Thread lifecycle (`1..3`) and Object Manager handle (`8000`, `8001`) bundle |
| `monitor_volume_set.xml` | `4000`, `4001`, `4002` | `VolumeMount`, `VolumeDismount`, and `VolumeFsctl` bundle |

## Rule Authoring Checklist

1. **Scope every `BLOCK` (`Action = 5`) and `<modify>` rule**: Always attach a narrow `<filter>` targeting a scratch path, command-line marker, desktop name, or test key so OS-wide operations (`FoCreate`, `ProcessCreate`, `RegOpenKey`) are never blocked unintentionally.
2. **Use `Process:20` (`IMAGE_FILE_NT_PATH`) for `$nt:` executable paths**: `Process:1` (`COMMAND_LINE`) holds the Win32 command-line text and never matches `\Device\HarddiskVolumeN\...` paths; use `property="20"` or `property="IMAGE_FILE_NT_PATH"` for NT image paths.
3. **Keep combinators homogeneous and use `<rule>` siblings across families**: Put same-family predicates inside `<and>`, `<or>`, `<xor>`, and `<not>`, and place cross-family predicates (such as `Process` + `Client` or `FFI 3` value slot + `FileObject`) as direct sibling children of `<rule>`.
4. **Pair `action="notify-on-completion"` with pre-op `notifyOnCompletion="true"`**: Post-operation rules (`Action = 2`) and `Event:2` (`NTSTATUS`) filters fire only on events with capability `0x08` after a pre-operation rule with `notifyOnCompletion="true"` matches.
5. **Mark child subrules `subrule="true"` and link via `<subrule ref="..."/>`**: Declare subrules above their parent `action="match-subrules"` (`Action = 7`) rule with matching `eventType` so `InstallRules` omits them from top-level `ADD` submissions.
6. **Escape literal pattern metacharacters with `|`**: In `PATTERN_MATCH` (`comparand="3"`), escape literal `|`, `*`, and `?` as `||`, `|*`, and `|?` (or use `op="contains"` on `STRING` / `PATH` for automatic literal escaping).
7. **Update `smoke/rules.manifest.json` on every XML change**: Recompute the SHA-256 entry and verify parity with `.\esptool\build\bin\Release\esptool_tests.exe "--test-case=*CorpusXmlValidation*,*ManifestSha256*"`.
