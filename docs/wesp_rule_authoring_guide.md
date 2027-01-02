# Write and test an XML rule with esptool

Use `esptool` to watch for a specific command prompt on Windows x64 build `10.0.29712.1013`. You will match the new process by image path and command line, request its process ID, and check which launches produce a notification.

**The XML format belongs to `esptool`.** The tool reads the document, builds filters and rules with the WESP client library, and submits the rules. An application that calls the [WESP SDK](wesp_sdk_programming_guide.md) directly can build the same conditions without XML.

## Prepare two PowerShell windows

Run `esptool` in a process [authorized to monitor process creation](wesp_security_model.md). Start both windows before the test. In the first window, open the repository root and [build esptool](../README.md#build-and-run-the-unit-tests).

In the second window, check which command interpreter Windows uses.

```powershell
$env:ComSpec
```

The example assumes `C:\Windows\System32\cmd.exe`. If the path differs, use the path that PowerShell prints in the XML below. Keep the `$nt:` prefix. It tells `esptool` to resolve the Windows path to the NT path used for comparison.

## Write the rule

Save the following document as `watch-cmd.xml` in the repository root. Use a new file so that the [supplied rule examples](../rules/README.md#rule-inventory) remain unchanged. If another client uses altitude `410000`, substitute an available altitude for this client.

```xml
<esptool>
	<client name="cmd-observer" altitude="410000"/>
	<rules>
		<rule name="tagged-cmd" event="ProcessCreate" lifetime="transient" action="notify">
			<and>
				<filter type="process" scope="target" property="imageFileNtPath"
					op="eq" value="$nt:C:\Windows\System32\cmd.exe"/>
				<filter type="process" scope="target" property="commandLine"
					op="contains" value="wesp-example-42"/>
			</and>
			<query kind="process" scope="target" properties="pid,sessionId"/>
		</rule>
	</rules>
</esptool>
```

Read the rule from the event to the requested output.

1. `ProcessCreate` selects event 1000. Both filters use `scope="target"` to test the new process. Use `scope="actor"` for the current execution context or `scope="creator"` for the process that owns the creating thread.
2. `<and>` requires both conditions on that target. The first checks the executable. The second looks for the literal text `wesp-example-42` anywhere in the command line.
3. `<query>` requests the process ID and session ID for the notification. Requesting a property adds no condition to the match.
4. `notify` requests a notification. The rule leaves the operation unchanged. The transient rule ends when the client session disconnects.

## Check the rule offline

In the first window, validate the document before opening a client session.

```powershell
$tool = '.\esptool\build\bin\Release\esptool.exe'
& $tool validate --rules .\watch-cmd.xml --json
```

Expect `ok`, `data.offline`, and `data.valid` to be `true`. If validation fails, check `data.error` against the [XML diagnostics](../rules/README.md#parser-diagnostics). Correct the document before continuing.

Preview the resolved rule and its queue.

```powershell
$plan = & $tool plan --rules .\watch-cmd.xml --json | ConvertFrom-Json
$plan.data.rules
$plan.data | Select-Object cleanup_scope, replacement, queue_required, queue_lifetime
```

Check that `tagged-cmd` selects event 1000, action 1, and lifetime 1. Check `targets` for the combined process filter and the query. The filter lists `imageFileNtPath(20)` and `commandLine(1)`. The query requests IDs 6 and 13 on the target process. Expect a client-session queue with `queue_required` set to `true` and `queue_lifetime` set to 1. The preview leaves authorization and driver acceptance unchecked.

## Check a matching launch

Use a dedicated client for both runs. The default plan shows `cleanup_scope` as `none` and `replacement` as `remove-before-install`. The monitor removes existing rules for the selected client. Leave `--fresh` off to preserve unrelated disconnected clients. `--no-provision` disables token provisioning. See [startup cleanup and rule replacement](esptool_tech_reference.md#startup-cleanup-and-rule-replacement).

In the first window, start the monitor.

```powershell
.\esptool\build\bin\Release\esptool.exe monitor --rules .\watch-cmd.xml --duration 30000 --max 1 --no-provision
```

Wait for `monitor: receive armed`. This diagnostic confirms that installation completed and the monitor has a receive buffer ready. In the second window, run the following command within 30 seconds.

```powershell
& $env:ComSpec /d /c echo wesp-example-42
```

The second window prints the marker. Check the **first** window for the result. The monitor should report one notification and a `rule-hits` line with `name="tagged-cmd" event=1000 hits=1`. Check `$LASTEXITCODE` in that window. A successful run returns `0`.

If the monitor stops before installation, use the [troubleshooting guide](wesp_troubleshooting.md). The command leaves token provisioning disabled. A parsed document alone does not establish that the client can install the rule.

## Check a nonmatching launch

Run the monitor again in the first window. This time, require zero notifications.

```powershell
.\esptool\build\bin\Release\esptool.exe monitor --rules .\watch-cmd.xml --duration 15000 --max 1 --expect-zero --no-provision
```

After `monitor: receive armed` appears, run the same executable with a different marker in the second window.

```powershell
& $env:ComSpec /d /c echo other-example
```

The command prompt still runs. After the interval, expect `received 0 notifications` and exit code `0`. A matching launch elsewhere on the system can also trigger this rule. If the count is unexpected, choose a unique marker and repeat both checks.

## Change one condition at a time

Keep the same two test commands as you adapt the example.

| Goal | Edit | Expected result |
| --- | --- | --- |
| Match every launch of this executable | Replace the entire `<and>` element with its first `<filter>`. | Either launch can satisfy the rule. Run the positive test separately for each launch. |
| Request fewer properties | Change `properties="pid,sessionId"` to `properties="pid"`. | The same launches match. The explicit query asks for the process ID alone. |
| Match several image paths | Follow the [named collection example](../rules/filter_process_create_process_collection_named.xml). Keep the command-line filter. | A listed path and the marker must both match. |

For a collection, add the following element under `<esptool>` before `<rules>`. Use the same executable path as in your original filter. Start with one entry so you can repeat the original checks.

```xml
<collections>
	<collection name="images" type="string" supportPatternMatch="false">
		<entry>$nt:C:\Windows\System32\cmd.exe</entry>
	</collection>
</collections>
```

Replace the complete image-path filter with the following filter. Leave the second filter inside `<and>`.

```xml
<filter type="process" scope="target" property="imageFileNtPath" collection="images"/>
```

Repeat the offline checks and both launch tests. Then add one `<entry>` per additional path. The collection selects literal strings. You can change the set of images without repeating the command-line condition.

## Extend the rule

- To add a condition on another object, put a separate filter next to `<and>` under `<rule>`. Check the [available scopes](../rules/README.md#object-scopes) for the event.
- To reuse a result across rules, follow the [context and subrule example](../rules/action_continue_rule_and_subrule.xml). Trace the context writes in [evaluation order](wesp_rule_engine.md#evaluation-order) before changing the child rules.
- To choose another event, check the [event model](wesp_event_model.md) first. Use the [XML reference](../rules/README.md) for attribute names and the [monitor reference](esptool_tech_reference.md#monitor) for command options.
