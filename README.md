# Windows Endpoint Security Platform and esptool

Windows Endpoint Security Platform (WESP) lets security applications register rules for system events. The kernel evaluates the rules and applies supported actions. Applications can receive notifications and query the objects involved in an event.

This repository contains a reverse-engineered reference for Windows 11 x64 build `10.0.29712.1013` and the source for `esptool`, a command-line client for WESP. The tool loads `espclient.dll` at run time. Building the tool does not install the platform or grant access to it.

## Documentation

Start with [how the components work together](#how-the-components-work-together). Then choose a path.

- To try `esptool`, [build the tool](#build-and-run-the-unit-tests), [check the platform](#check-platform-availability), and [monitor process creation](#monitor-process-creation).
- To write a client, read the [security model](docs/wesp_security_model.md) and follow the [SDK programming guide](docs/wesp_sdk_programming_guide.md).
- To trace an operation, read the [event model](docs/wesp_event_model.md), [rule engine](docs/wesp_rule_engine.md), and [filter communication protocol](docs/wesp_filter_communication.md) in that order.

### Programming and rule authoring

| Guide | What you can do |
| --- | --- |
| [Write an XML rule with esptool](docs/wesp_rule_authoring_guide.md) | Match a process by image path and command line. Test a matching launch and a nonmatching launch. |
| [WESP SDK programming guide](docs/wesp_sdk_programming_guide.md) | Set up a client, install a rule, process a notification, and release resources. |
| [XML rule reference](rules/README.md) | Look up the `esptool` XML grammar, diagnostics, and [rule examples](rules/README.md#rule-inventory). |

### Architecture

| Guide | What it covers |
| --- | --- |
| [Kernel driver architecture](docs/wesp_driver_architecture.md) | Driver startup, callback registration, rule evaluation, enforcement, and persistent policy |
| [Client library architecture](docs/wesp_client_architecture.md) | Sessions, handles, filter construction, object references, property queries, and cleanup |
| [Security model](docs/wesp_security_model.md) | Client identity, process protection, token permissions, and authorization checks |
| [Event model](docs/wesp_event_model.md) | Event families, operation phases, and the objects and values an event exposes |
| [Rule engine](docs/wesp_rule_engine.md) | Filter evaluation, rule ordering, subrules, and action selection |
| [Filter communication protocol](docs/wesp_filter_communication.md) | Connection roles, requests, replies, notification delivery, acknowledgment, and shutdown |
| [Policy persistence](docs/wesp_persistence.md) | Rule lifetimes, storage, and policy restoration at startup |
| [Early launch architecture](docs/wesp_elam_architecture.md) | Boot-driver events, early policy evaluation, and the transfer of records to the runtime driver |

### Diagnostics

| Guide | What you can do |
| --- | --- |
| [Troubleshooting](docs/wesp_troubleshooting.md) | Narrow down a connection failure, a rejected rule, or a missing notification. |
| [WESP telemetry](docs/wesp_telemetry.md) | Interpret trace records and distinguish them from rule notifications. |
| [Integration checks](smoke/README.md) | Review system changes, test coverage, and expected results before running the suite. |

### Technical references

| Reference | What it covers |
| --- | --- |
| [WESP architecture and SDK reference](docs/wesp_re_tech_reference.md) | Event IDs, configuration layouts, properties, actions, capabilities, API contracts, and status codes |
| [esptool technical reference](docs/esptool_tech_reference.md) | Commands, XML processing, service communication, output, and error handling |

## How the components work together

An application uses `espclient.dll` to register a client, open a session, and submit rules. The library communicates with `wesp.sys` through Filter Manager. The driver evaluates each applicable rule during the intercepted operation.

The driver decides how to handle the operation. A notification reports the event to the application. Acknowledging the notification releases delivery resources without changing the decision.

During early boot, `wesp_elam.sys` evaluates boot-driver events against the available policy. It stages records for `wesp.sys` to read when the runtime driver starts.

## Build and run the unit tests

The [solution](esptool/esptool.sln) builds the command-line tool and the unit tests. Both projects target x64 and use the Visual C++ v143 toolset, C++20, and a Windows 10 SDK. Run the following commands in a Visual Studio developer PowerShell session from the repository root.

```powershell
msbuild .\esptool\esptool.sln /m /p:Configuration=Release /p:Platform=x64
.\esptool\build\bin\Release\esptool_tests.exe
```

For a debug build, replace `Release` with `Debug` in both commands. The [application project](esptool/esptool.vcxproj) and [test project](esptool/tests/esptool_tests.vcxproj) also build separately.

## Preview a rule offline

Run these commands from the repository root after building the tool. They read the same [process creation rule](rules/monitor_process_create.xml) used below. They do not load `espclient.dll`, register a client, or change permissions.

```powershell
.\esptool\build\bin\Release\esptool.exe validate --rules rules\monitor_process_create.xml
.\esptool\build\bin\Release\esptool.exe plan --rules rules\monitor_process_create.xml --json
```

Review the [plan](docs/esptool_tech_reference.md#validate-and-plan) for client identity, rule actions, lifetimes, queue requirements, and replacement scope. Include the same client and queue options as the intended installation. If `data.queue_required` is false, omit queue options and use `rules` for installation. Monitoring requires a notification queue. The driver checks permissions and accepts or rejects the rules during a live installation.

## Check platform availability

The first two commands inspect the local process and library. The third opens a client session to query process creation capabilities. A resolved export confirms that a function exists. The client still needs [permission to connect](docs/wesp_security_model.md). The examples use `--no-provision` to leave the token permission attribute unchanged.

```powershell
.\esptool\build\bin\Release\esptool.exe status
.\esptool\build\bin\Release\esptool.exe exports
.\esptool\build\bin\Release\esptool.exe capabilities --event ProcessCreate --no-provision
```

## Monitor process creation

Check the action and lifetime before running any example. Some rules can deny operations, change requested access, or remain active after disconnect.

**Use a dedicated test system.** By default, `monitor` replaces rules for the selected client. Cross-client cleanup requires `--fresh` and can remove registrations with persisted rules. `--no-provision` controls token changes. See [startup cleanup and rule replacement](docs/esptool_tech_reference.md#startup-cleanup-and-rule-replacement).

An authorized client can use the [process creation rule](rules/monitor_process_create.xml) to request notifications. The example uses `action="0"`, which `esptool` resolves to `notify`. This command sets a ten-second duration and a limit of five events.

```powershell
.\esptool\build\bin\Release\esptool.exe monitor --rules rules\monitor_process_create.xml --duration 10000 --max 5 --no-provision
```

By default, `monitor` returns exit code `1` if the interval ends without a notification. See [troubleshooting](docs/wesp_troubleshooting.md) if a matching launch produces no output.

The [filtered example](rules/filter_process_create_process_ntpath.xml) selects a process by image path. Replace the rule path in the command to use that example. Add `--iocp` to receive completions through an I/O completion port.

## CLI command and IPC reference

A direct command runs in a local process. An `ipc` command sends a request to the service over a named pipe. The service can keep a WESP session open between commands.

| Task | Direct commands |
| --- | --- |
| [Check XML offline](docs/esptool_tech_reference.md#validate-and-plan) | `validate`, `plan` |
| [Inspect the platform](docs/esptool_tech_reference.md#inspection-commands) | `status`, `exports`, `capabilities`, `match-pattern` |
| [Manage clients and queues](docs/esptool_tech_reference.md#clients-and-queues) | `connect`, `clients`, `queues`, `open-queue`, `unregister` |
| [Install or change rules](docs/esptool_tech_reference.md#rules-and-monitoring) | `rules`, `persist-rules`, `enum-rules`, `remove-rules`, `enable-rule`, `disable-rule`, `delete-rule`, `monitor` |
| [Read properties or manage client data](docs/esptool_tech_reference.md#references-properties-and-client-data) | `refs`, `query`, `collections`, `context` |
| [Check diagnostics and permissions](docs/esptool_tech_reference.md#diagnostics-and-permissions) | `exercise`, `call-one`, `trust`, `ppl status`, `token status`, `token set`, `token clear`, `provision`, `ifeo-tag` |
| [Manage the service](docs/esptool_tech_reference.md#windows-service) | `service install`, `service uninstall`, `service run`, `service foreground` |

The [service command table](docs/esptool_tech_reference.md#service-commands) gives each `ipc` operation and its arguments. The [result format](docs/esptool_tech_reference.md#results-and-exit-codes) distinguishes a command failure from invalid arguments.

## Repository layout

| Directory | Contents |
| --- | --- |
| [docs](docs/) | Platform guides and reference tables |
| [esptool](esptool/) | C++ source, project files, and unit tests |
| [rules](rules/README.md) | XML rule examples and grammar |
| [smoke](smoke/README.md) | PowerShell integration checks and the [rule manifest](smoke/rules.manifest.json) |
