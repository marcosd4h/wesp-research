# Windows Endpoint Security Platform: Reverse-Engineered Architecture and Official SDK Reference

## Table of Contents

- [Overview](#overview)
- [Operating Environment and Altitudes](#operating-environment-and-altitudes)
- [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports)
- [Kernel Infrastructure and Driver Lifecycle](#kernel-infrastructure-and-driver-lifecycle)
  - [Driver Lifecycle, Global State, and Publication Barriers](#driver-lifecycle-global-state-and-publication-barriers)
  - [Kernel Interception Callbacks](#kernel-interception-callbacks)
  - [Event Object Identity and Argument Resolution](#event-object-identity-and-argument-resolution)
- [Security, Authentication, and Access Control](#security-authentication-and-access-control)
  - [Layered Caller Authentication and Authorization](#layered-caller-authentication-and-authorization)
  - [Trust Boundaries, Attack Vantages, and Capability Model](#trust-boundaries-attack-vantages-and-capability-model)
- [Rule Engine and In-Kernel Policy Enforcement](#rule-engine-and-in-kernel-policy-enforcement)
  - [Rule, Filter, and ROBDD Decision Engine](#rule-filter-and-robdd-decision-engine)
  - [Policy Enforcement, Disposition Tables, and Deny Flow](#policy-enforcement-disposition-tables-and-deny-flow)
- [Telemetry Plane and Client Runtime](#telemetry-plane-and-client-runtime)
  - [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting)
- [Client Library Architecture: espclient.dll](#client-library-architecture-espclientdll)
  - [Client Runtime Overview](#client-runtime-overview)
- [Integration Workflows and Operational Verification](#integration-workflows-and-operational-verification)
  - [End-to-End Operational Workflows](#end-to-end-operational-workflows)
  - [Worked End-to-End Scenarios](#worked-end-to-end-scenarios)
  - [Operational Verification and Target Host Findings](#operational-verification-and-target-host-findings)
- [Reliability, Diagnostics, and Failure Modes](#reliability-diagnostics-and-failure-modes)
  - [Observability, Diagnostics, and Failure Recovery](#observability-diagnostics-and-failure-recovery)
- [Annexes and Reference Tables](#annexes-and-reference-tables)
  - [Complete Functional Event Surface](#complete-functional-event-surface)
  - [Complete Event Configuration and Notification Parameter Schemas](#complete-event-configuration-and-notification-parameter-schemas)
  - [Complete 16-Family, 143-Property, and Context-Key Catalog](#complete-16-family-143-property-and-context-key-catalog)
  - [Complete 33 Variant Types and Inline Property Accessors](#complete-33-variant-types-and-inline-property-accessors)
  - [Official MSDN Documentation vs Build 10.0.29712.1013 Comparison Matrix](#official-msdn-documentation-vs-build-100297121013-comparison-matrix)
  - [Public C API Catalog](#public-c-api-catalog)
  - [Module Security Postures and Import Boundaries](#module-security-postures-and-import-boundaries)
  - [Platform Constants Reference](#platform-constants-reference)
  - [Module Provenance and Architectural Component Map](#module-provenance-and-architectural-component-map)
  - [Functional Data Structures Catalog](#functional-data-structures-catalog)
  - [Error Model and Status Conversion](#error-model-and-status-conversion)
  - [Glossary of Terms](#glossary-of-terms)
  - [Easily Confused Pairs](#easily-confused-pairs)

## Overview

The Windows Endpoint Security Platform (WESP) is an operating system subsystem introduced in Windows 11 25H2, 26H2, and Windows 11 Insider Preview builds. This specification synthesizes two primary sources: official Microsoft WESP SDK documentation for `espclient.h` and `esptypes.h` (120 `espclient.dll` PE exports, 33 header-only inline `EspGetProperty*` accessors, and 2 callback function-pointer typedefs), and static plus live reverse engineering of the Windows 11 Insider Preview Build 10.0.29712.1013 binaries (`29712.1000.amd64fre.rs_prerelease.261112-1710`, kernel binaries compiled on 2026-10-14). It provides endpoint security products with a unified, kernel-level activity telemetry pipeline and real-time policy enforcement capabilities.

WESP operates as a dual-mode platform combining non-blocking event observation with pre-operation interception and final in-kernel disposition. In observation mode, intercepted activity is delivered to user-mode consumers asynchronously without stalling system I/O. In enforcement mode, pre-operation callbacks evaluate policy within the kernel and return an immediate, final disposition to Filter Manager before the intercepted operation completes.

### Platform Mission and Industry Context

Classic Windows endpoint security architectures rely on third-party filesystem minifilters and user-mode daemons communicating across Filter Manager ports. In the legacy model, a minifilter intercepts an I/O request, calls `FltSendMessage`, and suspends the calling thread until a user-mode service inspects the payload and returns an authorization verdict via `FilterReplyMessage`.

This legacy model introduces operational constraints:

- **Latency Spikes**: Synchronous IPC to user space adds round-trip latency to critical execution and filesystem paths.
- **Paging Deadlocks**: Intercepting paging I/O while waiting on user-mode analysis risks recursive deadlocks when the user-mode service triggers secondary paging.
- **Service Instability**: A crashed or unresponsive security daemon blocks the operating system thread pool, degrading responsiveness across the entire host.

WESP removes this synchronous dependency through an asymmetric compilation architecture: **user-space rule compilation paired with in-kernel graph traversal**. In this model, the computationally intensive tasks of rule parsing, boolean expression optimization, and graph canonicalization occur entirely in user mode within the client runtime (`espclient.dll`). The client compiles complex predicate trees into a compact, canonical binary decision graph: a Reduced Ordered Binary Decision Diagram (ROBDD).

This compiled binary representation, containing deduplicated 32-byte `BddNode` records and stashed string pattern comparands, is serialized into a rule update blob and transmitted across `\EspFilterPort` via synchronous message send (`FilterSendMessage` Kind 0). The kernel driver (`wesp.sys`) performs zero runtime expression parsing and allocates no recursive stack frames. It deserializes the pre-compiled binary blob into kernel memory structures and executes a deterministic, iterative traversal over the decision graph directly within the originating pre-operation callback.

Telemetry delivery is fully decoupled from the I/O path: completion messages from user mode serve as accounting acknowledgments that release kernel memory quotas, rather than synchronous authorization replies.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    autonumber
    participant App as User Application
    participant FltMgr as FltMgr.sys<br/>(Filter Manager)
    participant Legacy as Legacy Minifilter<br/>(Synchronous Model)
    participant Wesp as wesp.sys<br/>(WESP In-Kernel Engine)
    participant FS as Target Driver<br/>(NTFS / Process Mgr)
    participant Service as User-Mode<br/>Security Service

    rect rgb(250, 240, 240)
        Note over App,Service: Legacy Minifilter Model: Synchronous Round-Trip and Thread Suspension
        App->>FltMgr: I/O Request (e.g., NtCreateFile)
        FltMgr->>Legacy: Pre-Operation Callback
        activate Legacy
        Legacy->>FltMgr: FltSendMessage (Calling Thread Suspended)
        activate FltMgr
        FltMgr->>Service: Message Delivery
        activate Service
        Note over Service: User-mode analysis executes<br/>Paging I/O deadlock risk<br/>Thread pool latency added
        Service-->>FltMgr: FilterReplyMessage (Authorization Verdict)
        deactivate Service
        FltMgr-->>Legacy: Resume Calling Thread
        deactivate FltMgr
        Legacy-->>FltMgr: FLT_PREOP_SUCCESS or FLT_PREOP_COMPLETE
        deactivate Legacy
        FltMgr-->>FS: Dispatch I/O to Target Filesystem
    end

    rect rgb(240, 250, 240)
        Note over App,Service: WESP Model: Immediate In-Kernel Evaluation and Decoupled Telemetry
        App->>FltMgr: I/O Request (e.g., NtCreateFile)
        FltMgr->>Wesp: Pre-Operation Callback
        activate Wesp
        Note over Wesp: Iterative ROBDD Traversal<br/>Evaluated in-kernel (microseconds)<br/>No user-mode round trip
        alt Enforcing Deny Rule Match
            Wesp-->>FltMgr: FLT_PREOP_COMPLETE (IoStatus.Status = Error)
            FltMgr-->>App: Operation Terminated at Source (STATUS_NOT_FOUND)
        else Normal Operation or Telemetry Rule Match
            Wesp->>Wesp: Enqueue Notification Envelope to EventQueue
            Wesp-->>FltMgr: FLT_PREOP_SUCCESS_NO_CALLBACK
            deactivate Wesp
            FltMgr-->>FS: Dispatch I/O to Target Filesystem
            Note over Wesp,Service: Asynchronous Telemetry Transfer (Non-Blocking)
            Wesp--)Service: Overlapped Read Completes (FilterGetMessage)
            Service--)Wesp: Quota Acknowledgment (EspCompleteEventNotification)
        end
    end
```

#### Capabilities, Operational Scope, and Functional Planes

WESP consolidates observation and enforcement across five kernel subsystems (Process Manager, Object Manager, Configuration Manager, Filter Manager, and Kernel Transaction Manager) into a unified stream of 47 event types. Security products use the platform for asynchronous EDR telemetry streaming over completion ports, real-time in-kernel prevention (blocking process execution, file creation, or registry modification at origin), and targeted live inspection of active kernel objects (tokens, security descriptors, file streams, processes) via opaque 64-bit monotonic identifiers rather than raw pointers.

The subsystem is organized into three functional planes:

- **Control Plane**: Operates over Filter Manager communication port `\EspFilterPort`. It handles client registration, token security attribute verification, Protected Process Light (PPL) auditing, ahead-of-time user-space rule compilation into binary ROBDD blobs, rule deployment via synchronous message batches, collection management, and lifecycle teardown.
- **Data Plane**: Operates entirely in kernel mode. It intercepts operations across kernel subsystems, applies fast counter-based gating, executes iterative non-recursive traversals of the pre-compiled in-kernel BDD decision graphs (drawing scratch memory from pre-allocated lookaside lists), applies access-mask modifications, and enforces blocking verdicts in real time without user-mode IPC.
- **Telemetry Plane**: Handles non-blocking event transfer. It delivers event envelopes across kernel queues to user-mode listeners using a two-stage retrieval protocol that separates fixed metadata headers from variable-length payloads, with strict per-queue memory quotas (4,096 bytes per notification plus 65,536 bytes per variable payload element) that drop excess telemetry under flood conditions to protect non-paged pool. Boot-time telemetry enters through the `wesp_elam.sys` producer queue.

Across these planes, evaluation follows strict multi-client ordering and layered access control. Connected clients evaluate in descending altitude order, while rules within each client partition by event type and evaluate by ascending `OrderGroup` key (with transactional registry persistence for Full-tier clients). Port access is guarded by port DACLs, code-integrity queries, the `WESP://Permission` token attribute, PPL protection checks, an altitude-sorted allowlist, and per-message capability gates.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    autonumber
    participant Agent as EDR / Security Agent<br/>(User Mode)
    participant Client as espclient.dll<br/>(Client Runtime)
    participant Port as \\EspFilterPort<br/>(FltMgr Port)
    participant Driver as wesp.sys<br/>(Kernel Engine)
    participant Exec as Windows Executive<br/>(Ps, Ob, Cm, FltMgr, Ktm)
    participant App as Monitored Application

    rect rgb(240, 245, 255)
        Note over Agent,Driver: Control Plane: Authentication, Registration, and Rule Deployment
        Agent->>Client: EspConnectClient(ClientGuid)
        Client->>Port: FilterConnectCommunicationPort(Opcode 3)
        Port->>Driver: fltmgr::connect_callback_wesp()
        Driver->>Driver: Query CI state, WESP://Permission claim, and PPL protection
        Driver-->>Client: Session Port Established (Cookie 1)
        Agent->>Client: EspUpdateRules(RuleSet)
        Client->>Client: Compile Predicates to ROBDD Nodes (Unique Table)
        Client->>Port: FilterSendMessage(Kind 0: Rule Update Batch)
        Port->>Driver: Ingest Decision Graphs and Update Event Counters (0-46)
        Driver-->>Client: Success (Rules Active in Kernel)
    end

    rect rgb(255, 245, 240)
        Note over App,Exec: Data Plane: Real-Time In-Kernel Interception and Policy Enforcement
        App->>Exec: Issue System Operation (File Create, Process Spawn, Reg Set)
        Exec->>Driver: Executive Callback (Pre-Operation)
        activate Driver
        Driver->>Driver: Counter Gate Check (Counter[Type] > 0 || Wildcard > 0)
        Driver->>Driver: Traverse Compiled ROBDD Decision Graph
        alt Policy Verdict: Deny / Block
            Driver-->>Exec: Final Blocking Disposition (FLT_PREOP_COMPLETE / CreationStatus)
            Exec-->>App: Operation Terminated at Source (Access Denied / Not Found)
        else Policy Verdict: Allow with Telemetry
            Driver->>Driver: Enqueue Notification Envelope and Charge Memory Quota
            Driver-->>Exec: Pass-Through Disposition (FLT_PREOP_SUCCESS_NO_CALLBACK)
            deactivate Driver
            Exec-->>App: Operation Proceeds Normally
        end
    end

    rect rgb(240, 255, 245)
        Note over Client,Driver: Telemetry Plane: Decoupled Telemetry Transfer and Quota Release
        Driver->>Client: Complete Armed Overlapped Read (Stage 1 Envelope: 0x1010 Buffer)
        activate Client
        opt Payload exceeds 4,088-byte inline region
            Client->>Port: FilterSendMessage(Kind 28: Retrieve Variable Payload)
            Port->>Driver: Fetch Payload Bytes for NotificationId
            Driver-->>Client: Return Variable-Length Payload
        end
        Client->>Client: EspRsInitNotification(): Apply Pointer Relocations
        Client->>Agent: Dispatch Event (Application Callback or IOCP)
        deactivate Client
        activate Agent
        Agent->>Client: EspCompleteEventNotification(Notification)
        deactivate Agent
        activate Client
        Client->>Port: FilterSendMessage(Kind 2: Complete Notification)
        Port->>Driver: Release Kernel Tracking Entry and Refund Memory Quota
        Driver-->>Client: Acknowledged (0 bytes)
        deactivate Client
    end
```

#### Platform Binaries and Operating Environment

The platform is delivered through three coordinated binaries:

- **`wesp.sys` (Kernel Engine)**: A kernel-mode filesystem minifilter driver and event mediation engine. It attaches within Filter Manager at altitude `329500` (in the `FSFilter Anti-Virus` load order group), positioning it directly above the Windows Defender minifilter (`WdFilter.sys` at altitude `328010`). It intercepts system activity and executes in-kernel policy.
- **`wesp_elam.sys` (Early-Boot Policy-Evaluation Node)**: A kernel-mode driver that evaluates boot-driver load records and registry activity against locally loaded platform rules, writes verdicts back through the boot callback, and stages evaluated notifications in the 64MB shared queue section for draining by `wesp.sys`.
- **`espclient.dll` (User-Mode Client Runtime)**: A client library providing an exported C application programming interface (API) and internal C++ handle management runtime. It compiles rule trees into binary decision graphs, manages event queue listener threads, and marshals communication across `\EspFilterPort`.

### Build Provenance, Official SDK Corpus, and Target Environment Identity

All binary analysis in this specification targets Windows 11 Insider Preview Build `10.0.29712.1013` (`29712.1000.amd64fre.rs_prerelease.261112-1710`), reconciled byte-for-byte against the official Microsoft WESP Win32 SDK reference (`espclient.h` and `esptypes.h`).

| Binary | System Path | Size (Bytes) | FileVersion | PE Timestamp (UTC / Hex) | SHA-256 Digest | Structure Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `wesp.sys` | `C:\Windows\System32\drivers\wesp.sys` | `4,151,432` | `0.1.0.160494635` (raw `0.1.0.0`) | `2026-10-14 10:20:52` (`0x6ACF5784`) | `38aa27e14d761c22a0a43daecac09eb26817575c7d67f9eb2caed3b92ac005e2` | `SizeOfImage = 4,165,632` (`0x3F9000`), 4,093 functions, 50 PE exports across 45 distinct entry points, 138 `EspFlt*` engine functions |
| `wesp_elam.sys` | `C:\Windows\System32\drivers\wesp_elam.sys` | `1,464,240` | `0.1.0.160494635` (raw `0.1.0.0`) | `2026-10-14 10:22:08` (`0x6ACF57D0`) | `753b5d76f1563874b3cbaa0d1d59f7368260cfb772ed17e8661988261d03e469` | `SizeOfImage = 1,470,464` (`0x167000`), 1,558 functions, 5 PE exports (`DriverEntry` + CRT) |
| `espclient.dll` | `C:\Windows\System32\espclient.dll` | `1,115,280` | `0.1.0.160494635` (raw `0.1.0.0`) | `2070-05-17 12:17:07` (`0xBCCD0C43`) | `ff6c1d1b1993a5e0091f86f0dcca1291ae0183e600940bfc6e15ecd7573a7b08` | `SizeOfImage = 1,118,208` (`0x111000`), 1,533 functions, 120 PE exports |
| `ntoskrnl.exe` | `C:\Windows\System32\ntoskrnl.exe` | `13,768,872` | `10.0.29712.1013` | `2038-05-18 03:41:56` (`0x809CE904`) | `6b5682adb09b473f8aca3ce780abd70c99e4057db1783fd5e862bfd626156834` | 3,453 exports; implements `IoRegisterBootDriverCallback` and `BDCB_CLASSIFICATION` enforcement |
| `ci.dll` | `C:\Windows\System32\ci.dll` | `1,212,912` | `10.0.29712.1000` | `2011-12-24 11:37:08` (`0x4EF5B964`) | `93b27c5f2234f0365957b32dd18e25b4b35aafba9bd9c67a8819cab7fa812704` | Implements `SIPolicyIsEndpointSecurityPolicy` (`{60fd87f8-4593-44a0-91b0-2e0da022f248}`) |
| `fltmgr.sys` | `C:\Windows\System32\drivers\fltmgr.sys` | `637,088` | `10.0.29712.1010` | `2088-10-06 19:28:16` (`0xDF64DCD0`) | `d219cf42365c8e6b7f3ba722411fa38ce85cd6c51057ee47ae957eac56e7e3d2` | Hosts `wesp` at altitude `329500` and `\EspFilterPort` |
| `WdFilter.sys` | `C:\Windows\System32\drivers\wd\WdFilter.sys` | `699,416` | `4.18.26110.4` *(companion build: `4.18.26110.5`)* | `2011-12-05 11:54:52` (`0x4EDCB10C`) | `0a92e85995e55357ffd4d7d986108797a3e727ca6e5e0dfa048347d759b309e6` | Defender minifilter at altitude `328010` |
| `MpRtp.dll` | `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.4-0\MpRtp.dll` | `1,443,904` | `4.18.26110.4` *(companion build: `4.18.26090.9`)* | `2087-02-27 12:05:31` (`0xDC5E948B`) | `2e6c26cc419d81cbca8a1b4aa438c1b8281cdf9b1c76011e8a54b7bdf4d1a9e4` | Delay-imports 15 `espclient.dll` exports alongside 5 `FLTLIB.DLL` exports |
| `MpClient.dll` | `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.4-0\MpClient.dll` | `2,058,264` | `4.18.26110.4` *(companion build: `4.18.26090.9`)* | `2022-07-02 00:47:37` (`0x62BF95A9`) | `813414fad893c5ba5ae062db8bd919639e735e4b1cb7fee216ab1293668ea33b` | Defender client runtime (291 exports in `4.18.26110.4`; 281 exports in companion `4.18.26090.9` baseline) |

The official Microsoft WESP SDK specification partitions into five contract domains:
1. **Portal, Overview, Onboarding, Debug Tagging, and API Index**: `10D` `.9818` OS baseline, Azure Artifact Signing plus `/INTEGRITYCHECK`, IFEO `WespPermissions` debug process tagging, and the SDK API index (120 PE exports in `espclient.h`, 2 callback typedefs in `esptypes.h`, and 33 header-only inline `EspGetProperty*` accessors).
2. **Clients, Utilities, Collections, Context Keys, Queues, and Notifications**: `ESP_CLIENT_DESCRIPTOR` (32B), `ESP_UNICODE_STRING` (16B), `ESP_PATH` (24B, `1 = DOS, 2 = NT`), `ESP_COLLECTION_DESCRIPTOR` (28B), `ESP_CONTEXT_KEY_UPDATE` (40B), `ESP_CONTEXT_KEY_INFO` (32B), `ESP_EVENT_QUEUE_DESCRIPTOR` (32B), `ESP_EVENT_NOTIFICATION` (32B), and `ESP_EVENT_NOTIFICATION_DATA_V1` (168B).
3. **Filters, Rules, Value Configurations, and Event Modifications**: 18 `ESP_COMPARISON_TYPE` structs (16B to 448B), `ESP_RULE_DESCRIPTOR` (1,128B), 19 `ESP_*_CONFIG` rule value and composite structs, `ESP_RULE_ACTION` (`1..9`), `ESP_RULE_UPDATE_TYPE` (`1..5`), and `ESP_EVENT_MODIFY` (`0..4`).
4. **Per-Event Schemas**: All 47 `ESP_EVENT_TYPE` values (`0 = NONE` plus 46 active events), 46 `ESP_<EVENT>_CONFIG` (64B to 1,864B), and 46 `ESP_<EVENT>_PARAMETERS` (24B to 184B) structures.
5. **Event Objects, Property Identifiers, Queries, and Accessors**: 21 object-reference and view exports, 14 `ESP_<OBJECT>_CONFIG` and `ESP_<OBJECT>_INFO` pairs, 143 positive property IDs across 16 families, 16 `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` macros (`0x80000000`), `ESP_PROPERTY` (16B), and 33 `ESP_VARIANT_TYPE` (`0..32`) storage classes.

### Dual-Language Architecture and Schema Invariants

Both platform binaries implement a hybrid C++ and Rust software architecture combining type safety with native Windows executive compatibility:

- **Kernel Driver (`wesp.sys`)**: Built primarily in Rust (99.7 percent of internal class methods) under the `wesp_lib` crate, paired with a thin C++ wrapper layer and 138 statically compiled `EspFlt*` minifilter bridge functions. Its PE export table contains 50 entries resolving to 45 distinct entry points: `DriverEntry`, 45 filesystem and KTM callback trampolines (41 filesystem exports—40 `EspFs*` plus mixed-case `EspfsRemoveFileObject`—and 4 `EspKtm*` exports), three MSVC C++ exception-handling/GS runtime helpers, and the CRT floating-point marker data export.
- **User-Mode Client (`espclient.dll`)**: Implements 120 exported C API functions (declared in `espclient.h`) and an internal C++ handle management layer (`Esp::` namespace) wrapping the Rust core (`espclient_rs` crate) across 38 `EspRs*` shims and 6 `EspCpp*` reverse callbacks. The public SDK headers supplement these exports with 2 callback typedefs (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`) and 33 header-only inline `EspGetProperty*` accessors.
- **Shared Schema (`wesp_api_types`)**: Both binaries compile the common `wesp_api_types` Rust crate. This guarantees byte-level synchronization of binary serialization formats, structure alignments, and opcode definitions.
- **Fail-Closed Wire Validation**: Binary decoding routines enforce zero-copy validation rules (`is_bit_valid`). If an untrusted caller transmits an unrecognized enum discriminant or malformed byte sequence, the parser rejects the message before it reaches the rule engine or dispatch tables.

Build `10.0.29712.1013` `wesp.sys` leaves 49 functions unnamed. These are statically linked Rust `core` and `alloc` runtime glue rather than application logic: 27 are `core::fmt` and `core::str` formatting primitives (SIMD UTF-8 validation, integer-to-decimal and hex formatting, `Debug` struct formatters), 1 is a compiler/runtime support helper, and 21 are panic and allocation-failure shims that funnel into `wesp::panic`.

The kernel interception path is a three-layer chain. Filter Manager invokes the Rust `fltmgr::callback::*` stubs registered in `FLT_REGISTRATION`; those stubs call the non-exported `EspFltPre*` and `EspFltPost*` C adapters (part of the 138-function `EspFlt*` bridge); the adapters call the exported `EspFs*` and `EspKtm*` callback bodies. Registry, object, and process interception bypass that chain and enter through their own Rust stubs (`cm::callback::*`, `ob::*`, `ps::*`).

Five exports share a single stub body aliasing `EspFsVolumePreDismount`, yielding 45 distinct entry points across 50 PE exports: `EspFsPipePreCreate`, `EspFsMailslotPreCreate`, `EspFsVolumePostDismount`, `EspKtmTransactionPostCommit`, and `EspKtmTransactionPostRollback`. That shared stub checks driver readiness, acquires and releases rundown protection and `EventDispatcher::enter`, and returns `2` (synchronize to post-operation) or `0` (skip). Pipe and mailslot events are generated on the post-create path by `EspFsPipePostCreate` and `EspFsMailslotPostCreate`, while `ESP_EVENT_TYPE_VOLUME_DISMOUNT` (`4001`) dispatches inside `EspFsInstanceTeardownComplete`.

### Source Tree and Build Provenance

`wesp.sys` is organized as a modular Rust workspace under `wesp_lib` whose core crates handle Filter Manager callback trampolines (`fltmgr`), process notification hooks (`ps`), file object argument containers (`fs`), ROBDD compilation and deduplication (`bdd`), ELAM boot interop (`elam-interop`), and communication port server dispatch, alongside internal modules for rule tables, in-flight quota accounting, and registry callback synchronization. For the full crate and component breakdown across all three binaries, see [Module Provenance and Architectural Component Map](#module-provenance-and-architectural-component-map).

### Target Host Integration

On Windows 11 Insider Preview Build 10.0.29712.1013 (Defender Platform `4.18.26110.4`; companion baseline `4.18.26090.9`), the in-box binary linking against `espclient.dll` is `MpRtp.dll` (Defender Real-Time Protection SideBand plugin, hosted inside `MsMpEng.exe` under the `WinDefend` service identity). `MpRtp.dll` delay-imports 15 functions from `espclient.dll` alongside 5 delay-imported `FLTLIB.DLL` functions (earlier `4.18.26080.3` builds linked the identical 15 functions via standard IAT entries):

- **Connection and Registration**: `EspRegisterClient`, `EspConnectClient`, `EspDisconnectClient`.
- **Event Queue Management**: `EspCreateEventQueue`, `EspConnectEventQueueWithCallback`, `EspCloseEventQueue`.
- **Rule and Filter Configuration**: `EspCreateFileObjectFilter`, `EspCloseFilter`, `EspCreateRule`, `EspCloseRule`, `EspUpdateRules`.
- **Notification Processing**: `EspAllocateEventNotification`, `EspArmEventNotification`, `EspCompleteEventNotification`, `EspFreeEventNotification`.

This 15-function set implements an end-to-end telemetry lifecycle inside `CWESPCommunicator`. During startup, it registers as `"Defender"` at altitude `328000` with client GUID `{EDCF342B-E484-43A0-A8A6-A76C7ACAE8BF}` (ignoring `ERROR_ALREADY_EXISTS` `0x800700B7` from `EspRegisterClient`) and creates an asynchronous event queue. Inside `CWESPCommunicator::ApplyRules`, it installs `Create_PipeCreate_Rule` (`5000`, `OrderGroup = 100`) and `Create_PipeOpen_Rule` (`2001`, `OrderGroup = 100`, filtering `ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE` `FileObject:28` equal to `ESP_FO_TARGET_OBJECT_TYPE_PIPE` `3` via `EspCreateFileObjectFilter`) in a single `EspUpdateRules` batch. `CWESPCommunicator::StartCommunication` sizes the armed notification pool to `clamp(dwNumberOfProcessors, 1, 64)`, consumes notifications via callback, and acknowledges completion. In `4.18.26060`, `MpRtp.dll` filtered pipe opens using the pattern `\Device\NamedPipe\*`; in `4.18.26080+`, it filters `FileObject:28 == 3`. `MpRtp.dll` also hosts the `CWESPSideBandWatcher` class and does not invoke the object-reference, property-query, collection, or context-key exports of `espclient.dll`.

### Research Harness (`esptool`)

The companion C++20 CLI and XML rule compiler (`esptool`) exercises the full `espclient.dll` surface: all 120 PE exports, 46 active `ESP_EVENT_TYPE` schemas, 16 object families (143 standard properties plus 16 `0x80000000` context-key macros), and 18 `ESP_COMPARISON_TYPE` comparands (including composite sub-predicates, transforms, and slices). It covers all 9 `ESP_RULE_ACTION` selectors, 5 `ESP_RULE_UPDATE_TYPE` operations, 4 `ESP_EVENT_MODIFY` types, 46 `ESP_<EVENT>_PARAMETERS` decoders (including `ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED = 0x1`), and 33 `ESP_VARIANT_TYPE` decoders. Its schema coverage includes `ESP_IO_OPERATION_CONFIG` base value slots across all 19 I/O events, `ESP_ACCESS_STATE_CONFIG` with `SubjectToken`, `ESP_ECP_LIST_CONFIG` descriptors, nested domain object slots, `SKIP_IF_OBJECT_ABSENT` flags, and `ESP_PROCESS_CONFIG` parent-chain flags (`0x08 = FILTER_MATCH_ANY_PARENT`, `0x10 = FILTER_MATCH_ALL_PARENTS`). On Build `10.0.29712.1013`, `espclient.dll` builds `ESP_RULE_ACTION_BLOCK` (`Action = 5`, `u.Block.Reason = 1..5`, optional `u.Block.AsyncEventQueue` at `+1120`) whenever `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`), supporting in-kernel blocking across all 33 block-capable events (32 runtime `0x02` events plus `9000` `BOOT_LOAD_DRIVER`).

### Sensor Platform Gating

WESP functionality within Defender is controlled through a Defender feature control gate. `MpSvc.dll` queries numeric feature ID `0xEF` via `MpGetFeatureControlValue` (identified in Defender Platform `4.18.26110.4` metadata as `MpFC_EnableSensorPlatformWespSideBand`), gating `CWESPSideBandWatcher` in `MpRtp.dll`. Companion Defender binaries inspected alongside this build include `WdFilter.sys` (`4.18.26110.5`) and `MpRtp.dll`, `MpClient.dll`, `MpSvc.dll`, `MpDlp.dll`, and `MpDefenderCoreService.exe` (`4.18.26090.9`).

### Onboarding, Artifact Signing, and Debug Process Tagging Skew

Official Microsoft WESP onboarding documentation defines both the retail Code Integrity provisioning path and the October 2026 (`10D`, `.9818+`) developer debug-tagging path, while Build `10.0.29712.1013` exhibits specific Insider build-skew behavior:

- **Retail Onboarding (`26200.9818` / `26300.9818+`, `!testsigning`)**: Partners enroll in the Microsoft Virus Initiative (`MVI`, required in the initial `10D` release for Full tier; Restricted tier opens to non-MVI partners in subsequent updates) and create an Azure **Artifact Signing** Public Trust certificate profile in the Azure portal with program type `Windows endpoint security platform`. Each profile receives a unique Enhanced Key Usage (`EKU`) OID that Microsoft ships in a Windows-serviced Code Integrity policy (`ci.dll` `SIPolicyIsEndpointSecurityPolicy`, policy GUID `{60fd87f8-4593-44a0-91b0-2e0da022f248}`; no air-gapped sideload mechanism exists). The main WESP executable must carry an **embedded** signature from that profile and link with `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`, `0x0080`); catalog signing does not authorize WESP access.
- **`WESP_CLAIMS_V1` Token Security Attribute (`WESP://Permission`)**: Code Integrity (on retail) or IFEO debug tagging (on `.9818+`) stamps a 16-byte `CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE` (`ValueType = 0x10`, kernel claim flags `0x41` = `TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE (0x01) | TOKEN_SECURITY_ATTRIBUTE_SYSTEM (0x40)`) onto the primary process token:
  ```c
  typedef struct _WESP_CLAIMS_V1 {
      UINT32 Version;          // +0:  Must be 1
      UINT32 Permissions;      // +4:  1 = Restricted (Tier 1), 2 = Full (Tier 0 / MVI)
      UINT32 DebugAttributes;  // +8:  1 via IFEO debug path, 0 via retail CI policy
      UINT32 Reserved;         // +12: 0
  } WESP_CLAIMS_V1; // sizeof == 16 bytes
  ```
- **IFEO `WespPermissions` Debug Process Tagging (`.9818+` vs Build `10.0.29712.1013`)**: On `.9818+` (`10D`) builds, setting `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`) stamps `WESP_CLAIMS_V1` (`DebugAttributes = 1`) onto a test-signed `/INTEGRITYCHECK` executable when Secure Boot is disabled, `bcdedit /set testsigning on` is enabled, and HVCI Memory Integrity is disabled. Build `10.0.29712.1013` predates kernel `WespPermissions` stamping in `ntoskrnl.exe` and `ci.dll` (`SeSetSecurityAttributesToken` is not used by `ntoskrnl.exe` or `ci.dll` for IFEO tagging; only `WdFilter.sys` and `appid.sys` import it). Under `testsigning` (`CodeIntegrityOptions & 0x02`), `wesp.sys` `ClientManager::handle_connect_request` admits unattributed tokens directly at **Full** trust (Tier 0), while `NtSetInformationToken` (`TokenSecurityAttributes = 39`, requiring `SeTcbPrivilege` under `NT AUTHORITY\SYSTEM`) can stamp `WESP://Permission` (`Permissions = 1` or `2`, `Flags = 0x41`) to test explicit `Restricted` or `Full` tiers even when HVCI (`0x400`) is active concurrently with `testsigning`.

## Operating Environment and Altitudes

### Minifilter Altitude and Load Order Group

The `wesp.sys` kernel driver attaches to storage volumes within the Filter Manager framework at altitude `329500`, assigned to the `FSFilter Anti-Virus` load order group. In the Windows I/O filtering model:

- **Altitude Band**: The `FSFilter Anti-Virus` group spans altitudes `320000` to `329999`. Within this band, higher numerical altitudes evaluate pre-operation callbacks earlier and post-operation callbacks later.
- **Precedence over Windows Defender**: The standard Windows Defender minifilter (`WdFilter.sys`) operates at altitude `328010`. Operating at altitude `329500` positions `wesp.sys` above `WdFilter.sys`. During pre-operation processing, `wesp.sys` inspects and enforces policy on incoming I/O requests before `WdFilter.sys` receives the callback data. Conversely, during post-operation completion, `wesp.sys` executes after `WdFilter.sys` has finalized its inspection.
- **Service Configuration**: Minifilter altitudes and load order groups are installation-time properties configured under the driver's service key (`HKLM\SYSTEM\CurrentControlSet\Services\Wesp\Instances\wesp Instance`) through the `Altitude` and `Flags` values. They are not hardcoded into the driver PE image. A running system exposes these values via `fltmc instances` and registry enumeration.

#### Client Registration Altitudes and Multi-Client Arbitration

While `wesp.sys` holds a single minifilter altitude in the kernel, user-mode security clients register their own operational altitudes during identity registration via the 32-byte `ESP_CLIENT_DESCRIPTOR` (`{ +0 GUID ClientId, +16 PCWSTR ClientName, +24 PCWSTR Altitude }`):

- **Client Altitude Ordering and Tier Behavior**: Full-trust (Tier 0) registered clients specify an arbitrary-precision decimal altitude string (1 to 256 UTF-16 characters, distinct from `FltMgr` band formatting; higher decimal values evaluate before lower values, for example `"100.1" > "100" > "50"`, while `MpRtp.dll` registers `"328000"`). For Restricted (Tier 1) clients, `ClientObject::new` ignores any caller-provided altitude string and instead auto-generates a unique synthetic altitude formatted as `"0.<10-digit atomic counter>"` via `InterlockedExchangeAdd`. The driver stores registered clients in a dynamically growing `ClientCollection` sorted via `RtlCompareAltitudes`, bounded only by kernel pool and the 512-connection `PFLT_PORT` limit.
- **Precedence in Evaluation**: When an intercepted event occurs, the kernel dispatcher traverses connected clients in descending altitude order. If a higher-altitude client returns `ESP_RULE_ACTION_BLOCK` (`FLT_PREOP_COMPLETE`), the operation terminates immediately across all clients; if a higher-altitude client returns `ESP_RULE_ACTION_ALLOW`, evaluation ends only for that client while lower-altitude clients continue evaluating.
- **Uniqueness Contract (`ClientId` and `Altitude` Only)**: Per the WESP client SDK contract and `wesp.sys` `ClientManager::register`, uniqueness (`STATUS_OBJECT_NAME_COLLISION` `0xC0000035`, surfacing as `ERROR_ALREADY_EXISTS` `0x800700B7`) is enforced on `ClientId` and `Altitude` only; `ClientName` (1 to 256 characters) is non-unique.

#### Communication Port Architecture and Connection Limits

User-mode communication with `wesp.sys` traverses a dedicated Filter Manager communication port named `\EspFilterPort`:

- **Connection Ceiling (`MaxConnections`)**: The port is initialized via `FltCreateCommunicationPort` with `MaxConnections` set to `512`. This limit bounds the number of simultaneous active `PFLT_PORT` handles maintained by the kernel driver across all client sessions, event queues, and state-change channels.
- **Exhaustion Behavior**: If client processes leak port handles and reach the 512-connection ceiling, subsequent `FilterConnectCommunicationPort` requests fail with `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A` / `0x8007000E`). Existing connections continue operating normally without global degradation.
- **Security Descriptor**: The port object is created with a security descriptor (`D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)`) granting `FLT_PORT_ALL_ACCESS` only to `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`. Unprivileged callers are rejected at the object manager layer with `0x80070005` (`ERROR_ACCESS_DENIED`) before driver connect callbacks execute.

## Wire Protocol, Connection Roles, and Communication Ports

Communication between `espclient.dll` and `wesp.sys` relies on three Windows Filter Manager communication primitives:

- `FilterConnectCommunicationPort`: Establishes control, event queue, and state-change communication channels using tag-prefixed connection contexts.
- `FilterSendMessage`: Synchronously transmits client requests (rule updates, object queries, handle operations) and receives immediate kernel responses.
- `FilterGetMessage`: Asynchronously receives notification envelopes from kernel queues into client-provided buffers.

`FilterConnectCommunicationPort` is not a named-pipe open. The user-mode library issues an `NtCreateFile` of `\Global??\FltMgrMsg` whose named extended attribute (`FLTPORT`) carries the filter name and the `ConnectionContext`. Filter Manager checks the port object security descriptor, allocates a `PFLT_PORT`, and calls the filter's connect notify callback with that context. Later sends call the message notify callback on the same cookie, and `FilterGetMessage` parks an IRP that kernel `FltSendMessage` completes.

The communication port is a control and telemetry channel only. Opening it, connecting a session, or sending rule updates never attaches or detaches a minifilter instance; the port mutates an in-memory client table and the active event counters that already-attached callbacks consult. Attaching is performed solely by Filter Manager at `FltStartFiltering` and at volume arrival.

Unlike the legacy synchronous minifilter model (see [Platform Mission and Industry Context](#platform-mission-and-industry-context)), WESP neither imports nor calls `FilterReplyMessage`, and `wesp.sys` never blocks an I/O path waiting for user-mode analysis. Decisions execute in-kernel using compiled rule trees, while user-mode notification delivery is completely decoupled:

- Minifilter callbacks return an immediate disposition to Filter Manager.
- Notifications are enqueued into non-paged kernel queues.
- User-mode agents retrieve telemetry through worker threads or I/O Completion Ports.
- Completion messages (`EspCompleteEventNotification`) are lifecycle acknowledgments that release kernel tracking quotas; they cannot alter or reverse an already-completed kernel I/O operation.
- The driver also omits `FltCompletePendedPreOperation` and `FltCompletePendedPostOperation` from its import surface: no code path pends an I/O operation for later in-kernel completion, so every interception decision is finalized inside the originating callback.

### Connection Roles and Message Partitioning

A connection established over `\EspFilterPort` operates within one of four mutually exclusive connection roles (three active request-handling roles plus the receive-only state-change channel):

- **Role 0 (Control Port)**: Created during client registration, unregistration, or administrative queries (Opcodes `1`, `2`, `5`). Handles client enumeration and metadata discovery on wire tags `7`, `8`, and `9` only.
- **Role 1 (Client Message Port)**: Created for active client sessions (Opcode `3`). Handles rule deployment, object referencing, property queries, and collection/context-key updates on wire tags `0`, `1`, `3`–`6`, and `10`–`27`. Message dispatch requires `ClientMessage::verify_capabilities` to return permit sentinel `8`.
- **Role 2 (Event Queue Port)**: Created for event queue delivery (Opcode `4`). Handles notification completion acknowledgments (wire tag `2`) and variable payload retrieval requests (wire tag `28`).
- **Role 3 (State-Change Port)**: Created for queue memory-pressure pings (Opcode `6`). Receive-only channel; accepts no inbound `FilterSendMessage` requests.

Requests that violate the role partition fail at three distinct layers. At decode time, control-port tags (`7`, `8`, `9`) sent on Role `1` return `STATUS_NOT_IMPLEMENTED` (`0xC0000002`, mapped by `RtlNtStatusToDosError` to `ERROR_INVALID_FUNCTION` / `0x80070001`), while reserved tags `>= 29` (`29`, `30`) fail decode with `E_INVALIDARG` (`0x80070057`) across all roles. At the capability gate on Role `1`, any `ClientMessage::verify_capabilities` result other than `8` returns `STATUS_ACCESS_DENIED` (`0xC0000022`). Post-decode cross-role mismatches in the `wesp::server` dispatch closure return `STATUS_INVALID_PORT_HANDLE` (`0xC0000042`) alongside an ETW diagnostic event: Role `0` on decoded tags outside `7..9`, Role `1` on tags `2` and `28`, Role `2` on decoded tags outside `{2, 28}`, and Role `3` on any message.

#### Wire Tag to Internal Discriminant Mapping

At the decode layer, wire message tags (`0..28`, 29 active tags) undergo translation to internal Rust message discriminants. The wire tag is the kind number carried on the wire; the internal discriminant is the variant selector of the decoded in-memory message, and it is the value the capability gate and the dispatch switch test:

- Wire Tags `0` through `5`: Mapped directly to internal discriminants `0` through `5` (Identity mapping).
- Wire Tag `6`: Object-property query on the session plane; mapped to internal discriminant `6`.
- Wire Tags `7`, `8`, `9`: Reserved for Control Port (Role 0); rejected at decode if received on Role 1.
- Wire Tag `10`: Event-capability query (4-byte mask); mapped to internal discriminant `7`.
- Wire Tags `11` and `12`: Rule enumeration (`Enumerate Client Rules`) and bulk rule removal (`Remove All Client Rules`); mapped to internal discriminants `8` and `9`.
- Wire Tags `13` through `27`: Translated by subtracting 3 (`internal_discriminant = wire_tag - 3`), giving discriminants `10` through `24`.
- Wire Tag `28`: Payload retrieval; mapped to internal discriminant `25`.
- Wire Tags `29` and `30`: Reserved (all tags `>= 29` fail decode with `0x80070057`).

#### Connect-Context Opcode Catalog (Opcodes 1 to 6)

Supplied in the connection context buffer of `FilterConnectCommunicationPort`:

- **Opcode 1 (Client Registration)**: Context size 24 bytes base plus string buffers. Transmits client GUID, name length, altitude length, wide name string, and wide altitude string. Registers client in the in-memory allowlist (and for Tier `0` Full-trust clients only, persists the client record to `PersistedStore\Clients`; Tier `1` Restricted registrations skip `ClientPersistedStore` and remain in-memory only).
- **Opcode 2 (Client Unregistration)**: Context size 20 bytes. Transmits opcode 2 followed by the 16-byte client GUID. Deletes client and associated rules from kernel state and (for Tier `0`) the registry store.
- **Opcode 3 (Client Connection)**: Context size 20 bytes. Transmits opcode 3 followed by the 16-byte client GUID. Establishes a persistent client session on Role 1.
- **Opcode 4 (Event Queue Connection)**: Context size 36 bytes. Transmits opcode 4, a 16-byte `ClientId` GUID, and a 16-byte `QueueId` GUID. Verifies process ownership via `ConnectedClientProcesses::contains_client`, waits via `ExBlockOnAddressPushLock` for global readiness (`== 2`) and ELAM drain completion, and establishes an event delivery port on Role 2.
- **Opcode 5 (Client Descriptor Query)**: Context size 12 bytes on the client (the driver accepts any length of at least 4 for opcode 5). Transmits opcode 5 and establishes an ephemeral control connection; the descriptor query itself rides the message channel (kind 9) after the connection is up. It mints cookie type `0` and skips the `WESP://Permission`, PPL, code-integrity, and `Policy` checks—making it the only opcode that bypasses WESP claim verification (relying solely on the port DACL) for administrative enumeration (kinds 7, 8, and 9).
- **Opcode 6 (State-Change Channel Connection)**: Context size 40 bytes. Transmits opcode 6, `ClientId` GUID, `QueueId` GUID, and two threshold percentage bytes (memory threshold and recovery threshold, each validated to `1..99` with `RecoveryThreshold < MemoryThreshold`; `0` or `>= 100` fails with `STATUS_INVALID_PARAMETER`). Verifies process ownership via `ConnectedClientProcesses::contains_client` and establishes the dedicated 4-byte state-change channel on Role 3.

#### Connection Cookies and Port Model

The cookie type is the first QWORD of the 40-byte inner session object, and `message_notify` switches on it. Two allocations back each connection: a 24-byte Filter Manager connection cookie (holding the inner session-object pointer, the engine state, and the port handle) and the 40-byte inner session object that the switch reads.

| Cookie | Minted by         | Parser                                            | Allowed kinds                                                                                |
| ------ | ----------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `0`    | Opcode 1, 2, or 5 | raw `ClientRequest`                               | Wire 7, 8, and 9 only (enumerate). No `verify_capabilities`.                                 |
| `1`    | Opcode 3          | `try_read_buffer` plus `verify_capabilities == 8` | Wire tags 0, 1, 3–6, and 10–27 (tags 7, 8, 9 decode-rejected; tags 2 and 28 fail post-decode with `0xC0000042`; tags >= 29 reserved) |
| `2`    | Opcode 4          | same                                              | Wire tags 2 and 28 only (notification complete and payload retrieval)                        |
| `3`    | Opcode 6          | none                                              | none (`0xC0000042`)                                                                          |

A fully armed product client holds up to four Filter Manager connections at once, one per cookie: the opcode-3 session port (cookie 1, which carries `EspUpdateRules` kind 0), the opcode-4 queue port (cookie 2, which carries completion kind 2 and payload kind 28), the opcode-6 state-change port (cookie 3), and, transiently, the opcode-1 registration port or the opcode-5 admin port (cookie 0, closed immediately after the enumeration).

The lifecycles differ:

| Operation         | Survives process exit                              | Survives reboot                      |
| ----------------- | -------------------------------------------------- | ------------------------------------ |
| Opcode 1 register | Yes, in the client table                           | Tier 0: Yes (`PersistedStore\Clients`); Tier 1: No (in-memory only) |
| Opcode 3 session  | No; the cookie dies on `CloseHandle` or disconnect | No                                   |
| Opcode 4 queue    | No                                                 | No                                   |
| Kind 0 rules      | Yes, for the registered client                     | Yes, if persist was committed        |

The client session state word encodes both trust tier (`0` = Full, `1` = Restricted) and connection lifecycle (`2`–`6`) in its low byte:

| Value | Writer                                                                                                                           | Message plane                                                                            |
| ----- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `0`   | Full-tier connect                                                                                                                | Tier 0, all kinds                                                                        |
| `1`   | Restricted-tier connect                                                                                                          | Tier 1, gated                                                                            |
| `2`   | Initial state (`2`); also restored by `disconnect_client` on teardown                                                            | Deny                                                                                     |
| `3`   | Reserved (no producer in code)                                                                                                   | Passes the shared wait-gate with connected states; excluded from connected enumerations  |
| `4`   | `disconnect_client` entry                                                                                                        | Disconnect-in-progress; state readers block on the condvar until disconnect restores `2` |
| `5`   | `start_unregister`                                                                                                               | Deny                                                                                     |
| `6`   | `finish_unregister`                                                                                                              | Deny (terminal)                                                                          |

`verify_capabilities` treats any value greater than `1` as deny-all. A shared normalization maps raw states `0`, `1`, and `3` to the connected group, state `2` to disconnected, and state `4` to a condvar wait; `disconnect_client` panics with an "already disconnected" message when the prior state is `2` or higher. Unregister succeeds only when the target rests in state `2`; any other state fails in the driver with `0xC000A003`, which `FilterConnectCommunicationPort` renders as `0x8007139F` (`ERROR_INVALID_STATE`). Ephemeral opcode `1`, `2`, and `5` handles close within the issuing call and occupy a port slot only briefly.

#### Consolidated Wire Protocol Matrix

| Wire Tag | Internal Discr. |  Permitted Role  | Operation / Message Name           | Input Payload Structure                             | Output / Reply Structure                                                | Capability / Trust Gate                                             |
| :------: | :-------------: | :--------------: | :--------------------------------- | :-------------------------------------------------- | :---------------------------------------------------------------------- | :------------------------------------------------------------------ |
|   `0`    |       `0`       | Role 1 (Session) | Rule Update Batch                  | 64B `ClientRequest` + array of `RuleUpdate` records | 0B (`STATUS_SUCCESS`)                                                   | Tier 0 & Tier 1 (All connected clients)                             |
|   `1`    |       `1`       | Role 1 (Session) | Set Event Object Context Key       | 64B `ClientRequest` (event object id, key, value)   | 0B                                                                      | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `2`    |       `2`       |  Role 2 (Queue)  | Complete Asynchronous Notification | 64B `ClientRequest` (notification id)               | 0B (releases tracking & quota)                                          | Role 2 only (rejected on Role 1)                                    |
|   `3`    |       `3`       | Role 1 (Session) | Reference Event Object             | 64B `ClientRequest` (wire key kind 0-14; `>= 15` rejected fail-closed with `0xC000000D`, corresponding to C++ enum 1-15; payload) | 32B reply blob (`CloseKey`, IDs, `TypeCode`)                            | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `4`    |       `4`       | Role 1 (Session) | Close Event Object Reference       | 64B `ClientRequest` (`CloseKey`)                    | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `5`    |       `5`       | Role 1 (Session) | Reserved (no sender)               | 64B `ClientRequest` (non-zero first payload QWORD at `+8`) | Bare `STATUS_SUCCESS` no-op (0B, zero ETW); `STATUS_INVALID_PARAMETER` (`0xC000000D` / `0x80070057`) if `+8` QWORD is zero | No `Esp*` export sends wire tag 5                                   |
|   `6`    |       `6`       | Role 1 (Session) | Query Object Properties            | 64B `ClientRequest` + output buffer (256B initial)  | Property Data Bytes (resize on `0x8007007A`); invalid refs `0x80070057` | Tier 0 (`143` + context keys) / Tier 1 (`141` props; `Process:22,23` & `0x80000000` denied) |
|   `7`    |       N/A       | Role 0 (Control) | Enumerate Registered Clients       | 64B `ClientRequest` (kind 7)                        | Array of Client GUIDs + trailing u32 count                              | Role 0 only (rejected on Role 1)                                    |
|   `8`    |       N/A       | Role 0 (Control) | Enumerate Connected Clients        | 64B `ClientRequest` (kind 8)                        | Array of Active Client GUIDs + count                                    | Role 0 only (rejected on Role 1)                                    |
|   `9`    |       N/A       | Role 0 (Control) | Query Client Descriptor            | 64B `ClientRequest` (target client GUID)            | 32B header + UTF-16 Name & Altitude                                     | Role 0 only (rejected on Role 1)                                    |
|   `10`   |       `7`       | Role 1 (Session) | Get Event Capabilities             | 64B `ClientRequest` (sparse event type)             | 4B capability bitmask (`BytesReturned == 4`)                            | Tier 0 & Tier 1                                                     |
|   `11`   |       `8`       | Role 1 (Session) | Enumerate Client Rules             | 64B `ClientRequest` (`has_lifetime` bool `0..1`, wire rule lifetime `0..3`) | Array of Rule GUIDs + trailing count                                    | Tier 0 & Tier 1                                                     |
|   `12`   |       `9`       | Role 1 (Session) | Remove All Client Rules            | 64B `ClientRequest` (kind 12)                       | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `13`   |      `10`       | Role 1 (Session) | Remove Client Rules (by lifetime)  | 64B `ClientRequest` (lifetime filter)               | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `14`   |      `11`       | Role 1 (Session) | Set Client Context Key             | 64B `ClientRequest` (key identifier, value)         | 0B                                                                      | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `15`   |      `12`       | Role 1 (Session) | Enumerate All Client Context Keys  | 64B `ClientRequest` (kind 15)                       | Array of client context key entries                                     | Tier 0 & Tier 1                                                     |
|   `16`   |      `13`       | Role 1 (Session) | Enumerate All Event Object Keys    | 64B `ClientRequest` (event object id)               | Array of event object context keys                                      | Tier 0 & Tier 1                                                     |
|   `17`   |      `14`       | Role 1 (Session) | Create Collection                  | 64B `ClientRequest` (wire collection type 0-2, wire lifetime 0-2, `StringFlags`, GUID) | 32B collection-output struct (`+0` 16B GUID, `+16` 4B type, `+20` 4B zero pad, `+24` 8B handle) | Tier 0 (all lifetimes) / Tier 1 (`Lifetime == 0` `CLIENT_SESSION` only) |
|   `18`   |      `15`       | Role 1 (Session) | Open Collection                    | 64B `ClientRequest` (collection GUID)               | 32B collection-output struct (`+0` 16B GUID, `+16` 4B type, `+20` 4B zero pad, `+24` 8B handle) | Tier 0 & Tier 1                                                     |
|   `19`   |      `16`       | Role 1 (Session) | Close Collection                   | 64B `ClientRequest` (8B collection handle / close key) | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `20`   |      `17`       | Role 1 (Session) | Update Collection Entries          | 64B `ClientRequest` + serialized entries vector     | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `21`   |      `18`       | Role 1 (Session) | Enumerate Collection IDs           | 64B `ClientRequest` (wire lifetime `0..2`)          | Array of Collection GUIDs + trailing count                              | Tier 0 & Tier 1                                                     |
|   `22`   |      `19`       | Role 1 (Session) | Enumerate Collection Entries       | 64B `ClientRequest` (collection GUID)               | Serialized collection entries array                                     | Tier 0 & Tier 1                                                     |
|   `23`   |      `20`       | Role 1 (Session) | Clear Event Queue                  | 64B `ClientRequest` (queue GUID)                    | 0B (flushes entries in buffered state 1)                                | Tier 0 & Tier 1                                                     |
|   `24`   |      `21`       | Role 1 (Session) | Enumerate Event Queue IDs          | 64B `ClientRequest` (wire lifetime `0..2`)          | Array of Queue GUIDs + trailing count                                   | Tier 0 & Tier 1                                                     |
|   `25`   |      `22`       | Role 1 (Session) | Create Event Queue                 | 64B `ClientRequest` (queue GUID, lifetime, capacity) | 8B queue handle                                                         | Tier 0 (all lifetimes) / Tier 1 (`Lifetime == 0` `CLIENT_SESSION` only) |
|   `26`   |      `23`       | Role 1 (Session) | Open Event Queue                   | 64B `ClientRequest` (queue GUID)                    | Event queue handle                                                      | Tier 0 & Tier 1                                                     |
|   `27`   |      `24`       | Role 1 (Session) | Close Event Queue                  | 64B `ClientRequest` (8B event-queue handle / close key) | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `28`   |      `25`       |  Role 2 (Queue)  | Retrieve Variable Payload          | 64B `ClientRequest` (8B notification id; output size via `FilterSendMessage`) | Variable-length payload bytes                                           | Role 2 (Queue) only; Role 1 fails post-decode (`0xC0000042`)        |
|   `29`   |       N/A       |    Role 0 & 1    | Reserved                           | 64B `ClientRequest` (any payload)                   | `0x80070057` uniform                                                    | None (always rejected)                                              |
|   `30`   |       N/A       |    Role 0 & 1    | Reserved                           | 64B `ClientRequest` (any payload)                   | `0x80070057` uniform                                                    | None (always rejected)                                              |

#### Request Message Framing and Tag-Specific Notes (Tags 0 to 28)

Connect opcodes and send message kinds occupy separate integer namespaces—for example, connect opcode `3` is `EspConnectClient`, whereas send kind `3` is Reference Event Object.

Every `FilterSendMessage` request uses a 64-byte `ClientRequest` input buffer: offset `+0x00` holds the QWORD message kind, and kind-specific fields begin at `+0x08` and are zero-padded to 64 bytes. Kind `0` carries a separate serialized rule blob outside the 64-byte header. All enumeration kinds (`7`, `8`, `11`, `15`, `16`, `21`, `22`, `24`) share identical counted-array request and reply conventions.

Key protocol nuances beyond the matrix above:

- **Tag `1` (Set Event Object Context Key) and Disconnect**: Dispatched via `EspRsSendSetEventObjectContext`. Client disconnect (`EspDisconnectClient`) sends no wire message; it closes the port handle locally.
- **Tags `3` and `4` (Reference / Close Event Object)**: Tag `3` dispatches through `EspRsSendReferenceEventObject` across a 15-way key switch; Tag `4` releases a reference by transmitting `CloseKey` via `EspRsSendCloseEventObjectReference`.
- **Tag `5` (Reserved)**: No `Esp*` export sends wire tag `5`. In `ClientMessage::try_read`, a zero first payload QWORD at `+0x08` fails decode with `STATUS_INVALID_PARAMETER` (`0xC000000D` / `0x80070057`), whereas a non-zero QWORD reaches Role 1's discriminant-5 arm as a bare no-op returning `STATUS_SUCCESS` (0 bytes) with no ETW emission.
- **Tag `6` (Query Object Properties)**: Dispatched via `EspQuery*Properties` (15 PE exports; `Event` properties are rule `EventQuery` only), with invalid references failing with `0x80070057`. `EspRsSendQueryObjectProperties` translates C++ query enums into the 15 wire selector tags (`1..15`) decoded by `wesp.sys` `OwnedPropertyQuery::from_message` (and remapped by `OwnedPropertyQuery::as_ref`), while empty (`property_count == 0`) queries encode as `Option::None` (`15`):

  | Wire Selector | Family | Internal Remap / Encoding Notes |
  | :---: | :--- | :--- |
  | `1` | `Process` | 16-byte wire entries (`Process:22`, `Process:23` require Tier 0) |
  | `2` | `Thread` | 24-byte wire entries; swaps wire properties `3 <-> 4` (`IS_SYSTEM_THREAD` / `IS_ATTACHED_TO_HOST_SILO`) internally |
  | `3`, `4` | `RegistryKey`, `RegistryKeyObject` | 16-byte wire entries |
  | `5` | `FileObject` | 16-byte wire entries |
  | `6` | `FileStream` | `OwnedPropertyQuery::as_ref` remaps internal discriminant `5 -> 7` |
  | `7` | `File` | 16-byte wire entries |
  | `8` | `Pipe` | `OwnedPropertyQuery::as_ref` remaps internal discriminant `7 -> 9` |
  | `9` | `Mailslot` | 16-byte wire entries |
  | `10` | `Volume` | `OwnedPropertyQuery::as_ref` remaps `9 -> 10`; wire property `1` carries a path-format sub-enum (`0 -> 1` NT path, `1 -> 2` DOS path), shifting wire properties `2..15` to internal discriminants `3..16` |
  | `11` | `Disk` | `OwnedPropertyQuery::as_ref` remaps internal discriminant `10 -> 5` |
  | `12` | `Client` | Dispatched via `PropertyQuery::execute_client` |
  | `13`, `14` | `Token`, `KtmTransaction` | 16-byte wire entries |
  | `15` | `Desktop` | Wire selector `15` maps to internal discriminant `14` |

  Per-property errors populate `ESP_PROPERTY` (16 bytes) with `Type = ESP_VARIANT_TYPE_ERROR` (`0`) rather than failing the batch, except Tier 1 capability denials (`Process:22`, `Process:23`, and all `0x80000000` context-key IDs in `ClientMessage::verify_capabilities`), which fail the request with `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Tag `9` (Query Client Descriptor, Role 0)**: The 64-byte request carries kind `9` at `+0x00` and the target client GUID at `+0x08`; the trailing 40 bytes are copied and ignored. The reply returns a 32-byte header (GUID echo plus name and altitude pointers) followed by UTF-16 name and altitude (minimum 36 bytes). Cookie-1 and cookie-2 delivery fail with `0xC0000002`, short input or undersized output returns `0xC0000023` (with required byte count on output), and an unknown GUID returns `0xC0000225`.
- **Tag `10` (Get Event Capabilities, Discriminant `7`)**: The client pre-checks the event type against 47 sparse values and aborts unless `BytesReturned == 4`. The driver re-validates via `is_bit_valid`, admits Tier 0 and Tier 1 sessions, and reads the flags field from the static capability table (46 12-byte records, stride `0xC`): `2000 = 0x1B`, `3007 = 0x19`, `9000 = 0x07`, and `0x01` for the eight telemetry-only events without enforcement-mask entries. Type `0` passes validation and fails dispatch with `0xC000000D`.
- **Tag `14` (Set Client Context Key, Discriminant `11`)**: Supports client-session and boot-session lifetimes only (no persisted lifetime).

#### Serialization Contracts and Zero-Copy Invariants

- **Reader and Writer Contracts**: Binary decoding uses a three-word cursor tracking base, length, and offset. Cursor additions enforce overflow checks before advancing. Unaligned wide-character reads are rejected.
- **Counted Arrays**: Enumerate responses append an unsigned 32-bit element count to the tail of the data buffer (`buffer[size - 4]`).
- **Zero-Copy Invariant Validation**: Enum fields are validated using `is_bit_valid` predicates generated by `zerocopy`. Unrecognized discriminants fail parsing before reaching the rule engine.
- **Persisted TLV Records**: On-disk rule, client, collection, and queue payloads are `REG_BINARY` TLV records. Each record starts with a 16-bit version tag of `0` (nonzero tags are rejected), a 32-bit length, and the payload, with no magic prefix.
- **Message-to-Rule Deserialization**: `RuleUpdateCommand::try_from_message` dispatches on the command tag and calls `Rule::from_message` for the rule body and `RuleAction::from_incoming` for the action list. `Rule::from_message` reads context-key updates, the notification configuration, event-object sources, access-mask modifications, and the predicate via `stored_predicate_from_msg`. That routine dispatches on the predicate property and comparison RHS kinds to per-comparand parsers (`stored_numeric_comparand_from_msg`, `stored_binary_comparand_from_msg`, `stored_string_comparand_from_msg`, `stored_boolean_comparand_from_msg`) and to `read_numeric_transforms`, which parses the 16-byte `NumericTransform` operator/operand list. Enum discriminants are validated by `is_bit_valid` predicates and, in the zero-copy reader (`Reader::read_zerocopy` helpers), by bit-test predicates over the operator tag set.

#### User-Pointer Probe Layer and Message Trust Boundary

The kernel communication port callback validates all client-provided buffers before deserialization:

- **Alignment and Range Verification**: Every user-mode buffer is probed via `ProbeForRead` with 1-byte alignment across the entire declared buffer length before any structure field is read.
- **Structured Probe-and-Copy Primitives**: Byte and wide-character vector reads run through `probe_and_read_vec_u8` and `probe_and_read_vec_u16` (null check, `probe_for_read` over the full byte range, checked allocation, `copy_user_memory`, and an alignment re-check for `u16`), alongside typed `probe_and_read_with` monomorphs over wire structs.
- **Integer Overflow Guards**: Array allocations (such as `RuleUpdate` batches) validate total byte lengths using checked multiplication (`is_mul_ok`), and `read_numeric_transforms` rejects counts `>= 2^60`, aborting on overflow with `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
- **Memory Isolation**: Inbound payloads are copied into kernel-managed structures via `copy_user_memory`; output response buffers are probed via `ProbeForWrite` before writing back to user mode.

## Kernel Infrastructure and Driver Lifecycle

### Driver Lifecycle, Global State, and Publication Barriers

`DriverEntry` initializes the stack cookie and executes the inlined Rust initialization routine directly. That body returns a Rust `Result` whose discriminant selects `Ok` (publish globals) or `Err` (return the `NTSTATUS` with no globals written).

#### Driver Initialization Sequence

Initialization runs in the chronological order below. Any failing step returns an `Err` discriminant and exits `DriverEntry` without publishing globals:

1. **Safe Mode, Feature Gate, and ETW Provider Registration**: Evaluates the safe-mode (`0xC000035F`) and Velocity feature `54098957` load gates (see [Boot-State Arming Gate](#boot-state-arming-gate)). Once permitted, arms the ETW rundown guard (compare-exchange `0` to `1`, store `2`), calls `EtwRegister` with the driver's TraceLogging provider identity and `ProviderContextInner::outer_callback`, publishes provider traits via `EtwSetInformation`, and initializes activity tracking via `EtwActivityIdControl(3)` (`EVENT_ACTIVITY_CTRL_CREATE_ID`). Registration runs at most once; a register failure skips trait publication without aborting initialization.
2. **Optional Policy Key Probe**: Issues a read-only `ZwOpenKey` (`KEY_READ` `0x20019`, attributes `0x340`) against the optional `Policy` key (also probed on every connect request except Opcode 5 in `ClientManager::handle_connect_request`), whose status serves only as a close guard and whose handle is never queried. No code path creates this key, and it is absent on default Windows 11 systems.
3. **Core State and Internal Client Initialization (`wesp_lib::init_core`)**: Allocates the 256-byte `EspCore` and 872-byte `EventObjectManagerInner` structures (pool tag `rust`) and opens policy state under `\Registry\Machine\System\Wesp` (hosting both `PersistedStore` and `Boot`). It then creates two built-in internal client objects with distinct static GUIDs sharing `ClientName = "internal_client"` and `Altitude = "0"` (sliced from a single static `"0internal_client"` literal). Finally, it seeds four internal protection rules for `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`) through `InternalClient::protected_path_rule` and commits them via `update_rules`, invoking `apply_counter_changes` whenever the update result is not `3`.
4. **Trusted Thread Registration and Persisted Client Load**: Registers the `DriverEntry` thread as a trusted thread via `InternalClient::register_trusted_thread` (resolving via `PsGetCurrentThreadId`, `PsLookupThreadByThreadId`, and `EventObjectManager::ensure_thread`, and attaching internal context key `1` with value `1`, cleared automatically when `TrustedThreadGuard` drops). Loads persisted clients from `\Registry\Machine\System\Wesp\PersistedStore\Clients` (requiring store `Version == 0`, with each client stored as one TLV blob and a missing store treated as empty). This load completes before `FltRegisterFilter` runs.
5. **Context Registrations**: Allocates the 448-byte context registration array (`ExAllocatePool2`, `NonPagedPoolNx`, tag `rust`) via `context_registrations_for_wesp`: five 56-byte records with per-type sizes from `EspFltGetContextSize` (instance, stream, stream-handle, transaction, and section contexts), terminated by `FLT_CONTEXT_END` (`0xFFFF`).
6. **Minifilter Registration**: Calls `FltRegisterFilter` with the configured `FLT_REGISTRATION` block (header constant `0x0000000702030070`: size `0x70`, version `0x0203`, flags `7`) and context array. The altitude (`329500`) and load order group (`FSFilter Anti-Virus`) are installation-time registry properties consumed by Filter Manager, not parameters to this call.
7. **Antimalware Engine Initialization**: `FsProvider::new` verifies that the antimalware engine cookie is zero (failing with `STATUS_UNSUCCESSFUL` if already set) and seeds it from `KeQueryPerformanceCounter` plus two `RtlRandomEx` outputs. It then calls `EspFltInitialize` to allocate `EspFltData` (`0x500` bytes, tag `EFdf` / `0x64664645`, holding the filter handle and instance list head) and run `EspFltObRundownInitialize`, `EspFltInitializeGlobals`, `EspFltTxfInitialize`, and `EspFltInitializeFltMgr`. `EspFltInitialize` also refuses safe-mode boot with `0xC000035F`.
8. **Configuration Manager Callback**: Registers the registry notification routine via `CmRegisterCallbackEx` at altitude `1000001` (a Configuration Manager Activity Monitor altitude, distinct from the `329500` filter altitude; `Length = MaximumLength = 14`) with context value `1` and reserved `NULL`, storing the cookie in `EspState`.
9. **Communication Port Creation**: Creates `\EspFilterPort` via `FltCreateCommunicationPort` with `MaxConnections = 512` (bounding simultaneous `PFLT_PORT` handles) and `FltBuildDefaultSecurityDescriptor(0x1F0001)` granting SYSTEM and Administrators. User-mode callers connect with `L"\EspFilterPort"` through `\Global??\FltMgrMsg`; the kernel-side name buffer in `fltmgr::Filter::create_port` is a 14-`WCHAR` `UNICODE_STRING`. The port registers connect, disconnect, and message callbacks.
10. **Executive Notification Callbacks**: Registers process, thread, and image callbacks through `ps::register_ps_notify_routines` in order (process Ex2 type 0, thread subsystems type 1, thread nonsystem type 0, image Ex flags 1), unwinding earlier registrations in reverse order on failure.
11. **Object Manager Callbacks**: Registers handle pre-operation and post-operation callbacks via `ObRegisterCallbacks` (`Version = 0x0100` `OB_FLT_REGISTRATION_VERSION`, `OperationRegistrationCount = 3`, context 1, 4-`WCHAR` altitude string `L"1234"`): three entries for process, thread, and desktop types, each with operation mask `3` (create plus duplicate) and the shared pre/post pair.
12. **Filter Start**: Calls `FltStartFiltering` once through the `start_filtering` wrapper (guarded against duplicate invocation) to begin active filesystem mediation; any non-zero return panics instead of unwinding.
13. **ELAM Drain Worker Thread Creation**: After `FltStartFiltering` succeeds, spawns the one-shot ELAM drain system thread (`nt_types::system_thread::thread_entry`), which waits for readiness (`2`), synchronizes with `wesp_elam.sys` via `\WespStarted` and `\WespElamQueueDrained`, opens and drains `\WespElamQueue` records for kinds `0`–`4`, sets the ELAM drain completion flag, unblocks waiting Opcode 4 connects via `ExUnblockOnAddressPushLockEx`, and terminates via `PsTerminateSystemThread(0)`. The connect-time `FltSendMessage` workers are separate long-lived threads.

Teardown unwinds the sequence in reverse order, except that initialization-failure rollback runs `EspFltUninitialize` before `FltUnregisterFilter` (step 6 below).

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant OS as ntoskrnl.exe<br/>Windows OS Loader
participant Driver as wesp.sys<br/>DriverEntry (inlined init)
participant FltMgr as FltMgr.sys<br/>Filter Manager
participant EspFltEngine as wesp.sys<br/>Antimalware Engine<br/>(FsProvider::new / EspFltInitialize)
participant Cm as ntoskrnl.exe<br/>Configuration Manager<br/>(CmRegisterCallbackEx)
participant Exec as ntoskrnl.exe<br/>Executive Subsystems<br/>(Ps & Ob Callbacks)
participant State as wesp.sys<br/>Global Driver State<br/>(EspState / EspCore)

    rect rgb(245, 247, 250)
        OS->>Driver: DriverEntry(DriverObject, RegistryPath)
        activate Driver
        Driver->>Driver: Refuse safe mode (0xC000035F)<br/>RtlQueryFeatureConfiguration(Feature 54098957)
        alt status is 0 and (flags & 0x30) == 0x10
            Driver->>Driver: Abort load (0xC00000BB)
        else status is 0x80000022
            Driver->>Driver: Leave gate byte unchanged and continue
        else other status, or success with any other mask
            Driver->>Driver: Set gate byte = 1 and continue
        end
        Driver->>Driver: Arm ETW Rundown Guard & EtwRegister(WESP TraceLogging Provider)<br/>Publish Traits via EtwSetInformation
        Driver->>State: wesp_lib::init_core: Open \\Registry\\Machine\\System\\Wesp\\PersistedStore,<br/>seed rules 7000/7001 (update_rules then apply_counter_changes),<br/>allocate EspCore & publish EspCore Rundown Domain
        Driver->>Driver: BootState::claim_boot_driver_marker & PersistedStateLoader::read_clients<br/>ClientManager::load_persisted_clients (apply_counter_changes)
        Driver->>FltMgr: FltRegisterFilter(<br/>  FLT_REGISTRATION: 5 Context Types,<br/>  No-Unload Policy, NPFS/MSFS + DAX Support<br/>)
        activate FltMgr
        FltMgr-->>Driver: Filter Handle (PFLT_FILTER)
        deactivate FltMgr
        Driver->>EspFltEngine: FsProvider::new -> EspFltInitialize(FilterHandle)
        activate EspFltEngine
        EspFltEngine->>EspFltEngine: Seed Engine Cookie & Refuse SafeMode boot (0xC000035F)
        EspFltEngine->>EspFltEngine: Allocate EspFltData (Tag EFdf, 0x500 bytes) & Lookasides
        EspFltEngine-->>Driver: Engine Attached
        deactivate EspFltEngine
        Driver->>Cm: CmRegisterCallbackEx(<br/>  Altitude: 1000001, Context: 1<br/>)
        activate Cm
        Cm-->>Driver: Registry Callback Cookie
        deactivate Cm
        Driver->>State: Initialize & Publish EspState Rundown Protection Domain
        Driver->>FltMgr: FltCreateCommunicationPort(<br/>  Name: \\EspFilterPort, MaxConnections: 512<br/>)
        activate FltMgr
        FltMgr-->>Driver: Server Port Handle
        deactivate FltMgr
        Driver->>Exec: ps::register_ps_notify_routines()<br/>PsSetCreateProcessNotifyRoutineEx2<br/>PsSetCreateThreadNotifyRoutineEx (Types 1 & 0)<br/>PsSetLoadImageNotifyRoutineEx
        activate Exec
        Exec-->>Driver: Executive Callbacks Active
        deactivate Exec
        Driver->>Exec: ob::register_callback_wesp()<br/>ObRegisterCallbacks(Version 0x0100, Count 3: Process, Thread, Desktop)
        activate Exec
        Exec-->>Driver: Ob Callbacks Active
        deactivate Exec
        Driver->>FltMgr: FltStartFiltering(FilterHandle)
        activate FltMgr
        FltMgr-->>Driver: Minifilter Active
        deactivate FltMgr
        Driver->>Driver: PsCreateSystemThread(<br/>  Spawn ELAM Drain Thread (one-shot)<br/>)
        Driver->>State: Publish Final Driver-Readiness State
        Driver-->>OS: STATUS_SUCCESS
        deactivate Driver
    end
```

#### Boot-State Arming Gate

`DriverEntry` returns `0xC000035F` when the kernel safe-mode boot flag is set, before any feature query. It then calls `RtlQueryFeatureConfiguration` with feature identifier `54098957`.

A successful `RtlQueryFeatureConfiguration` aborts load with `0xC00000BB` (`STATUS_NOT_SUPPORTED`) only when `(configuration flags & 0x30) == 0x10`. Any other masked value or non-success status continues—setting the gate byte to `1`, except `STATUS_NO_DATA_DETECTED` (`0x80000022`), which leaves the gate byte unchanged. `wesp_elam.sys` applies the same feature identifier and check.

The gate byte governs driver load. Enforcement callbacks separately wait on a readiness flag reading `2` before executing (see [Publication Barriers and Rundown Domains](#publication-barriers-and-rundown-domains)):

- **Ready (`2`)**: Minifilter pre-operation and post-operation callbacks, executive notifications, Opcode 4 event-queue connects, and message dispatches execute normally.
- **Not ready (`< 2`)**: Registered filesystem (`EspFs*`), Configuration Manager (`cm::*`), Object Manager (`ob::*`), and executive notify (`ps::*`) callbacks block in a loop on `ExBlockOnAddressPushLock` until their readiness byte reaches `2`. Callbacks early-return without processing (`FLT_PREOP_SUCCESS_NO_CALLBACK` or `FLT_POSTOP_FINISHED_PROCESSING` for minifilter callbacks) only if the subsequent `ExAcquireRundownProtection` fails during teardown. On `\EspFilterPort`, only Opcode `4` waits on readiness and ELAM drain completion; all other connect opcodes proceed directly.

This check is distinct from caller authentication: it validates whether the kernel driver itself is permitted to execute active enforcement on the host.

#### Boot-Time Persisted-Store Recovery and WNF BootMonitor

Build `10.0.29712.1013` contains a boot-generation recovery gate and a Windows Notification Facility (WNF) subscription. The two mechanisms detect a reboot and discard stale persisted client state before rule evaluation begins.

**WNF boot subscription (`0x418B0D3EA3BC0875`).** After the feature gate, `DriverEntry` passes the static 64-bit WNF state name (`0x418B0D3EA3BC0875`, stored in static read-only data) to `ExSubscribeWnfStateChange` and queries existing state via `ExQueryWnfStateData`. When the WNF payload length is 4 bytes and the first `DWORD` equals `3`, `wesp.sys` writes the live system boot generation counter as `boot_id` under `HKLM\SYSTEM\Wesp\Boot` (`wesp_elam.sys` never writes `boot_id`). The feature gate controls whether the driver loads, while this WNF subscription controls when `boot_id` is refreshed.

**`PersistedStore` hardening and transactions (`0x340`).** Registry opens and creates across `wesp_persistence::backend::registry::open_path`, `WriteNode::ensure_descendant`, `Backend::new_registry`, and the optional `Policy` key probe pass `OBJECT_ATTRIBUTES.Attributes = 0x340` (`OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_OPENLINK`) to prevent registry symlink redirection. Persisted mutations execute inside lightweight registry transactions (`ZwCreateRegistryTransaction` with `0x200` `OBJ_KERNEL_HANDLE` in `PersistedStore::create_transaction`, followed by `ZwOpenKeyTransacted`). `Backend::new_registry` opens the persistence root with `KEY_ALL_ACCESS` (`0xF003F`) and `0x340`, queries `KeyFlagsInformation` (12 bytes) to inspect volatility and symlink flags, and enforces `Version == 0`. Both `HKLM\SYSTEM\Wesp\Boot` and `HKLM\SYSTEM\Wesp\PersistedStore` restrict DACL access to `NT AUTHORITY\SYSTEM` (`S-1-5-18`).

**Reboot detection and store recovery.** `recovery_needed` reads the stored `boot_id` value and checks that its data length is 4 bytes (without requiring type `REG_DWORD`). When the stored value is less than or equal to the live `BootId`, the distance is `BootId - stored_id`; if the stored value is ahead of `BootId`, the distance saturates to `0`. Recovery triggers when the distance is 4 or greater, or when `boot_id` is missing or not 4 bytes long. When recovery is required or opening the store reports an unsupported layout version (internal layout error `26`), `init_core` deletes the `Version` value and the subtree and recreates the store with `Version = 0`. Any other open failure returns its `NTSTATUS` without rebuilding the store. `DriverEntry` returns `0xC0000489` only when `BootMarker` is newly created on this boot and reading persisted clients fails or returns an empty set; opening an existing `BootMarker` does not take that failure path.

**Persisted client and rule schema.** When the boot-id gate passes, the driver enumerates `PersistedStore\Clients`. The store root `Version` DWORD must equal `0`, and `boot_id` resides under `Boot` rather than `PersistedStore`. Each client GUID subkey holds a TLV `REG_BINARY` blob containing the altitude and client-name strings, and each per-rule record under `Rules\{rule-guid}` is a TLV `REG_BINARY` value whose 16-bit version tag must equal `0`.

#### Filter Manager Registration Contract

The `FLT_REGISTRATION` configuration specifies these operational constraints:

- **Service Stop Policy**: Flags mandate that service stops are not supported (`DO_NOT_SUPPORT_SERVICE_STOP`).
- **Filesystem Support**: Flags mandate support for Named Pipe and Mailslot filesystems (`SUPPORT_NPFS_MSFS`) and Direct Access storage volumes (`SUPPORT_DAX_VOLUME`).
- **Registration Layout and Callbacks**: The `FLT_REGISTRATION` header specifies size `0x0070` and version `0x0203`. Four callbacks are populated: `InstanceSetup` (gated on armed state), `InstanceQueryTeardown` (returning `0xC01C0010` to refuse dynamic detachment), `InstanceTeardownComplete` (chaining through `EspFltInstanceTeardownComplete` to `EspFsInstanceTeardownComplete`), and `TransactionNotification` (chaining through `EspFltTxfCallback` to `EspKtmTransactionPreCommit` and `PreRollback`). `Unload` (with no `DriverUnload` assignment in `DriverEntry`), `InstanceTeardownStart`, `SectionNotification`, and all name-provider slots are null.
- **Operation Table**: A 50-candidate builder (major function equals index minus 22) registers 18 live IRP pairs plus the terminator; Filter Manager copies the array at registration time. Each row is 32 bytes with the major function code field, the skip flags field, the pre-operation callback field, and the post-operation callback field. A `MajorFunction` value of `0x80` terminates the array, and paging-I/O skip applies only to READ and SET_EA. Registration does not attach an instance and does not start I/O; attachment happens later, when `FltStartFiltering` walks the live volumes.

#### Counter Gate and Rule Arming

Registering the filter, the registry callback, the object callbacks, and the four notify routines arms the operating system to invoke the driver on every matching operation for the life of the module. Rules do not add registrations. A rule update writes an interlocked delta into a typed counter, and every already-registered callback tests those counters before it reads a filename, a security descriptor, a key path, or an FSCTL.

`EventTypeCounterGuard::apply_counter_changes` performs the update. It calls none of `FltRegisterFilter`, `FltStartFiltering`, `CmRegisterCallbackEx`, `ObRegisterCallbacks`, or any `PsSet*` routine; it only performs interlocked adds on the counter table: 47 `LONG` slots plus the wildcard in-flight event counter.

| Dense Slot(s) | Sparse Event Type(s) | Event Family |
| :---: | :---: | :--- |
| `0` | `0` | None (`ESP_EVENT_TYPE_NONE`) |
| `1`–`3` | `1` / `2` / `3` | Thread create (subsystems) / start (nonsystem) / terminate |
| `4`–`6` | `1000` / `1001` / `1002` | Process create / terminate / load image |
| `7`–`11` | `2000`–`2004` | File-object create / open / read / write / cleanup |
| `12`–`21` | `3000`–`3009` | Filesystem section, query-info, set-info, security, directory, FSCTL, EA, query-open, lock, unlock |
| `22`–`23` | `3010` / `3011` | Kernel transaction commit / rollback |
| `24`–`26` | `4000` / `4001` / `4002` | Volume mount / dismount / FSCTL |
| `27` | `5000` | Named pipe create |
| `28` | `6000` | Mailslot create |
| `29`–`43` | `7000`–`7014` | Registry family (15 event types) |
| `44`–`45` | `8000` / `8001` | Object handle create / duplicate |
| `46` | `9000` | Boot load driver |
| Wildcard | N/A | Global in-flight update counter |

The delta encoding is `0` for increment, `1` for decrement, and `2` for no operation, saturating at `0x7FFFFFFF` and `0x80000000`. A kind-0 batch also increments and decrements the wildcard in-flight event counter for the duration of the update, so every pre-operation evaluates while the batch is in flight. Type `9000` (slot `46`, boot load driver) has no live OS producer in the driver; only the external ELAM writer feeds that slot.

Two properties follow. First, the gate is a conjunction: a callback proceeds when the wildcard slot or its typed slot is nonzero, and returns early only when both are zero. Second, active-event-type counter tracking keys off flagged comparand presence in the per-type bucket, so activation requires at least one flagged comparand and a rule with an empty comparand list does not arm its slot.

The gate applies to pre-operations. Post-operation callbacks do not re-check the counters; they consume their correlation record instead. The object-manager post callback uses its `CallContext`, and the registry post classes use `get_post_correlation`.

At boot, the driver seeds four internal rules without a user-mode port client. Two built-in client objects construct runtime protection rules targeting `\Registry\Machine\System\Wesp` through `InternalClient::protected_path_rule`—a `ForceAllow` pair on the first internal client for trusted threads and a `BLOCK` pair on the second internal client, each covering `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`). Calling `update_rules` invokes `apply_counter_changes` whenever the update result byte is not `3`, using the same delta codes (`0` to increment the slot, `2` for no-op). The driver's own persisted-store writes execute on trusted threads matching the `ForceAllow` pair.

#### Context Type Registrations

The driver registers five typed context definitions with Filter Manager, built by `context_registrations_for_wesp` in the 448-byte pool allocation: five 56-byte context records (with allocation sizes supplied by `EspFltGetContextSize`), a `0xFFFF` terminator heading a zeroed sixth record, and 112 bytes of slack:

| Context       | Type | Size | Pool tag | Cleanup                                                         | Purpose |
| ------------- | ---- | ---- | -------- | --------------------------------------------------------------- | ------- |
| Instance      | `2`  | 368  | `Fpic`   | `EspFltDeleteInstanceContext`                                   | Volume mount metadata (`EspFltInstanceContextInfo`) |
| Stream        | `8`  | 112  | `Fpsc`   | `EspFltDeleteStreamContext` to `EspFsDeleteStream`              | Open file stream flags and identifiers |
| Stream handle | `16` | 24   | `Fphc`   | empty (no-op)                                                   | Per-handle direct volume write tracking |
| Transaction   | `32` | 176  | `Fptc`   | `EspFltTxfDeleteContext` to `EspFsKtmTransactionContextDeleted` | Kernel Transaction Manager enlistments |
| Section       | `64` | 8    | `FpSC`   | `EspFltDeleteSectionContext`                                    | Memory-mapped file sections |

No file or volume context is registered.

#### Instance Attachment and Data-Scan Enlistment

Filter Manager invokes the instance setup callback when `FltStartFiltering` walks the live volumes and when a volume arrives later. The callback always calls `EspFltInstanceSetup`. A negative status is returned unchanged, and a non-negative result is normalized to `0`. `EspFltInstanceSetup` refuses attachment with `STATUS_FLT_DO_NOT_ATTACH` (`0xC01C000F`) when the volume is already on the engine instance list, the instance-context allocation fails, or the volume carries Cluster Shared Volumes. Before invoking `EspFltIsVolumeOnCsvDisk`, `EspFltInstanceSetup` checks whether the volume filesystem type is `FLT_FSTYPE_NTFS` (`2`) or `FLT_FSTYPE_REFS` (`28`). The driver does not reject Named Pipe, Mailslot, or MUP volumes; combined with the `SUPPORT_NPFS_MSFS` registration flag, it attaches to NPFS, MSFS, disk filesystems, and MUP.

On a successful instance-context allocation, the driver calls `FltRegisterForDataScan` (dynamically resolved via `EspFltGetSystemRoutines`) for volumes whose filesystem type passes the bitmask `0x1840203C` and whose type is at most `0x1C`. A zero return sets bit `2` of the instance flags field. This is the only extra Filter Manager enlistment after `FltRegisterFilter`; it is per volume and is not a second filter registration. `FltCreateSectionForDataScan` and `FltCloseSectionForDataScan` are also resolved at initialization but are never invoked. Per-transaction enlistment runs on first sight of each `KTRANSACTION` (see [Kernel Transaction Manager Integration](#kernel-transaction-manager-integration)). The instance query-teardown callback always returns `STATUS_FLT_DO_NOT_DETACH` (`0xC01C0010`), so a user-mode detach request cannot remove an instance.

#### Object Hierarchy and Rundown Protection

Kernel state is managed through a hierarchical ownership tree:

- **`EspCore`**: The root engine record holding the client manager, event queues, and dispatch tables. Allocated as a 256-byte record (`ExAllocatePool2`, tag `rust`) inside `wesp_lib::init_core`, carrying the `EspCore` reference count and excluding the filter handle, which is published beside `EspCore` in the global block.
- **`EspState`**: A 56-byte reference-counted wrapper around `EspCore` (`ExAllocatePool2(64, 56, rust)`): the inner `EspCore` pointer, the push-lock field, the validity flag gating the `ZwClose` of the stored handle, the registry callback cookie, a constant field set to `1`, and the reference count (set to `1`, then incremented to `2`).
- **Three Rundown Domains**: Three `EX_RUNDOWN_REF` structures protect global state during concurrent callbacks—one each for `EspState`, `EspCore`, and the ETW tracing provider. `DriverEntry` initializes all three; teardown completes all three (two directly, one inside `static_cleanup`). Callbacks acquire rundown protection upon entry and release it on exit: filter, registry, and object callbacks acquire the `EspState` rundown guard, while process, thread, and image callbacks acquire the `EspCore` rundown guard; dispatcher and correlation paths execute under the calling callback's rundown guard, and the ETW rundown guard pairs provider registration with teardown.
- **Teardown Synchronization**: Teardown uses a guard byte with idle (0) and claimed (1) states. No distinct completed value is defined for this byte; the teardown thread signals completion by calling `ExRundownCompleted`. The teardown thread executes `_InterlockedCompareExchange8(flag, 1, 0)` to claim the state, waits for active rundown references to drain via `ExWaitForRundownProtectionRelease`, and calls `ExRundownCompleted`. Racing threads observing the claimed state return immediately without executing cleanup handlers.
- **Dual Arc Reference Models**: The driver implements two reference-counting layouts: count-first (reference counter header before payload) for `EventQueue` and `Collection`, versus payload-first (strong counter after payload) for `EspState`, `EspCore`, `Rule`, `ClientObject`, and `ClientCollection` (64-byte allocation).

#### Publication Barriers and Rundown Domains

The driver publishes its global state through readiness bytes paired with `EX_RUNDOWN_REF` guards and `ExBlockOnAddressPushLock` waits. Callback families arm at different points in `DriverEntry`, so no single lifecycle flag gates all interception. OS-level arming is instant on register success; the address-wait only synchronizes the driver's own callback bodies with cookie and rundown publication. Code-integrity state (`ZwQuerySystemInformation` class `0x67`) is queried per connect request inside `ClientManager::handle_connect_request` rather than cached globally during `DriverEntry`.

| Synchronization Flag | Armed When | Callback Family Waiting on It |
| :--- | :--- | :--- |
| `Fs/Cm/Ob` readiness byte | After `CmRegisterCallbackEx` and `EspState` allocation | Filesystem (`EspFlt*`), registry (`cm::*`), and object-manager (`ob::*`) pre-operations; ELAM drain thread |
| `Ps` readiness byte | After `EspCore` allocation | Process, thread, and image notify routines (`ps::*`) |
| ETW rundown guard | Before `EtwRegister` (compare-exchange `0` to `1`, store `2`) | ETW write paths use level guards rather than waiting; the barrier pairs provider registration with teardown rundown |

A callback acquires rundown protection after the wait so that unload cannot free the Arc while the callback body executes. `DriverEntry` publishes into the global state block only after its inlined initialization body returns an `Ok` discriminant. The published fields comprise the Object Manager registration handle, the 16-byte server port (`PFLT_PORT` plus cookie pointer), the `EspState` reference, the `EspCore` and filter handle pair, and the driver installed-state sentinel.

Each callback family applies a conjunction of gates rather than testing one byte:

| Plane | Gate Conjunction |
| :--- | :--- |
| Filesystem, registry, object-manager pre-operations | Wait for `Fs/Cm/Ob` readiness byte `== 2`; then typed counter slot or wildcard in-flight counter nonzero |
| Registry (additional) | `wait_for_elam_cm_stop` ELAM barrier (idempotent via ELAM synchronization flag) before counter check |
| Process, thread, image notify | Wait for `Ps` readiness byte `== 2`; then typed counter slot or wildcard in-flight counter nonzero |
| Object handle create or duplicate | Counter slot `44` (`8000`), slot `45` (`8001`), or wildcard in-flight counter nonzero |
| Port connect | Opcode `4` (Event Queue) blocks via `ExBlockOnAddressPushLock` on readiness `== 2` and ELAM drain completion; Opcodes `1`, `2`, `3`, `5`, and `6` skip the readiness wait and proceed directly to claim/PPL/CI checks (except Opcode `5`) |

#### Driver Unload and Teardown Sequence

With no unload routine registered, teardown runs on initialization-failure rollback and driver reload (see below), following this ordered sequence:

1. Wait on and close the ELAM boot-sync thread handle via `ZwWaitForSingleObject` and `ZwClose` (panicking if the wait fails).
2. Unregister image-load, thread (subsystems and nonsystem), and process notify routines (process notify unregisters with removal flag set).
3. Unregister Object Manager callbacks via `ObUnRegisterCallbacks`.
4. Close `\EspFilterPort` via `FltCloseCommunicationPort` and release the port-cookie reference (the `Drop` guard closes and frees only after the final global reference releases).
5. Execute `static_cleanup` on `EspState`: claim the wrapper flag, drain rundown, drop the `EspCore` reference, close the stored handle via `ZwClose`, unregister the Configuration Manager callback via `CmUnRegisterCallback`, free the allocation, and complete `EspState` rundown.
6. Unregister the minifilter via `FltUnregisterFilter`, then call `EspFltUninitialize` (bugchecking with `0x108` if the instance list head is still populated). Initialization-failure rollback reverses this pair (`EspFltUninitialize` before `FltUnregisterFilter`).
7. Unregister the ETW provider via `EtwUnregister`, complete remaining `EspCore` rundown references, and finally unsubscribe the WNF boot monitor via `ExUnsubscribeWnfStateChange`.

Initialization-failure rollback inside `DriverEntry` unwinds in reverse: the Ps routines drop, then the `EspState` reference and `static_cleanup`, then `EspFltUninitialize` before `FltUnregisterFilter`, then the `EspCore` drop, keeping `EspCore` rundown completion and WNF unsubscription last. `DriverEntry` also runs a reload-teardown before it publishes new globals. When a previous publication exists, it tears down the prior ELAM sync thread, image/thread/process/object/port/CM/filter/ETW/WNF registrations, then writes the new 104-byte (`0x68`-byte) global state block (a 12-byte leading state/handle header followed by a 92-byte handle/rundown block copy). On a first boot the driver installed-state sentinel carries its data-section initializer (the value 2), so the reload path is skipped and the null-handle unregister calls are not reached.

`FltStartFiltering` does not participate in this rollback. A non-zero return from `FltStartFiltering` (including informational `STATUS_*` codes) fails the `start_filtering` assertion and panics via `wesp::panic` (`KeBugCheckEx` `0x52555354`) instead of rolling back.

#### Connected Process Tracking and Client Unregistration

Connected process tracking (`ConnectedClientProcesses`) is maintained by `ClientManager` as a two-level container mapping monitored process structures to sets of client GUIDs (`Process` mapped to a `HashSet<ClientGuid>`). Insertion happens at session connect through identifier lookup and process attach, establishing process attribution so the driver can verify whether a calling process is authorized to submit requests for a target client identity. During client disconnection (`EspDisconnectClient`), the driver removes the client GUID from the process entry; when the inner client set becomes empty, the outer process entry is unlinked and the kernel process object reference is released.

Full client removal (`ClientManager::handle_connect_request`, Opcode `2`) transitions the client from state `2` (created/disconnected) through state `5` (unregistering) to state `6` (terminal) in six steps:

1. Stages a cloned altitude-sorted `ClientCollection` with the target client spliced out, leaving the live published collection untouched.
2. Runs `start_unregister` (state `5` plus `ExWaitForRundownProtectionRelease`) so in-flight rule updates cannot mutate the dying client; a repeat removal or removal while connected fails with `0xC000A003`.
3. Commits the persisted-store removal transaction (`commit`).
4. Updates event-type counters via `apply_counter_changes`.
5. Completes `finish_unregister` (state `6`, terminal).
6. Publishes the updated `ClientCollection` only after `finish_unregister` succeeds, ensuring a failed `start_unregister` or persistence commit leaves the live collection unchanged.

### Kernel Interception Callbacks

The `wesp.sys` driver establishes interception hooks across multiple Windows executive subsystems to assemble a unified system event stream.

#### Executive Notification Callbacks

- **Process Creation and Rundown**: Registered via `PsSetCreateProcessNotifyRoutineEx2` (subsystem creation notify, type 0). The creation callback intercepts process startup, resolves the backing executable file object, and inspects command-line arguments; image signing levels resolve lazily during rule evaluation. If policy rules dictate process denial, the driver writes the failure status directly into the process creation information block, causing the Windows process manager to terminate initialization.
- **Thread Creation and Termination**: Registered via `PsSetCreateThreadNotifyRoutineEx` across two distinct callback routines:
  - Subsystem Threads (type 1): Intercepts user-mode subsystem threads, generating `ThreadCreate` and `ThreadTerminate` events. It evaluates thread process identity against the calling process, asserting a cross-process flag (`CurrentProcess != TargetProcess`) to identify remote thread injection.
  - Non-System Threads (type 0): Intercepts native non-system thread creation, generating `ThreadStart` events.
- **Image Load Interception**: Registered via `PsSetLoadImageNotifyRoutineEx`. It captures executable and DLL module mappings. When process identifier `0` is passed, the driver normalizes the value to the System process identifier (`4`). The driver inspects image properties in `ps::load_image_notify`; if `ImageInfo->ExtendedInfoPresent` is set (indicating `IMAGE_INFO_EX`) and `FileObject` is non-null, it extracts the backing file object to link image execution with filesystem origin.
- **Object Manager Handle Interception**: Registered via `ObRegisterCallbacks` (altitude string `L"1234"`). It registers pre-operation and post-operation callbacks covering process, thread, and desktop object types for both `OB_OPERATION_HANDLE_CREATE` and `OB_OPERATION_HANDLE_DUPLICATE` (operation mask `3`). On action `1` or `2`, the pre-operation callback overwrites `Parameters->DesiredAccess` with the computed mask for handle creation or duplication. The post-operation callback (`ob::post_ob_operation_callback`) supplies `OB_POST_OPERATION_INFORMATION.ReturnStatus` to post-op rule evaluation without reading `GrantedAccess`. Desktop objects are managed through an internal `DesktopMarker` borrow; `DesktopMarker::query_name` resolves desktop names via `ObQueryNameString`, starting with a 1,024-byte stack buffer and dynamically allocating a non-paged pool buffer if `STATUS_INFO_LENGTH_MISMATCH` (`0xC0000004`) is returned.
- **Configuration Manager Registry Interception**: Registered via `CmRegisterCallbackEx` at altitude `1000001`. It maps the registry notify classes through a 31-slot jump table. Callbacks synchronize with ELAM boot state through an idempotent barrier (`wait_for_elam_cm_stop`).

A kernel-side constraint applies to three of the four notify registrations. `PsSetCreateProcessNotifyRoutineEx2`, `PsSetCreateThreadNotifyRoutineEx`, and `ObRegisterCallbacks` require the registering image to be signed (`MmVerifyCallbackFunctionCheckFlags`) and fail with `STATUS_ACCESS_DENIED` otherwise. `PsSetLoadImageNotifyRoutineEx` does not perform this check.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Caller as Caller Process
    participant WinExec as ntoskrnl.exe<br/>Windows Executive<br/>(Process Manager / Ob)
    participant Driver as wesp.sys<br/>Ps / Ob Callbacks
    participant Engine as wesp.sys<br/>Rule Engine<br/>(BDD & Dispatcher)
    participant Target as User Process<br/>Target Process<br/>(New / Existing)

    rect rgb(255, 245, 240)
        Note over Caller,Target: Scenario A: Process Creation Interception and Policy Denial
        Caller->>WinExec: NtCreateUserProcess("C:\malicious\payload.exe")
        activate WinExec
        WinExec->>Driver: PsSetCreateProcessNotifyRoutineEx2(<br/>  Process, ProcessId, CreateInfo<br/>)
        activate Driver
        Driver->>Driver: Verify Lifecycle State == Armed (2)
        Driver->>Driver: Resolve Image FileObject (signing levels resolve at rule evaluation)
        Driver->>Engine: Evaluate Rules for ProcessCreate
        activate Engine
        Engine-->>Driver: Disposition: Deny (Block Creation)
        deactivate Engine
        Driver->>Driver: Write CreationStatus = Table Entry<br/>into PS_CREATE_NOTIFY_INFO
        Driver-->>WinExec: Return Callback
        deactivate Driver
        WinExec->>WinExec: Observe Non-Zero CreationStatus<br/>Abort Address Space Initialization
        WinExec-->>Caller: Error STATUS_ACCESS_DENIED (0xC0000022)
        deactivate WinExec
    end

    rect rgb(240, 245, 255)
        Note over Caller,Target: Scenario B: Handle Duplication (access mask modified in place, telemetry enqueued)
        Caller->>WinExec: OpenProcess / DuplicateHandle(<br/>  TargetProcess, DesiredAccess: PROCESS_ALL_ACCESS<br/>)
        activate WinExec
        WinExec->>Driver: ObRegisterCallbacks Pre-Operation(<br/>  Operation: DuplicateHandle, Parameters<br/>)
        activate Driver
        Driver->>Driver: Verify Lifecycle State == Armed (2)
        Driver->>Driver: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)
        Driver->>Engine: Evaluate Rules for ObHandleDuplicate
        activate Engine
        Engine-->>Driver: Engine-Supplied Mask Computed
        deactivate Engine
        Driver->>Driver: Overwrite Parameters->DesiredAccess<br/>with Computed Mask
        Driver->>Driver: Insert Correlation Entry into CorrelationTable
        Driver->>Driver: Drop ThreadTracker Guard (Pre-Op Exit)
        Driver-->>WinExec: Return Pre-Operation Callback
        deactivate Driver
        WinExec->>Target: Create Handle with Modified Access Mask
        Target-->>WinExec: Handle Granted
        WinExec->>Driver: ObRegisterCallbacks Post-Operation(<br/>  Operation: DuplicateHandle, CallContext, ReturnStatus<br/>)
        activate Driver
        Driver->>Driver: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)
        Driver->>Driver: Read ReturnStatus for Post-Op Rule Evaluation
        Driver->>Driver: Enqueue Event Telemetry Notification
        Driver->>Driver: Drop ThreadTracker Guard (Post-Op Exit)
        Driver-->>WinExec: Return Post-Operation Callback
        deactivate Driver
        WinExec-->>Caller: Handle (Granted with Modified Access Mask)
        deactivate WinExec
    end
```

#### Filesystem Minifilter Major-Function Surface

The driver registers 18 Filter Manager major function codes. Only `IRP_MJ_READ` and `IRP_MJ_SET_EA` set `FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO`, so write, create, FSCTL, and set-information operations still observe paging traffic. Every other registered row has no skip flags.

| Major | Name                                         | Skip flags      |
| ----- | -------------------------------------------- | --------------- |
| `-20` | `IRP_MJ_VOLUME_DISMOUNT`                     | none            |
| `-19` | `IRP_MJ_VOLUME_MOUNT`                        | none            |
| `-7`  | `IRP_MJ_QUERY_OPEN`                          | none            |
| `-1`  | `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` | none            |
| `0`   | `IRP_MJ_CREATE`                              | none            |
| `1`   | `IRP_MJ_CREATE_NAMED_PIPE`                   | none            |
| `3`   | `IRP_MJ_READ`                                | skip paging I/O |
| `4`   | `IRP_MJ_WRITE`                               | none            |
| `5`   | `IRP_MJ_QUERY_INFORMATION`                   | none            |
| `6`   | `IRP_MJ_SET_INFORMATION`                     | none            |
| `7`   | `IRP_MJ_QUERY_EA`                            | none            |
| `8`   | `IRP_MJ_SET_EA`                              | skip paging I/O |
| `12`  | `IRP_MJ_DIRECTORY_CONTROL`                   | none            |
| `13`  | `IRP_MJ_FILE_SYSTEM_CONTROL`                 | none            |
| `17`  | `IRP_MJ_LOCK_CONTROL`                        | none            |
| `18`  | `IRP_MJ_CLEANUP`                             | none            |
| `19`  | `IRP_MJ_CREATE_MAILSLOT`                     | none            |
| `21`  | `IRP_MJ_SET_SECURITY`                        | none            |

`IRP_MJ_CLOSE` and `IRP_MJ_QUERY_SECURITY` are not registered. Flush, volume information, device control, internal device control, shutdown, power, quota, and Plug and Play operations are not registered. The Plug and Play pre-operation exists as a stub that clears the completion context and returns, and it is reachable only if that slot is enabled.

The section acquire path carries an additional gate. `EspFltPreAcquireSectionSync` returns `FLT_PREOP_SUCCESS_NO_CALLBACK` unless all of the following hold: the synchronization type is section-create (`Parameters.Read.Length == 1`), the volume supports stream contexts, the operation is not a prefetch, there is no top-level IRP, and a stream context already exists. When it proceeds, a page protection of `PAGE_READWRITE` or `PAGE_EXECUTE_READWRITE` sets bit `0x20` in the stream-context page-protection flag field. When `EspFsSectionPreCreate` returns a blocking verdict (`1`), `EspFltPreAcquireSectionSync` discards the upper 32-bit disposition status and unconditionally hardcodes `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) regardless of `ESP_BLOCK_REASON` (`1..3`).

Several pre-operations require an existing stream context before they reach the engine: read, write, query-information, set-information, set-security, set-EA, FSCTL, lock-control, cleanup, and section-create. `EspFltPreCreate` additionally skips a null or stack `FILE_OBJECT`, an `OperationFlags` value with bit `2` or bit `4` set, and a kernel-mode ECP when the engine feature bit is present. These skips are independent of the rule counters.

#### Kernel Transaction Manager Integration

The driver integrates with the Kernel Transaction Manager (KTM) to track atomic operations:

- Pre-operation and post-operation handlers intercept transaction commit and rollback phases.
- The driver queries transaction basic information (`TransactionBasicInformation`) at `PASSIVE_LEVEL` to resolve transaction GUIDs; it does not query parent-UOW, superior-transaction, or nesting relationships.
- Transaction deletion callbacks automatically clean up in-memory transaction contexts and associated event objects.

Enlistment is not performed at initialization. `TmEnableCallbacks` is not imported. The driver stores the transaction notification callback at registration and enlists each transaction via `FltEnlistInTransaction` the first time it observes a `KTRANSACTION` object, with the notification mask `0x4000000C` (`TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK | TRANSACTION_NOTIFY_COMMIT_FINALIZE`). Commit applies stored stream snapshots and tears down the transaction stream list; rollback raises `EspKtmTransactionPreRollback` and then runs the same teardown; commit-finalize raises `EspKtmTransactionPreCommit` only. The prepare, pre-prepare, single-phase-commit, and recovery notifications are not requested.

Savepoint events are not part of that mask. `EspFltTxfPreSavepointNotification` and `EspFltTxfPostSavepointNotification` fire from the FSCTL pre- and post-operations when the FSCTL code is `0x98178` (`FSCTL_TXFS_SAVEPOINT_INFORMATION`). The pre path references the transaction object by handle; the post path sets a flag when the savepoint type is `2`.

#### Kernel System Threads

The driver creates four system threads.

| Thread               | Created by                        | Lifetime                                 | Purpose                                                        |
| -------------------- | --------------------------------- | ---------------------------------------- | -------------------------------------------------------------- |
| ELAM drain           | `DriverEntry`                     | One shot, then `PsTerminateSystemThread` | Map the ELAM queue section and inject boot notifications       |
| Event-queue worker   | `fltmgr::connect_callback` (Opcode `4`) | Per connected event queue                | Wait on the queue and issue `FltSendMessage` for notifications |
| State-change worker  | `fltmgr::connect_callback` (Opcode `6`) | Per state-change port                    | Deliver 4-byte state-change pings                              |
| Disk identity worker | On demand                         | Short                                    | Query the disk instance identifier                             |

#### Absent OS Listeners

The driver does not subscribe to several operating system notification families. The following APIs are neither imported nor called.

- Network: `Fwps*` / `Wfp*`, NDIS, and TDI.
- Plug and Play and power: `IoRegisterPlugPlayNotification`, `PoRegisterPowerSettingCallback`, and any other `PoRegister*`.
- Token and logon: `SeRegisterLogonSessionTerminatedRoutine` and any other `SeRegister*`.
- Classic filesystem and UNC: `IoRegisterFileSystem`, `IoRegisterFsRegistrationChange`, `FsRtlRegisterUncProvider`, and `FsRtlRegisterFileSystemFilterCallbacks`.
- Kernel Transaction Manager callback API: `TmEnableCallbacks`; enlistment is performed through Filter Manager instead.
- Code Integrity and ELAM callbacks: `SeRegisterImageVerificationCallback` and `CiRegister*`. Boot-driver load visibility is registered by `wesp_elam.sys` through a boot-driver callback (`IoRegisterBootDriverCallback`) that evaluates each load record against platform rules and returns a verdict per notification. `wesp.sys` itself holds no boot-driver callback registration and consumes boot telemetry only through the shared queue drain.
- ETW consumer and system telemetry: `EtwRegisterTraceGuids`, `EtwRegisterEventCallback`, `IoWMI*`, `PcwRegister`, and `WheaRegister*`. The driver is an ETW producer only.
- Timers and deferred execution: `KeSetTimer`, `KeInitializeTimer`, and `KeInitializeDpc`.
- Filter Manager content input and output: `FltReadFile`, `FltWriteFile`, `FltDeviceIoControlFile`, `FltPerformSynchronousIo`, `FltLockUserBuffer`, and `FltAllocateCallbackData` are neither imported nor called, consistent with the non-pending callback model. Because `FltReadFile` is never called, inspected file content arrives solely in callback-data buffers; the only Filter Manager create primitive imported is `FltCreateFileEx2`, called from `EspFltCreateFileInternal` for name-based reopens marked with an internal ECP.

Related query APIs (not OS listeners): `FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile` perform paging-file checks; `CmGetBoundTransaction` is used by registry comparand resolvers in the registry event path; and `IoGetTransactionParameterBlock` is used only by filesystem file-object helpers (`is_transacted` and `transaction`), not by the registry callback.

#### Streaming and Input Output Buffers

The driver mediates memory transfers between user and kernel address spaces during filesystem I/O using a discriminated buffer abstraction (`FsIoBuffer`), with `FsIoBuffer::capture` enforcing a hard 1 MiB (`0x100000` bytes) cap on captured I/O buffers. It supports five operational variants (variants 0 through 4):

- Variant 0: Provides direct kernel memory access without IRQL restrictions.
- Variant 1: Enforces a caller IRQL gate (`KeGetCurrentIrql() <= APC_LEVEL`) for kernel memory buffers.
- Variant 2: Maps locked buffer pages into system address space via a Memory Descriptor List (`MDL`) using `EspFltMapMdlSafe` clamped to `EspFltGetMdlByteCount`.
- Variant 3: Gates user-mode addresses at `APC_LEVEL`, validating the range with `ProbeForRead` and `copy_user_memory`.
- Variant 4: Represents an unsupported buffer state that is rejected immediately upon inspection.

Storage device path resolution and disk identity queries use `EspFltString`, an owned Unicode string allocated from paged pool with tag `EFvn` (`0x6E764645`).

#### IRQL and Execution Context

All interception callbacks execute at PASSIVE_LEVEL in the calling thread. Asynchronous post-operations that can arrive above passive either defer through `FltDoCompletionProcessingWhenSafe` or skip engine work behind an IRQL gate. `FltSendMessage` never runs in a callback; dedicated system threads own all sends. No timer, DPC, or work-item polling loop exists; all waits are event or pushlock driven with explicit timeouts.

| Callback family                                                                            | IRQL                                                                                                        | Blocks                                                                                                               | Paged memory                                                         | Context                                                                                                                                            |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Filesystem pre-operation (all registered majors)                                           | PASSIVE_LEVEL                                                                                               | Yes: readiness pushlock wait plus rundown acquisition on entry; `FltGetFileNameInformation` on name paths            | Yes: paged lookaside allocations                                     | Caller thread                                                                                                                                      |
| Filesystem post-operation, synchronous                                                     | PASSIVE_LEVEL                                                                                               | Yes: same entry waits                                                                                                | Yes                                                                  | Caller thread; the pre-operation selected synchronous completion                                                                                   |
| Filesystem post-operation for read and write, asynchronous                                 | Defers when `KeGetCurrentIrql() > 1` or a DPC is executing                                                  | After deferral, yes                                                                                                  | Yes                                                                  | Safe worker context after `FltDoCompletionProcessingWhenSafe`; `EspFltPostWrite` defers write-context release through one Filter Manager work item |
| Filesystem post-operation for mount and dismount                                           | Gated: engine work runs only below dispatch level (mount) or at or below APC_LEVEL outside a DPC (dismount) | On the gated path, yes                                                                                               | None                                                                 | Caller or notifier thread                                                                                                                          |
| Registry pre-operation and post-operation                                                  | PASSIVE_LEVEL                                                                                               | Yes: one-shot ELAM event wait, readiness pushlock wait (lock-free rundown acquisition), `ZwOpenKey` and `ZwQuerySecurityObject` on property paths | None (`POOL_FLAG_NON_PAGED` only)                                    | Caller thread                                                                                                                                      |
| Registry context cleanup (class 40)                                                        | PASSIVE_LEVEL                                                                                               | Locks only: skips the ELAM wait, keeps pushlock and lock-free rundown acquisition                                     | None                                                                 | Caller thread                                                                                                                                      |
| Object pre-operation and post-operation                                                    | PASSIVE_LEVEL                                                                                               | Yes: readiness pushlock wait (lock-free rundown acquisition); `ObQueryNameString` and handle reference on desktop paths | None (`POOL_FLAG_NON_PAGED` only)                                    | Caller thread                                                                                                                                      |
| Process, thread, and image notify                                                          | PASSIVE_LEVEL                                                                                               | Yes: readiness pushlock wait, rundown acquisition, `PsLookup*`                                                       | None in the notify bodies                                            | Creator thread                                                                                                                                     |
| KTM commit and rollback notify                                                             | PASSIVE_LEVEL                                                                                               | Yes: ERESOURCE plus pushlock and rundown                                                                             | Yes: paged lookaside use                                             | Notifier thread; transaction queries run lazily during rule evaluation and return without querying when IRQL is nonzero                            |
| Port connect, message, and disconnect                                                      | PASSIVE_LEVEL                                                                                               | Yes: token queries, registry transactions, pushlock waits (lock-free rundown acquisition)                            | Yes: user-buffer probe and copy in caller context                    | Caller thread; disconnect can arrive on an arbitrary thread                                                                                        |
| Instance setup and teardown                                                                | PASSIVE_LEVEL                                                                                               | Yes: ERESOURCE plus `Flt*` volume queries                                                                            | Yes: paged lookasides                                                | Caller thread                                                                                                                                      |
| System worker threads (ELAM drain, event-queue sender, state-change sender, disk identity) | PASSIVE_LEVEL                                                                                               | Yes: infinite event waits; sends use an infinite timeout except the 30-second state-change send                      | Yes: section mapping and paged string use on the ELAM and disk paths | Dedicated system threads; the ELAM drain and disk identity threads are one-shot                                                                    |

Four properties follow from this table. First, the buffer abstraction enforces its own ceiling: `FsIoBuffer` variants 1 and 3 refuse work above APC_LEVEL, and variant 3 additionally requires caller process context for user addresses. Second, pre-operations that need a post view return the synchronize disposition, which forces the post-operation to run synchronously in the caller at passive level. Third, every `FltSendMessage` call site runs on a worker thread; callbacks evaluate inline and hand telemetry to those threads. Fourth, the only waits without a timeout are event and pushlock waits on worker and boot paths; no callback spins on a retry loop.

Paged-pool use is concentrated in the filesystem, KTM, port, and instance paths; the registry, object, and notify bodies allocate from `POOL_FLAG_NON_PAGED` and non-paged lookasides only.

#### Antimalware Engine Bridge (EspFlt)

The `wesp.sys` driver integrates a statically compiled antimalware minifilter bridge built around a central `EspFltData` state allocation:

- **Static Architecture and Provenance**: The bridge is a feature-trimmed derivative of the Defender `WdFilter.sys` engine compiled directly into `wesp.sys` with no import or link dependency on `WdFilter.sys`. Earlier baseline builds contained 129 `Mp*` functions (68 shared names and 4 instruction-identical functions modulo image base relative to `WdFilter.sys`, using pool tag `0x7375704D` and `MpInitializeFltMgr` while routing filesystem events to `EspFs*`). Build `10.0.29712.1013` renames the prefix to `EspFlt*` (pool tag `0x64664645`, `EspFltInitialize`) and expands the bridge to 138 `EspFlt*` functions alongside 38 filesystem callback bodies (37 `EspFs*` plus mixed-case `EspfsRemoveFileObject`) and 2 `EspKtm*` callback bodies.
- **Safe-Boot Refusal**: Engine initialization checks the kernel safe-mode boot flag; when a safe-mode boot is detected, initialization is refused with status `0xC000035F`.
- **Dynamic Kernel Binding**: The engine probes operating system build levels, dynamically resolving kernel routines including signing level queries (`SeGetCachedSigningLevel`), kernel-mode extended attribute setting (`FsRtlSetKernelEaFile`), and section scan registration (`FltRegisterForDataScan`).
- **Volume Context Caching (`EspFltInstanceContextInfo`)**: Per-volume characteristics (filesystem type, device characteristics, volume serial numbers) are cached in a 0x88-byte structure stored inside a `OnceCell`. Initialization executes once per volume; re-entrant initialization raises an unrecoverable panic. Volume properties are cached per volume in a separate `FileQueryBuffer` `OnceCell` holding the full `FLT_VOLUME_PROPERTIES` buffer.

#### Pre-Create Bridge and Verdict Mapping

The minifilter pre-create callback delegates inspection to the internal engine bridge `EspFltPreCreate`. The bridge evaluates caller attributes and returns an operational verdict; the callback wrapper maps verdicts 1 through 7 to Filter Manager dispositions, although `EspFltPreCreate` emits only verdicts `1`, `5`, and `6`:

- `Verdict 1`: Complete with status. The callback writes the engine-supplied status into `CallbackData->IoStatus.Status` and returns `FLT_PREOP_COMPLETE`, terminating the create request before it reaches the filesystem. This is the blocking path.
- `Verdict 2`: Disallow Fast I/O. Callback returns `FLT_PREOP_DISALLOW_FASTIO`, forcing the request onto the IRP-based path.
- `Verdict 3`: Pending. Callback returns `FLT_PREOP_PENDING`.
- `Verdict 4`: Success with callback. Callback returns `FLT_PREOP_SUCCESS_WITH_CALLBACK` and attaches a completion context. This arm is defined by the wrapper but is not emitted by `EspFltPreCreate`; the non-blocking path returns verdict `6`.
- `Verdict 5`: Success without callback. Callback returns `FLT_PREOP_SUCCESS_NO_CALLBACK` and explicitly clears the completion context pointer.
- `Verdict 6`: Synchronize. Callback returns `FLT_PREOP_SYNCHRONIZE`, forcing the post-operation callback to execute in the context of the calling thread. This is the path that enables post-open cancellation.
- `Verdict 7`: Disallow FSFilter I/O. Callback returns `FLT_PREOP_DISALLOW_FSFILTER_IO`.
- `Verdict 0`: Unreachable state; triggers an engine panic.

Inside `fltmgr::callback::pre_create_callback`'s 8-case internal switch, case `1` reloads the engine-written failing `NTSTATUS` returned via `EspFltPreCreate`'s fourth out-parameter, panics if it equals `STATUS_PENDING` (`0x103`), stores that status into `CallbackData->IoStatus.Status`, and returns `FLT_PREOP_COMPLETE` (`4`).

#### ELAM Producer Driver (`wesp_elam.sys`)

The `wesp_elam.sys` driver is the platform's early-boot policy evaluator and telemetry producer—not a code-signing trust provider. It evaluates boot-driver load records and early-boot registry activity against locally loaded persisted rules, writes classifications back through the boot-driver callback, and stages evaluated notifications in the 64 MiB shared `\WespElamQueue` section for draining by `wesp.sys`. It links solely against `ntoskrnl`, exposes `DriverEntry` as its only code export (the remaining four exports are three CRT exception handlers and the CRT floating-point marker data export), exposes no `Elam*` exports, and creates no device object.

On Build `10.0.29712.1013`, `wesp_elam.sys` is 1,464,240 bytes (1,558 functions, 22 classes, 5 exports, compiled `2026-10-14`, SHA-256 `753b5d76f1563874b3cbaa0d1d59f7368260cfb772ed17e8661988261d03e469`, MD5 `3a8d8caa4f21eeecf678fc1d488b487b`) and is staged passively on disk (`WdBoot.sys` remains the active ELAM service unless `wesp_elam` is registered). An earlier Insider image was compiled `2026-08-31 18:42:18` with 1,363 functions (SHA-256 `2cf98638904ab9c6bef8e13504b5f114e9ae9b73dcd80bf976bb0acbf17296ef`, MD5 `5d20bc643e672aea9aaf56434ea86c9e`).

##### Initialization and Teardown

`DriverEntry` refuses safe-mode boot before allocation, evaluates the feature kill-switch (`54098957`), creates registry state under `\Registry\Machine\System\Wesp` (including `Boot` and a volatile `ElamMarker` key, failing with `0xC0000510` if `ElamMarker` already exists), and aborts with `0xC0000227` if the `BootId` gap is 4 or more. The optional `Policy` subtree opens read-only and its absence degrades cleanly. Callbacks, worker progress, and teardown block until the init flag reaches state `2`.

Initialization then assigns `DriverUnload`, allocates client, event, lookaside, tracker, and core state, creates and maps `\WespElamQueue`, and performs a mandatory load of persisted clients via `PersistedStateLoader::read_clients` (aborting `DriverEntry` with `0xC0000489` and unloading if `PersistedStore\Clients` is empty or fails to load). Finally, it creates the four named synchronization events, registers its registry callback at altitude `1000000`, publishes state under rundown protection, registers the boot-driver callback via `IoRegisterBootDriverCallback`, creates a 5th unnamed shutdown event via `ElamSyncEvent::create(..., NULL)`, and spawns the single one-shot worker thread last.

Teardown in `wesp_elam::entry::unload` is idempotent: it signals the unnamed shutdown event and joins the worker thread, unregisters the boot-driver callback, signals `\WespElamQueueDrained`, and waits up to 120 seconds on `\WespBootDoneReadingElamQueue`. It detaches and destroys `ElamQueue` (and dereferences held kernel objects) only on `STATUS_SUCCESS`—intentionally leaking `ElamQueue` on timeout to avoid use-after-free while `wesp.sys` may still read the mapped section—before closing handles and releasing rundown protection.

##### Local Rule Evaluation and BDCB Policy Enforcement

`wesp_elam.sys` compiles in the full rule/filter/BDD engine: `RuleEngine::process_event_internal` in 14 monomorphs (`BootDriverLoad` plus 13 registry operations), `FilterBdd::evaluate` over compiled predicate BDDs, `RuleTable`, `OrderGroupedRules`, and `ClientManager::load_persisted_clients`. Callbacks enter through `EventDispatcher::enter` with per-thread tracking, resolve clients per event type under a shared lock, and build notifications on match. Predicates perform content comparison only (no signature verification exists in the driver). Direct calls execute when at least `0x4000` bytes of stack remain; otherwise the driver trampolines through `KeExpandKernelStackAndCalloutEx`. In `cm::callback::registry_callback`, both `RegRestoreKey` (`RegNtPreRestoreKey` / `RegNtPostRestoreKey`, `7007`) and `RegSaveKey` (`RegNtPreSaveKey` / `RegNtPostSaveKey`, `7011`) route to ICF-merged `pre_save_key` and `post_save_key` no-op stubs that acquire rundown protection and the CM pushlock and return `0` without rule evaluation.

The boot-driver callback (`boot_driver_callback`, registered via `IoRegisterBootDriverCallback`) handles class-1 (`BdCbInitializeImage`) notifications, evaluating each `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` (`9000`) record against `PERSISTED_EARLY_BOOT` (`Lifetime = 4`) rules and writing a `BDCB_CLASSIFICATION` `DWORD` into `BDCB_IMAGE_INFORMATION.Classification`:

- Outcome `6` (`ESP_RULE_ACTION_ALLOW`) stores `1` (`BdCbClassificationKnownGoodImage`).
- Outcome `4` (`ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL = 5`) stores `3` (`BdCbClassificationBadCriticalImage`).
- Outcome `5` (no rule match or failed stack expansion) abstains, leaving `0` (`BdCbClassificationUnknownImage`).
- Outcomes `0`, `1`, `2`, `3`, and `7..255` (`ESP_BLOCK_REASON_BAD_IMAGE = 4`) store `2` (`BdCbClassificationBadImage`).

In `ntoskrnl.exe`, `PnpNotifyEarlyLaunchImageLoad` and `PnpEarlyLaunchImageNotificationPostProcess` select the highest-severity classification across registered boot-driver callbacks via `PnpClassificationRank`. `PnpDoPolicyCheck` (invoked by `PnpInitializeBootStartDriver` and `PipInitializeDriverDependentDLLs`) enforces the kernel boot-driver load policy: under default policy `3` (`0x1 | 0x2`), `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`) is blocked unless bit `0x4` is set, whereas `BDCB_CLASSIFICATION = 3` (`BdCbClassificationBadCriticalImage`) is allowed by default for boot-start drivers unless bit `0x2` is cleared (and blocked for non-critical drivers).

##### Section Layout, Queue Fill Policy, and Wire Object Kinds

`ElamQueue::create` creates `\WespElamQueue` via `ZwCreateSection` with `SECTION_ALL_ACCESS` (`0xF001F`), `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE` (`0x240`), `PAGE_READWRITE`, `SEC_COMMIT` (`0x8000000`), and `MaximumSize = 0x4000000` (64 MiB), then maps it via `MmMapViewInSystemSpace`. The 32-byte section header uses four QWORDs: `+0x00` capacity (`0x4000000`), `+0x08` write cursor (initialized to `32`), `+0x10` committed record count (the consumer loop bound), and `+0x18` last record ID. Records are contiguous and 8-byte aligned, consisting of an 80-byte header followed by 24-byte entries.

The section fills linearly without wrap, eviction, or blocking wait; the cursor advances monotonically on each commit, and an append that does not fit fails cleanly with `ElamError::BufferTooSmall` (`STATUS_BUFFER_TOO_SMALL`) without rollback. `ElamQueue` deduplicates only related `EventObjectId`s within a single record; FNV-1a-64 `NotificationId` deduplication (out-code `26`, distinct from quota-exceeded out-code `25`) applies only to in-memory client `EventQueue` instances.

Queue entries carry five wire object kinds (`0..4`), remapped in `VirtualQueue::queue_async_notification` from internal variants: `0 -> 0` Thread, `1 -> 1` Process, `2 -> 3` Token, `3 -> 4` RegistryKey path (Unicode blob in the extra payload), and `4 -> 2` RegistryKeyObject. Internal kind `5` returns `ElamError::InvalidEventObjectType` (`14`) cleanly, aborting only on `>= 6`. There is no image, file, or driver related-object kind; driver-load payloads remain inside the serialized record. Class-1 boot-driver load records carry 4 `UNICODE_STRING` pointer/length pairs (image path, second path/registry string, two signer strings), `DWORD` flags, two pointer-plus-length hash/certificate blobs, and control fields; malformed strings are zeroed rather than rejected.

##### Registry Map, Ownership, and Cross-Driver Contract

Both drivers store registry state under `\Registry\Machine\System\Wesp`: `Policy` opens read-only, `boot_id` resides under `Boot`, and `PersistedStore` stores `Clients`, `Rules`, `Collections`, and `EventQueues` as TLV `REG_BINARY` blobs with version tag `0` under store `Version = 0`. `wesp_elam.sys` imports no registry-transaction APIs and never writes client, rule, collection, or queue entries; however, its shared `wesp_lib::init_core` / `Backend::new_registry` path opens `PersistedStore` with `KEY_ALL_ACCESS` (`0xF003F`), initializes `Version = 0` via `ZwSetValueKey` on store creation, and wipes/recreates the subtree via `ZwDeleteValueKey` and `cm::subtree::delete_open_subtree` if `Version` is missing or unsupported. Each driver loads its own persisted client snapshot during its `DriverEntry`.

Ownership uses reference-counted `Arc` instances (`Arc<EspElamState>`, `Arc<EspCore>`, client, rule, event-object, queue, and notification-entry Arcs) with weak back-references; no COM interfaces or C++ vtables exist, and dynamic dispatch is limited to `FnOnce` closures and formatting-trait slots. Module boundaries are `extern "C"` (`DriverEntry`, callbacks, thread entry). All callbacks run on caller threads at `PASSIVE_LEVEL` using pushlocks and two rundown domains (no spinlocks, ERESOURCE locks, mutexes, or semaphores). The one-shot worker thread waits via `ZwWaitForMultipleObjects(..., WaitAny, ...)` on `\WespStarted` and the unnamed shutdown event (allowing unload to join the worker even if `wesp.sys` never starts), unregisters the registry callback, signals `\WespElamStoppedCmWatch`, and terminates.

`wesp.sys` is the sole consumer: a NULL security descriptor combined with `OBJ_KERNEL_HANDLE` restricts `\WespElamQueue` and the sync events to kernel mode, with no device object, IOCTL, or user-mode interface on either side. Signaling uses `ZwSetEvent` with sticky signaled state (no pulse primitive), and `wesp.sys` opens the four named events with `SYNCHRONIZE` access. The producer registry callback (`1000000`) and consumer callback (`1000001`) are independent instruments on the same registry stream with producer-first invocation order. Neither WESP driver links against or references `WdBoot.sys`, and `WdBoot.sys` does not produce `\WespElamQueue` records.

#### Early Launch Anti-Malware (ELAM) Synchronization

During boot, `wesp.sys` coordinates with `wesp_elam.sys` using a dedicated system thread:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Wesp as wesp.sys<br/>Boot Sync Thread
    participant Events as ntoskrnl.exe<br/>Kernel Event Subsystem
    participant Elam as wesp_elam.sys<br/>ELAM Producer
    participant Cm as ntoskrnl.exe<br/>Registry Subsystem<br/>(Cm Callbacks)

    rect rgb(240, 245, 255)
        Note over Elam,Events: wesp_elam.sys DriverEntry creates the section, 4 named events, and 5th unnamed shutdown event
        Note over Wesp,Cm: Stage 1: Boot Population & Event Synchronization Handshake
        Elam->>Events: Populate \\WespElamQueue (Shared Section during early boot)
        Wesp->>Events: Open Named Events (4):<br/>\\WespStarted<br/>\\WespElamStoppedCmWatch<br/>\\WespElamQueueDrained<br/>\\WespBootDoneReadingElamQueue
        Wesp->>Events: SetEvent(\\WespStarted)
        Events->>Elam: \\WespStarted Signaled
        Elam->>Events: SetEvent(\\WespElamStoppedCmWatch)
        Wesp->>Wesp: Store \\WespElamStoppedCmWatch handle for Cm callbacks (no thread wait)
    end

    rect rgb(255, 250, 240)
        Note over Wesp,Cm: Stage 2: Registry Callback Unblocking
        Events->>Cm: Signal ELAM Watch Stopped
        Note over Cm: Registry callbacks were blocked in<br/>wait_for_elam_cm_stop().<br/>Barrier clears, Cm callbacks proceed.
    end

    rect rgb(240, 255, 245)
        Note over Wesp,Cm: Stage 3: Boot Queue Drainage & Remapping
        Elam->>Events: SetEvent(\\WespElamQueueDrained) (during wesp_elam unload)
        Wesp->>Events: WaitForSingleObject(\\WespElamQueueDrained)
        Wesp->>Events: ZwOpenSection(\\WespElamQueue, SECTION_MAP_READ)
        Wesp->>Events: MmMapViewInSystemSpace(\\WespElamQueue)
        loop For Each Boot Event in Queue (Reverse / LIFO Injection)
            Wesp->>Wesp: Pre-Validate (abort entire drain if EventObjectId == 0 or kind >= 5)
            Wesp->>Wesp: Remap ElamEventObjectId via Per-Notification FNV-1a-64 Hash Table
            Wesp->>Wesp: Enqueue Asynchronous Notifications<br/>for Connected Clients
        end
        Wesp->>Events: SetEvent(\\WespBootDoneReadingElamQueue)
        Wesp->>Wesp: Set ELAM Drain Completion Flag (ExUnblockOnAddressPushLockEx) & Terminate
    end
```

The boot synchronization thread (`nt_types::system_thread::thread_entry`) opens the four named events, sets `\WespStarted`, stores `\WespElamStoppedCmWatch` for registry callbacks (without waiting on it), and waits on `\WespElamQueueDrained`. Partial open failure panics with an inconsistent-state message; total absence of all four events exits cleanly with status `0` after setting the ELAM drain completion flag and unblocking waiting Opcode 4 connects via `ExUnblockOnAddressPushLockEx`.

Once `\WespElamQueueDrained` signals, the thread calls `ZwOpenSection(\WespElamQueue, SECTION_MAP_READ)` and `MmMapViewInSystemSpace`. If opening the section fails, it skips the drain block, still signals `\WespBootDoneReadingElamQueue`, sets the completion flag, and terminates with status `0`. Otherwise, it validates the 64 MiB section (requiring a 32-byte header, 80-byte records, and 24-byte entries): encountering **any** object entry with `EventObjectId == 0` or wire `kind >= 5` during pre-validation aborts draining the **entire** section and discards all parsed boot notifications.

For valid sections, the thread remaps boot-time `EventObjectId`s into client-visible references using a per-notification FNV-1a-64 `hashbrown` table across the five wire object kinds (`0`–`4`). It iterates the parsed notification vector backward—injecting notifications into already-registered client event queues in reverse (**LIFO**) order—where client queues reject duplicate `NotificationId` values (out-code `26`). There is no replay for late-connecting clients: notifications without an openable target event queue are freed immediately.

#### Intercepted Registry Classes

The Configuration Manager callback (`CmRegisterCallbackEx`) monitors and enforces registry security policies, mapping `REG_NOTIFY_CLASS` values through a 31-slot jump table using official `wdm.h` numbering (post-operation classes start at 15 rather than interleaving with pre-operation classes).

| Class | Name | Counter Slot / Sparse ID | Event |
| :--- | :--- | :---: | :--- |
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

`RegNtPreSetInformationKey` (3), `RegNtPreQueryMultipleValueKey` (9), the legacy XP create and open classes (10 to 13), `RegNtPreKeyHandleClose` (14), and the flush classes (30 and 31) are not implemented; post-operation classes 18, 24, 25, 34–37, and 47–48 are likewise unimplemented. Modern Windows routes create and open operations exclusively through the `Ex` classes (26–29), bypassing non-`Ex` variants. Every pre-operation class checks both its typed counter slot and the wildcard in-flight counter; post-operation classes consume their correlation record instead, and class 40 (`RegNtCallbackObjectContextCleanup`) tears down tracking context without emitting telemetry.

All 15 pre-operation classes—including create-key (`7000`, class 26) and open-key (`7001`, class 28)—support blocking dispositions via per-class 5-entry (`0..4`) disposition tables with flag-guarded returns after `process_rules<T>` (see [Policy Enforcement, Disposition Tables, and Deny Flow](#policy-enforcement-disposition-tables-and-deny-flow) and [Operational Verification and Target Host Findings](#operational-verification-and-target-host-findings)).

#### Registry Execution Frame

Each registry callback executes within a standardized execution frame:

1. **Arming Gate Check**: Verifies global boot state byte equals `2`.
2. **ELAM Barrier Check**: Executes `wait_for_elam_cm_stop`. The thread waits on an internal synchronization event until the ELAM boot thread signals that early boot watch is complete.
3. **Thread Registration**: Calls `EventDispatcher::enter` to record thread execution context.
4. **Path Materialization (create and open only)**: Cases 26 and 28 resolve target paths via `to_full_path_tuple`. If a relative path is supplied with a parent key handle, the driver queries `CmCallbackGetKeyObjectIDEx` to resolve the root key name and concatenates it with the relative subkey name. Registry callbacks supply native NT paths directly (`wesp.sys` contains no `HKEY_*` strings and performs no DOS-to-NT prefix mapping). All other pre classes build object-based arguments (`RegistryKeyObjectArgument`).
5. **Security Descriptor Handling (lazy and class-specific)**: `query_security_descriptor` calls `ZwQuerySecurityObject` with `SecurityInformation 0xF`, retries up to 10 times on `STATUS_BUFFER_TOO_SMALL`, and runs lazily through `read_security_descriptor` on a freshly opened handle rather than the callback key handle. Callback-level security descriptor validation (DACL/SACL checks) runs only in cases 26, 27, 38, and 39, where `cm::callback::registry_callback` checks `SE_SELF_RELATIVE` (`0x8000`) and calls `RtlValidSecurityDescriptor` (`RtlValidRelativeSecurityDescriptor` is not imported) on caller-supplied descriptors from `Argument2`.
6. **Hive Restoration File Binding**: On `RegRestoreKey` and `RegSaveKey`, the driver references the target backup file handle using `ObReferenceObjectByHandle` for kernel file objects, packaging it into a `FileObjectArgument` to bind filesystem provenance to the registry event.

Case 40 (`RegNtCallbackObjectContextCleanup`) skips `wait_for_elam_cm_stop` and `EventDispatcher::enter`, checking only the arming gate.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Caller as Caller Process
    participant Cm as ntoskrnl.exe<br/>Configuration Manager<br/>(Registry Subsystem)
    participant Driver as wesp.sys<br/>Cm Callback
    participant Barrier as wesp.sys<br/>ELAM Barrier<br/>(wait_for_elam_cm_stop)
    participant Engine as wesp.sys<br/>Rule Engine<br/>(BDD & Dispatcher)
    participant Objects as ntoskrnl.exe<br/>Object & File Subsystems

    rect rgb(240, 245, 255)
        Caller->>Cm: RegRestoreKey(KeyHandle, BackupFileHandle, Flags)
        activate Cm

        Cm->>Driver: cm::callback::registry_callback_wesp(<br/>  RegNtPreRestoreKey, Argument2<br/>)
        activate Driver

        Driver->>Driver: Verify Lifecycle State == Armed (2)
        Driver->>Barrier: Check wait_for_elam_cm_stop()
        activate Barrier
        Barrier->>Barrier: Wait for readiness == 2 and ELAM stop
        Barrier-->>Driver: Barrier Cleared
        deactivate Barrier

        Driver->>Driver: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)

        Note over Driver: Restore uses object arguments (no path lookup)

        Driver->>Objects: ObReferenceObjectByHandle(<br/>  BackupFileHandle, Kernel File Object Type<br/>)
        activate Objects
        Objects-->>Driver: Target Backup FileObject
        deactivate Objects
        Driver->>Driver: Package FileObjectArgument & RegistryKeyObjectArgument

        Driver->>Engine: Evaluate RegRestoreKey rules and enqueue telemetry
        activate Engine
        Engine-->>Driver: Return action index (0..4 -> disposition status)
        deactivate Engine

        Driver->>Driver: Insert Correlation Entry into CorrelationTable
        Driver->>Driver: Drop ThreadTracker Guard (Pre-Op Exit)
        Driver-->>Cm: Return table NTSTATUS or STATUS_SUCCESS
        deactivate Driver
    end

    rect rgb(240, 255, 245)
        Cm->>Cm: Perform Hive Restoration I/O

        Cm->>Driver: cm::callback::registry_callback_wesp(<br/>  RegNtPostRestoreKey, Argument2<br/>)
        activate Driver
        Driver->>Driver: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)
        Driver->>Driver: get_post_correlation() (Consume-Once)
        Driver->>Objects: ObReferenceObjectByHandle(<br/>  BackupFileHandle, Kernel File Object Type<br/>)
        Driver->>Engine: Evaluate Rules for RegRestoreKey (post)
        Driver->>Driver: Drop ThreadTracker Guard (Post-Op Exit)
        Driver-->>Cm: Return STATUS_SUCCESS (Post-Operation)
        deactivate Driver

        Cm-->>Caller: Success (Hive Restored)
        deactivate Cm
    end
```

### Event Object Identity and Argument Resolution

To prevent user-mode clients from relying on unstable kernel virtual addresses, WESP manages a dual-table object identity model.

#### Universal Event Object Identification

Every monitored kernel entity is assigned a persistent 64-bit `EventObjectId` drawn from a monotonic counter. Ids are assigned upon first reference and remain valid until all strong and weak references clear.

The identity manager maintains a primary hash table indexed by `EventObjectId` and 14 secondary hash tables plus a direct-id path, covering 15 key categories:

- `Thread`: Keyed by thread pointer combined with thread creation timestamp.
- `Process`: Keyed by process pointer and start key.
- `Token`: Keyed by token pointer.
- `RegistryKey`: Keyed by canonical registry path.
- `RegistryKeyObject`: Keyed by the key object pointer; the `CmCallbackGetKeyObjectIDEx`-derived ID is captured (object context tagged `0x50534557`) and stored as the event-object identity payload.
- `FileObject`: Keyed by `FILE_OBJECT` pointer.
- `FileStream`: Keyed by stream identifier and volume identity.
- `File`: Keyed by 128-bit file ID and volume GUID.
- `Pipe`: Keyed by pipe stream identifier.
- `Mailslot`: Keyed by mailslot path.
- `Volume`: Keyed by volume GUID.
- `KtmTransaction`: Keyed by transaction GUID and volume instance.
- `Disk`: Keyed by disk device object pointer.
- `Desktop`: Keyed by desktop object pointer.
- `EventObject`: Direct reference to an existing `EventObjectId` (no key table; direct-id lookup).

#### Reference Counting and Table Entry Lifecycle

The object identity table implements a dual-stage reference model:

- **Weak Table References**: Entries in secondary key tables hold weak references. A weak reference ensures key lookups succeed without preventing object reclamation if the underlying kernel resource closes.
- **Strong References**: Returned to callers via `ensure_object`. As long as at least one strong reference exists, the event object remains active and linked to its client context pins.
- **Strong Zero Transition**: When the strong reference counter falls to zero, the driver unlinks the key from secondary tables, disconnects associated client context keys, and releases references to the underlying native executive object (`PEPROCESS`, `PETHREAD`, `PFILE_OBJECT`).
- **Weak Zero Transition**: When all weak references clear, the entry allocation is returned to the non-paged pool.

#### Thread Tracking and Correlation Infrastructure

The driver decouples pre-operation rule evaluation from post-operation processing via two dedicated tracking engines:

- **Current Thread Tracker (`ThreadTracker`)**: A dynamic open-addressed `hashbrown::HashMap` (FNV-1a hashing) keyed by `(ThreadId, ThreadCreateTime)` and preallocated for 256 initial entries (512 buckets / 448 growth slots, with a zero minimum-capacity floor). Upon callback entry, `EventDispatcher::enter` inserts the active thread (growing the table dynamically as needed) and returns a per-callback RAII guard that removes the thread on exit; if the key is already present, it returns an empty guard to prevent recursive re-entrancy. On guard drop, the table rehashes downward when occupancy falls below 25 percent and frees its backing allocation to zero capacity whenever the active-thread count returns to zero. The creation timestamp check prevents state collisions if a thread identifier is recycled during event processing.
- **Pre/Post Correlation Table (`CorrelationTable`)**: Tracks in-flight operations when pre-operation rules require post-operation telemetry, performing a consume-once removal on post-operation lookup. Each entry has a 200-byte lookup stride consisting of an 8-byte `EventId` followed by a 192-byte payload (`CorrelationTable::insert`). To bound memory usage, the table implements a two-generation swap at 1,024 entries, retiring older entries.
- **Post-Operation Client Tracking (`PostOperationClientMap`)**: An open-addressed table mapping client GUIDs to active post-operation interest states. Clients lacking post-operation interest for a specific event (indicated by sentinel state 2) are skipped during post-callback dispatch.

#### Lazy Resolution Architecture

WESP processes intercepted operations through a lazy argument resolution model that minimizes evaluation overhead. When an executive callback fires, the driver does not immediately extract all object metadata; instead, it constructs a lightweight event argument container holding borrowed pointers to kernel structures:

1. **Initial Borrow**: The callback captures native parameters (e.g., `PFLT_CALLBACK_DATA`, `FILE_OBJECT`, `IO_SECURITY_CONTEXT`).
2. **Identity Registration**: The argument resolves its identity through `ensure_event_object`, minting an `EventObjectId` if none exists.
3. **On-Demand Property Materialization**: Specific attributes (such as full paths, security descriptors, or process tokens) are materialized only when an active predicate rule queries that property.
4. **Result Packaging**: Accessors return a tagged result structure indicating whether the property is valid, uninitialized, or inaccessible, avoiding raw kernel null pointer dereferences.

Process-image attribution resolves each process's executable `FILE_OBJECT` through `ProcessArgument::image_file` (`PsReferenceProcessFilePointer`) and wraps it in a `FileStreamArgument`. This arm feeds the process-chain builders (`collect_process_chain` and per-event `NotificationBuilder` process-chain initialization helpers), attaching the executable path, signing level, and file identity of each ancestor process to every event.

#### Three-Level Filesystem Identity

Filesystem operations are categorized into three hierarchical argument types:

- **`FileObjectArgument`**: Represents the transient handle context. It captures the `FILE_OBJECT` pointer, associated minifilter instance, and the open flags word.
- **`FileStreamArgument`**: Represents an individual data stream within a file. It captures stream names, stream kinds, and alternate data streams (ADS).
- **`FileArgument`**: Represents the underlying physical file identity on disk. It captures the volume GUID and 128-bit file reference number (`FILE_ID_128`), ensuring rules match files across renames and handle closures.

#### Create-Path Metadata Containers

For filesystem creation, the driver extracts specialized metadata wrappers:

- **`AccessStateInfo`**: Captures security context data. It validates the relative security descriptor, captures a single token with impersonation preference (the client token field, falling back to the primary token field), and copies remaining desired access rights.
- **`IoOperationInfo`**: Captures operational attributes, distinguishing IRP-based I/O from Fast I/O, recording I/O priority hints, and preserving driver requestor modes.
- **`RemoteClientInfo`**: Captures network client attributes during SMB/NFS opens. If a remote open is detected, it validates and stores the caller network SID and transport address.

#### Comparand Resolution

The comparand resolver translates requested field identifiers into typed comparison values across all 46 active event types (45 runtime operational events plus event type `9000` for early-boot driver loads).

##### Core and Optional Resolver Arms

Each event type implements a monomorphized resolver trait supporting 13 core resolution arms and 3 optional arms:

- **Core Arms (Always Present)**:
  - `resolve_numeric`: Resolves 64-bit unsigned and signed integers.
  - `resolve_bool`: Resolves boolean flags.
  - `resolve_string`: Resolves Unicode character strings.
  - `resolve_string_list`: Resolves multi-string arrays.
  - `resolve_binary`: Resolves raw octet buffers.
  - `resolve_sid`: Resolves Windows Security Identifiers.
  - `resolve_path`: Resolves normalized NT namespace paths.
  - `resolve_token`: Resolves security token references.
  - `resolve_security_descriptor`: Resolves relative security descriptors.
  - `resolve_memory_address_basic`: Resolves virtual memory allocation descriptors.
  - `resolve_context_key`: Resolves client and event context keys.
  - `resolve_ea_list`: Resolves extended attribute chains.
  - `evaluate_at_parent_chain`: Traverses the process ancestry chain.
- **Optional Arms (Instantiated on 41 of 45 Runtime Event Monomorphs)**: The generic `ComparandResolver` trait instantiates each optional arm on 41 of the 45 runtime event monomorphs (retaining the arm where reachable and eliding 4 unused monomorphs per arm):
  - `resolve_byte_range`: Resolves file I/O and byte-range lock comparands (`2002`, `2003`, `3008`, `3009`, plus trait-generated monomorphs across filesystem, KTM, registry, and thread events; elided on `KtmTransactionRollback`, `RegEnumKey`, `RegRestoreKey`, and `ThreadTerminate`).
  - `resolve_ecp_list`: Resolves Extra Create Parameter lists on create-path events (`2000`, `2001`, plus trait-generated monomorphs; elided on `KtmTransactionRollback`, `RegEnumValueKey`, `RegRestoreKey`, and `ThreadStart`).
  - `resolve_ip_address`: Resolves remote-client IP address comparands on SMB/NFS file create and open events (`2000`, `2001`, plus trait-generated monomorphs; elided on `KtmTransactionRollback`, `RegEnumValueKey`, `RegSaveKey`, and `ThreadTerminate`).

#### Field Resolution Cache

To eliminate redundant extraction during complex rule evaluation, the resolver employs an open-addressed field cache (`FieldCache`):

- Keyed by a 32-bit field identifier combined with FNV-1a hashing.
- Memoizes derived values such as resolved process structures (`fetch_process`) and access masks.
- Field entries are consume-once within an evaluation cycle: the first fetch takes the entry, and a later same-field query re-materializes the value.

#### Comparand Transformation Operations

Numeric comparands (`ESP_INTEGER_COMPARISON`, 56 bytes) and numeric context-key updates (`ESP_CONTEXT_KEY_UPDATE_TYPE_MODIFY = 5`) support sequential 16-byte `ESP_NUMERICAL_TRANSFORM` operations (`{ +0 ESP_NUMERICAL_TRANSFORM_TYPE Type, +4 pad[4], +8 UINT64 Value }`). Public FFI enums in `esptypes.h` are 1-based (`1..9` and `1..11`), which `espclient.dll` translates to 0-based internal Rust discriminants (`0..8` and `0..10`) for `wesp.sys`:

- **Arithmetic Transform Operators (`ESP_NUMERICAL_TRANSFORM_TYPE` `1..5`, internal `0..4`)**: `1 = ADD` (internal `0`), `2 = SUBTRACT` (`1`), `3 = MULTIPLY` (`2`), `4 = DIVIDE` (`3`), and `5 = MODULO` (`4`). Arithmetic uses wrapping 64-bit semantics on overflow; `DIVIDE` and `MODULO` reject `Value == 0` at filter/context construction in `espclient.dll`.
- **Bitwise Transform Operators (`ESP_NUMERICAL_TRANSFORM_TYPE` `6..9`, internal `5..8`)**: `6 = BITWISE_AND` (`5`), `7 = BITWISE_OR` (`6`), `8 = BITWISE_XOR` (`7`), and `9 = BITWISE_NOT` (`8`, unary complement where `Value` is ignored).
- **Integer Comparison Operators (`ESP_INTEGER_COMPARISON_TYPE` `1..11`, internal `0..10`)**: `1 = EQUALS` (`0`), `2 = NOT_EQUALS` (`1`), `3 = LESS_THAN` (`2`), `4 = LESS_THAN_OR_EQUALS` (`3`), `5 = GREATER_THAN` (`4`), `6 = GREATER_THAN_OR_EQUALS` (`5`), `7 = ARE_ALL_FLAGS_SET` (`6`, `(lhs & rhs) == rhs`), `8 = ARE_ALL_FLAGS_CLEAR` (`7`, `(lhs & rhs) == 0`), `9 = IS_ANY_FLAG_SET` (`8`, `(lhs & rhs) != 0`), `10 = IS_ANY_FLAG_CLEAR` (`9`, `(lhs & rhs) != rhs`), and `11 = IS_IN_COLLECTION` (`10`, membership in `ESP_COLLECTION_TYPE_INTEGER`); internal operator `11` handles inclusive port/address range comparisons.
- **Width Scaling**: Division and modulo operators in `wesp.sys` dynamically select 32-bit or 64-bit unsigned division paths based on operand magnitude.

## Security, Authentication, and Access Control

### Layered Caller Authentication and Authorization

Caller authentication at connect time and message authorization at dispatch time traverse a five-gate chain in order:

| Gate | Check | Kernel `NTSTATUS` | User-Mode `HRESULT` |
| :---: | :--- | :--- | :--- |
| **A** | Port DACL (`FLT_PORT_ALL_ACCESS` for Administrators `S-1-5-32-544` and SYSTEM `S-1-5-18`) and default-Medium mandatory integrity on `\EspFilterPort` | `STATUS_ACCESS_DENIED` (`0xC0000022`) | `E_ACCESSDENIED` (`0x80070005`) |
| **B** | Readiness and ELAM barrier (Opcode `4` only blocks via `ExBlockOnAddressPushLock` on readiness `== 2` and ELAM drain completion; Opcodes `1, 2, 3, 5, 6` skip this wait) | Blocks until ready (Opcode `4`) | — |
| **C** | Connect-context framing, opcode parse, and cookie mint | `STATUS_INVALID_PARAMETER` (`0xC000000D`), `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`), `STATUS_NO_MEMORY` (`0xC0000017`) | `E_INVALIDARG` (`0x80070057`), `0x8007007A`, `E_OUTOFMEMORY` (`0x8007000E`) |
| **D** | Code-integrity query (`0x02` test-sign bit), primary-token `WESP://Permission` claim (`Permissions` `1` or `2`), retail `0x4D564900` / `(PsProtection & 0xF7) == 0x31` PPL audit, descriptor validation, and allowlist lookup (`ClientCollection`) | `STATUS_ACCESS_DENIED` (`0xC0000022`) on credential/PPL denial; `STATUS_NOT_FOUND` (`0xC0000225`) on allowlist miss | `E_ACCESSDENIED` (`0x80070005`); `0x80070490` (`ERROR_NOT_FOUND`) |
| **E** | Per-message cookie-role check, zero-copy wire parse, `ClientMessage::verify_capabilities == 8`, and per-property / rule-capability enforcement (Tier `1` permits 141 of 143 standard properties; `Process:22..23` and `0x80000000` `CONTEXT_KEY` IDs require Tier `0`) | `STATUS_ACCESS_DENIED` (`0xC0000022`) on capability denial; `STATUS_INVALID_PORT_HANDLE` (`0xC0000042`) on wrong cookie/role | `E_ACCESSDENIED` (`0x80070005`); `0x80070006` (`ERROR_INVALID_HANDLE`) |

Gate A and Gate D both reject unauthorized callers with kernel `STATUS_ACCESS_DENIED` (`0xC0000022`), which `FLTLIB.DLL` translates to user-mode `HRESULT` `0x80070005` (`E_ACCESSDENIED`); distinguishing a port-DACL/integrity refusal (Gate A) from a claim, `ClientId.Data1` discriminator, or PPL refusal (Gate D) requires checking caller privilege/integrity or driver ETW telemetry. By contrast, `STATUS_NOT_FOUND` (`0xC0000225` / `0x80070490`) confirms authentication passed and the client GUID is not registered, while `STATUS_INVALID_PORT_HANDLE` (`0xC0000042` / `0x80070006`) indicates a valid handle used with the wrong cookie type. Opcode `5` stops after Gate C without entering Gate D.

At Gate A, `\EspFilterPort` sits at the object-manager root with DACL `D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)` (`FltBuildDefaultSecurityDescriptor(0x1F0001)` for `FLT_PORT_ALL_ACCESS`, default owner/group `O:BA G:SY`, and no explicit SACL or mandatory label). Because the port is unlabeled, Windows applies default-Medium mandatory integrity, rejecting Low-IL callers with `0x80070005` while admitting Administrators and SYSTEM at Medium IL or higher. Empty connection contexts fail at Gate C framing with `0x80070057`.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Caller as External Process<br/>Connecting Caller
    participant Port as wesp.sys<br/>\\EspFilterPort<br/>(Connect Callback)
    participant Auth as wesp.sys<br/>Security Engine<br/>(wesp::server::connect)
    participant Token as ntoskrnl.exe<br/>Token & Process Context
    participant Policy as ntoskrnl.exe<br/>System Policy

    rect rgb(240, 245, 255)
        Caller->>Port: Connect Request (\\EspFilterPort)
        Port->>Auth: Evaluate Caller Credentials
    end
    rect rgb(245, 247, 250)
        Note over Auth,Policy: Code integrity, then the token
        Auth->>Policy: Query code integrity (8-byte buffer, test-sign bit 0x2)
        Auth->>Token: Query Primary Token Attributes<br/>(TokenSecurityAttributes, class 39)
        alt Attribute missing or malformed
            alt Test signing is on
                Auth->>Auth: Admit as full trust
            else Test signing is off
                Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
            end
        else Attribute well formed
            Auth->>Auth: Read permission from the second dword
        end
    end
    rect rgb(255, 250, 240)
        Note over Caller,Auth: Branch on queried test-signing state and Permissions
        alt Permission == 2 and test signing is off
            alt ClientId.Data1 == 0x4D564900
                Auth->>Token: One-byte ProcessProtectionInformation (0x3D) query
                alt (PsProtection & 0xF7) == 0x31
                    Auth->>Auth: Full trust
                else Query failed or byte mismatch
                    Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
                end
            else Any other discriminator
                Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
            end
        else Permission == 1 and test signing is off
            alt Discriminator == 0x4D564900
                Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
            else Any other discriminator
                Auth->>Auth: Restricted trust, no protection query
            end
        else Test signing is on and permission is 1 or 2
            Auth->>Auth: Admit that tier, skip discriminator and protection query
        else Unrecognized permission
            Auth-->>Caller: STATUS_INVALID_PARAMETER (0xC000000D)
        end
    end
    rect rgb(245, 247, 250)
        Note over Auth,Policy: Client Descriptor & Durable Allowlist
        Auth->>Auth: Validate GUID & String Lengths (<= 256 chars)
        Auth->>Auth: Check Altitude Uniqueness (RtlCompareAltitudes)
        Auth->>Policy: Commit Client Store (Tier 0 only; Tier 1 skips PersistedStore)
        Auth-->>Caller: Accept Connection (Connection Port Handle)
    end
    rect rgb(255, 245, 240)
        Note over Caller,Auth: Per-Message Capability Gate
        Caller->>Port: Send Client Message (Kinds 0-28)
        Port->>Auth: Verify Capabilities (Sentinel Code 8)
        alt Client State Tier >= Tier 2 OR Invalid Operation
            Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
        end
    end
    rect rgb(255, 250, 240)
        Note over Caller,Auth: Property Query Restrictions
        alt Client == Tier 1 (Restricted)
            Auth->>Auth: Validate Internal Property Tags (1..20 allowed, FFI Process:1..21)
            alt Process:22, Process:23, or ContextKey (0x80000000) Requested
                Auth-->>Caller: STATUS_ACCESS_DENIED (0xC0000022)
            end
        end
    end
    rect rgb(240, 255, 245)
        Note over Auth,Token: Trusted-Thread Binding
        Auth->>Token: Bind Context to Active Thread<br/>(register_trusted_thread)
        Auth->>Auth: Attribute Transactions to Thread Identity
    end
```

#### Connect-Time Authentication and Permission Tiers

`fltmgr::connect_callback` and `ClientManager::handle_connect_request` execute caller authentication in the following sequence:

1. **Readiness and ELAM Drain Wait (Opcode `4` Only)**: Only Opcode `4` (Event Queue connection) waits via `ExBlockOnAddressPushLock` on global readiness (`== 2`) and ELAM drain completion; Opcodes `1`, `2`, `3`, `5`, and `6` skip this wait.
2. **Optional Policy Key Probe and Opcode `5` Bypass**: Opcode `5` (Control Port) bypasses the policy probe, code-integrity query, token walk, and protection audit, minting Role `0` immediately. Every other connect opcode (`1`, `2`, `3`, `4`, `6`) issues a read-only probe of `\Registry\Machine\System\Wesp\Policy` (`OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_OPENLINK`, `0x340`) before authentication.
3. **Code Integrity Query**: Queries `ZwQuerySystemInformation(SystemCodeIntegrityInformation = 0x67)` (8-byte buffer) once per connect attempt to inspect `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`) prior to walking token attributes. On Build `10.0.29712.1013`, this test-signing fallback applies even when `CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED` (`0x400`) is active concurrently.
4. **Primary Token Claim Extraction (`WESP_CLAIMS_V1`)**: References the connecting process's primary token via `PsReferencePrimaryToken` (bypassing thread impersonation tokens), opens it with `TOKEN_QUERY`, queries `TokenSecurityAttributes` (class `39`), and searches `TOKEN_SECURITY_ATTRIBUTE_V1` records for `WESP://Permission` using the byte-length check `(Name.Length & 0xFFFE) == 0x22` (34 bytes, 17 UTF-16 code units, no NUL terminator). A well-formed attribute carries `ValueType == TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING` (`0x10`), at least 1 element of at least 16 bytes, `+0 UINT32 Version == 1`, and `+4 UINT32 Permissions` (`1 = Restricted`, `2 = Full`). CI policy and IFEO `WespPermissions` stamp kernel claim flags `0x41` (`TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE (0x01) | TOKEN_SECURITY_ATTRIBUTE_SYSTEM (0x40)`) along with `+8 DebugAttributes` (`1` on IFEO debug-tagged tokens, `0` on retail CI tokens) and `+12 Reserved`; Build `10.0.29712.1013` ignores `DebugAttributes`, `Reserved`, and `TOKEN_SECURITY_ATTRIBUTE_V1.Flags`, so child-process non-inheritance relies on the provisioner setting `0x01`.
5. **Tier, `0x4D564900` Discriminator, and `AM-PPL` Resolution**:
   - **Attribute absent or malformed**: Under `testsigning` (`0x02`), admits the caller at **Full Trust** (Tier `0`) without calling `ZwQueryInformationProcess`; under retail (`!testsigning`), returns `STATUS_ACCESS_DENIED` (`0xC0000022`).
   - **`Permissions == 2` (Full Trust)**: Under `testsigning`, admits at Tier `0` and skips the `0x4D564900` and `AM-PPL` checks. Under retail (`!testsigning`), enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`—requiring `ClientId.Data1 == 0x4D564900` (big-endian ASCII `"MVI\0"`) and a 1-byte `ProcessProtectionInformation` (`0x3D`) check passing `(PsProtection & 0xF7) == 0x31` (`PsProtectedSignerAntimalware = 3`, `PsProtectedTypeProtectedLight = 1`, admitting `0x31` and audit `0x39` with audit bit `0x08` masked out); any mismatch or query failure returns `STATUS_ACCESS_DENIED` (`0xC0000022`).
   - **`Permissions == 1` (Restricted Trust)**: Under `testsigning`, admits at Tier `1` (skipping the discriminator check). Under retail (`!testsigning`), rejects `ClientId.Data1 == 0x4D564900` with `STATUS_ACCESS_DENIED` (`0xC0000022`) and admits all other non-zero `ClientId` values at Tier `1` without a protection query.
   - **Any other `Permissions` value**: Returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) regardless of `testsigning`.
6. **Descriptor Validation, Allowlist, and Durable Store**: For Opcode `1` (`ClientManager::register`), validates `ClientId` (neither `GUID_NULL` nor all `0xFF`), `ClientName` (1 to 256 UTF-16 chars, non-`NULL`, non-unique), and `Altitude` (1 to 256 UTF-16 chars and unique under `RtlCompareAltitudes` for Tier `0`; ignored for Tier `1`, where `ClientObject::new` assigns `"0.<10-digit atomic counter>"`). Uniqueness is enforced on `ClientId` and `Altitude` only inside a dynamically growing `ClientCollection`. Tier `0` clients commit identity and persisted rules/queues/collections transactionally under `HKLM\SYSTEM\Wesp\PersistedStore` (`Clients`, `Rules`, `Collections`, `EventQueues` storing version-`0` TLV `REG_BINARY` blobs; `boot_id` resides under `HKLM\SYSTEM\Wesp\Boot`). Tier `1` registrations pass a null `ClientPersistedStore` handle and remain in-memory only without surviving reboot. For Opcodes `4` and `6`, `ConnectedClientProcesses::contains_client` verifies that the calling process already owns an active session for `ClientId`.

| Capability Dimension | Tier 0 (`Permissions = 2` / Full, or `29712` `testsigning` unattributed) | Tier 1 (`Permissions = 1` / Restricted) |
| :--- | :--- | :--- |
| Altitude & Persistence (`EspRegisterClient`) | Any valid arbitrary-precision decimal string (1–256 chars; `MpRtp` uses `"328000"`); persisted to `PersistedStore\Clients` | Caller altitude ignored (`ClientObject::new` auto-generates `"0.<10-digit atomic counter>"`); in-memory only (skips `ClientPersistedStore`) |
| Uniqueness & Capacity (`EspRegisterClient`) | Unique `ClientId` and `Altitude` (`ClientName` non-unique in `ClientManager::register`); dynamically growing `ClientCollection` | Same (`ClientId.Data1 != 0x4D564900` on retail) |
| Rule lifetimes (`ESP_RULE_LIFETIME`) | All `1..4` (`CLIENT_SESSION`, `BOOT_SESSION`, `PERSISTED`, `PERSISTED_EARLY_BOOT`) | `CLIENT_SESSION` (`1`) only (`Rule::build` rejects `BOOT_SESSION = 2`, `PERSISTED = 3`, and `PERSISTED_EARLY_BOOT = 4` with `STATUS_ACCESS_DENIED`) |
| Rule actions (`ESP_RULE_ACTION`) | All `1..9` (`NOTIFY`, `NOTIFY_ON_COMPLETION`, `NO_NOTIFY`, `IGNORE`, `BLOCK`, `ALLOW`, `MATCH_SUBRULES`, `CONTINUE_MATCHING_NEXT_RULE`, `CONTINUE_MATCHING_NEXT_SUBRULE`) | `1..4`, `7..9` (`BLOCK = 5` and `ALLOW = 6` rejected with error `67` / `E_ACCESSDENIED`) |
| Event modifications (`ESP_EVENT_MODIFY`) | All `0..4` (`NONE`, `OB_CREATE_HANDLE`, `OB_DUPLICATE_HANDLE`, `FO_CREATE`, `FS_QUERY_OPEN_FILE`) | `0` (`NONE`) only (`Rule::build` rejects all four non-zero modification types `1..4` with denial code `3` -> `STATUS_ACCESS_DENIED`) |
| Object references (`EspCreate*Reference*`) | All 16 reference-creation exports allowed (`Wire Tag 3`) | Rejected (`STATUS_ACCESS_DENIED`; notification `ESP_EVENT_OBJECT` views only) |
| Property filters & queries (143 + 16 `CONTEXT_KEY`) | All 143 standard properties + `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` across all 16 families | 141 standard properties (`Process:1..21` allowed; only `Process:22`, `Process:23`, and `0x80000000` `CONTEXT_KEY` IDs denied) |
| Context key set / update / enumerate | Allowed (dynamically growing hash tables bounded by kernel pool; `1 = CLIENT_SESSION` or `2 = BOOT_SESSION` lifetime) | Set/update/query rejected across rules, direct APIs, and property queries |
| Collection & Queue lifetimes (`Wire Tags 17, 25`) | All lifetimes (`CLIENT_SESSION`, `BOOT_SESSION`, `PERSISTED`) | `CLIENT_SESSION` (`0`) only (`BOOT_SESSION` / `PERSISTED` rejected with denial code `5`) |

#### Per-Message Capability Gate (`ClientMessage::verify_capabilities`)

Every `FilterSendMessage` request on Role `1` passes through `ClientMessage::verify_capabilities`, which switches on the internal message discriminant. Dispatch proceeds only on permit sentinel **`8`**; any denial code (`1`, `5`, `6`, `7`) frees decoded heap structures and rejects the message with `STATUS_ACCESS_DENIED` (`0xC0000022`).

| Session State / Internal Discriminant | Wire Tag(s) | Operation | Gate Decision |
| :--- | :---: | :--- | :--- |
| Session tier `> 1` (disconnected / unregistering) | Any | Any Role `1` message | Returns denial code `1` (never dispatched). |
| Discriminants `1`, `11` | `1`, `14` | Event-object / client context-key update | Tier `0`: permit (`8`). Tier `1`: deny (`6`). |
| Discriminant `3` | `3` | Event object reference creation | Tier `0`: permit (`8`). Tier `1`: deny (`7`). |
| Discriminants `14`, `22` | `17`, `25` | Create Collection / Create Event Queue | Tier `0`: permit (`8`) for all lifetimes. Tier `1`: permit (`8`) only when `Lifetime == 0` (`CLIENT_SESSION`); reject `BOOT_SESSION` (`1`) and `PERSISTED` (`2`) with denial code `5`. |
| Discriminant `6` | `6` | Property query (`OwnedPropertyQuery`) | Non-empty queries delegate to `CapabilityTier::verify_property_query` (allowing Tier `1` on internal tags `1..20` and denying `0` and `>= 21`; wire selector `15` `Desktop` maps to internal discriminant `14` and passes through this gate). Empty (`property_count == 0`) queries encode as `Option::None` (internal discriminant `15`), pass the gate, and fail execution with `0xC000000D`. |
| All other Role `1` discriminants | `0, 4, 5, 10..13, 15, 16, 18..21, 23, 24, 26, 27` | Rules, queries, enumerations, closes, clears | Permit (`8`) at message gate (further rule-level checks such as Tier `1` `CLIENT_SESSION`-only `Lifetime` and `EventModify == 0` run in `Rule::build`). |

#### Per-Property Query and Rule Restriction (`Process:1..21` Tier 1 Parity)

In `espclient.dll`, `ProcessPropertyQuery::new` translates public FFI property IDs into internal tags evaluated by `wesp.sys` (`CapabilityTier::verify_property_query` for live queries and `CapabilityTier::thread_has_restricted_property` for embedded `ESP_PROCESS_CONFIG` / `ESP_THREAD_CONFIG` property arrays):

| Public FFI Property ID | Internal Tag Mapping | Tier 1 Access |
| :--- | :--- | :--- |
| `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`0x80000000 \| key`) | Internal tag `0` | Denied (Tier `0` only) |
| Standard properties across all 16 families (`Process:1..19` and all non-Process properties) | Internal tags `1..19` | Permitted |
| `Process:20` (`IMAGE_FILE_NT_PATH`), `Process:21` (`IMAGE_FILE_DOS_PATH`) | `{tag = 20, fmt = 0}` and `{tag = 20, fmt = 1}` | Permitted |
| `Process:22` (`IS_WESP_CLIENT`), `Process:23` (`IS_WESP_CLIENT_SELF`) | Internal tags `21` and `22` | Denied (Tier `0` only) |

Because both kernel gates accept internal tags `1..20` and reject `0` and `>= 21`, Tier `1` clients can query and filter 141 of the 143 standard properties (including both NT and DOS process image paths), while `Process:22`, `Process:23`, and all 16 `0x80000000` context-key macros require Tier `0`.

#### Trusted-Thread Binding

For administrative mutations and registry persistence, `InternalClient::register_trusted_thread` resolves the calling thread via `PsGetCurrentThreadId`, `PsLookupThreadByThreadId`, and `EventObjectManager::ensure_thread`, attaching internal context key `1` (value `1`) to that thread's event object; the key is removed automatically when `TrustedThreadGuard` drops. This mechanism tags administrative threads for internal attribution rather than acting as an access-control gate.

#### Privilege Requirements for Token Stamping

Because `WESP://Permission` is a token security attribute, user-mode applications cannot stamp it onto a token via `NtSetInformationToken` (`TokenSecurityAttributes = 39`) without `SeTcbPrivilege`:

- **Administrator Context (without `SeTcbPrivilege`)**: Returns `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`).
- **`NT AUTHORITY\SYSTEM` Context (with `SeTcbPrivilege`)**: Succeeds (`STATUS_SUCCESS`).

#### Three Meanings of Capability

The platform uses the term *capability* in three distinct senses: connection capabilities, event capabilities, and filtering capabilities.

| Term | Mechanism / Enforcement Point | Scope Determined |
| :--- | :--- | :--- |
| Connect or session capability | Claim and tier checks at connect (Gates A through D) plus `verify_capabilities` on Role `1` (Gate E) | Which cookie types, wire message kinds, and Tier `0`-only operations the caller process may invoke |
| Event capability (`ESP_EVENT_CAPABILITIES`) | 12-byte `{type, caps, extra}` static metadata record queried over `\EspFilterPort` (`EspGetEventCapabilities`, Wire Tag `10` / discriminant `7`; not intersected with client tier) and enforced during `Rule::build` / `RuleAction::from_incoming` | Which static actions (`0x01 = MONITOR`, `0x02 = BLOCK`, `0x04 = ALLOW`, `0x08 = NOTIFY_ON_COMPLETION`, `0x10 = MODIFY`) an event declares |
| Filtering capability (Filter Manager sense) | `FLT_REGISTRATION` at boot | Which IRP major functions the minifilter intercepts |

Connect capabilities are enforced on `\EspFilterPort`, event capabilities are queried over `\EspFilterPort` and enforced at rule installation, and filtering capabilities are an install-time Filter Manager registration contract.

### Trust Boundaries, Attack Vantages, and Capability Model

The authorization model defines five hard trust boundaries separating caller processes, port channels, kernel parsers, durable registry state, and asynchronous notification consumers.

#### Boundary Inventory

- **Boundary 1 (Process to Port)**: Any local process can attempt `FilterConnectCommunicationPort` on `\EspFilterPort`. The port DACL restricts openers to `Administrators` and `SYSTEM` at Medium+ integrity, and the connect callback queries code integrity, `WESP://Permission`, `0x4D564900`, and `AM-PPL`.
- **Boundary 2 (Connection to Message Dispatch)**: Every `FilterSendMessage` request passes `verify_capabilities`, requiring sentinel `8` based on kernel-held session tier state.
- **Boundary 3 (User Buffers to Kernel Parsers)**: Request buffers are probed via `ProbeForRead`, checked with overflow-safe arithmetic (`is_mul_ok`), copied into kernel memory, and validated via `zerocopy` `is_bit_valid` predicates.
- **Boundary 4 (Session to Durable State)**: Registry persistence (Tier `0` only) executes inside KTM transactions under `SYSTEM`-only DACLs (`HKLM\SYSTEM\Wesp\PersistedStore`), enforcing `ClientId` and altitude-uniqueness invariants.
- **Boundary 5 (Driver to Consumer, Reverse Direction)**: `FltSendMessage` uses no synchronous reply channel and `FilterReplyMessage` is absent; user-mode consumers cannot stall kernel I/O.

#### Vantage Analysis

| Attacker Position | Reachable Surface | Governing Checks | Residual Capability |
| :--- | :--- | :--- | :--- |
| Unprivileged local process, retail host | Port connect attempt only | Port DACL (`BA` / `SY` only) refuses at Gate A before driver callback | None (`0x80070005`) |
| Administrator without `SeTcbPrivilege`, retail host | Opcode 5 read-only client discovery | Cannot self-stamp `WESP://Permission` (`0xC0000061`; see [Privilege Requirements for Token Stamping](#privilege-requirements-for-token-stamping)); lacks Artifact Signing EKU | Read-only client enumeration (`Kinds 7, 8, 9`); session/register denied |
| Test-signed `/INTEGRITYCHECK` process with IFEO `WespPermissions` (Build `.9818+`, `10D`) or `testsigning` (`29712.1013`) | Tier 1 or Tier 0 surface | Requires Secure Boot off and `testsigning` on (plus HVCI off for `.9818+` IFEO hook) | Full laboratory control matching assigned `Permissions` tier |
| Restricted-tier client (`Permissions = 1`, non-PPL) | Role 1 `CLIENT_SESSION` monitoring only | Tier 1 capability table restrictions (see [Connect-Time Authentication and Permission Tiers](#connect-time-authentication-and-permission-tiers)) | `CLIENT_SESSION` monitoring rules, `CLIENT_SESSION` collections/queues, and 141 standard property queries |
| Full-trust client (`Permissions = 2` + `0x4D564900` + `AM-PPL`) | Complete WESP API surface | Sentinel gate and fail-closed `zerocopy` / `EventConfig` validation | Full Tier 0 surface: enforcement (33 `BLOCK` events, `ALLOW`, all 4 `ESP_EVENT_MODIFY` types), object references, context keys, and all 143 + `CONTEXT_KEY` properties |

#### Design Observations

- **Load arming and connect authentication use independent checks**: `DriverEntry` checks safe mode and Velocity feature `54098957` (`(flags & 0x30) == 0x10` aborts with `0xC00000BB`), whereas `ClientManager::handle_connect_request` queries `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`) on each connect.
- **Session connect requires prior registration**: `EspConnectClient` (Opcode 3) performs `find_by_id` and returns `STATUS_NOT_FOUND` (`0xC0000225` / `0x80070490`) for unregistered GUIDs, distinct from `STATUS_ACCESS_DENIED` (`0xC0000022` / `0x80070005`) on credential failure.
- **Onboarding skew between `.9818+` and `29712.1013`**: October 2026 (`10D`, `.9818+`) builds provision `WESP_CLAIMS_V1` via retail CI policy `{60fd87f8-4593-44a0-91b0-2e0da022f248}` or IFEO `WespPermissions`, whereas Build `10.0.29712.1013` relies on its `testsigning` Tier 0 fallback or `SYSTEM` `NtSetInformationToken` stamping.
- **Enforcement never waits on user mode**: Omitting `FilterReplyMessage` and pended I/O completion eliminates user-mode hang and paging-deadlock hazards; all enforcement compiles ahead of time into in-kernel ROBDD graphs (see [Binary Decision Diagram (BDD) Acceleration](#binary-decision-diagram-bdd-acceleration)).
- **Telemetry loss is preferred over I/O backpressure**: Queue saturation drops notifications with `STATUS_QUOTA_EXCEEDED` (`0xC0000044`) and signals `ESP_EVENT_QUEUE_STATE_FULL` (`1`) rather than stalling monitored threads.

## Rule Engine and In-Kernel Policy Enforcement

### Rule, Filter, and ROBDD Decision Engine

`espclient.dll` compiles boolean predicate trees into Reduced Ordered Binary Decision Diagrams (ROBDDs) during `EspUpdateRules`, and `wesp.sys` evaluates those compiled graphs iteratively inside kernel callbacks.

#### How the Pieces Connect

The control plane and the telemetry plane share one client session, while the data plane evaluates rules without waiting for user mode. Filters and actions execute in-kernel when an event fires; live property queries (optionally preceded by local support probes) and object-reference promotions run out-of-band in user mode after a notification arrives:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#eef2ff', 'primaryTextColor': '#1e1b4b', 'primaryBorderColor': '#4f46e5', 'lineColor': '#475569', 'textColor': '#1e293b', 'edgeLabelBackground': '#fef3c7'}, 'themeCSS': '.node rect, .node polygon { fill: #eef2ff !important; stroke: #4f46e5 !important; } .node text { fill: #1e1b4b !important; } .edgeLabel { color: #1e293b !important; background-color: #fef3c7 !important; } svg { background-color: #ffffff !important; }'}}%%
flowchart TD
    session[Client session] --> queue[Event queue]
    session --> collections[Named collections]
    collections --> leaf[Typed filter leaves]
    leaf --> tree[Combinator tree]
    tree --> rule[Rule descriptor]
    queue --> rule
    rule --> update[Rule update batch]
    update --> kernel[Kernel rule table]
    kernel --> match{Predicate holds}
    match -->|notify| notif[Notification on queue]
    match -->|enforce| disposition[In-path disposition]
    notif --> decode[Decode event fields]
    decode --> view[Non-owning view]
    view --> refs[Object references]
    support[Support probes] --> query[Typed property query]
    view --> query
    refs --> context[Context keys]
```

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Rule Engine Client
participant BDD as espclient.dll<br/>RuleBddBuilder<br/>(espclient_rs)
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Filter Manager)
participant Driver as wesp.sys<br/>RuleTable Manager
participant Store as ntoskrnl.exe<br/>Registry Store

    rect rgb(240, 245, 255)
        App->>Client: EspCreateFilter(ComparisonType, Comparison, &Filter)
        Client->>Client: Allocate Esp::Filter Handle
        App->>Client: EspCreateAndFilter(FilterA, FilterB, &Composite)
        Client->>Client: Create Composite (Inherits Left Type)
        App->>Client: EspCreateRule(Descriptor, &RuleHandle)
        activate Client
        Client-->>App: Rule Handle Ready
        deactivate Client
        App->>Client: EspUpdateRules(ClientHandle, Flags, Count, Entries)
        activate Client
        Client->>BDD: RuleBddBuilder::add_filter() (in EspRsSendUpdateRules)
        activate BDD
        BDD->>BDD: Compile Predicate to BddNode
        BDD->>BDD: Hash-Consing Unique Table Lookup (FNV-1a)
        BDD->>BDD: Bdd::apply() (Table Insertion & Hashing)
        BDD-->>Client: Serialized BDD Buckets
        deactivate BDD
        Client->>Port: FilterSendMessage(<br/>  Kind 0: RuleUpdate Batch<br/>  (Array of RuleUpdate Records)<br/>)
        activate Port
        Port->>Driver: ClientManager::update_rules_for()
        activate Driver
        Driver->>Driver: Ingest RuleUpdate Records (Stage ClientRuleCollection)
        Driver->>Driver: RuleTable::insert(RuleGuid, Replace)<br/>finalize_subrules() & OrderGroupedRules::insert_or_replace(OrderKey)
        Driver->>Store: Persist Rules to Registry (ZwCreateRegistryTransaction -> ZwCommitRegistryTransaction)
        Driver->>Driver: ClientRulesInner::replace_rules() (Swap Live Rule Collection)
        Driver->>Driver: Update Per-Event Type Client Counters (0-46)
        Driver-->>Port: Success (0-byte reply)
        deactivate Driver
        Port-->>Client: Success
        deactivate Port
        Client-->>App: Rules Active in Kernel
        deactivate Client
    end
```

#### Rule Definition and Action Model

Each rule in `espclient.h` and `esptypes.h` is constructed in user mode via `EspCreateRule(const ESP_RULE_DESCRIPTOR* RuleDescriptor, ESP_RULE* Rule)` (`espclient.dll` `EspRsCreateRule`) from a 1,128-byte (`0x468`-byte) `ESP_RULE_DESCRIPTOR` structure:

| Byte Offset | Size | `ESP_RULE_DESCRIPTOR` Field | Type | Binary and SDK Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `+0` | 16B | `RuleId` | `GUID` | Rule identifier; `GUID_NULL` instructs `espclient.dll` to generate a random `GUID` via `UuidCreate` (accepting both `RPC_S_OK` `0` and `RPC_S_UUID_LOCAL_ONLY` `1824`). |
| `+16` | 8B | `OrderGroup` | `UINT64` | Ascending intra-client evaluation precedence (ignored on subrules). Ties preserve insertion order in `wesp.sys`, though SDK ordering is unspecified. |
| `+24` | 4B | `Lifetime` | `ESP_RULE_LIFETIME` | `1 = CLIENT_SESSION` (removed on disconnect), `2 = BOOT_SESSION` (until reboot), `3 = PERSISTED` (survives reboot), `4 = PERSISTED_EARLY_BOOT` (ELAM early-boot active; restricted to `7000..7014` without `FileConfig` and `9000` with a persisted queue). Value `0` fails in `EspRsCreateRule` (tag `91`, `0x80070057`); Tier `1` is limited to `1` in `Rule::build`. |
| `+28` | 4B | `RuleFlags` | `ESP_RULE_FLAGS` | Bitmask: `0x0 = ESP_RULE_FLAGS_NONE`, `0x1 = ESP_RULE_FLAGS_DISABLED` (installed in disabled state), `0x2 = ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION` (arms `PostOperationClientMap` on pre-operation match so a completion rule of the same client can fire). Copied by `EspRsCreateRule` without client-side mask validation. |
| `+32` | 4B | `EventType` | `ESP_EVENT_TYPE` | Sparse active event ID (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`); bytes `+36..+39` are 4 bytes of alignment padding. |
| `+40` | 64B | `RuleConfig.EventConfig` | `ESP_EVENT_CONFIG` | `+40 Filter`, `+48 ContextConfig` (16B: `+48 UpdatesCount`, `+56 Updates`), `+64 PropertiesCount`, `+72 Properties`, `+80 BindingsCount`, `+88 Bindings`, `+96 EventTypeConfig` (`const void*` to `ESP_<EVENT>_CONFIG` or `NULL`); unlike `ESP_<OBJECT>_CONFIG`, `ESP_EVENT_CONFIG` has no `IncludeInNotification` field. |
| `+104` | 56B | `RuleConfig.ClientConfig` | `ESP_CLIENT_CONFIG` | `+104 Filter`, `+112 ContextConfig` (16B), `+128 PropertiesCount`, `+136 Properties`, `+144 BindingsCount`, `+152 Bindings`. |
| `+160` | 520B | `RuleConfig.CurrentThreadConfig` | `ESP_THREAD_CONFIG` | Configuration and filter over `PsGetCurrentThread`. |
| `+680` | 392B | `RuleConfig.CurrentProcessConfig` | `ESP_PROCESS_CONFIG` | Configuration and filter over `PsGetCurrentProcess`. |
| `+1072` | 16B | `RuleConfig.ExtensionsCount` (`+1072`, 4B + 4B pad) / `Extensions` (`+1080`, 8B) | `UINT32` + `const ESP_RULE_CONFIG_EXTENSION*` | Reserved rule-configuration extension array (`ESP_RULE_CONFIG_EXTENSION_TYPE_NONE = 0`); `EspRsCreateRule` ignores `ExtensionsCount` and `Extensions` on Build `10.0.29712.1013`. |
| `+1088` | 16B | `EventModify` | `ESP_EVENT_MODIFY` | `+1088 Type` (`ESP_EVENT_MODIFY_TYPE` `0..4`), `+1092 DataSize` (`UINT32`), `+1096 Data` (`const void*`). |
| `+1104` | 4B | `Action` | `ESP_RULE_ACTION` | Public action selector `1..9` (`0` rejected with tag `90`, `>= 10` rejected with tag `88`); bytes `+1108..+1111` are 4 bytes of alignment padding. |
| `+1112` | 16B | `u` | Action union | Action-dependent tail across `+1112..+1127` (`Notify`, `NotifyOnCompletion`, `Allow`, `Block`, or `MatchSubrules`). |

Within `wesp.sys`, `OrderGroupedRules` stores each `OrderGroup` in a `Vec` preserving insertion order (in-place replacement on matching `RuleId`, `Vec::push` for new rules, left-shift on removal), evaluated sequentially (`0..len-1`) in `RuleEngine::process_event_internal`. On `9000` (`ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`), `wesp.sys` requires `Lifetime = 4` (`ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT`) and a persisted `ESP_EVENT_QUEUE` (`Lifetime = 3`) whenever a queue is bound; session-scoped lifetimes (`1..2`) on `9000` fail validation with `E_INVALIDARG` (`0x80070057`).

The 9 public `ESP_RULE_ACTION` enumerators (`1..9` in `esptypes.h`) and one kernel-internal variant (`ForceAllow`) map across FFI, wire, and in-kernel state as follows:

| `ESP_RULE_ACTION` | Wire Tag | Kernel Variant | Descriptor Tail `u` (`+1112..+1127`) | Required Capability / Tier | Operational Semantics |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `1 = ESP_RULE_ACTION_NOTIFY` | `0` | `2` | `+1112 u.Notify.AsyncEventQueue` (non-`NULL`) | `MONITOR` (`0x01`), Tier 0/1 | Enqueues an asynchronous notification on `AsyncEventQueue`, applies `EventModify` and context updates, and stops top-level rule evaluation for the current client. |
| `2 = ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `1` | `3` | `+1112 u.NotifyOnCompletion.AsyncEventQueue` (non-`NULL`) | `NOTIFY_ON_COMPLETION` (`0x08`), Tier 0/1 | Fires at post-operation completion only if a pre-operation rule of the **same client** matched the operation with `RuleFlags` bit `0x2` (`ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION`) set in `PostOperationClientMap`. |
| `3 = ESP_RULE_ACTION_NO_NOTIFY` | `6` | `8` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Applies context-key updates, property bindings, and `EventModify` without enqueuing a notification, then ends top-level evaluation for the current client. |
| `4 = ESP_RULE_ACTION_IGNORE` | `2` | `4` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Skips context-key updates and notification queuing and stops top-level evaluation for the current client (used for trusted-process exclusions), while still applying `EventModify` and arming `PostOperationClientMap` if `EventModify` or `RuleFlags & 0x2` are present. |
| `5 = ESP_RULE_ACTION_BLOCK` | `3` | `5` | `+1112 u.Block.Reason` (`1..5`), `+1120 u.Block.AsyncEventQueue` (optional) | `BLOCK` (`0x02`), Tier 0 (`Full`) | Blocks the operation in-kernel (`Reason 1..3` on runtime events; `Reason 4..5` on `9000`), optionally enqueues a block notification when `AsyncEventQueue != NULL`, and stops evaluation across **all** clients. Pure `BLOCK` rules use `EventModify.Type == 0` (see [Interaction Between BLOCK and EventModify](#interaction-between-block-and-eventmodify) for `2000` interaction). |
| `6 = ESP_RULE_ACTION_ALLOW` | `4` | `6` | `+1112 u.Allow.AsyncEventQueue` (optional) | `ALLOW` (`0x04`), Tier 0 (`Full`) | Explicitly exempts the operation from blocking by subsequent rules of the **current client** (lower-altitude clients still evaluate and may block), with optional notification on `AsyncEventQueue`. MSDN scopes `ALLOW` to `9000`, whereas Build `29712.1013` `wesp.sys` `RuleAction::from_incoming` omits the `0x04` check and accepts `ALLOW` across all 46 events at Tier 0. |
| `7 = ESP_RULE_ACTION_MATCH_SUBRULES` | `7` | `0` | `+1112 u.MatchSubrules.SubrulesCount` (`>= 1`), `+1120 u.MatchSubrules.Subrules` (`const ESP_RULE*`) | `MONITOR` (`0x01`), Tier 0/1 | Evaluates child `Subrules` in array order (`SubrulesCount == 0` fails in `espclient.dll`). Subrules must share `EventType` with the parent, cannot be submitted as top-level `ADD` rules, and finalize in `wesp.sys` via `RuleTable::finalize_subrules`. |
| `8 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `5` | `7` | Unused (non-queue in `EspRsCreateRule` and `RuleAction::from_incoming`) | `MONITOR` (`0x01`), Tier 0/1 | Applies context-key updates, property bindings, `EventModify`, and `0x2` completion opt-in without taking a queue handle, then continues evaluating subsequent top-level rules of the same client. |
| `9 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `8` | `10` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Valid only inside a child subrule (top-level rules with `Action = 9` are rejected by `wesp.sys` rule validation); applies context updates and continues to the next sibling in the parent `Subrules` array. |
| *(Kernel-internal `ForceAllow`)* | `9` *(rejected on wire)* | `11` | Kernel-internal only | Tier 0 (`Full`) | Unreachable over user-mode wire frames (`ReadIntoType::read_type` rejects wire actions `> 8`) and `EspRsCreateRule` (`1..9` only); `Rule::to_persisted` panics on variant `11`, preventing registry persistence. |

`u.Block.Reason` (`+1112`, 1-based `ESP_BLOCK_REASON` `1..5` decremented to 0-based wire indices `0..4`) partitions by event family: `1..3` apply to runtime `0x02` events (`!= 9000`) and `4..5` apply exclusively to `9000` (`BOOT_LOAD_DRIVER`), with cross-family mismatches failing in `RuleAction::from_incoming` with error tag `46` (see [Unified 5-Status Disposition Codes](#unified-5-status-disposition-codes) for exact `NTSTATUS`, `HRESULT`, and `BDCB_CLASSIFICATION` mappings).

#### Functional Filter Type Space (Types 1 to 18)

`espclient.h` declares **22** filter functions: `EspCloseFilter`, **4** boolean combinators (`EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `EspCreateNotFilter`), **1** untyped value-filter constructor `EspCreateFilter(ComparisonType, Comparison, &Filter)`, and **16** typed object-property constructors `EspCreate<Object>Filter(PropertyId, ComparisonType, Comparison, &Filter)`. Internally, `Esp::Details::CreateFilterInternal` maps 18 public filter-type numbers (`1..18`) onto 18 FFI descriptor kinds (`1..18`) consumed by `Filter::new` in `espclient_rs`:

| Public `FilterType` | Public Constructor Export (`espclient.h`) | FFI Descriptor Kind | Target Domain / Schema Family |
| :---: | :--- | :---: | :--- |
| `1` | `EspCreateFilter(ComparisonType, Comparison, &Filter)` | `3` | Untyped value/field filter (`PropertyId == 0`; bound to `ESP_*_CONFIG.Filter` slots including `ESP_PATH_CONFIG`) |
| `2` | `EspCreateClientFilter` | `2` | `Client` (`ESP_CLIENT_PROPERTY_ID`, 1 property + `CONTEXT_KEY`) |
| `3` | `EspCreateEventFilter` | `1` | `Event` (`ESP_EVENT_PROPERTY_ID`, 3 properties + `CONTEXT_KEY`) |
| `4` | `EspCreateThreadFilter` | `4` | `Thread` (`ESP_THREAD_PROPERTY_ID`, 11 properties + `CONTEXT_KEY`) |
| `5` | `EspCreateProcessFilter` | `5` | `Process` (`ESP_PROCESS_PROPERTY_ID`, 23 properties + `CONTEXT_KEY`) |
| `6` | `EspCreateFileFilter` | `7` | `File` (`ESP_FILE_PROPERTY_ID`, 18 properties + `CONTEXT_KEY`) |
| `7` | `EspCreateFileObjectFilter` | `8` | `FileObject` (`ESP_FILE_OBJECT_PROPERTY_ID`, 28 properties + `CONTEXT_KEY`) |
| `8` | `EspCreateFileStreamFilter` | `6` | `FileStream` (`ESP_FILE_STREAM_PROPERTY_ID`, 4 properties + `CONTEXT_KEY`) |
| `9` | `EspCreateVolumeFilter` | `9` | `Volume` (`ESP_VOLUME_PROPERTY_ID`, 16 properties + `CONTEXT_KEY`) |
| `10` | `EspCreateDiskFilter` | `10` | `Disk` (`ESP_DISK_PROPERTY_ID`, 13 properties + `CONTEXT_KEY`) |
| `11` | `EspCreateRegistryKeyFilter` | `11` | `RegistryKey` (`ESP_REGISTRY_KEY_PROPERTY_ID`, 4 properties + `CONTEXT_KEY`) |
| `12` | `EspCreateRegistryKeyObjectFilter` | `12` | `RegistryKeyObject` (`ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `13` | *(Unexported in `espclient.dll`)* | `13` | Internal `NetworkConnectionFilterDescriptor` (`try_from_bytes` and `EspRsIsPropertyTypeSupported` case `13` for property IDs `1..14` present; no `EspCreateNetworkFilter` export) |
| `14` | `EspCreateDesktopFilter` | `14` | `Desktop` (`ESP_DESKTOP_PROPERTY_ID`, 1 property + `CONTEXT_KEY`) |
| `15` | `EspCreateKtmTransactionFilter` | `15` | `KtmTransaction` (`ESP_KTM_TRANSACTION_PROPERTY_ID`, 3 properties + `CONTEXT_KEY`) |
| `16` | `EspCreatePipeFilter` | `16` | `Pipe` (`ESP_PIPE_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `17` | `EspCreateMailslotFilter` | `17` | `Mailslot` (`ESP_MAILSLOT_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `18` | `EspCreateTokenFilter` | `18` | `Token` (`ESP_TOKEN_PROPERTY_ID`, 12 properties + `CONTEXT_KEY`; `Token:1` returns `E_NOTIMPL` `0x80004001` as a filter) |

Public filter types `1`, `3`, `6`, `7`, and `8` permute into FFI descriptor kinds `3`, `1`, `7`, `8`, and `6`, while all other filter types maintain identity mapping. Filter constructors reject mismatched `(PropertyId, ComparisonType)` pairs with `E_INVALIDARG` before any kernel round trip. `ESP_COMPARISON_TYPE_PATH` (`14`) is accepted only on untyped `EspCreateFilter` (`PropertyId == 0`) for `ESP_PATH_CONFIG` fields and never on typed object-property constructors. Conversely, `ESP_COMPARISON_TYPE_CONTEXT_KEY` (`1`) requires a typed `EspCreate<Object>Filter` call with `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`0x80000000U | ((UINT32)(key) & 0x7FFFFFFFU)`, full 31-bit key space) and is rejected on `EspCreateFilter`.

#### Complete 18-Variant `ESP_COMPARISON_TYPE` Reference

Every `ESP_COMPARISON_TYPE` discriminant (`1..18` in `esptypes.h`) matches `espclient.dll` `ComparisonFilterDescriptor::try_from_bytes` in exact discriminant order, field layout, and byte size:

| ID | `ESP_COMPARISON_TYPE` | Struct (`esptypes.h`) | `sizeof` | Field Offsets, Operators, and Constraints |
| :---: | :--- | :--- | :---: | :--- |
| `1` | `CONTEXT_KEY` | `ESP_CONTEXT_KEY_COMPARISON` | 64B | `+0 ComparisonType`: `1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER` (`+8..+63`), `4 = STRING` (`+8..+39`), `5 = BINARY` (`+8..+55`). Requires `PropertyId = 0x80000000 \| key` on a typed `EspCreate<Object>Filter` call; rejected on Tier 1 clients (`0x80070057`). |
| `2` | `BOOL` | `ESP_BOOL_COMPARISON` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`); `+4 ESP_VALUE_SOURCE_TYPE SourceType` (`1 = RAW` `BOOL` at `+8`, `2 = BINDING_KEY` `UINT64` at `+8`). |
| `3` | `INTEGER` | `ESP_INTEGER_COMPARISON` | 56B | `+0 ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = LESS_THAN`, `4 = LESS_THAN_OR_EQUALS`, `5 = GREATER_THAN`, `6 = GREATER_THAN_OR_EQUALS`, `7 = ARE_ALL_FLAGS_SET` (`(lhs & rhs) == rhs`), `8 = ARE_ALL_FLAGS_CLEAR` (`(lhs & rhs) == 0`), `9 = IS_ANY_FLAG_SET` (`(lhs & rhs) != 0`), `10 = IS_ANY_FLAG_CLEAR` (`(lhs & rhs) != rhs`), `11 = IS_IN_COLLECTION`. `+8..+23 ESP_NUMERICAL_TRANSFORM_LIST LhsTransformList`; `+24`: `ESP_COLLECTION` (`INTEGER=1`, for `11`) or `ESP_INTEGER_VALUE_SOURCE` (`+24 SourceType`, `+32..+47 TransformList`, `+48 Raw/BindingKey`). |
| `4` | `STRING` (`ESP_COMPARISON_TYPE_STRING`) | `ESP_STRING_COMPARISON` | 32B | `+0 ESP_STRING_COMPARISON_TYPE ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`. `+8`: `ESP_COLLECTION` (`STRING=2`, for `4`) or `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, **`+12 BOOL CaseSensitive`** [`1` = case-sensitive, `0` = case-insensitive], `+16..+31 ESP_UNICODE_STRING Raw` or `UINT64 BindingKey`; `StringComparison::try_from_raw` unconditionally rejects `Buffer == NULL` with internal error `23` even when `Length == 0`). |
| `5` | `STRING_LIST` | `ESP_STRING_LIST_COMPARISON` | 40B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+39 ESP_STRING_COMPARISON String`. |
| `6` | `BINARY` | `ESP_BINARY_COMPARISON` | 48B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`); `+4 UINT32 LhsOffset`; `+8 UINT32 LhsLength` (`0` = to end); `+16`: `ESP_COLLECTION` (`BINARY=3`, for `3`) or `ESP_BINARY_VALUE_SOURCE` (`+16 SourceType`, `+20 Offset`, `+24 Length`, `+32..+47 ESP_BUFFER Raw` or `UINT64 BindingKey`). |
| `7` | `EA_LIST` | `ESP_EA_LIST_COMPARISON` | 104B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON EaName`; `+56..+103 ESP_BINARY_COMPARISON EaValue`. |
| `8` | `ECP_LIST` | `ESP_ECP_LIST_COMPARISON` | 120B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON Ecp` (16-byte `GUID`); `+56..+71 ESP_BOOL_COMPARISON IsFromUserMode`; `+72..+119 ESP_BINARY_COMPARISON Contents`. |
| `9` | `BYTE_RANGE` | `ESP_BYTE_RANGE_COMPARISON` | 24B | `+0 ComparisonType`: `1 = SUBSET` (`LHS` subset of `RHS`), `2 = INTERSECTING`, `3 = DISJOINT`; `+8 UINT64 Offset`; `+16 UINT64 Length` (`> 0` and non-overflow validated in `wesp.sys`; `espclient.dll` `ComparisonFilterDescriptor::try_from_bytes` copies `Offset`/`Length` verbatim). |
| `10` | `REG_DATA` | `ESP_REG_DATA_COMPARISON` | 64B | `+0 ComparisonType`: `1 = INTEGER` (`+8..+63`), `2 = STRING` (`+8..+39`), `3 = BINARY` (`+8..+55`). |
| `11` | `SID` | `ESP_SID_COMPARISON` | 16B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`); `+4 ESP_SID_FORMAT Format`: `1 = BINDING_KEY` (`UINT64` at `+8`), `2 = RAW` (`const SID*` at `+8`), `3 = SDDL` (`PCWSTR` at `+8`, parsed via `ConvertStringSidToSidW`). |
| `12` | `TOKEN_GROUPS` | `ESP_TOKEN_GROUPS_COMPARISON` | 80B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+23 ESP_SID_COMPARISON SidComparison`; `+24..+79 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `13` | `TOKEN_PRIVILEGES` | `ESP_TOKEN_PRIVILEGES_COMPARISON` | 112B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON LuidComparison` (8-byte `LUID`); `+56..+111 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `14` | `PATH` | `ESP_PATH_COMPARISON` | 40B | **`+0 ESP_PATH_FORMAT Format`** (`1 = ESP_PATH_FORMAT_DOS`, `2 = ESP_PATH_FORMAT_NT`); `+8..+39 ESP_STRING_COMPARISON Comparison`. Valid only on untyped `EspCreateFilter` (`ESP_PATH_CONFIG.Filter`). |
| `15` | `NETWORK_IP_ADDRESS` | `ESP_NETWORK_IP_ADDRESS_COMPARISON` | 56B | `+0 ComparisonType`: `1 = INCLUDES` (20B `ESP_NETWORK_IP_ADDRESS`: `1=IPV4`, `2=IPV6`), `2 = RANGE` (44B `ESP_NETWORK_IP_ADDRESS_RANGE`: `1=SPAN`, `2=SUBNET`), `3 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_BINARY = 3`** containing 4-byte `IN_ADDR` or 16-byte `IN6_ADDR` buffers). |
| `16` | `NETWORK_PORT` | `ESP_NETWORK_PORT_COMPARISON` | 16B | `+0 ComparisonType`: `1 = EQUALS` (`UINT16 Port`, host byte order), `2 = NOT_EQUALS` (`UINT16 Port`), `3 = RANGE` (`UINT16 StartPort`, `UINT16 EndPort` inclusive, host byte order), `4 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_INTEGER = 1`** containing host-order `UINT64` ports). |
| `17` | `MEMORY_ADDRESS_BASIC` | `ESP_MEMORY_ADDRESS_BASIC_COMPARISON` | 448B | Eight contiguous 56-byte `ESP_INTEGER_COMPARISON` fields: `+0 BaseAddress`, `+56 AllocationBase`, `+112 AllocationProtect`, **`+168 PartitionId`**, `+224 RegionSize`, `+280 State`, `+336 Protect`, `+392 Type`. |
| `18` | `SECURITY_DESCRIPTOR` | `ESP_SECURITY_DESCRIPTOR_COMPARISON` | 80B | `+0..+15 ESP_SID_COMPARISON Owner`; `+16..+31 ESP_SID_COMPARISON PrimaryGroup`; `+32..+79 ESP_BINARY_COMPARISON Raw`. (`ESP_SECURITY_DESCRIPTOR_FORMAT` in `esptypes.h` is an orphan enum unused by this struct.) |

For the 9 `ESP_NUMERICAL_TRANSFORM` operators (`1..9`), wrapping 64-bit arithmetic, and zero-divisor validation rules, see [Comparand Transformation Operations](#comparand-transformation-operations).

#### Composite Filter Construction Rules

When combining filters through homogeneous composite constructors (`EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `espclient.dll` `Filter::new_composite`):

- **Binary Arity**: Combinator constructors accept two non-null operand filters.
- **Homogeneous Type Compatibility**: Typed object-property filters combine only with filters targeting the **same** object family (`ESP_FILTER_TYPE`); untyped `EspCreateFilter` leaves combine only with untyped filters having the **same** `ESP_COMPARISON_TYPE`. Cross-family combination returns `E_INVALIDARG`; rules combine cross-object conditions by attaching separate filter roots to each object's `ESP_*_CONFIG.Filter` slot within `ESP_RULE_DESCRIPTOR`.
- **Type Inheritance**: The composite filter inherits the `Esp::FilterType` and configuration parameters of its left operand.
- **Unary Negation (`EspCreateNotFilter`)**: Accepts a single operand filter, inheriting the target filter type and configuration parameters while inverting the evaluated boolean outcome. If WESP cannot evaluate a filter leaf or the target data does not exist on the intercepted event, the leaf evaluates to `FALSE` (`non-matching`).

#### Binary Decision Diagram (BDD) Acceleration

To evaluate complex predicate trees containing multiple `And`, `Or`, `Xor`, and `Not` combinators without recursive stack consumption, WESP compiles predicate logic in `espclient.dll` into Reduced Ordered Binary Decision Diagrams (`wesp.sys` `Rule::build` validates byte-overflow, branch-index bounds, and DAG acyclicity on ingest, scaling dynamically within kernel pool):

- **Shared Subgraph Compression**: Isomorphic predicate subtrees across rules collapse into a canonical directed acyclic graph.
- **Decision Nodes (`BddNode`)**: 32-byte structures encoding node tags, target property variable indices, and low/high branch indices. Tag `0` represents a terminal leaf node carrying a boolean outcome; Tag `1` represents an internal decision node.
- **Hash-Consing Unique Table**: BDD nodes are deduplicated using an FNV-1a hash table. If an equivalent decision node already exists, the engine reuses the existing node index.
- **Reduction and Level Ordering**: The `Bdd::apply` construction loop uses unique-table insertion, computed-table lookup, and FNV hashing.
- **Iterative Evaluation**: At runtime, `Filter::evaluate` walks the compiled BDD iteratively from the root index, branching on the truth value returned by each individual predicate without stack recursion.

#### Kernel Stack Expansion in Rule Evaluation

Every per-event evaluation entry point (`RuleEngine::process_event_internal`, 45 per-event monomorphs) is dispatched through a kernel-stack guard (`KernelStack`) in `EventDispatcher::process_rules_with_current_thread_process`. The guard calls `IoGetStackLimits` and compares the free stack (current stack pointer minus the low limit) against `0x4000` (16,384 bytes). When at least `0x4000` bytes remain, the dispatcher calls `RuleEngine::process_event_internal` directly on the current stack. When less remains, the dispatcher calls `KeExpandKernelStackAndCalloutEx` with a `0x6000`-byte (24,576-byte) guarantee, a wait flag of TRUE, and a `KernelStack::callout_closure` trampoline as the callout. The callout enforces a single-execution invariant and re-enters `RuleEngine::process_event_internal` on the expanded stack.

Although BDD evaluation is iterative (`Filter::evaluate` walks nodes without recursion, `Predicate::evaluate` dispatches through a jump table, and `Bdd::apply` uses explicit loops), the call tree carries a large aggregate stack footprint (an approximately 3,000-byte dispatcher frame plus an approximately 1,500-byte core frame before predicate, comparison, and notification-building frames). `wesp.sys` applies the same `0x4000`-byte free-stack threshold used by `wesp_elam.sys` uniformly across all 45 data-plane events.

#### String Pattern Matching Engine

String comparisons (`ESP_STRING_COMPARISON_TYPE_PATTERN_MATCH = 3`, string collections with `ESP_STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH = 0x2`, and `EspStringMatchesPattern`) compile and execute through the shared `string_match` crate:

- **Exact Wildcard and Escape Grammar**:
  - `*` matches `0` or more UTF-16 code units **including** directory separators (`\` and `/`).
  - `*{N}` (`0` through `65535`, decimal integer; no `{N,M}` range syntax exists) matches `0` or more UTF-16 code units while crossing at most `N` path separators (`\` or `/`). `*{0}` matches within a single path component without crossing `\` or `/`.
  - `?` matches exactly 1 UTF-16 code unit (including a path separator).
  - **`|` is the escape prefix, never boolean alternation**: `||` matches a literal `|`, `|*` matches a literal `*`, `|?` matches a literal `?`, and `*|` followed by `{` matches a wildcard `*` followed by a literal `{` instead of opening a `{N}` quantifier. Trailing lone `|` or malformed `*{...}` quantifiers fail pattern compilation with `E_INVALIDARG` (`0x80070057`).
- **Trie and NFA Compilation**: `StringPatternBuilder::compile` converts tokenized patterns into a combined Trie and Nondeterministic Finite Automaton (NFA).
- **Lookaside Scratch Buffers**: To eliminate heap allocations during in-kernel string matching, `StringPatternMatcher` allocates scratch buffers from pre-allocated lookaside lists partitioned into five 64-bit state arrays (`40 * state_count` minimum byte capacity, 8-byte aligned).
- **Case Sensitivity Polarity**: In `ESP_STRING_VALUE_SOURCE` (`+12` of `ESP_STRING_COMPARISON`), `CaseSensitive = FALSE` (`0`) performs case-insensitive matching via `to_lowercase` in `evaluate_string_op` and passes `CaseInSensitive = TRUE` to `RtlCompareUnicodeString`, whereas `CaseSensitive = TRUE` (`1`) enforces exact code-unit case matching. By contrast, the standalone utility export `EspStringMatchesPattern(String, Pattern, &IsMatch)` takes 3 arguments and executes **case-sensitive** matching.

#### Client-Side Rule Pipeline

Before rules are transmitted to the kernel:

1. `EspCreateRule` (`espclient.dll` `EspRsCreateRule`) validates the 1,128-byte `ESP_RULE_DESCRIPTOR` locally (see [Rule Definition and Action Model](#rule-definition-and-action-model)), copying `0x41C` bytes starting at `+36` (`+36..+1087`) without issuing IPC.
2. `EspUpdateRules(Client, Flags, EntriesCount, Entries)` requires `EntriesCount >= 1` (`Flags` accepts `0x0 = ESP_RULE_UPDATE_FLAGS_NONE` or `0x1 = ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING`) and processes an array of 24-byte `ESP_RULE_UPDATE_ENTRY` structures (`+0 ESP_RULE_UPDATE_TYPE UpdateType`, `+8 union u`):
   - `1 = ESP_RULE_UPDATE_TYPE_ADD`: `u.Rule` (`ESP_RULE` handle at `+8`); fails if `RuleId` already exists unless `Flags` sets `0x1`.
   - `2 = ESP_RULE_UPDATE_TYPE_ADD_OR_REPLACE`: `u.Rule` (`ESP_RULE` handle at `+8`); inserts or atomically replaces an existing rule with the same `RuleId`.
   - `3 = ESP_RULE_UPDATE_TYPE_REMOVE`: `u.RuleId` (16-byte `GUID` at `+8..+23`); removes the top-level rule if present (no-op if absent; targeting a child subrule `RuleId` fails with `0x80070005` `E_ACCESSDENIED`).
   - `4 = ESP_RULE_UPDATE_TYPE_ENABLE`: `u.RuleId` (16-byte `GUID` at `+8..+23`); clears `ESP_RULE_FLAGS_DISABLED` on an installed top-level rule (`ClientRules::update_rules` / `ClientRuleCollection::update_rules_persisted` returns `STATUS_NOT_FOUND` `0xC0000225` / `0x80070490` if absent, or `0xC000A003` / `0x8007139F` `ERROR_INVALID_STATE` if `RuleId` names a non-top-level subrule).
   - `5 = ESP_RULE_UPDATE_TYPE_DISABLE`: `u.RuleId` (16-byte `GUID` at `+8..+23`); sets `ESP_RULE_FLAGS_DISABLED` on an installed top-level rule (returns `STATUS_NOT_FOUND` `0xC0000225` / `0x80070490` if absent, or `0xC000A003` / `0x8007139F` `ERROR_INVALID_STATE` if `RuleId` names a non-top-level subrule).
3. During `EspRsSendUpdateRules`, `RuleBddBuilder` interns predicates into `BddNode` buckets, `StableItems::stash` copies comparands into a serialization arena, and parent rules with `Action = 7` (`ESP_RULE_ACTION_MATCH_SUBRULES`) automatically serialize `EnsureSubrule` entries before the parent rule update. Subrules must **never** be submitted as separate top-level `ADD` entries in `EspUpdateRules`.
4. `EspRsSendUpdateRules` transmits the serialized `0xF8`-stride `Vec<RuleUpdate>` batch across `\EspFilterPort` via Wire Tag `0` (`UpdateRules`). Closing an `ESP_RULE` handle via `EspCloseRule` releases only the user-mode object and does not uninstall the rule from `wesp.sys`.

#### Rule Value and Composite Configuration Structures

Within `ESP_RULE_DESCRIPTOR`, `RuleConfig.EventConfig.EventTypeConfig` (`+96`) points to an optional per-event `ESP_<EVENT>_CONFIG` structure (documented across all 46 active events in [Complete Event Configuration and Notification Parameter Schemas](#complete-event-configuration-and-notification-parameter-schemas)). Those event configurations compose **19** `ESP_*_CONFIG` value and composite structures, **14** domain object configuration structures (`ESP_<OBJECT>_CONFIG`), and `ESP_PROPERTY_BINDING` (16B: `+0 PropertyId`, `+8 UINT64 BindingKey`, max 256 bindings per rule). `espclient.dll` enforces three configuration validation rules:

- **`BOOL` coercion**: All `BOOL` fields are coerced via `!= 0`.
- **Per-config `Flags` bounds**: The six single-flag `SKIP_IF_OBJECT_ABSENT` domain object configs (`Thread`, `Token`, `FileObject`, `FileStream`, `Disk`, `KtmTransaction`) require `Flags < 2`; `ESP_PROCESS_CONFIG` validates `ESP_PROCESS_CONFIG_FLAGS` (`Flags < 0x20`, with `0x08` `FILTER_MATCH_ANY_PARENT` and `0x10` `FILTER_MATCH_ALL_PARENTS` mutually exclusive); the remaining seven domain object configs require `Flags == 0`.
- **`IncludeInNotification` propagation**: Setting `IncludeInNotification = TRUE` on a nested child field requires setting `IncludeInNotification = TRUE` on its enclosing composite parent.

| # | `ESP_*_CONFIG` Struct | `sizeof` | Field Layout (`offset` : `type` `name`) |
| :---: | :--- | :---: | :--- |
| `1` | `ESP_INTEGER_CONFIG` | 16B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `2` | `ESP_BOOL_CONFIG` | 16B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `3` | `ESP_STRING_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4B pad) |
| `4` | `ESP_BINARY_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4B pad) |
| `5` | `ESP_PATH_CONFIG` | 24B | `+0 ESP_FILTER Filter` (`ESP_COMPARISON_TYPE_PATH = 14`), `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification`, `+20 ESP_PATH_FORMAT NotificationFormat` (`1=DOS` or `2=NT` when included; `0` when excluded) |
| `6` | `ESP_BYTE_RANGE_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 OffsetBindingKey`, `+16 UINT64 LengthBindingKey` |
| `7` | `ESP_SID_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4B pad) |
| `8` | `ESP_SECURITY_DESCRIPTOR_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4B pad) |
| `9` | `ESP_MEMORY_ADDRESS_BASIC_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` 4B pad) |
| `10` | `ESP_NETWORK_IP_ADDRESS_CONFIG` | 8B | `+0 ESP_FILTER Filter` |
| `11` | `ESP_NETWORK_PORT_CONFIG` | 8B | `+0 ESP_FILTER Filter` |
| `12` | `ESP_EA_LIST_CONFIG` | 16B | `+0 ESP_FILTER Filter`, `+8 BOOL IncludeInNotification`, `+12 BOOL IncludeEaValueBuffers` (requires `+8 == TRUE`) |
| `13` | `ESP_ECP_DESCRIPTOR_CONFIG` | 24B | `+0 GUID Ecp`, `+16 BOOL IncludeInNotification`, `+20 BOOL IncludeEcpContext` (4-byte aligned) |
| `14` | `ESP_ECP_LIST_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT32 DescriptorsCount`, `+16 const ESP_ECP_DESCRIPTOR_CONFIG* Descriptors` |
| `15` | `ESP_REG_DATA_CONFIG` | 24B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 ESP_BINDING_KEY_DATA_TYPE BindingKeyDataType` (`0=NONE, 1=INTEGER, 2=STRING, 3=BINARY`), `+20 BOOL IncludeInNotification` |
| `16` | `ESP_REG_VALUE_QUERY_CONFIG` | 64B | `+0 ESP_INTEGER_CONFIG DataTypeConfig` (16B), `+16 ESP_INTEGER_CONFIG DataSizeConfig` (16B), `+32 ESP_REG_DATA_CONFIG DataConfig` (24B), `+56 BOOL IncludeInNotification` (`+60` 4B pad; note `walk_config_graph` consults only `+56` and never reads child `DataConfig.IncludeInNotification` at `+52`) |
| `17` | `ESP_REMOTE_CLIENT_CONFIG` | 88B | `+0 IsPresentConfig` (16B), `+16 ShareNameConfig` (24B), `+40 UserSidConfig` (24B), `+64 IpAddressConfig` (8B), `+72 PortConfig` (8B), `+80 BOOL IncludeInNotification` (`+84` 4B pad) |
| `18` | `ESP_ACCESS_STATE_CONFIG` | 152B | `+0 FlagsConfig` (16B), `+16 RemainingDesiredAccessConfig` (16B), `+32 PreviouslyGrantedAccessConfig` (16B), `+48 OriginalGrantedAccessConfig` (16B), `+64 SecurityDescriptorConfig` (24B), `+88 SubjectTokenConfig` (64B `ESP_TOKEN_CONFIG`) |
| `19` | `ESP_IO_OPERATION_CONFIG` | 1,384B | `+0 IoFlagsConfig` (16B), `+16 RequestorThreadConfig` (520B), `+536 RequestorProcessConfig` (392B), `+928 TargetFileObjectConfig` (392B), `+1320 IrpFlagsConfig` (16B), `+1336 OperationFlagsConfig` (16B), `+1352 RequestorModeIsKernelModeConfig` (16B), `+1368 IoPriorityHintConfig` (16B) |

#### Session Preconditions

Rule installation requires an authenticated client session (Opcode `3`) and, for queue-backed notifications, a created and delivery-bound event queue (Kind `25` + Opcode `4`); optional named collections are created and populated before rule submission (Kinds `17`, `20`). Filter and rule construction (`EspCreate*Filter`, `EspCreateRule`) runs locally with no port IPC, and closing a filter or rule handle frees only the user-mode object—uninstalling active rules from `wesp.sys` requires `EspRemoveAllRulesForClient` (Kind `12`), `EspRemoveRulesForClient` (Kind `13`), or a `REMOVE` batch via `EspUpdateRules` (see [End-to-End Operational Workflows](#end-to-end-operational-workflows)).

#### Collections

A collection (`ESP_COLLECTION`) is a client-owned typed set managed via `EspCreateCollection`, `EspOpenCollection`, `EspUpdateCollection`, `EspEnumerateCollectionIds`, and `EspCloseCollection`. `ESP_COLLECTION_DESCRIPTOR` (28B) specifies `+0 GUID CollectionId`, `+16 ESP_COLLECTION_TYPE CollectionType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+20 ESP_COLLECTION_LIFETIME Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), and `+24 ESP_STRING_COLLECTION_FLAGS StringFlags` (`0x1 = ESP_STRING_COLLECTION_FLAGS_CASE_SENSITIVE`, `0x2 = ESP_STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH`; silently zeroed by `EspRsSendCreateCollection` when `CollectionType != 2`).

Collection membership predicates bind by collection type:

- `ESP_COLLECTION_TYPE_INTEGER` (`1`): `ESP_INTEGER_COMPARISON` (`11 = IS_IN_COLLECTION`) and `ESP_NETWORK_PORT_COMPARISON` (`4 = IS_IN_COLLECTION`, host-order `UINT64` port entries).
- `ESP_COLLECTION_TYPE_STRING` (`2`): `ESP_STRING_COMPARISON` (`4 = IS_IN_COLLECTION`, exact strings or wildcard patterns when `StringFlags & 0x2` is set; max `32,767` / `0x7FFF` UTF-16 code units per string entry).
- `ESP_COLLECTION_TYPE_BINARY` (`3`): `ESP_BINARY_COMPARISON` (`3 = IS_IN_COLLECTION`) and `ESP_NETWORK_IP_ADDRESS_COMPARISON` (`3 = IS_IN_COLLECTION`, 4-byte `IN_ADDR` or 16-byte `IN6_ADDR` entries; max 1 MiB / `0x100000` bytes per binary entry).

Memory is capped at 100 MiB (`0x6400000` bytes) **per collection** in `wesp.sys` (`StringCollection::new`, `BinaryCollection::new`, `IntegerCollection::new`), not as a single aggregate per-client ceiling.

#### After a Match: Identity, Query, and Context

An `ESP_EVENT_NOTIFICATION` delivers relocated user-mode pointers and non-owning `ESP_EVENT_OBJECT` views valid until `EspFreeEventNotification`. To retain an object across notifications or open a live object out-of-band (Tier 0 `Full` clients only), the consumer creates an owning `ESP_EVENT_OBJECT_REF` (`EspCloseEventObjectReference` required), extracts a non-owning `ESP_EVENT_OBJECT` view via `EspGetEventObjectFromReference`, and queries properties or manages context keys:

| Object / Scope Kind | Out-of-Band `EspCreate*Reference*` Input | Live Property Query Export | Binary and SDK Contract Notes |
| :--- | :--- | :--- | :--- |
| `Process` (`2`) | `UINT32 ProcessId` (`!= 0`) | `EspQueryProcessProperties` | `Process:1..21` allowed at Tier 1; `Process:22..23` require Tier 0. |
| `Thread` (`1`) | `UINT32 ThreadId` (`!= 0`) | `EspQueryThreadProperties` | Filter and live-query property IDs match 1:1 (`Thread:3` `IS_SYSTEM_THREAD` and `Thread:4` `IS_ATTACHED_TO_HOST_SILO` swap internally on Tag 6). |
| `Token` (`14`) | `UINT32 ProcessId` (`ProcessToken`) or `UINT32 ThreadId` (`ThreadToken`) | `EspQueryTokenProperties` | `EspCreateThreadTokenReference` requires an active impersonation token; `Token:1` (`DEFAULT_DACL`) is queryable here. |
| `File` (`3`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` (`ById`) | `EspQueryFileProperties` | `ById` validates non-null pointers, `FileId->Type == ExtendedFileIdType` (`2`), and non-null `VolumeGuid` (does not check `FileId->dwSize >= 24`). |
| `FileObject` (`4`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryFileObjectProperties` | No standalone path constructor; obtained from I/O or process notifications. |
| `FileStream` (`5`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` + `PCWSTR` (`ById`) | `EspQueryFileStreamProperties` | See [Object Reference Subsystem](#object-reference-subsystem) for Build `10.0.29712.1013` `ById` validation quirks (`Type != 2` and `:` prefixing). |
| `Volume` (`6`) | `const GUID* VolumeGuid` | `EspQueryVolumeProperties` | Mounted Filter Manager volume `GUID`. |
| `Disk` (`7`) | `const ESP_PATH* DiskPath` (24B `ESP_PATH`) | `EspQueryDiskProperties` | Build `29712.1013` `wesp.sys` (`EventObjectManager::get_event_object_by_key`, Key `9`) resolves mounted volume paths (`C:` or `\Device\HarddiskVolume3`) via `EspFltGetVolumeFromName` + `FltGetDiskDeviceObject`, failing raw `\Device\Harddisk0\DR0` or `\\.\PhysicalDrive0` paths with `0x80070015`. |
| `RegistryKey` (`8`) | `const ESP_PATH* KeyPath` (`1=DOS` `HKLM\...` or `2=NT` `\REGISTRY\...`) | `EspQueryRegistryKeyProperties` | Accepts `ESP_PATH_FORMAT_NT` (`2`) and `ESP_PATH_FORMAT_DOS` (`1`, restricted to `HKLM` and `HKU` prefixes in `Esp::EnsureNtRegistryPath`; other DOS prefixes fail with `0x800700A1`). |
| `RegistryKeyObject` (`9`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryRegistryKeyObjectProperties` | Bound to an open registry key object in `7000..7014` notifications. |
| `Desktop` (`10`) | `PCWSTR DesktopName` | `EspQueryDesktopProperties` | `EspCreateDesktopReference` calls `USER32!OpenDesktopW` in user mode with `dwDesiredAccess = 0`, sends `HDESK` (`Key 15`) to `wesp.sys`, and calls `CloseDesktop`. Relative desktop name has no leading `\`. |
| `KtmTransaction` (`11`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryKtmTransactionProperties` | Bound to transacted file/registry or `3010..3011` KTM notifications. |
| `Pipe` (`12`) | `const ESP_PATH* PipePath` (`1=DOS` or `2=NT`) | `EspQueryPipeProperties` | Named pipe server/client endpoint reference. |
| `Mailslot` (`13`) | `const ESP_PATH* MailslotPath` (`1=DOS` or `2=NT`) | `EspQueryMailslotProperties` | Key `11` reference lookup (`fs::open::open_file_by_path`) opens via `EspFltCreateFileInternal`, closes via `FltClose`, and requires `FILE_OBJECT` flag `0x200` (`FO_MAILSLOT`), returning `STATUS_OBJECT_TYPE_MISMATCH` (`0xC0000024`) otherwise. |
| `Client` *(scope)* | `ESP_CLIENT` session handle | `EspQueryClientProperties` | First argument is `ESP_CLIENT` directly rather than `ESP_EVENT_OBJECT`. |
| `Event` *(scope)* | *(No reference or live query export)* | *(Rule `EventConfig.Properties` only)* | `EspIsEventPropertySupported` probes `1..3`; no `EspQueryEventProperties` export exists. |

`EspIs*PropertySupported(Client, PropertyId, &IsSupported)` (16 exports) validates property support in user mode without IPC (`EspRsIsPropertyTypeSupported`). `EspGetEventObjectId`, `EspGetEventObjectType`, `EspQuery*Properties`, `EspSetEventObjectContextKey`, `EspEnumerateAllEventObjectContextKeys`, and `EspCreateEventObjectReference` accept the non-owning **`ESP_EVENT_OBJECT`** view handle (extracted from `ESP_EVENT_OBJECT_REF` via `EspGetEventObjectFromReference` or read directly from `ESP_*_INFO.ObjectInfo.Object`). By contrast, `EspDuplicateEventObjectReference` and `EspCloseEventObjectReference` take the owning **`ESP_EVENT_OBJECT_REF`** handle, and all `0x80000000` context-key queries and context-key mutations require Tier 0 (`Full`).

### Policy Enforcement, Disposition Tables, and Deny Flow

`wesp.sys` operates both as an asynchronous telemetry producer and as an in-kernel policy enforcement filter. Kernel callbacks translate `ESP_RULE_ACTION_BLOCK` (`5`) verdicts into failing `NTSTATUS` completions, `FltCancelFileOpen` post-create rollbacks, or `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`) / `3` (`BdCbClassificationBadCriticalImage`) early-boot driver classifications, and translate `ESP_EVENT_MODIFY` (`Type 1..4`) rules on non-blocking actions into pre-operation access-mask or fast-I/O bind-link mutations.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as User Process<br/>User Application
    participant FltMgr as FltMgr.sys<br/>Filter Manager
    participant PreCreate as wesp.sys<br/>Pre-Create Callback
    participant Bridge as wesp.sys<br/>Engine Bridge<br/>(EspFltPreCreate)
    participant Engine as wesp.sys<br/>Rule Engine<br/>(BDD & Pattern Matcher)
    participant FS as File System Driver<br/>Target Filesystem

    rect rgb(245, 247, 250)
        App->>FltMgr: NtCreateFile("C:\target\file.exe", GENERIC_WRITE)
        FltMgr->>PreCreate: fltmgr::callback::pre_create_callback_wesp()
        activate PreCreate

        PreCreate->>Bridge: EspFltPreCreate(CallbackData)
        activate Bridge

        alt Pre-Evaluation Early-Exit Guard Triggered
            Note over Bridge: TargetFileObject == NULL, stack-range TargetFileObject,<br/>OperationFlags bits 2 or 4, or kernel-mode ECP (feature bit set)
            Bridge-->>PreCreate: Verdict 5 (skip rule evaluation)
            PreCreate-->>FltMgr: FLT_PREOP_SUCCESS_NO_CALLBACK
            FltMgr->>FS: Issue Create to Disk
            FS-->>App: File Handle
        else Guards Passed: Evaluate Rules
            Bridge->>Engine: EspFsFilePreCreate -> Evaluate Rules for FO_CREATE (2000) or FO_OPEN (2001)
            activate Engine
            Note over Engine: BDD decision graph & string trie<br/>evaluated against caller token,<br/>process chain, path, and flags.

            alt No Rule Match
                Engine-->>Bridge: Decision half 0 (pass-through)
                Bridge-->>PreCreate: Verdict 6 (or Verdict 5 if no post-op needed)
                PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE / FLT_PREOP_SUCCESS_NO_CALLBACK
                FltMgr->>FS: Issue Create to Disk
                FS-->>App: File Handle
            else Pre-Create Match: ESP_RULE_ACTION_BLOCK (Action = 5, Reason = 3 NOT_FOUND)
                Engine-->>Bridge: Packed return, status half STATUS_NOT_FOUND, decision half 1
                Bridge-->>PreCreate: Verdict 1, status half written into IoStatus.Status
                PreCreate->>PreCreate: CallbackData->IoStatus.Status = 0xC0000225
                PreCreate-->>FltMgr: FLT_PREOP_COMPLETE
                FltMgr-->>App: Error 0xC0000225 (STATUS_NOT_FOUND, Win32 1168 ERROR_NOT_FOUND)
            else Pre-Create Match: ESP_RULE_ACTION_IGNORE (Action = 4)
                Engine-->>Bridge: Decision half 0 (IGNORE: pass-through, stop client eval)
                Bridge-->>PreCreate: Verdict 6
                PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE
                FltMgr->>FS: Issue Create to Disk
                FS-->>App: File Handle
            else Post-Open Block: FO_OPEN (2001) ESP_RULE_ACTION_BLOCK (Action = 5)
                Engine-->>Bridge: Non-blocking pre-create, post-open evaluation armed
                Bridge-->>PreCreate: Verdict 6
                PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE (5)
                FltMgr->>FS: Issue Open to Disk
                FS-->>FltMgr: Success (File Opened)
                FltMgr->>PreCreate: fltmgr::callback::post_create_callback_wesp()
                PreCreate->>Engine: EspFsFilePostOpen (Evaluate 2001 Rules)
                alt Post-Open Block Match
                    PreCreate->>FltMgr: FltCancelFileOpen(Instance, FileObject)
                    PreCreate->>PreCreate: IoStatus.Status = table[reason_index]
                    PreCreate-->>FltMgr: FLT_POSTOP_FINISHED_PROCESSING
                    FltMgr-->>App: Error table-selected status (Reason 1..3 -> 0xC0000906, 0xC0000022, or 0xC0000225)
                end
            end
            deactivate Engine
        end

        deactivate Bridge
        deactivate PreCreate
    end
```

#### Preconditions for In-Kernel Enforcement

An `ESP_RULE_ACTION_BLOCK` (`5`) rule produces an in-kernel refusal when all five conditions hold:

- **Tier 0 (`Full`) Client Authorization**: Only Tier 0 clients (`Permissions == 2`, or unattributed under `testsigning` on Build `10.0.29712.1013`) pass `Client::verify_capabilities` for `Action = 5` (`BLOCK`) and `Action = 6` (`ALLOW`).
- **Connected Client Armed (or Persisted Rule Active)**: Per-event rule counters for the target sparse `ESP_EVENT_TYPE` are nonzero so the callback enters rule evaluation rather than taking its fast pass-through exit.
- **Predicate Match Without Higher-Precedence `ALLOW` or `IGNORE`**: Within the evaluating client, no earlier `OrderGroup` rule terminated evaluation for that client via `ESP_RULE_ACTION_IGNORE` (`4`) or `ESP_RULE_ACTION_ALLOW` (`6`). `ALLOW` (`6`) exempts only the current client; a lower-altitude connected client can still match an `ESP_RULE_ACTION_BLOCK` (`5`) rule and block the operation.
- **Capability Bit `0x02` (`SUPPORTS_BLOCK`) Set**: `RuleAction::from_incoming` (wire case `3`) verifies `(capabilities & 0x02) != 0` in the static event capability table in `wesp.sys`, returning error tag `16` (`E_INVALIDARG`) on the 13 monitor/modify-only events (`1..3`, `1001..1002`, `2004`, `3007`, `3009..3011`, `4001`, `8000..8001`).
- **Valid `ESP_BLOCK_REASON` (`1..5`) and compatible `EventModify`**: `u.Block.Reason` at `+1112` must be `1..3` (wire index `0..2`) for runtime events (`!= 9000`) or `4..5` (wire index `3..4`) for `9000` (`BOOT_LOAD_DRIVER`), otherwise `RuleAction::from_incoming` returns error tag `46`. Pure `BLOCK` rules set `EventModify.Type = 0` (`ESP_EVENT_MODIFY_TYPE_NONE`), which is required on all 32 non-`2000` block events.

#### Interaction Between BLOCK and EventModify

`ESP_RULE_ACTION_BLOCK` (`5`) and `ESP_EVENT_MODIFY` (`1..4`) occupy independent fields in `ESP_RULE_DESCRIPTOR` (see [Rule Definition and Action Model](#rule-definition-and-action-model) for the full action table):

1. **`EventModify.Type == 0` Across Block-Capable Events**: When `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`, `DataSize == 0`, `Data == NULL`), `EventModify::from_ffi` returns `Ok(None)` before testing whether `EventType` is in `{2000, 3007, 8000, 8001}`. `espclient.dll` constructs and installs `Action = 5` (`ESP_RULE_ACTION_BLOCK`) rules across all 33 block-capable events (32 runtime `0x02` events plus `9000` `BOOT_LOAD_DRIVER`), delivering optional block notifications whenever `u.Block.AsyncEventQueue` (`+1120`) is non-null. Passing a non-zero `EventModify.Type` on an unsupported event fails in `EventModify::from_ffi` with error tag `108`.
2. **Non-Zero `EventModify.Type` (`1..4`) and Event `2000` Precedence**: When `EventModify.Type != 0`, `EventModify::from_ffi` enforces the four supported pairs (`8000` with `Type = 1`, `8001` with `Type = 2`, `2000` with `Type = 3`, `3007` with `Type = 4`) without inspecting `Action`. On `8000`, `8001`, and `3007`, `wesp.sys` rejects `Action = 5` because capability bit `0x02` is clear. On `2000` (`FoCreate`)—the only event combining bit `0x02` (`BLOCK`) with an implemented `EventModify` variant in `Rule::build`—both `espclient.dll` (`EspRsCreateRule` / `EventModify::from_ffi`) and `wesp.sys` (`Rule::build`) accept `Action = 5` alongside `EventModify.Type = 3`. At runtime, `RuleEngine::process_event_internal` evaluates `EventModify` before notification construction across matching rules (`NOTIFY`, `NO_NOTIFY`, `IGNORE`, `CONTINUE_MATCHING_NEXT_RULE`, and `BLOCK` on `2000`), where `BLOCK`'s `FLT_PREOP_COMPLETE` abort supersedes any `DesiredAccess` rewrite.
3. **Static Capability Bit `0x10` on `7000` and `7001`**: In the Build `10.0.29712.1013` static event capability table, `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`) carry capability mask `0x1B` (`0x01 | 0x02 | 0x08 | 0x10`), and SDK event-modification prose references registry access modification, whereas `ESP_EVENT_MODIFY_TYPE` (`1..4`), `EventModify::from_ffi`, and `Rule::build` implement only `{8000, 8001, 2000, 3007}`.

#### Disposition Determination and Disposition Tables

At match time, `ESP_RULE_ACTION_BLOCK` (`5`) supplies zero-based disposition index `Reason - 1` (`0` through `4`) to the subsystem disposition consumer.

##### Unified 5-Status Disposition Codes

Across the runtime disposition tables in `wesp.sys` (and `wesp_elam.sys` on `9000`), the five `ESP_BLOCK_REASON` values map as follows:

| `ESP_BLOCK_REASON` (`+1112`) | Wire Index | Runtime `NTSTATUS` (`!= 9000`) | Win32 / HRESULT Equivalence | Event `9000` (`BOOT_LOAD_DRIVER`) Effect |
| :---: | :---: | :---: | :--- | :--- |
| `1` (`ESP_BLOCK_REASON_VIRUS_INFECTED`) | `0` | `0xC0000906` (`STATUS_VIRUS_INFECTED`) | `ERROR_VIRUS_INFECTED` (`0x800700E1`) | Rejected at ingest (tag `46`) |
| `2` (`ESP_BLOCK_REASON_ACCESS_DENIED`) | `1` | `0xC0000022` (`STATUS_ACCESS_DENIED`) | `ERROR_ACCESS_DENIED` (`0x80070005`) | Rejected at ingest (tag `46`) |
| `3` (`ESP_BLOCK_REASON_NOT_FOUND`) | `2` | `0xC0000225` (`STATUS_NOT_FOUND`) | `ERROR_NOT_FOUND` (`0x80070490`) | Rejected at ingest (tag `46`) |
| `4` (`ESP_BLOCK_REASON_BAD_IMAGE`) | `3` | `0xC0000022` (slot present; rejected at ingest) | `ERROR_ACCESS_DENIED` (`0x80070005`) | `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`; `ntoskrnl` `PnpDoPolicyCheck` enforces for non-boot-critical drivers) |
| `5` (`ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL`) | `4` | `0xC0000022` (slot present; rejected at ingest) | `ERROR_ACCESS_DENIED` (`0x80070005`) | `BDCB_CLASSIFICATION = 3` (`BdCbClassificationBadCriticalImage`; `wesp_elam.sys` `boot_driver_callback` writes `3`; `ntoskrnl` `PnpDoPolicyCheck` allows boot-start critical drivers under default policy `3` unless bit `0x2` is cleared) |

##### Kernel Disposition Table Inventory

`wesp.sys` instantiates 17 static read-only runtime disposition tables across 3 structural categories (1 64-bit packed Filesystem/KTM table, 1 32-bit `NTSTATUS[5]` Process Creation table, and 15 separate contiguous 20-byte `NTSTATUS[5]` per-event Registry tables for `7000..7014`):

| Table Category | Data Type | Consumer Routine | Operational Effect |
| :--- | :--- | :--- | :--- |
| Filesystem and KTM Disposition Table (1 table) | 64-bit Packed (`status << 32 \| 1`) | Minifilter pre-op (`2000`, `2002..2003`, `3001..3006`, `3008`, `4000`, `4002`) and post-create (`2001`, `5000`, `6000`) callbacks | Low dword `1` selects complete-with-status (pre-op) or `FltCancelFileOpen` (post-create); high dword writes `CallbackData->IoStatus.Status`. Exceptions: `3000` and `4000` override the returned status (see per-family table below). |
| Process Creation Disposition Table (1 table) | 32-bit `NTSTATUS[5]` | `ps::create_process_notify` (`PsSetCreateProcessNotifyRoutineEx2`, `1000`) | Writes selected status directly to `PS_CREATE_NOTIFY_INFO.CreationStatus`. |
| Per-Event Registry Disposition Tables (15 tables) | 32-bit `NTSTATUS[5]` each | `cm::callback::registry_callback` (`CmRegisterCallbackEx`, `7000..7014`) | Returns selected `NTSTATUS` from the per-event registry callback table directly to Configuration Manager. |

#### Subsystem Refusal and Modification Mechanics

##### Master Per-Family Enforcement and Modification Inventory

| Family | Event Types | Capability Bits | Native `BLOCK` (`Action = 5`) and `EventModify` Behavior on Build `10.0.29712.1013` |
| :--- | :--- | :---: | :--- |
| Thread & Process Exit / Image Load | `1..3`, `1001..1002` | `0x01` | Monitor-only (`void` OS notification routines; `Action = 5` rejected with tag `16`). |
| Process Create | `1000` | `0x03` | Native `Action = 5` (`Reason 1..3`) writes the Process Creation Disposition Table `NTSTATUS` (`0xC0000906`, `0xC0000022`, or `0xC0000225`) directly into `PS_CREATE_NOTIFY_INFO.CreationStatus` inside `ps::create_process_notify`, aborting process creation in-kernel. |
| File Create | `2000` | `0x1B` | Native `Action = 5` (`Reason 1..3`) completes pre-create with `FLT_PREOP_COMPLETE`. Non-blocking rules also support `EventModify.Type = 3` (`ESP_FO_CREATE_MODIFY`, Tier 0 only). |
| File Open | `2001` | `0x03` | Native `Action = 5` (`Reason 1..3`) evaluates in `EspFsFilePostOpen` and cancels the open via `FltCancelFileOpen` in `EspFltPostCreate`. |
| File Read & Write | `2002`, `2003` | `0x0B` | Native `Action = 5` (`Reason 1..3`) completes pre-read / pre-write with `FLT_PREOP_COMPLETE`. |
| File Cleanup & Unlock | `2004`, `3009` | `0x09` | Monitor and completion only (`0x02` clear; OS cleanup/unlock cannot fail). |
| Section Sync Pre-Create | `3000` | `0x0B` | Native `Action = 5` (`Reason 1..3`) is accepted, but `EspFltPreAcquireSectionSync` discards the upper 32-bit disposition status and unconditionally hardcodes `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) regardless of `ESP_BLOCK_REASON`. |
| Filesystem Operations | `3001..3006`, `3008` | `0x0B` | Native `Action = 5` (`Reason 1..3`) fails query/set info, set security, directory query, FSCTL, set EA, and byte-range lock in pre-operation callbacks with the Filesystem Disposition Table status (`0xC0000906` / `0xC0000022` / `0xC0000225`). |
| File Query-Open | `3007` | `0x19` | `0x02` clear (`Action = 5` rejected); `EspFltPreQueryOpen` returns internal verdict `7` translated by `fltmgr::callback::pre_query_open_callback` to `FLT_PREOP_DISALLOW_FSFILTER_IO` (`6`), and supports `EventModify.Type = 4` (`ESP_FS_QUERY_OPEN_FILE_MODIFY { BOOL ShouldVetoBinding }`), vetoing `bindflt` bind-link resolution via `ECP_TYPE_VETO_BINDING` and `FltAcknowledgeEcp`. |
| KTM Commit & Rollback | `3010`, `3011` | `0x01` | Monitor-only in Build `10.0.29712.1013` static capability table (`0x02` clear; SDK transaction-event prose says `3010` supports block, whereas the static table is `0x01`). |
| Volume Mount & FSCTL | `4000`, `4002` | `0x0B` | Native `Action = 5` (`Reason 1..3`) fails volume mount (`EspFsVolumePreMount`) and volume FSCTL (`4002`). On `4000`, when `CallbackData->Iopb->OperationFlags & 0x01` (`SL_ALLOW_RAW_MOUNT`) is set, `EspFltPreMountVolume` overrides `IoStatus.Status` to `STATUS_UNRECOGNIZED_VOLUME` (`0xC000014F`). Because `FltObjects->FileObject == NULL` on mount, `ESP_IO_OPERATION_CONFIG.TargetFileObjectConfig.IncludeInNotification` (offset `+960`) must remain `0`: non-zero values evaluate `NotPresent` in filters and abort notification construction (`RelatedObjectCollection`). |
| Volume Dismount | `4001` | `0x01` | Monitor-only (`0x02` clear). |
| Named Pipe & Mailslot Create | `5000`, `6000` | `0x0B` | `wesp.sys` accepts `Action = 5` (`Reason 1..3`); `EspFltPipePostCreate` and `EspFltMailslotPostCreate` invoke `FltCancelFileOpen` when post-create returns packed `1` (gated on `FltSupportsStreamContexts != 0`), zeroing `IoStatus.Information` and writing the table-selected disposition `NTSTATUS` (`0xC0000906`, `0xC0000022`, or `0xC0000225`) into `CallbackData->IoStatus.Status`. |
| Registry Pre-Operations | `7000..7014` | `0x1B` (`7000..7001`), `0x0B` (`7002..7014`) | Native `Action = 5` (`Reason 1..3`) is enforced across all 15 events (`7000..7014`, including `7000` `REG_CREATE_KEY` and `7001` `REG_OPEN_KEY`): `cm::callback::registry_callback` returns the per-event disposition table's veto `NTSTATUS` directly to Configuration Manager. |
| Object Handle Create & Duplicate | `8000`, `8001` | `0x19` | `0x02` clear (`Action = 5` rejected with tag `16`, per MSDN by-design `ObRegisterCallbacks` contract); strip access bits via `EventModify.Type = 1` (`8000`) and `Type = 2` (`8001`) instead. |
| Boot Driver Load | `9000` | `0x07` | Supports `Action = 5` (`Reason 4..5` only) and `Action = 6` (`ALLOW`, `0x04`); requires `Lifetime = 4` (`PERSISTED_EARLY_BOOT`) to enforce through `wesp_elam.sys` during boot. |

##### File Create Pre-Complete Refusal (`2000`) and Access Mask Modification (`EventModify = 3`)

On `2000` (`ESP_EVENT_TYPE_FO_CREATE`, fired when `CreateDisposition != FILE_OPEN`), `Action = 5` (`ESP_RULE_ACTION_BLOCK`) maps `Reason - 1` (`0..2`) through the Filesystem Disposition Table to `(status << 32) | 1`; `EspFltPreCreate` unpacks the status and returns verdict `1`, causing `fltmgr::callback::pre_create_callback` to write `CallbackData->IoStatus.Status` and return `FLT_PREOP_COMPLETE` before the IRP reaches the filesystem.

When a non-blocking rule on `2000` specifies `EventModify.Type = 3` (`ESP_EVENT_MODIFY_TYPE_FO_CREATE`, `DataSize = 16`, `ESP_FO_CREATE_MODIFY` wrapping `ESP_ACCESS_MASK_MODIFICATION_LIST`), `wesp.sys` iterates each 8-byte `ESP_ACCESS_MASK_MODIFICATION { ACCESS_MASK AccessToSet (+0); ACCESS_MASK AccessToClear (+4); }` entry. For each entry it updates `SecurityContext->DesiredAccess` and `AccessState->RemainingDesiredAccess` via `mask = (mask | AccessToSet) & ~AccessToClear`, calls `FltSetCallbackDataDirty(CallbackData)`, and proceeds with the modified access mask. Neither `espclient.dll` (`AccessMaskModificationList::from_ffi`, which checks only non-null pointer and 4-byte alignment) nor `wesp.sys` enforces disjointness between `AccessToSet` and `AccessToClear`; overlapping bits are silently cleared by `~AccessToClear` at runtime.

##### Object Manager Handle Access Modification (`8000` and `8001`) and Query-Open Bind Veto (`3007`)

Because Windows `ObRegisterCallbacks` cannot fail handle creation outright (`OB_PREOP_SUCCESS` is the sole return code), `8000` (`OB_CREATE_HANDLE`) and `8001` (`OB_DUPLICATE_HANDLE`) omit `0x02` (`BLOCK`). Instead, they enforce least-privilege access stripping through `EventModify.Type = 1` (`ESP_OB_CREATE_HANDLE_MODIFY`) and `Type = 2` (`ESP_OB_DUPLICATE_HANDLE_MODIFY`), rewriting `Parameters->CreateHandleInformation.DesiredAccess` or `DuplicateHandleInformation.DesiredAccess` via `mask = (mask | AccessToSet) & ~AccessToClear` (for example, clearing `PROCESS_VM_WRITE` `0x0020` or `PROCESS_DUP_HANDLE` `0x0040`).

On `3007` (`ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE`), `EventModify.Type = 4` (`ESP_FS_QUERY_OPEN_FILE_MODIFY { BOOL ShouldVetoBinding; }`, `DataSize = 4`) instructs `EspFltPreQueryOpen` (via `EspFltIsKernelModeEcpPresent` for `ECP_TYPE_VETO_BINDING` and `FltAcknowledgeEcp`) to veto `bindflt.sys` bind-link resolution during `IRP_MJ_NETWORK_QUERY_OPEN` without failing the subsequent fallback `IRP_MJ_CREATE`.

##### Post-Operation Cancellation (`2001`, `5000`, `6000`)

On `2001` (`ESP_EVENT_TYPE_FO_OPEN`, fired when `CreateDisposition == FILE_OPEN`), `EspFltPreCreate` synchronizes the IRP (`FLT_PREOP_SYNCHRONIZE`) and evaluates `2001` rules in `EspFsFilePostOpen` after the filesystem opens the target. When an `Action = 5` rule matches, `EspFltPostCreate` invokes `FltCancelFileOpen(Instance, FileObject)`, zeroes `IoStatus.Information`, writes the disposition `NTSTATUS` (`0xC0000906`, `0xC0000022`, or `0xC0000225`) into `CallbackData->IoStatus.Status`, removes tracking state via `EspfsRemoveFileObject`, and returns `FLT_POSTOP_FINISHED_PROCESSING`. Similarly, on `5000` (`PIPE_CREATE`) and `6000` (`MAILSLOT_CREATE`), `EspFltPipePostCreate` and `EspFltMailslotPostCreate` invoke `FltCancelFileOpen` when post-create evaluation returns packed verdict `1` (gated on `FltSupportsStreamContexts != 0`), zeroing `IoStatus.Information` and writing the table-selected disposition `NTSTATUS` (`0xC0000906`, `0xC0000022`, or `0xC0000225` for `Reason 1..3`) into `CallbackData->IoStatus.Status`.

## Telemetry Plane and Client Runtime

### Asynchronous Notification Pipeline and Memory Accounting

The notification pipeline enqueues kernel event payloads onto per-client `EventQueue` buffers and delivers them asynchronously over `\EspFilterPort`.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as User Process<br/>User Application<br/>(I/O Initiator)
    participant Driver as wesp.sys<br/>Event Producer
    participant Queue as wesp.sys<br/>Kernel EventQueue<br/>(Async / Connected)
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Filter Manager)
    participant Client as espclient.dll<br/>PortListener
    participant Agent as Consumer Process<br/>Security Agent<br/>(Consumer)

    rect rgb(240, 245, 255)
        App->>Driver: Intercepted Activity (e.g., Registry SetValue)
        activate Driver
        Driver->>Driver: Rule Match: Notification Required
        Driver->>Driver: Allocate from 4 KiB and 64 KiB nonpaged lookasides
        Driver->>Driver: Write Header (0x78) & Event Data (0xA8)
        Driver->>Driver: Populate 24-byte Pointer-Fixup Relocation Table

        Driver->>Queue: Enqueue Async Notification
        activate Queue
        Queue->>Queue: Memory Accounting: (element_count << 16) | 0x1000
        Queue->>Queue: Insert into Dynamic Hash Table
        deactivate Driver
    end

    rect rgb(255, 250, 240)
        Note over App,Agent: Two-Stage Asynchronous Notification Retrieval
        Client->>Queue: FilterGetMessage (Armed Overlapped Read)
        Queue-->>Client: Return Notification Envelope (0x1010 Buffer)
        deactivate Queue
        activate Client
        Note over Client: 4,088-byte Stage 1 data region carries the 120B header, IDs,<br/>fixup table, and inline payload together (3,976B remaining in the 4,096B slab);<br/>combined notifications exceeding Stage 1 overflow to Stage 2.

        opt Notification exceeds Stage 1 inline region
            Client->>Port: FilterSendMessage(Kind 28: Payload Fetch)
            activate Port
            Port->>Driver: Request Variable Payload
            activate Driver
            Driver-->>Port: Return Payload Bytes
            deactivate Driver
            Port-->>Client: Payload Received
            deactivate Port
        end

        Client->>Client: EspRsInitNotification():<br/>Apply Dual-Base Pointer Relocations<br/>across Envelope & Payload Bases

        alt Mode 1: Callback Delivery
            Client->>Agent: Execute Application Callback(Notification, Context)
        else Mode 2: IOCP Delivery
            Client->>Client: PostQueuedCompletionStatus(<br/>  CompletionPort, Bytes: 0x20, Key: 0, Overlapped: Notification<br/>)
            Agent->>Client: GetQueuedCompletionStatus()
        end
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Agent: Independent Lifecycle Completion
        Agent->>Agent: Inspect Properties & Perform Analysis
        Agent->>Client: EspCompleteEventNotification(Notification)
        activate Client

        Client->>Port: FilterSendMessage(Kind 2: Complete Notification)
        activate Port
        Port->>Driver: Forward Completion Acknowledgment
        activate Driver
        Driver->>Queue: Remove Entry & Refund Memory Quota
        Driver-->>Port: Success (0-byte reply)
        deactivate Driver
        Port-->>Client: Success
        deactivate Port

        Client-->>Agent: Released
        deactivate Client

        Agent->>Client: EspFreeEventNotification(Notification)
        activate Client
        Client->>Client: Free Local Payload & Base Buffers
        deactivate Client
    end
```

#### Producer-Consumer Queue Architecture

The kernel-side `EventQueue` manages event buffering:

- **Queue States**: A queue operates in `Async` state (buffering events while a user-mode connection is pending or disconnected) or `Connected` state (actively signaling worker threads).
- **Memory Quota and Accounting**: Every notification incurs a base memory charge calculated as `(element_count << 16) | 0x1000` (a 4,096-byte baseline plus 65,536 bytes per counted sub-element).
- **Memory Pressure Monitoring**: The queue monitors memory usage percentage in `EventQueue::report_memory_usage` against configured low (`RecoveryThresholdPercent`) and high (`MemoryThresholdPercent`) thresholds (`1 <= RecoveryThresholdPercent < MemoryThresholdPercent <= 99`). Level `1` (`ESP_EVENT_QUEUE_STATE_FULL`) indicates limit saturation (`usage >= limit`), Level `2` (`ESP_EVENT_QUEUE_STATE_MEMORY_THRESHOLD_EXCEEDED`) indicates usage at or above the **high** warning threshold (`MemoryThresholdPercent`), and Level `3` (`ESP_EVENT_QUEUE_STATE_RECOVERED`) indicates recovery at or below the **low** recovery threshold (`RecoveryThresholdPercent`). State transitions notify the consumer over the queue's dedicated state-change channel so it can shed load or drain faster.
- **Notification Entry States**: Individual entries start in pre-enqueue state `0` and immediately transition inside `AsyncStateInner::enqueue` to state `1` (Queued / Pending), then to In-Flight Send (`2`), Delivered (`3`), and Removed / Failed (`4`). Clearing a queue via `EspClearEventQueue` (`EventQueue::clear`) removes **only** entries in state `1`.
- **Producer and Consumer Stages**: Quota applies at enqueue time, not at delivery. The consumer stage blocks in `FltSendMessage` until the client drains the port: the event worker passes Timeout NULL for variable-length delivery with a length assert, while the state worker passes a 30-second relative timeout for 4-byte notifications.

#### Notification Formatting, Pointer Relocation, and Official Envelope ABI

`wesp.sys` maintains two nonpaged lookaside slabs for notifications: a 4 KiB envelope slab and a 64 KiB overflow payload slab:

- **Kernel-Internal Framing (Notification Header and Pointer-Fixup Entries)**: Inside the Stage 1 `0x1010`-byte (4,112-byte) receive buffer, a 120-byte (`0x78`-byte) internal header tracks total payload length, the kernel notification correlation cookie, and a table of 24-byte pointer-fixup relocation entries:
  - `+0 BOOLEAN IsEventObject` (1-byte flag + 7-byte pad).
  - `+8 UINT64 PointerOffset` (offset of the 8-byte pointer slot being patched).
  - `+16 UINT64 TargetOffset` (offset of the pointed-to target object, which receives the user-mode client pointer at target `+0` when `IsEventObject != 0`).

  `try_reserve_slice` caps relocation table counts at `< 2,731` entries (`2,730 * 24 = 65,520` bytes) to fit inside a 64 KiB slab without overflow. On receipt in user mode, `EspRsInitNotification` resolves every relative pointer across the fixed envelope and optional Stage 2 heap buffer into absolute user-mode pointers before invoking the callback or posting to IOCP.
- **User-Mode `ESP_EVENT_NOTIFICATION` (32 Bytes, `esptypes.h`)**:
  - `+0`: `GUID EventQueueId` (16-byte queue `GUID`).
  - `+16`: `ESP_EVENT_NOTIFICATION_VERSION Version` (4B: `1 = ESP_EVENT_NOTIFICATION_VERSION_1`, followed by 4 bytes of alignment padding at `+20..+23`).
  - `+24`: `void* NotificationData` (8B relocated user-mode pointer to `ESP_EVENT_NOTIFICATION_DATA_V1`).
- **Official `ESP_EVENT_NOTIFICATION_DATA_V1` (168 Bytes / `0xA8` Bytes, `esptypes.h`)**:
  - `+0`: `UINT64 EventId` (8B monotonic kernel event identifier).
  - `+8`: `GUID RuleId` (16B `GUID` of the matched rule).
  - `+24`: `ESP_RULE_ACTION RuleAction` (4B matched `ESP_RULE_ACTION` in `1..9`).
  - `+28`: `ESP_EVENT_NOTIFICATION_FLAGS NotificationFlags` (4B: `0x1 = ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED` when buffered while the queue had no active listener, such as early boot).
  - `+32`: `ESP_THREAD_INFO CurrentThread` (40B `PsGetCurrentThread` snapshot).
  - `+72`: `ESP_PROCESS_INFO CurrentProcess` (48B `PsGetCurrentProcess` snapshot, walking `ParentProcessInfo` with PID-reuse guard `ChildStartKey > ParentStartKey` in `wesp.sys`).
  - `+120`: `ESP_EVENT_TYPE EventType` (4B sparse `ESP_EVENT_TYPE`, followed by 4 bytes of padding at `+124..+127`).
  - `+128`: `ESP_PROPERTY_QUERY ClientQuery` (16B results for `RuleConfig.ClientConfig.Properties`).
  - `+144`: `ESP_PROPERTY_QUERY EventQuery` (16B results for `RuleConfig.EventConfig.Properties`).
  - `+160`: `const void* EventParameters` (8B relocated pointer to the per-event `ESP_<EVENT>_PARAMETERS` struct documented across all 46 active events in [Complete Event Configuration and Notification Parameter Schemas](#complete-event-configuration-and-notification-parameter-schemas)).

Related-object collection in `wesp.sys` recurses before formatting: `ESP_FILE_OBJECT_INFO` chains into `FileStream`/`Volume`/`Pipe`/`Mailslot` and `KtmTransaction` collectors; `ESP_THREAD_INFO` chains into `Token` and `OwningProcess` collectors; `ESP_PROCESS_INFO` chains into `Token`, `ImageFile` (`FileStream`, `File`, `Volume`, and `Disk`), and `ParentProcessInfo`; and `ESP_REGISTRY_KEY_OBJECT_INFO` chains into `RegistryKey` and `KtmTransaction` collectors.

#### Two-Stage Retrieval Protocol

To balance fixed-buffer efficiency with variable-length event data, delivery uses a two-stage protocol:

1. **Stage 1 (Envelope Delivery)**: `EspAllocateEventNotification(void)` allocates 4,112 bytes (`0x1010`: 16-byte `FILTER_MESSAGE_HEADER`, 8-byte header prefix, and 4,088-byte data region) and returns `base + 24` as `ESP_EVENT_NOTIFICATION*` (or `NULL` on allocation failure). `EspArmEventNotification(Queue, Notification)` posts an overlapped `FilterGetMessage` read, treating `ERROR_IO_PENDING` (`0x800703E5`) as success; `Queue` may be `NULL` when re-arming a previously armed notification on the same queue.
2. **Stage 2 (Overflow Payload Retrieval)**: When variable-length data exceeds the 4,088-byte inline region, `espclient.dll` allocates a heap buffer (tracked at trailer offset `+88` and freed by `Esp::EventQueue::FreeEventNotification` before freeing `base`) and sends `FilterSendMessage` Wire Tag `28` (`GetNotificationPayload`) before running `EspRsInitNotification`. If `GetPayloadBuffer` or `EspRsInitNotification` fails inside `Esp::EventQueue::NotificationCallback`, the runtime logs the error via WIL, sets `Notification->NotificationData = NULL`, and still delivers the notification envelope to the callback or IOCP (`0x20` bytes, `CompletionKey = 0`).

#### Dedicated State-Change Channel

`EspSetEventQueueStateChangeCallback(Queue, Callback, CallbackContext, MemoryThresholdPercent, RecoveryThresholdPercent)` opens Connect Opcode `6` (`Cookie = 3`) to deliver 4-byte `ESP_EVENT_QUEUE_STATE` updates (levels 1–3 above) using a 30-second relative kernel send timeout. User mode checks only that `Queue` and `Callback` are non-null; `wesp.sys` enforces the `1..99` percentage bounds (`RecoveryThresholdPercent < MemoryThresholdPercent`) during connection.

#### Lifecycle Completion Acknowledgment

When the user-mode consumer finishes inspecting an event, it calls `EspCompleteEventNotification(Notification)` (Wire Tag `2`), removing the entry from the kernel in-flight hash table and refunding its `(element_count << 16) | 0x1000` memory charge. `EspCompleteEventNotification` imposes no kernel deadline and may execute out of order, though uncompleted notifications retain `MaxCapacityBytes` quota and keep referenced `ESP_EVENT_OBJECT` IDs alive. `EspFreeEventNotification(Notification)` (`VOID` return) frees any Stage 2 overflow heap buffer and the base buffer and must **never** be called while `Notification` remains armed on a connected queue.

## Client Library Architecture: espclient.dll

### Client Runtime Overview

`espclient.dll` (1,115,280 bytes on Build `10.0.29712.1013`) implements the user-mode WESP SDK (`espclient.h` and `esptypes.h`). The SDK surface exposes **120 exported functions**, **33 header-only `inline` property accessors** (`EspGetPropertyError` plus 32 typed `EspGetProperty*` helpers), and **2 callback typedefs** (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`).

Internally, `espclient.dll` partitions into three layers: the exported C API layer, an internal C++ runtime (`Esp::` namespace owning port handles, `PortListener` thread-pool I/O, and intrusive reference-counted object bodies), and a statically linked Rust crate (`espclient_rs`) that validates descriptors, compiles ROBDDs, and relocates notifications; the C++/Rust boundary spans 38 `EspRs*` shims and 6 `EspCpp*` reverse callbacks. Before opening `\EspFilterPort` on registration, unregistration, connection, and enumeration exports, `Esp::WespDriver::StartIfNeeded` queries the Service Control Manager to auto-start the `wesp` service if needed (caching process-wide readiness and retrying once on Win32 error `15631`).

Every opaque handle (`ESP_CLIENT`, `ESP_EVENT_QUEUE`, `ESP_FILTER`, `ESP_RULE`, `ESP_COLLECTION`, `ESP_EVENT_OBJECT_REF`) is a 16-byte `{ Body*, RefCountControlBlock* }` heap pair, whereas `ESP_EVENT_OBJECT` is a direct non-owning view pointer that carries no close function.

#### Client Identity Versus Session Connection

- **Identity Registration (`EspRegisterClient`)**: Opens an ephemeral Connect Opcode `1` connection transmitting the 32-byte `ESP_CLIENT_DESCRIPTOR` (`+0 GUID ClientId`, `+16 PCWSTR ClientName` [1–256 chars], `+24 PCWSTR Altitude` [1–256 chars arbitrary-precision decimal string]). `wesp.sys` (`ClientManager::register`) enforces uniqueness (`0x800700B7` `ERROR_ALREADY_EXISTS`) on **`ClientId` and `Altitude`** (`ClientName` is non-unique) inside a dynamically growing `ClientCollection`. For Tier 0 (`Full`) clients, the entry persists to `\Registry\Machine\SYSTEM\WESP\PersistedStore\Clients`; for Tier 1 (`Restricted`) clients, `ClientObject::new` ignores caller altitude, auto-generates `"0.<10-digit atomic counter>"`, and skips `ClientPersistedStore` (in-memory only). The ephemeral port handle closes immediately.
- **Session Connection (`EspConnectClient`)**: Opens a persistent Connect Opcode `3` (`Cookie = 1`, 20-byte connect context) connection returning an `ESP_CLIENT` handle. In `wesp.sys` (`ClientManager::handle_connect_request`), the driver queries code integrity (test-sign bit `0x02`) and primary-token `TokenSecurityAttributes` (class `39`, `WESP://Permission` with `ValueType 0x10`, `Version 1`, `Length >= 16`). Retail (`!testsigning`) enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` plus `(PsProtection & 0xF7) == 0x31` (`AM-PPL`) when `Permissions == 2`; under `testsigning` on Build `10.0.29712.1013`, both the `0x4D564900` prefix check and `AM-PPL` check are bypassed. After locating the registered client via `find_by_id`, the driver records the process-to-client association in `ConnectedClientProcesses` and returns the Role `1` port handle.
- **Identity Unregistration (`EspUnregisterClient`)**: Opens an ephemeral Connect Opcode `2` connection removing persisted metadata, queues, collections, and rules for a disconnected client (`0x8007139F` `ERROR_INVALID_STATE` if an active session remains connected). `EspQueryClientDescriptor(ClientId, &Descriptor)` allocates a single contiguous block containing `ESP_CLIENT_DESCRIPTOR` plus embedded `ClientName` and `Altitude` strings, freed with one `EspFreeMemory(Descriptor)` call.

Creating an event queue (`EspCreateEventQueue`) completes session setup; closing queues, disconnecting the session, and unregistering the client tear the session down.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Client API
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Filter Manager)
participant Driver as wesp.sys<br/>Driver Manager
participant Store as ntoskrnl.exe<br/>Registry Store<br/>(Allowlist)

    rect rgb(240, 245, 255)
        Note over App,Store: Scenario A: Ephemeral Identity Registration
        App->>Client: EspRegisterClient(&Descriptor: ClientId, ClientName, Altitude)
        activate Client
        Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 1 + GUID + Name + Altitude<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        activate Driver
        Driver->>Driver: Validate Descriptor Bounds (<= 256 chars)
        Driver->>Driver: Verify Altitude Uniqueness via RtlCompareAltitudes
        Driver->>Store: Persist Client Identity (Tier 0 only; Tier 1 in-memory)
        Driver-->>Port: Accept (cookie 0, ephemeral port handle)
        deactivate Driver
        Port-->>Client: Connection Established
        Client->>Client: Close Port Handle Immediately
        Client-->>App: S_OK (Client Registered in Allowlist)
        deactivate Client
        deactivate Port
    end

    rect rgb(255, 250, 240)
        Note over App,Store: Scenario B: Ephemeral Metadata Discovery (No Session Handle Required)
        App->>Client: EspEnumerateRegisteredClients(&Count, &Guids)
        activate Client
        Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 5 / Ephemeral Control<br/>)
        activate Port
        Port->>Driver: Create Temporary Role-0 Control Connection
        activate Driver
        Driver-->>Port: Ephemeral Control Port Handle
        deactivate Driver
        Port-->>Client: Port Ready
        Client->>Port: FilterSendMessage(Kind 7: Enumerate Registered Clients)
        Port->>Driver: Retrieve Allowlist Snapshot
        activate Driver
        Driver-->>Port: Array of Client GUIDs + Trailing u32 Count
        deactivate Driver
        Port-->>Client: Payload Received
        Client->>Client: Close Ephemeral Port Handle
        Client-->>App: Return S_OK with GUID Buffer
        deactivate Client
        deactivate Port
    end

    rect rgb(240, 255, 245)
        Note over App,Store: Scenario C: Persistent Session Connection
        App->>Client: EspConnectClient(ClientGuid, &ClientHandle)
        activate Client
        Client->>Client: Allocate 48-byte block (16-byte refcount header + 32-byte Esp::ClientObject body)
        Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 3 + ClientGuid<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        activate Driver
        Driver->>Driver: Query code integrity, token attributes,<br/>and retail 0x4D564900 / PPL checks
        Driver-->>Port: Accept Session (cookie 1, Role 1 port handle)
        deactivate Driver
        Port-->>Client: Session Established
        Client->>Client: Store Port Handle in Esp::ClientObject<br/>Initialize Refcount (Strong=1, Weak=1)
        Client->>Client: Allocate 16-byte Public Handle Pair<br/>{ Esp::ClientObject*, RefCountControlBlock* }
        Client-->>App: Return S_OK with ClientHandle
        deactivate Client
        deactivate Port
    end
```

#### Handle Encapsulation and Reference Counting

Public handles are returned as opaque pointer-sized handles representing an internal 16-byte structure:

- Pointer 1: Address of the underlying object body (`Esp::ClientObject`, `Esp::EventQueue`, `Esp::Filter`, `Esp::Rule`, `Esp::Collection`, or `Esp::EventObjectReference`).
- Pointer 2: Address of the intrusive reference-count control block.

`Esp::ClientObject` stores its session port handle (past the 16-byte refcount header) and client GUID, while `Esp::PortListener` owns the queue port handle. `Esp::Rule` and `Esp::Filter` are purely client-side objects with no port handle; `EspUpdateRules` serializes them over the client's session port.

The control block maintains separate strong and weak 32-bit reference counters. Handle duplication increments the strong counter using atomic interlocked operations. Closing a handle (`EspCloseFilter`, `EspCloseRule`, `EspCloseCollection`, `EspCloseEventQueue`, `EspCloseEventObjectReference`) decrements the strong counter; when the counter reaches zero, the object deleter executes, closing driver handles and releasing heap buffers. As a fast-path optimization, reading strong and weak counts simultaneously as `0x100000001` (both equal to 1) triggers immediate destruction without secondary atomic synchronization.

#### Delivery Modes and Thread-Pool I/O

`EspCreateEventQueue(Client, Descriptor, &Queue)` creates an event queue from a 32-byte `ESP_EVENT_QUEUE_DESCRIPTOR`:

- `+0 GUID QueueId`: Caller-specified queue GUID (`GUID_NULL` auto-generates a `GUID`).
- `+16 ESP_EVENT_QUEUE_TYPE QueueType`: `1 = ESP_EVENT_QUEUE_TYPE_ASYNC`.
- `+20 ESP_EVENT_QUEUE_LIFETIME Lifetime`: `1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`.
- `+24 UINT32 MaxCapacityBytes`: Queue memory limit (`0` selects the kernel default of 100 MiB / 104,857,600 bytes in `ClientObject::create_event_queue`).
- `+28 ESP_EVENT_NOTIFICATION_VERSION NotificationVersion`: `1 = ESP_EVENT_NOTIFICATION_VERSION_1`.

Event queues transition from Mode `0` (`Disconnected`) to exactly one delivery binding:

- **Mode 1 (`EspConnectEventQueueWithCallback`)**: `EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, CallbackContext)` (`MaxWorkerThreadCount == 0` defaults to logical processor count; `1` enforces serial callback dispatch) invokes `ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK(Notification, CallbackContext)` on internal `Esp::PortListener` thread-pool threads.
- **Mode 2 (`EspConnectEventQueueWithIocp`)**: `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` creates an internal completion port and returns a duplicated handle in `*IocpHandle`, which the caller must close via `CloseHandle(*IocpHandle)`. Ready notifications post with `CompletionKey = 0` (`ESP_IOCP_COMPLETION_KEY_NOTIFICATION`) and `lpOverlapped = (LPOVERLAPPED)Notification`; queue teardown posts `CompletionKey = 1` (`ESP_IOCP_COMPLETION_KEY_TEARDOWN`).

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Listener as espclient.dll<br/>Esp::PortListener
    participant TP as ntdll.dll<br/>Thread Pool IO<br/>(CreateThreadpoolIo)
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Queue Port)
    participant Driver as wesp.sys<br/>EventQueue

    rect rgb(240, 245, 255)
        Note over App,Driver: Delivery Mode 1: Thread-Pool Worker Callback
        App->>Listener: EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, Context)
        activate Listener
        Listener->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 4 + ClientId + QueueId<br/>)
        activate Port
        Port->>Driver: Attach EventQueue Delivery Port (Cookie 2)
        activate Driver
        Driver-->>Port: Queue Port Handle
        deactivate Driver
        Port-->>Listener: Queue Port Connected
        deactivate Port
        Listener->>Listener: CreateThreadpool() (0 defaults to CPU count)<br/>SetThreadpoolThreadMaximum() + CreateThreadpoolIo(Port, ThreadPoolCallback)
        Listener-->>App: S_OK (Queue Connected in Mode 1)
        deactivate Listener
        App->>Listener: EspAllocateEventNotification() + EspArmEventNotification(Queue, Notification)
        activate Listener
        Listener->>Port: PortListener::ArmIo (StartThreadpoolIo + FilterGetMessage 0x1010)
        activate Port
        Port-->>TP: Overlapped Read Pending
        deactivate Port
        Listener-->>App: S_OK (Armed)
        deactivate Listener
        Note over App,Driver: Later: Event Telemetry Produced in Kernel
        Driver->>Port: Event Enqueued: Signal Armed Read
        activate Port
        Port-->>TP: Overlapped Read Completed (0x1010 Bytes)
        deactivate Port
        activate TP
        TP->>Listener: ThreadPoolCallback(Overlapped)
        activate Listener
        Listener->>Port: FilterSendMessage(Kind 28: Retrieve Payload)
        activate Port
        Port->>Driver: Fetch Variable-Length Payload
        activate Driver
        Driver-->>Port: Payload Bytes
        deactivate Driver
        Port-->>Listener: Payload Received
        deactivate Port
        Listener->>Listener: EspRsInitNotification():<br/>Apply Dual-Base Pointer Relocations
        Listener->>App: Execute Callback(Notification, Context)
        activate App
        App-->>Listener: Callback Returns
        deactivate App
        deactivate Listener
        deactivate TP
        Note over App,Listener: Event path does not auto-re-arm; caller re-arms after completion.<br/>Only the state channel auto-re-arms.
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Delivery Mode 2: I/O Completion Port Binding
        App->>Listener: EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)
        activate Listener
        Listener->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 4 + ClientId + QueueId<br/>)
        activate Port
        Port->>Driver: Attach EventQueue Delivery Port (Cookie 2)
        activate Driver
        Driver-->>Port: Queue Port Handle
        deactivate Driver
        Port-->>Listener: Queue Port Connected
        deactivate Port
        Listener->>Listener: CreateIoCompletionPort(INVALID_HANDLE_VALUE)<br/>DuplicateHandle into Caller Process<br/>CreateThreadpool() + CreateThreadpoolIo(Port, ThreadPoolCallback)
        Listener-->>App: S_OK with *IocpHandle (Caller owns CloseHandle)
        deactivate Listener
        App->>Listener: EspAllocateEventNotification() + EspArmEventNotification(Queue, Notification)
        activate Listener
        Listener->>Port: PortListener::ArmIo (StartThreadpoolIo + FilterGetMessage 0x1010)
        activate Port
        Port-->>TP: Overlapped Read Pending
        deactivate Port
        Listener-->>App: S_OK (Armed)
        deactivate Listener
        Note over App,Driver: Later: Event Arrives and Payload Fetched by Worker
        activate TP
        TP->>Listener: ThreadPoolCallback(Overlapped)
        activate Listener
        Listener->>Listener: Retrieve Payload (Kind 28) & Apply Fixups
        Listener->>Listener: PostQueuedCompletionStatus(<br/>  CompletionPort, Bytes: 0x20, Key: 0, Overlapped: Notification<br/>)
        deactivate Listener
        deactivate TP
        App->>App: GetQueuedCompletionStatus(IocpHandle, &Bytes, &Key, &Notification)
        Note over App: Key 0 = NOTIFICATION, Key 1 = TEARDOWN.
    end

    rect rgb(240, 255, 245)
        Note over App,Driver: Dedicated State-Change Channel (Auto-Rearming)
        App->>Listener: EspSetEventQueueStateChangeCallback(Queue, StateCallback, Context, MemPct, RecPct)
        activate Listener
        Listener->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 6 + ClientId GUID + QueueGuid + Thresholds<br/>)
        activate Port
        Port->>Driver: Connect State-Change Port
        activate Driver
        Driver-->>Port: Dedicated State Port Handle
        deactivate Driver
        Port-->>Listener: State Channel Connected
        deactivate Port
        Listener->>Port: FilterGetMessage(20-byte Receive Buffer)
        activate Port
        Listener-->>App: S_OK
        deactivate Listener
        Note over App,Driver: Kernel State Shift / Quota Warning Occurs
        Driver->>Port: Deliver 4-byte ESP_EVENT_QUEUE_STATE (30s Timeout)
        Port-->>Listener: State Message Received
        deactivate Port
        activate Listener
        Listener->>App: Execute StateCallback(State, NULL, Context)
        activate App
        App-->>Listener: State Handled
        deactivate App
        Listener->>Port: FilterGetMessage(20-byte Buffer) (Auto-Rearm)
        activate Port
        Port-->>Listener: State Read Armed
        deactivate Port
        deactivate Listener
    end
```

The event path does not auto-re-arm: `Esp::PortListener::ThreadPoolCallback` dispatches `Notification` and decrements the pending counter without re-arming, so the consumer calls `EspArmEventNotification(Queue, Notification)` (`Queue` may be `NULL` on re-arm) after `EspCompleteEventNotification`. During `EspDisconnectEventQueue` / `EspCloseEventQueue`, `Esp::PortListener::CompleteDisconnect` executes `CancelIoEx` -> `WaitOnAddress` (300,000 ms unbiased-time budget) -> `WaitForThreadpoolIoCallbacks` -> IOCP teardown post (`CompletionKey = 1`), triggering fail-fast process termination if called outside state `1`, if the 300,000 ms drain budget expires, or if `WaitOnAddress` fails with any error other than `ERROR_TIMEOUT` (`1460`).

#### Object Reference Subsystem

Tier 0 (`Full`) clients create owning `ESP_EVENT_OBJECT_REF` handles (`Wire Tag 3` create, `Wire Tag 4` `CloseKey` release) across 15 internal `ReferenceEventObject` key kinds (`1..15`, mapped to `0..14` on the wire) through 21 reference and view exports. In `wesp.sys`, `EventObjectManager::get_event_object_by_key` (Tier 0 only; Tier 1 fails with `STATUS_ACCESS_DENIED`) resolves each key, mints or increments the `EventObject` entry, and records a monotonic `CloseKey` in the per-client reference table (see [Event Object Identity and Argument Resolution](#event-object-identity-and-argument-resolution)):

- **Event Object By View or ID (`Key 1`, 8B `EventObjectId`)**: `EspCreateEventObjectReference(Object, &Ref)`, `EspCreateEventObjectReferenceById(Client, ObjectId, &Ref)`, and `EspDuplicateEventObjectReference(Ref, &Dup)` (`ObjectId != 0`; works for all 14 object types including notification-only `FILE_OBJECT`, `REGISTRY_KEY_OBJECT`, and `KTM_TRANSACTION`).
- **Process and Thread (`Key 2` and `Key 3`, 4B `PID`/`TID`)**: `EspCreateProcessReference` and `EspCreateThreadReference` (`!= 0`).
- **File and FileStream By Path or ID (`Key 4..7`)**: `EspCreateFileReferenceByPath` (`Key 4`) and `EspCreateFileStreamReferenceByPath` (`Key 6`) accept a 24-byte `ESP_PATH` (`1=DOS` or `2=NT`), normalized by `Esp::EnsureNtPath` into a 16-byte wire `UNICODE_STRING`. `EspCreateFileReferenceById` (`Key 5`, 32B `GUID + FILE_ID_128`) and `EspCreateFileStreamReferenceById` (`Key 7`, 48B `GUID + FILE_ID_128 + UNICODE_STRING`) look up files and streams by volume GUID and 128-bit file ID.
- **Volume and Disk (`Key 8` 16B `GUID`, `Key 9` 16B wire `UNICODE_STRING` from 24B `ESP_PATH`)**: `EspCreateVolumeReference` and `EspCreateDiskReference`. On Build `10.0.29712.1013`, `wesp.sys` (`EventObjectManager::get_event_object_by_key`) resolves `Key 9` via `EspFltGetVolumeFromName` + `FltGetDiskDeviceObject`, succeeding for volume paths (`C:` or `\Device\HarddiskVolume3`) and returning `0x80070015` on raw `\Device\Harddisk0\DR0` or `\\.\PhysicalDrive0` paths.
- **Pipe, Mailslot, and RegistryKey (`Key 10..12`, 16B wire `UNICODE_STRING` from 24B `ESP_PATH`)**: `EspCreatePipeReference` (requiring the `\\.\pipe\` or `\Device\NamedPipe\` prefix), `EspCreateMailslotReference`, and `EspCreateRegistryKeyReference` (accepts `2=NT` `\REGISTRY\...` paths without opening the key handle in `wesp.sys`, while `Esp::EnsureNtRegistryPath` accepts **only `HKLM` and `HKU`** DOS prefixes, returning `0x800700A1` `ERROR_BAD_PATHNAME` for other DOS hive names such as `HKCU`, `HKCR`, or `HKEY_LOCAL_MACHINE`).
- **Process and Thread Tokens (`Key 13` and `Key 14`, 4B `PID`/`TID`)**: `EspCreateProcessTokenReference` (primary token) and `EspCreateThreadTokenReference` (impersonation token; returns `0xC000005C` `STATUS_NO_TOKEN` when not impersonating).
- **Desktop (`Key 15`, 8B `HDESK`)**: `EspCreateDesktopReference(Client, PCWSTR DesktopName, &Ref)` calls `USER32!OpenDesktopW(DesktopName, 0, FALSE, 0)` (`dwDesiredAccess = 0`) in user mode, transmits the `HDESK` handle value on `Key 15`, and calls `CloseDesktop`.

*Build `10.0.29712.1013` By-ID Validation Quirks*: `EspCreateFileReferenceById` validates only non-null pointers, `FileId->Type == ExtendedFileIdType` (`2`), and non-null `VolumeGuid` without checking `FileId->dwSize >= 24`. `EspCreateFileStreamReferenceById` omits `return E_INVALIDARG` when `FileId->Type != 2` (substituting 16 zero bytes) and unconditionally prepends `:` to non-null `StreamName` (`<= 0x7FFF` wide chars; passing `":ads:$DATA"` produces `"::ads:$DATA"`).

##### Reply Blob, All 14 `ESP_EVENT_OBJECT_TYPE` Schemas, and Views

A successful `Wire Tag 3` call returns 32 bytes (`+0 UINT64 CloseKey`, `+8 ClientPtr slot`, `+16 UINT64 EventObjectId`, `+24 ESP_EVENT_OBJECT_TYPE Type`, `+28 pad`). Every `ESP_<OBJECT>_CONFIG` (64B..520B) begins with a 64-byte base header (`+0 Flags`, `+8 ESP_EVENT_OBJECT_CONFIG EventObjectConfig [40B]`, `+48 PropertiesCount`, `+56 Properties*`), and every `ESP_<OBJECT>_INFO` (24B..48B) begins with 24-byte `ESP_EVENT_OBJECT_INFO { +0 ESP_EVENT_OBJECT Object, +8 ESP_PROPERTY_QUERY PropertyQuery }`:

| `ESP_EVENT_OBJECT_TYPE` | `ESP_*_CONFIG` (`sizeof`) | `ESP_*_INFO` (`sizeof`) | Reachability (`Wire Tag 3` Keys & Notifications) |
| :--- | :--- | :--- | :--- |
| `1 = THREAD` | `ESP_THREAD_CONFIG` (520B: `+64 Token`, `+128 OwningProcess`) | `ESP_THREAD_INFO` (40B: `+24 Token*`, `+32 OwningProcess*`) | `Key 3` (`TID`), `Key 1` (`ById`), notifications |
| `2 = PROCESS` | `ESP_PROCESS_CONFIG` (392B: `+64 Token`, `+128 ImageFile`, `+384 Parent*`) | `ESP_PROCESS_INFO` (48B: `+24 Token*`, `+32 ImageFile*`, `+40 Parent*`) | `Key 2` (`PID`), `Key 1` (`ById`), notifications |
| `3 = FILE` | `ESP_FILE_CONFIG` (192B: `+64 Volume`) | `ESP_FILE_INFO` (32B: `+24 Volume*`) | `Key 4` (`ByPath`), `Key 5` (`ById`), `Key 1` |
| `4 = FILE_OBJECT` | `ESP_FILE_OBJECT_CONFIG` (392B: `+64 Tx`, `+128 TargetType`, `+136 TargetUnion`) | `ESP_FILE_OBJECT_INFO` (48B: `+24 Tx*`, `+32 TargetType`, `+40 TargetUnion*`) | Notification view + `Key 1` (`ById`) while live |
| `5 = FILE_STREAM` | `ESP_FILE_STREAM_CONFIG` (256B: `+64 File`) | `ESP_FILE_STREAM_INFO` (32B: `+24 File*`) | `Key 6` (`ByPath`), `Key 7` (`ById`), `Key 1` |
| `6 = VOLUME` | `ESP_VOLUME_CONFIG` (128B: `+64 Disk`) | `ESP_VOLUME_INFO` (32B: `+24 Disk*`) | `Key 8` (`GUID`), `Key 1` (`ById`), notifications |
| `7 = DISK` | `ESP_DISK_CONFIG` (64B) | `ESP_DISK_INFO` (24B) | `Key 9` (`DiskPath`), `Key 1` (`ById`), notifications |
| `8 = REGISTRY_KEY` | `ESP_REGISTRY_KEY_CONFIG` (64B) | `ESP_REGISTRY_KEY_INFO` (24B) | `Key 12` (`KeyPath`), `Key 1` (`ById`), notifications |
| `9 = REGISTRY_KEY_OBJECT` | `ESP_REGISTRY_KEY_OBJECT_CONFIG` (192B: `+64 Key`, `+128 Tx`) | `ESP_REGISTRY_KEY_OBJECT_INFO` (40B: `+24 Key*`, `+32 Tx*`) | Notification view + `Key 1` (`ById`) while live |
| `10 = DESKTOP` | `ESP_DESKTOP_CONFIG` (64B) | `ESP_DESKTOP_INFO` (24B) | `Key 15` (`OpenDesktopW` `HDESK`), `Key 1`, `8000..8001` |
| `11 = KTM_TRANSACTION` | `ESP_KTM_TRANSACTION_CONFIG` (64B) | `ESP_KTM_TRANSACTION_INFO` (24B) | Notification view + `Key 1` (`ById`) while live |
| `12 = PIPE` | `ESP_PIPE_CONFIG` (64B) | `ESP_PIPE_INFO` (24B) | `Key 10` (`PipePath`), `Key 1`, `5000` notifications |
| `13 = MAILSLOT` | `ESP_MAILSLOT_CONFIG` (64B) | `ESP_MAILSLOT_INFO` (24B) | `Key 11` (`MailslotPath`), `Key 1`, `6000` notifications |
| `14 = TOKEN` | `ESP_TOKEN_CONFIG` (64B) | `ESP_TOKEN_INFO` (24B) | `Key 13` (`ProcessToken`), `Key 14` (`ThreadToken`), `Key 1` |

The non-owning `ESP_EVENT_OBJECT` view (`EspGetEventObjectFromReference`) is a client-side derivation from the stored 32-byte reply blob and costs no port round trip; `EspGetEventObjectId` and `EspGetEventObjectType` read the stored fields directly. Property queries against views follow the protocol below, and identifier allocation and table lifecycle are documented in [Event Object Identity and Argument Resolution](#event-object-identity-and-argument-resolution).

##### Close Keys and Release

Each close key comes from a per-client ascending counter and is inserted into the client reference table alongside the type code and a strong pointer. Closing unlinks the table entry and releases one strong reference and one weak reference. Unknown, replayed, duplicate, and zero keys all fail identically with `STATUS_NOT_FOUND` and no side effects. The removal routine also requires an active client connection, so close requests issued after disconnect fail with `STATUS_NOT_FOUND`. Client disconnect drops the whole per-client reference table, and later reference creation on the dead client fails with `STATUS_PORT_DISCONNECTED`.

##### Reference Lifecycle

The sequence below traces creation by path, view extraction, independent duplication, and release:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Reference Manager
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Communication Port)
participant Driver as wesp.sys<br/>EventObjectManager

    rect rgb(240, 245, 255)
        Note over App,Driver: Stage 1: Reference Creation by Path
        App->>Client: EspCreateFileReferenceByPath(ClientHandle, FilePath, &RefHandle)
        activate Client
        Client->>Client: Esp::EnsureNtPath(FilePath):<br/>Normalize DOS Path to NT Format
        Client->>Port: FilterSendMessage(<br/>  Kind 3: Reference Object<br/>  Wire KeyKind: 3 / C++ Key 4 (File by Path), Size: 16 bytes<br/>)
        activate Port
        Port->>Driver: EventObjectManager::get_event_object_by_key()<br/>Case: file by path
        activate Driver
        Driver->>Driver: Open by path, resolve instance,<br/>mint or look up id, add reference
        Driver-->>Port: Return 32-byte reply:<br/>{ CloseKey, empty slot, EventObjectId, TypeCode }
        deactivate Driver
        Port-->>Client: Reply Blob Received
        deactivate Port
        Client->>Client: Allocate 0x30 Control Block & Store Blob<br/>Stamp the owning-client field of the reply blob<br/>Wrap in 16-byte Handle { Body*, ControlBlock* }
        Client-->>App: Return S_OK with RefHandle
        deactivate Client
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Stage 2: Extracting Non-Owning Event Object View
        App->>Client: EspGetEventObjectFromReference(RefHandle, &EventObjectView)
        activate Client
        Client->>Client: Acquire Control Block (InterlockedIncrement)<br/>Derive non-owning view pointer into stored reply blob (ClientPtr, EventObjectId, TypeCode)<br/>Release Control Block (DecStrong)
        Client-->>App: Return S_OK with EventObjectView<br/>(View holds ClientPtr, EventObjectId, TypeCode)
        deactivate Client
        Note over App: Caller accesses properties via View,<br/>Ownership remains with RefHandle.
    end

    rect rgb(250, 245, 255)
        Note over App,Driver: Stage 3: Independent Reference Duplication
        App->>Client: EspDuplicateEventObjectReference(RefHandle, &NewRefHandle)
        activate Client
        Client->>Client: Read EventObjectId from Existing Handle Body
        Client->>Port: FilterSendMessage(<br/>  Kind 3: Reference Object<br/>  Wire KeyKind: 0 / C++ Key 1 (EventObjectId), Size: 8 bytes<br/>)
        activate Port
        Port->>Driver: EventObjectManager::get_event_object_by_key()<br/>Case: direct id lookup
        activate Driver
        Driver->>Driver: Look up id, add reference on hit
        alt Unknown EventObjectId
            Driver-->>Port: STATUS_NOT_FOUND (no counts change)
        else Known id
            Driver-->>Port: Return 32-byte reply (fresh CloseKey, same id)
        end
        deactivate Driver
        Port-->>Client: Reply Received
        deactivate Port
        Client->>Client: Allocate NEW 0x30 Control Block & 16-byte Handle<br/>(Independent Strong/Weak Refcount)
        Client-->>App: Return S_OK with NewRefHandle
        deactivate Client
        Note over App: Both handles address the same kernel EventObjectId<br/>but close independently without mutual invalidation.
    end

    rect rgb(240, 255, 245)
        Note over App,Driver: Stage 4: Reference Release
        App->>Client: EspCloseEventObjectReference(RefHandle)
        activate Client
        Client->>Port: FilterSendMessage(<br/>  Kind 4: Close Event Object Reference<br/>  Payload: CloseKey<br/>)
        activate Port
        Port->>Driver: ClientObject::remove_event_object_reference(CloseKey)
        activate Driver
        Driver->>Driver: Unlink table entry, decrement strong count
        alt Unknown, replayed, duplicate, or zero key
            Driver-->>Port: STATUS_NOT_FOUND (no side effects)
        else Known key
            Driver-->>Port: Success (0-byte reply)
        end
        deactivate Driver
        Port-->>Client: Close Confirmed
        deactivate Port
        Client->>Client: Decrement ControlBlock Strong Refcount<br/>Free 16-byte RefHandle Pair
        Client-->>App: S_OK (Handle Freed)
        deactivate Client
    end
```

##### Reference Errors

| Condition | Status |
| :--- | :--- |
| Unknown process or thread id | `STATUS_INVALID_CID` |
| Unknown event-object id or close key | `STATUS_NOT_FOUND` |
| Object type mismatch on open | `STATUS_OBJECT_TYPE_MISMATCH` |
| Short reply buffer (driver requires 32 bytes) | `STATUS_BUFFER_TOO_SMALL` |
| Thread with no impersonation token | `0xC000005C` |
| Null process primary token | `STATUS_INVALID_HANDLE` |
| Pipe path missing an accepted prefix (`\\.\pipe\` or `\Device\NamedPipe\`) | `STATUS_OBJECT_NAME_INVALID` |
| Wire Tag `3` at restricted tier | `STATUS_ACCESS_DENIED` |
| Wire Tag `3` on a non-session connection | `STATUS_INVALID_PORT_HANDLE` |
| Key kind `0`, size mismatch, odd path length, or zero GUID | `E_INVALIDARG` client side, no port traffic |

#### Property Query and Resizing Protocol

Properties of live kernel objects are queried on-demand using `EspQuery*Properties`. The required response size is not known to the caller in advance.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Client as espclient.dll<br/>EspQuery*Properties
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(FilterSendMessage)
    participant Driver as wesp.sys<br/>Property Query Engine

    rect rgb(240, 245, 255)
        App->>Client: EspQueryFileProperties(FileView, Count, PropertyIds, &OutBuffer)
        activate Client
        Client->>Client: Allocate Initial Buffer (256 bytes)

        loop Retry Budget: Up to 10 Attempts
            Client->>Port: FilterSendMessage(<br/>  Kind 6: Query Object Properties<br/>  Buffer: current size (starts at 256 bytes)<br/>)
            activate Port
            Port->>Driver: Evaluate Target Object Properties
            activate Driver

            alt Buffer Capacity Sufficient
                Driver-->>Port: STATUS_SUCCESS + Data Bytes (e.g., 420 bytes)
                Port-->>Client: S_OK + BytesReturned: 420
                deactivate Driver
                deactivate Port
                Client->>App: Return S_OK, OutBuffer points to Data
                Note over App: Caller processes data and<br/>frees via EspFreeMemory().
            else Buffer Capacity Insufficient
                activate Port
                activate Driver
                Driver-->>Port: STATUS_BUFFER_TOO_SMALL + Required Size (e.g., 512 bytes)
                Port-->>Client: ERROR_INSUFFICIENT_BUFFER (0x8007007A)<br/>BytesReturned = 512
                deactivate Driver
                deactivate Port
                Client->>Client: Free Previous Buffer
                Client->>Client: Allocate Resized Buffer (512 bytes)
            end
        end

        alt Attempt Counter >= 10 (Budget Exhausted)
            Client->>App: Return HRESULT_FROM_WIN32(ERROR_TIMEOUT) (0x800705B4)
        end

        deactivate Client
    end
```

The query loop initializes with a 256-byte allocation and retries up to 10 times on `ERROR_INSUFFICIENT_BUFFER` (`0x8007007A`) before returning `HRESULT_FROM_WIN32(ERROR_TIMEOUT)` (`0x800705B4`). The 15 `EspQuery*Properties` exports (covering `Client` plus the 14 object families; `Event` has no live query export) each return a single contiguous heap allocation freed with one `EspFreeMemory(Properties)` call. The allocation begins with an `ESP_PROPERTY[PropertyIdsCount]` array (16 bytes per item: `+0 UINT32 PropertyId`, `+4 ESP_VARIANT_TYPE Type` [`0..32`], `+8 ESP_VARIANT_VALUE Value` [8B]), followed by variable-length pointees with relocated user-mode pointers. `ESP_VARIANT_TYPE_BOOL` (`2`) stores a 4-byte `BOOL` (`0` or `1`) at `+8`, whereas `ESP_VARIANT_TYPE_UINT8` (`3`) and `ESP_VARIANT_TYPE_SIGNING_LEVEL` (`14`) store 1 byte (`wesp.sys` `write_property_data`). SDK headers provide 33 inline `EspGetProperty*` accessors (28 `T*` value/header-copy accessors and 5 `T**` variable-length security pointer accessors for `SECURITY_DESCRIPTOR**`, `ACL**`, `SID**`, `TOKEN_PRIVILEGES**`, and `TOKEN_GROUPS**`; see [Complete 33 Variant Types and Inline Property Accessors](#complete-33-variant-types-and-inline-property-accessors)).

#### Static Capability Probing (`EspIs*PropertySupported`)

`espclient.dll` exports 16 `EspIs*PropertySupported(Client, PropertyId, &IsSupported)` functions (`EspRsIsPropertyTypeSupported`) covering `Client`, `Event`, and all 14 object families without port IPC:

- Valid standard property IDs (`1..max` for that family, totaling 143 across the 16 families) write `*IsSupported = TRUE` (`1`) and return `S_OK` (`EspIsTokenPropertySupported` reports `TRUE` for `Token:1` `DEFAULT_DACL` because `Token:1` is queryable even though `EspCreateTokenFilter` returns `E_NOTIMPL`).
- `PropertyId == 0` or out-of-range standard IDs return `E_INVALIDARG` (`0x80070057`) without modifying `*IsSupported`.

#### Client-Side Collections and Context Keys

- **Collections (`Wire Tags 17..22`)**: Descriptor layout (`ESP_COLLECTION_DESCRIPTOR`), `StringFlags`, membership bindings, and per-collection/per-entry memory caps (`100 MiB` per collection, `32,767` UTF-16 code units per string, `1 MiB` per binary) are defined in [Collections](#collections). `EspUpdateCollection(Collection, Flags, EntriesCount, Entries)` supports `Flags = 0x1` (`ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING`) and 24-byte `ESP_COLLECTION_UPDATE_ENTRY` records (`1 = ADD`, `2 = REMOVE`).
- **Context Keys (`Wire Tags 1, 14..16`, Tier 0 Only)**: Context-key mutations transmit 40-byte `ESP_CONTEXT_KEY_UPDATE` (`alignas(8)`) records:

  | Offset | Type & Field | Values / Constraints |
  | :---: | :--- | :--- |
  | `+0` | `UINT32 ContextKey` | `< 0x80000000` |
  | `+4` | `ESP_CONTEXT_KEY_LIFETIME Lifetime` | `1 = CLIENT_SESSION`, `2 = BOOT_SESSION` (no persisted lifetime) |
  | `+8` | `ESP_CONTEXT_KEY_UPDATE_TYPE UpdateType` | `1 = CREATE`, `2 = CREATE_OR_REPLACE`, `3 = CREATE_IF_NOT_EXISTS`, `4 = REMOVE`, `5 = MODIFY` |
  | `+12` | `UINT32 Flags` | `0` |
  | `+16` | `ESP_NUMERICAL_TRANSFORM_TYPE TransformType` | `1..9` when `UpdateType == 5`, else `0` |
  | `+20` | `ESP_CONTEXT_KEY_VALUE_TYPE ValueType` | `1 = INTEGER`, `2 = STRING`, `3 = BINARY`, `4 = BINDING_KEY` (rule `ESP_CONTEXT_KEY_CONFIG` only) |
  | `+24..+39` | `Value` | Union payload |

  Enumerations (`EspEnumerateAllClientContextKeys`, `EspEnumerateAllEventObjectContextKeys`) and `0x80000000` property queries return 32-byte `ESP_CONTEXT_KEY_INFO` records (`+0 ContextKey`, `+4 Lifetime`, `+8 ValueType`, `+16..+31 Value`). `ClientContextKeys` and `EventContextKeys` grow dynamically within kernel pool limits, and attaching a context key to an `ESP_EVENT_OBJECT` implicitly retains that object's boot-unique `EventObjectId` until the underlying kernel entity exits.

#### Client Telemetry and Activity Tracing

The client library reports telemetry through `WespClientProvider`, an ETW TraceLogging provider integrated with the Windows Implementation Library (`wil`):

- Activity Architecture: 117 of the 120 exported `Esp*` functions instantiate one of 102 distinct `WespClientProvider` activity classes (30 Level-4 classes across 30 exports; 72 Level-5 classes across 87 exports), opening with `StartActivity` and closing with `Stop`. Three exports (`EspConnectEventQueueWithCallback`, `EspConnectEventQueueWithIocp`, and `EspInitUnicodeString`) are excluded, and two exports (`EspCloseRule` and `EspFreeMemory`) omit an explicit `Stop` call.
- Level Gating: Activities are emitted at two TraceLogging levels. Level 4 carries connection lifecycle and object creation activities (connect, disconnect, create queue, create rule); level 5 carries high-frequency data-plane operations (filter creation, client property queries, notification completion). A listener that enables the provider only at level 4 observes the control plane without the data plane.
- Failure Bridging: In `DllMain`, the library registers a global WIL failure callback that catches all internal errors and routes them directly into `WespClientProvider::wil_error` ETW events.

#### Utility Interface Specifications

The client library exports three general-purpose utility routines:

- `EspInitUnicodeString(PCWSTR SourceString, ESP_UNICODE_STRING* DestinationString)`: Initializes 16-byte `ESP_UNICODE_STRING { +0 UINT16 Length, +2..+7 pad[6], +8 PCWCH Buffer }`, validating even byte length `<= 0xFFFE` (`0x7FFF` wide characters). **Empty-String Trap**: Both `EspInitUnicodeString(L"", &u)` and `ESP_CONSTANT_UNICODE_STRING(L"")` produce `{ Length = 0, Buffer = non-NULL }`, and `EspInitUnicodeString` leaves padding bytes `+2..+7` uninitialized; `EspRsStringMatchesPattern` and `ContextKeyUpdate::parse_context_key_value_data` reject `{ Length == 0, Buffer != NULL }` with `E_INVALIDARG` (`0x80070057`), so callers must zero-initialize `ESP_UNICODE_STRING` and normalize empty strings to `{ 0, NULL }`.
- `EspStringMatchesPattern(const ESP_UNICODE_STRING* String, const ESP_UNICODE_STRING* Pattern, BOOL* IsMatch)`: Performs **case-sensitive** wildcard matching (`*`, `*{N}`, `?`, and `|` as an escape prefix rather than alternation).
- `EspFreeMemory(PVOID Memory)`: Releases heap allocations returned by `EspQueryClientDescriptor`, `EspEnumerate*`, and `EspQuery*Properties` (`VOID` return).

#### External Operating System Dependencies

Beyond FltLib and the CRT, `espclient.dll` imports from three system DLLs:

- `RPCRT4.dll`: Imported exclusively for `UuidCreate` to generate unique GUIDs when callers supply all-zero identifiers during queue, collection, or rule creation (`EspRegisterClient` transmits `ClientId` verbatim without calling `UuidCreate`). No RPC runtime interfaces, network bindings, or server stubs are used.
- `USER32.dll`: Imported exclusively for `OpenDesktopW` and `CloseDesktop`. When an application creates a desktop object reference (`EspCreateDesktopReference`), the client library temporarily acquires an `HDESK` handle (`dwDesiredAccess = 0`) from the operating system to marshal the kernel object reference, closing the handle immediately thereafter.
- `ADVAPI32.dll`: Imported for SID marshalling during filter construction (`ConvertStringSidToSidW`, `IsValidSid`, `GetLengthSid`, `CopySid`), ETW provider routines, and five Service Control Manager routines (`OpenSCManagerW`, `OpenServiceW`, `QueryServiceStatus`, `StartServiceW`, `CloseServiceHandle`) used by `Esp::WespDriver::StartIfNeeded` to start the `wesp` driver on demand. No token acquisition, token query, or privilege adjustment routines are used.

#### Support Runtimes and FFI Inventory

The client library integrates several support frameworks:

- **Windows Implementation Library (`wil`)**: Supplies WIL error-return helpers, thread-local failure caches, and ETW activity scopes.
- **Internal C++ Utility Library**: Implements intrusive reference-counted smart pointers, safe strings, vectors, and small-buffer functors.
- **C++ Runtime Initialization**: `DllMain` disables thread library calls, initializes the `WespClientProvider` singleton via an `InitOnce` primitive, and installs the global WIL failure callback described above.
- **Foreign Function Interface (FFI)**: The 38 `EspRs*` shims partition into **28 port-message shims** (27 `EspRsSend*` shims including `EspRsSendUpdateRules` plus `EspRsGetNotificationPayload`) and **10 local helpers** (including `EspRsInitNotification`, `EspRsIsPropertyTypeSupported`, and `EspRsStringMatchesPattern`), paired with 6 `EspCpp*` reverse callbacks. Internal FFI result discriminants use distinct success tags: tag `58` marks filter creation success (`EspRsCreateFilter`), and tag `114` marks rule creation success (`EspRsCreateRule`).

## Integration Workflows and Operational Verification

### End-to-End Operational Workflows

The sequence below traces the full client integration lifecycle across `\EspFilterPort`: registration, session connection, queue binding, rule deployment, kernel interception, and asynchronous notification completion.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Client as MpRtp.dll<br/>Security Client<br/>(in MsMpEng.exe)
    participant DLL as espclient.dll<br/>Client Runtime
    participant Port as FltMgr.sys<br/>\EspFilterPort<br/>(Filter Manager)
    participant Driver as wesp.sys<br/>Minifilter & Dispatcher
    participant Kernel as ntoskrnl.exe<br/>Kernel Subsystems<br/>(Ps, Ob, Cm, Ktm)

    rect rgb(245, 247, 250)
        Note over Client,DLL: Register precedes connect (opcode 3 is find_by_id)
        Client->>DLL: EspRegisterClient(&Descriptor: GUID, "Defender", "328000")
        activate DLL
        DLL->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 1 + GUID<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        Driver-->>Port: Accept (client persisted)
        Port-->>DLL: S_OK (cookie 0, port closed immediately)
        deactivate Port
        deactivate DLL
        Client->>DLL: EspConnectClient(ClientGuid)
        activate DLL
        DLL->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 3 + ClientGuid<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        activate Driver
        Driver->>Driver: Query code integrity, then the token<br/>Apply the protection check only when required
        Driver-->>Port: Accept Connection (Port Handle, cookie 1)
        deactivate Driver
        Port-->>DLL: Connection Established
        deactivate Port
        DLL-->>Client: Client Handle (Esp::ClientObject)
        deactivate DLL
        Client->>DLL: EspCreateEventQueue()
        activate DLL
        DLL->>Port: FilterSendMessage(<br/>  session cookie 1<br/>  Kind 25: Create EventQueue (QueueGuid in, 8B handle out)<br/>)
        activate Port
        Port->>Driver: Create EventQueue
        activate Driver
        Driver-->>Port: 8B queue handle
        deactivate Driver
        Port-->>DLL: Success (8B queue handle)
        deactivate Port
        DLL-->>Client: Queue Handle
        deactivate DLL
        Client->>DLL: EspConnectEventQueueWithCallback() / EspConnectEventQueueWithIocp()
        activate DLL
        DLL->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 4 + ClientGuid + QueueGuid (cookie 2)<br/>)
        activate Port
        Port->>Driver: Connect EventQueue delivery port
        activate Driver
        Driver-->>Port: Queue Port Handle
        deactivate Driver
        Port-->>DLL: Port Listener Initialized
        deactivate Port
        DLL-->>Client: S_OK (delivery bound)
        deactivate DLL
        Client->>DLL: EspUpdateRules(RuleUpdateBatch)
        activate DLL
        DLL->>DLL: Compile Predicates to ROBDD Nodes
        DLL->>Port: FilterSendMessage(<br/>  session cookie 1<br/>  Kind 0: Rule Update Records<br/>)
        activate Port
        Port->>Driver: Deserialize & Validate Pre-Compiled BDD Rules
        activate Driver
        Driver-->>Port: Synchronous Status (0 bytes)
        deactivate Driver
        Port-->>DLL: Success
        deactivate Port
        DLL-->>Client: Success
        deactivate DLL
        Kernel->>Driver: Operation Intercepted (e.g., File Pre-Create)
        activate Driver
        Driver->>Driver: Rule Engine Evaluation (BDD & Trie)
        Driver->>Driver: Evaluate Policy (Disposition / Access Mask)
        Driver->>Driver: Enqueue Event Notification
        Driver-->>Kernel: Minifilter Disposition (e.g., SYNCHRONIZE)
        deactivate Driver
        Driver->>Port: Asynchronous Notification Transfer<br/>(FilterGetMessage completion)
        activate Port
        Port->>DLL: Notification Envelope (0x1010 Buffer)
        deactivate Port
        activate DLL
        opt Payload exceeds 4,088-byte inline region
            DLL->>Port: FilterSendMessage(Kind 28: Payload Fetch)
            activate Port
            Port->>Driver: Request Variable Payload
            activate Driver
            Driver-->>Port: Return Payload Bytes
            deactivate Driver
            Port-->>DLL: Payload Received
            deactivate Port
        end
        DLL->>Client: Application Callback / IOCP Event
        deactivate DLL
        Client->>DLL: EspCompleteEventNotification(Notification)
        activate DLL
        DLL->>Port: FilterSendMessage(Kind 2: Complete Notification)
        activate Port
        Port->>Driver: Acknowledge & Release In-Flight Quota
        activate Driver
        Driver-->>Port: Acknowledged
        deactivate Driver
        Port-->>DLL: Success
        deactivate Port
        DLL-->>Client: Released
        deactivate DLL
    end
```

#### Client Registration, Authentication, and Session Setup

Registering first is mandatory: opcode `3` performs a `find_by_id` lookup and fails with `STATUS_NOT_FOUND` (`0xC0000225` / HRESULT `0x80070490`) for an unregistered GUID. A typical session registers (opcode `1`), connects (opcode `3`), creates and binds an event queue (kind `25`, opcode `4`), and then arms notifications and installs rules (kind `0`) in either order.

Session connection proceeds through six steps (diagrammed in Scenario C of [Client Identity Versus Session Connection](#client-identity-versus-session-connection) and in the master workflow above):

1. The application registers its identity with `EspRegisterClient` (opcode `1`; `ClientManager::register` inserts the client into the altitude-sorted `ClientCollection` and the ephemeral port closes immediately), then calls `EspConnectClient(ClientGuid, &ClientHandle)`.
2. `espclient.dll` allocates a 48-byte block (16-byte refcount header plus 32-byte `Esp::ClientObject` body) and formats a 20-byte connect context (Opcode `3` + GUID).
3. `FilterConnectCommunicationPort` transmits the context to `\EspFilterPort`.
4. `wesp.sys` queries code integrity (8-byte buffer, test-sign bit `0x02`), reads `TokenSecurityAttributes` (class `39`, `WESP://Permission` with `ValueType 0x10`, `Version 1`, `Length >= 16`), validates `ClientId.Data1 == 0x4D564900` and `(PsProtection & 0xF7) == 0x31` when required under retail (`!testsigning`), and resolves the capability tier (`Tier 0` Full / `Tier 1` Restricted).
5. `wesp.sys` resolves the registered client via `find_by_id`, records the process-to-client association in `ConnectedClientProcesses`, and returns the Role `1` port handle.
6. `espclient.dll` stores the port handle in `Esp::ClientObject` (initializing `Strong = 1, Weak = 1`) and returns the 16-byte public handle pair `{ Esp::ClientObject*, RefCountControlBlock* }` to the caller.

#### Rule Deployment, Predicate Assembly, and BDD Compilation

Deploying policy filters to `wesp.sys` executes in six steps:

1. The application builds predicate trees using `EspCreateFilter` and composite constructors (`EspCreateAndFilter`, `EspCreateOrFilter`).
2. The application calls `EspCreateRule(Descriptor, &RuleHandle)`, which builds a client-side rule handle independent of any session.
3. The application calls `EspUpdateRules(ClientHandle, Flags, Count, Entries)`.
4. Inside `EspUpdateRules`, `espclient_rs` compiles predicates into 32-byte `BddNode` decision nodes using the FNV-1a unique table.
5. The client library serializes the BDD buckets and sends message kind `0` (`RuleUpdate` records) over the session port.
6. The driver ingests updates into a staging `ClientRuleCollection` (`RuleTable::insert`, `finalize_subrules`, `OrderGroupedRules`), commits persisted rule definitions to the system registry via `ZwCommitRegistryTransaction` (persisted lifetimes only; transient lifetime-1 rules skip the commit), swaps the staged collection live via `ClientRulesInner::replace_rules`, and then updates per-event active counters (`0..46`).

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Filter / Rule API
participant BDD as espclient.dll<br/>RuleBddBuilder<br/>(espclient_rs)
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Communication Port)
participant Driver as wesp.sys<br/>Rule Engine Manager
participant Store as ntoskrnl.exe<br/>Registry Store

    rect rgb(240, 245, 255)
        App->>Client: EspCreateFileFilter(Subtype, Comparison, Comparand, &Filter1)
        activate Client
        Client-->>App: S_OK with Filter1
        deactivate Client

        App->>Client: EspCreateFileFilter(Subtype2, Comparison, Comparand, &Filter2)
        activate Client
        Client-->>App: S_OK with Filter2
        deactivate Client

        App->>Client: EspCreateAndFilter(Filter1, Filter2, &CompositeFilter)
        activate Client
        Client->>Client: Inherit Left FilterType & Parameters
        Client-->>App: S_OK with CompositeFilter
        deactivate Client

        App->>Client: EspCreateRule(Descriptor, &RuleHandle)
        activate Client
        Client->>Client: Store rule descriptor via EspRsCreateRule (BDD compiled later in EspUpdateRules)
        Client-->>App: S_OK with RuleHandle
        deactivate Client

        App->>Client: EspUpdateRules(ClientHandle, Flags, Count, Entries)
        activate Client
        Client->>BDD: RuleBddBuilder::add_filter() + serialize_bucket()
        activate BDD
        BDD->>BDD: Intern Predicate to 32-byte BddNode<br/>Unique-Table Deduplication (FNV-1a)
        BDD->>BDD: Stash RHS Comparand in StableItems Arena
        BDD-->>Client: Serialized Rule BDD Buckets
        deactivate BDD
        Client->>Port: FilterSendMessage(<br/>  session cookie 1<br/>  Kind 0: RuleUpdate Batch<br/>  Array of serialized RuleUpdate wire records<br/>)
        activate Port

        Port->>Driver: ClientManager::update_rules_for()
        activate Driver
        Driver->>Driver: Stage ClientRuleCollection: RuleTable::insert(ReplaceEqualUnresolved),<br/>finalize_subrules(), OrderGroupedRules::insert_or_replace(OrderKey)
        Driver->>Store: Persist StoredFilter to Registry & ZwCommitRegistryTransaction<br/>(persisted lifetimes only, transient rules skip)
        Driver->>Driver: ClientRulesInner::replace_rules() (Swap Live Rule Collection)
        Driver->>Driver: Update Per-Event Active Counters (0-46)
        Driver-->>Port: Success (0-byte reply)
        deactivate Driver

        Port-->>Client: Success
        deactivate Port
        Client-->>App: S_OK (Rules Enforced in Kernel)
        deactivate Client
    end
```

#### Filesystem Interception, Policy Enforcement, and Access Modification

Filesystem interception branches across two primary enforcement paths:

- **Enforcing Block (`Action = 5`, `ESP_RULE_ACTION_BLOCK`)**: When a matching rule specifies `Action = 5` (`EventModify.Type == 0`, `u.Block.Reason = 3` `NOT_FOUND`), `wesp.sys` executes complete-with-status refusal (`EspFltPreCreate` Verdict 1), setting `CallbackData->IoStatus.Status = 0xC0000225` (`STATUS_NOT_FOUND`) and returning `FLT_PREOP_COMPLETE`. Filter Manager terminates the request immediately before it reaches the filesystem driver.
- **Access Mask Modification (`EventModify.Type = 3`, `ESP_FO_CREATE_MODIFY`)**: When a non-blocking rule specifies `{ AccessToSet, AccessToClear }`, `wesp.sys` rewrites `SecurityContext->DesiredAccess` and `AccessState->RemainingDesiredAccess` (such as converting write requests to read-only access), calls `FltSetCallbackDataDirty`, returns internal Verdict `6` from `EspFltPreCreate`, and translates it in `pre_create_callback` to `FLT_PREOP_SYNCHRONIZE` (`5`) for Filter Manager. The filesystem driver completes the open under the modified access mask.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as User Process<br/>User Application
participant FltMgr as FltMgr.sys<br/>Filter Manager
participant PreCreate as wesp.sys<br/>Pre-Create Handler
participant Bridge as wesp.sys<br/>Engine Bridge<br/>(EspFltPreCreate)
participant Engine as wesp.sys<br/>Rule Engine<br/>(BDD & Trie)
participant FS as File System Driver<br/>Target Filesystem

    rect rgb(245, 247, 250)
        App->>FltMgr: NtCreateFile("C:\secure\data.bin", GENERIC_WRITE)
        FltMgr->>PreCreate: fltmgr::callback::pre_create_callback_wesp()
        activate PreCreate
        PreCreate->>Bridge: EspFltPreCreate(CallbackData)
        activate Bridge
        Bridge->>Bridge: Allocate 248-byte (0xF8) per-operation context from Paged Lookaside
        Bridge->>PreCreate: EspFsFilePreCreate(CallbackData)
        PreCreate->>PreCreate: Verify Lifecycle State == Armed (2)
        PreCreate->>PreCreate: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)
        PreCreate->>Engine: EventDispatcher::process_rules_with_current_thread_process (FileCreate)
        activate Engine
        Engine->>Engine: Evaluate BDD Graph & Path String Trie
        Engine-->>PreCreate: Return rule evaluation verdict
        deactivate Engine

        alt Path A: Enforcing Deny Match (Selector 5)
            PreCreate->>PreCreate: Drop ThreadTracker Guard (Pre-Op Exit)
            PreCreate-->>Bridge: EspFsFilePreCreate returns packed (0xC0000225 << 32) | 1
            Bridge-->>PreCreate: EspFltPreCreate unpacks status & returns Verdict 1
            PreCreate->>PreCreate: pre_create_callback sets CallbackData->IoStatus.Status = 0xC0000225
            PreCreate-->>FltMgr: FLT_PREOP_COMPLETE (4)
            FltMgr-->>App: Error 0xC0000225 (STATUS_NOT_FOUND / 0x80070490)
        else Path B: Access Mask Modification
            PreCreate->>PreCreate: Apply AccessToSet / AccessToClear to<br/>SecurityContext->DesiredAccess and RemainingDesiredAccess
            PreCreate->>FltMgr: FltSetCallbackDataDirty(CallbackData)
            PreCreate->>PreCreate: Insert Generational Correlation (CorrelationTable)
            PreCreate->>PreCreate: Drop ThreadTracker Guard (Pre-Op Exit)
            PreCreate-->>Bridge: Return allow/modify verdict with STATUS_SUCCESS
            Bridge-->>PreCreate: EspFltPreCreate returns internal Verdict 6
            PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE (5)
            FltMgr->>FS: Issue Create with Modified DesiredAccess (Read-Only)
            FS-->>FltMgr: Success (File Opened with Read-Only Rights)
            FltMgr->>PreCreate: fltmgr::callback::post_create_callback_wesp()
            PreCreate->>PreCreate: EventDispatcher::enter()<br/>Acquire ThreadTracker Guard (RAII)
            PreCreate->>PreCreate: get_post_correlation() (Consume-Once)
            PreCreate->>PreCreate: Evaluate Post-Op Rules (if armed)
            PreCreate->>PreCreate: Drop ThreadTracker Guard (Post-Op Exit)
            PreCreate-->>FltMgr: Status 0 (FLT_POSTOP_FINISHED_PROCESSING)
            FltMgr-->>App: File Handle (Restricted Access)
        end
        deactivate Bridge
        deactivate PreCreate
    end
```

#### Notification Delivery, Variable Payload Retrieval, and Target Property Query

After the two-stage notification pipeline delivers a relocated `ESP_EVENT_NOTIFICATION`, the consumer bridges the delivered envelope into live object inspection and quota release across four handoff stages:

- **Stage 1–2 (Envelope Delivery & Optional Overflow Retrieval)**: `wesp.sys` formats the 120-byte (`0x78`) framing header and 168-byte (`0xA8`) `ESP_EVENT_NOTIFICATION_DATA_V1` from its 4 KiB / 64 KiB nonpaged lookaside slabs, charges `(element_count << 16) | 0x1000` against the queue quota, and completes the armed `FilterGetMessage` read (`0x1010` buffer). If variable-length data overflows the 4,088-byte inline region, `espclient.dll` fetches it via Wire Tag `28` (`GetNotificationPayload`), runs `EspRsInitNotification` to relocate pointers across both bases, and dispatches the notification to the callback or IOCP (see [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting)).
- **Stage 3 (Embedded View Inspection or Reference Promotion)**: The consumer either passes an embedded non-owning `ESP_EVENT_OBJECT` view directly to `EspQuery*Properties` while the notification remains live, or (at Tier 0) promotes it to an owning `ESP_EVENT_OBJECT_REF` via `EspCreateEventObjectReference(EmbeddedView, &Ref)` (Wire Tag `3`, Key `1`) and extracts a view via `EspGetEventObjectFromReference(Ref, &EventObjectView)` to outlive the notification (see [Reference Lifecycle](#reference-lifecycle)).
- **Stage 4 (Live Property Query & Resize Loop)**: `EspQuery*Properties(EventObjectView, Count, PropertyIds, &OutBuffer)` transmits Wire Tag `6` starting from a 256-byte buffer and retries up to 10 times on `0x8007007A` (`ERROR_INSUFFICIENT_BUFFER`) before returning the contiguous `ESP_PROPERTY` array (see [Property Query and Resizing Protocol](#property-query-and-resizing-protocol)).
- **Stage 5 (Quota Acknowledgment & Buffer Release)**: The consumer acknowledges completion via `EspCompleteEventNotification(Notification)` (Wire Tag `2`, refunding kernel queue quota), then releases client-side allocations in order: `EspCloseEventObjectReference(Ref)` (Wire Tag `4`, if promoted), `EspFreeMemory(OutBuffer)`, and `EspFreeEventNotification(Notification)` (or re-arms the notification buffer on the queue).

#### Client Disconnect, Queue Drain, and Subsystem Teardown

Orderly client shutdown follows four mandatory stages: retiring rules, draining and closing event queues, disconnecting the session port, and (when permanent removal is desired) unregistering the client identity. Session disconnect (`EspDisconnectClient`, returning the client to state `2`) must complete before `EspUnregisterClient` (Opcode `2`), which otherwise fails with `0xC000A003` (`0x8007139F` `ERROR_INVALID_STATE`):

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Client as espclient.dll<br/>Client Library
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Communication Port)
    participant Driver as wesp.sys<br/>Driver Manager
    participant Store as ntoskrnl.exe<br/>Registry Store

    rect rgb(240, 245, 255)
        Note over App,Store: Stage 1: Rule Retirement
        App->>Client: EspRemoveAllRulesForClient(ClientHandle)
        activate Client
        Client->>Port: FilterSendMessage(Kind 12: Remove All Rules)
        activate Port
        Port->>Driver: Delete Rules for ClientGuid
        Driver->>Driver: Clear RuleTable & OrderGroupedRules, Swap ClientRuleCollection & Decrement Counters
        Driver->>Store: Update Persisted Rule Sets<br/>(persisted lifetimes only)
        Driver-->>Port: Acknowledged (0 bytes)
        Port-->>Client: Success
        deactivate Port
        Client-->>App: Success
        deactivate Client
    end

    rect rgb(255, 250, 240)
        Note over App,Store: Stage 2: Event Queue Teardown
        App->>Client: EspDisconnectEventQueue(QueueHandle)
        activate Client
        Client->>Client: PortListener::BeginDisconnect()<br/>(Set State = Disconnecting)
        Client->>Client: PortListener::CompleteDisconnect()<br/>(CancelIoEx + WaitForThreadpoolIoCallbacks<br/>+ Close TP_IO, Threadpool, PortHandle)
        Note over Client,Port: EspDisconnectEventQueue sends no port message (local teardown only; Kind 27 fires at EspCloseEventQueue)
        Client-->>App: Queue Disconnected
        deactivate Client
        App->>Client: EspCloseEventQueue(QueueHandle)
        activate Client
        Client->>Port: FilterSendMessage(Kind 27: Close Event Queue)<br/>(from Esp::EventQueue::~EventQueue on final strong-ref drop)
        activate Port
        Port->>Driver: Close Queue Handle Reference
        Driver->>Driver: Drop EventQueue on Final Strong Ref<br/>(Free Pending Notifications & Quota)
        Driver-->>Port: Acknowledged (0 bytes)
        Port-->>Client: Success
        deactivate Port
        Client->>Client: Release Handle & Control Block
        Client-->>App: Queue Closed
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Store: Stage 3: Session Disconnect & Handle Release (Must Precede Unregister)
        App->>Client: EspDisconnectClient(ClientHandle)
        activate Client
        Client->>Port: Close Communication Port Handle (no wire message)
        activate Port
        Port->>Driver: Port-Disconnect Cleanup
        Driver->>Driver: Reset State to Disconnected (State 2)<br/>Remove from ConnectedClientProcesses
        Driver-->>Port: Cleanup Complete
        Port-->>Client: Handle Closed
        deactivate Port
        Client->>Client: Release Client Control Block & Free 16-byte Handle Pair
        Client-->>App: Disconnected & Handles Destroyed
        deactivate Client
    end

    rect rgb(250, 245, 255)
        Note over App,Store: Stage 4: Client Identity Unregistration (Requires State 2)
        opt If Permanent Deregistration Requested
            App->>Client: EspUnregisterClient(ClientGuid)
            activate Client
            Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 2 + ClientGuid<br/>)
            activate Port
            Port->>Driver: ClientState::start_unregister() (fails 0xC000A003 if connected)
            Driver->>Store: Delete Client, Rules, Queues, Collections (Tier 0)
            Driver->>Driver: Mark Client State = 6 (Terminated)
            Driver-->>Port: Success (Handle closed immediately)
            Port-->>Client: Success
            deactivate Port
            Client-->>App: Unregistered
            deactivate Client
        end
    end
```

### Worked End-to-End Scenarios

Two scenarios trace complete paths through the platform using the protocol constants defined earlier; placeholders in angle brackets denote instance-specific values.

#### File-Create Deny (`ESP_RULE_ACTION_BLOCK`)

A Tier 0 consumer installs an `ESP_RULE_ACTION_BLOCK` (`5`) rule on `2000` (`ESP_EVENT_TYPE_FO_CREATE`). When a file creation matches, `wesp.sys` terminates the create in-kernel before the IRP reaches the filesystem, optionally delivering block telemetry if `u.Block.AsyncEventQueue` (`+1120`) is bound:

1. The consumer registers its identity with `EspRegisterClient`, connecting via Opcode `1` with a 32-byte `ESP_CLIENT_DESCRIPTOR` (`ClientId`, `ClientName`, `Altitude`); the ephemeral port closes immediately after persistence (see [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports)).
2. The consumer connects a session with `EspConnectClient(<client-guid>)` via Opcode `3` (`find_by_id` lookup; an unregistered `GUID` returns `0xC0000225` / `0x80070490`).
3. The consumer builds a file-path filter with `EspCreateFileObjectFilter` (`ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH = 1` or `NORMALIZED_DOS_PATH = 2`) and constructs a 1,128-byte `ESP_RULE_DESCRIPTOR` via `EspCreateRule` with:
   - `EventType = 2000`, `Lifetime = 1` (`CLIENT_SESSION`),
   - `EventModify = { Type = 0, DataSize = 0, Data = NULL }` at `+1088`,
   - `Action = 5` (`ESP_RULE_ACTION_BLOCK`) at `+1104`,
   - `u.Block.Reason = 3` (`ESP_BLOCK_REASON_NOT_FOUND`; `1 = VIRUS_INFECTED` and `2 = ACCESS_DENIED` are also valid) at `+1112`, and
   - `u.Block.AsyncEventQueue = NULL` (or an optional `ESP_EVENT_QUEUE` handle) at `+1120`.

   Because `EventModify.Type` is `0`, `EventModify::from_ffi` returns `Ok(None)` and no event-modification payload is attached (see [Rule, Filter, and ROBDD Decision Engine](#rule-filter-and-robdd-decision-engine) and [Policy Enforcement, Disposition Tables, and Deny Flow](#policy-enforcement-disposition-tables-and-deny-flow)).
4. The consumer submits `{ ESP_RULE_UPDATE_TYPE_ADD (1), RuleHandle }` via `EspUpdateRules`. `espclient.dll` compiles the ROBDD, serializes `Action = 5` into wire action tag `3` with zero-based disposition index `Reason - 1` (`2` for `NOT_FOUND`) plus the optional queue `GUID`, and sends Wire Tag `0` over `\EspFilterPort`. `wesp.sys` (`RuleAction::from_incoming`) verifies capability bit `0x02`, stores internal variant `5`, increments the 2000 active rule counter, and returns `S_OK`.
5. A process issues `NtCreateFile` for `<path>`. `EspFltPreCreate` invokes `EspFsFilePreCreate` and `RuleEngine::process_event_internal` (FileCreate monomorph) to evaluate the ROBDD.
6. On match, `EspFsFilePreCreate` indexes the Filesystem Disposition Table at `Reason - 1` (`2` yields `0xC0000225_00000001`), optionally enqueues a block notification if `u.Block.AsyncEventQueue` (`+1120`) was supplied, and returns the packed verdict to `EspFltPreCreate`.
7. `EspFltPreCreate` unpacks the status and returns verdict `1` to `fltmgr::callback::pre_create_callback`, which writes `0xC0000225` (`STATUS_NOT_FOUND`, or `0xC0000022` `STATUS_ACCESS_DENIED` when `Reason = 2`) into `CallbackData->IoStatus.Status` and returns `FLT_PREOP_COMPLETE` (`4`) to Filter Manager, failing the create before it reaches NTFS.
8. When the consumer session ends, `EspDisconnectClient` closes the session port (auto-removing `CLIENT_SESSION` rules) and `EspUnregisterClient` removes the client entry.

#### Notify-Only Telemetry Watch and Live Object Inspection

A consumer installs a notify-only rule, observes a matching operation, promotes the delivered object view for live property inspection, and completes the notification (for comparison, the in-box `MpRtp.dll` `4.18.26110.4` plugin uses only steps 1–6 and 8 with descriptor `{<client-guid>, L"Defender", L"328000"}` across its 15 delay-loaded imports, without creating object references, querying typed properties, managing collections, or attaching context keys). Full protocol details for each stage appear in [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports), [Rule, Filter, and ROBDD Decision Engine](#rule-filter-and-robdd-decision-engine), [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting), and [Client Library Architecture: espclient.dll](#client-library-architecture-espclientdll):

1. Register `{<client-guid>, <client-name>, <altitude>}` through opcode `1` (Tier `0` persists to `PersistedStore\Clients`; Tier `1` receives a synthetic in-memory altitude).
2. Connect a session with `EspConnectClient(<client-guid>)` through opcode `3` on the same `find_by_id` path as the deny scenario.
3. Create an event queue (kind `25`), bind a callback (opcode `4`), and arm notifications with `EspArmEventNotification` over the 4,112-byte buffer (arming before delivery binding fails with `0x8007139F` `ERROR_INVALID_STATE`; re-arm after each completion).
4. Install a notify-only rule with selector `1` (`ESP_RULE_ACTION_NOTIFY`) and lifetime `1` (`ESP_RULE_LIFETIME_CLIENT_SESSION`) through a kind `0` batch, arming the per-event-type counter (see [Driver Lifecycle, Global State, and Publication Barriers](#driver-lifecycle-global-state-and-publication-barriers)).
5. When a matching operation fires, I/O proceeds normally while `wesp.sys` enqueues a notification and charges queue quota.
6. `espclient.dll` receives the envelope via `FilterGetMessage`, fetches any overflow payload via kind `28`, relocates pointers in `EspRsInitNotification`, and dispatches the 32-byte `ESP_EVENT_NOTIFICATION` (`NotificationData` -> 168-byte `ESP_EVENT_NOTIFICATION_DATA_V1`) to the application callback.
7. Promote the step 6 notification's embedded non-owning `ESP_EVENT_OBJECT` view to an owning `ESP_EVENT_OBJECT_REF` via `EspCreateEventObjectReference` (kind `3`, Tier `0` only; out-of-band callers can alternatively open a reference by natural key such as `<pid>` or `<path>`), extract its view via `EspGetEventObjectFromReference`, query live `ESP_PROPERTY` records via kind `6` (using the standard resize loop), and release the returned buffer with `EspFreeMemory`.
8. Acknowledge with `EspCompleteEventNotification` (kind `2`, refunding quota), close the reference with `EspCloseEventObjectReference`, and free the envelope with `EspFreeEventNotification`.

### Operational Verification and Target Host Findings

Behavioral notes for Windows 11 Insider Preview Build `10.0.29712.1013` (`29712.1000.amd64fre.rs_prerelease.261112-1710`, matching `wesp.sys` SHA-256 `38aa27e1...`, `wesp_elam.sys` SHA-256 `753b5d76...`, `espclient.dll` SHA-256 `ff6c1d1b...`, and `ntoskrnl.exe` SHA-256 `6b5682ad...`):

#### Build `10.0.29712.1013` Behavioral Notes

- **Port and Connect Gates**: Opcode `5` accepts either a 4-byte or 12-byte connect context and returns a Role `0` handle (on which kind `8` succeeds and kind `0` returns `0x80070006`); opcode `3` with an unregistered GUID returns `0x80070490`; a Low-IL opcode `3` connect fails at Gate A with `0x80070005`.
- **Native `ESP_RULE_ACTION_BLOCK` (`Action = 5`)**: Supported with `EventModify.Type = 0` across all 33 block-capable events (32 runtime `0x02` events using `Reason 1..3` plus `9000` `BOOT_LOAD_DRIVER` using `Reason 4..5` and `Lifetime = 4`), delivering optional block notifications via `+1120 u.Block.AsyncEventQueue`; `8000` (`OB_CREATE_HANDLE`) with `Action = 5` is rejected (`0x80070057`, tag `16`).
- **`ESP_EVENT_MODIFY` (`Type 1..4`)**: `8000` (`Type = 1`) and `8001` (`Type = 2`) strip requested handle access bits in `ObRegisterCallbacks`; `2000` (`Type = 3`) rewrites `DesiredAccess` via `{AccessToSet, AccessToClear}` and `FltSetCallbackDataDirty`; `3007` (`Type = 4`) installs `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`ShouldVetoBinding = TRUE`).
- **Event `4000` (`VOLUME_MOUNT`) `+960` Invariant and Completion Rules**: All 46 active events populate 32B `ESP_EVENT_NOTIFICATION`, 168B `ESP_EVENT_NOTIFICATION_DATA_V1`, and their typed `ESP_<EVENT>_PARAMETERS` layouts. On `4000`, `ESP_IO_OPERATION_CONFIG.TargetFileObjectConfig.IncludeInNotification` (`+960`) must remain `0` because `FltObjects->FileObject == NULL` on mount (a non-zero value evaluates `NotPresent` in filters and aborts `RelatedObjectCollection` during notification construction). Completion rules (`Action = 2`) fire only when paired with a same-client pre-op rule setting `RuleFlags |= 0x2`.
- **Tier 1 Enforcement Boundary**: Tier 1 (`Permissions = 1`) permits 141 of 143 standard properties (`Process:1..21` and all non-`Process` properties) while gating `Process:22..23` and all 16 `0x80000000` context-key IDs to Tier 0.

#### Kernel Debugging Diagnostics and Non-Invasive Tracing

Practical notes for live kernel debugging:

- **Callback Entry Breakpoints**: Unconditional software breakpoints at `cm::callback::registry_callback` or `EspFltPreCreate` fire continuously on ambient OS activity and stall remote debug transports; scope breakpoints by process context or dedicated test paths.
- **Disposition Table Hardware Breakpoints**: Read breakpoints (`ba r4`) on subsystem disposition tables remain cold on non-matching I/O, showing that ROBDD predicates evaluate before disposition table indexing.
- **ROBDD Loop Breakpoints**: Software breakpoints inside `Filter::evaluate` freeze executive operations system-wide; non-invasive `WespClientProvider` TraceLogging and targeted test inputs are preferred for live tracing.

## Reliability, Diagnostics, and Failure Modes

WESP exposes three diagnostic signals: ETW activity events from both binaries, `HRESULT`/`NTSTATUS` status codes at API boundaries, and queue pressure updates over the state-change channel.

### Observability, Diagnostics, and Failure Recovery

#### Event Tracing

The driver registers an ETW provider during initialization with `EtwRegister`, publishes provider traits through `EtwSetInformation`, and initializes activity tracking through `EtwActivityIdControl(3)`. A one-time guard prevents duplicate registration; a register failure skips trait publication without aborting initialization. Write paths use level guards rather than waits, and teardown unregisters the provider through `EtwUnregister` (see [Driver Initialization Sequence](#driver-initialization-sequence) and [Publication Barriers and Rundown Domains](#publication-barriers-and-rundown-domains)).

On the user-mode side, `espclient.dll` emits TraceLogging events through `WespClientProvider` (with Level 4 covering control-plane lifecycle activities and Level 5 covering data-plane operations) and bridges internal WIL errors into `WespClientProvider::wil_error` via its `DllMain` failure callback. See [Client Telemetry and Activity Tracing](#client-telemetry-and-activity-tracing) for the full activity counts, exclusions, and level split.

#### Status Conversion at the Boundaries

Status translation spans `FLTLIB.DLL` at the port boundary, `espclient.dll` internal helpers (`Esp::EnsureNtPath` and WIL telemetry), and `espclient_rs` FFI discriminants (see [Error Model and Status Conversion](#error-model-and-status-conversion) for full converter rules and flows). Common caller-visible status codes:

| Code seen by the caller | Origin | Converter |
| :--- | :--- | :--- |
| `S_OK` (`0x00000000`) | `STATUS_SUCCESS` | `FLTLIB.DLL` / `Esp::EnsureNtPath` |
| `E_INVALIDARG` (`0x80070057`) | `STATUS_INVALID_PARAMETER`, Rust discriminant `1`, or descriptor rejection `109`/`110` | `FLTLIB.DLL`, Rust map |
| `0x8007007A` (`ERROR_INSUFFICIENT_BUFFER`) | `STATUS_BUFFER_TOO_SMALL`, Rust discriminant `4` | `FLTLIB.DLL`, Rust map |
| `0x80070005` (`ERROR_ACCESS_DENIED`) | `STATUS_ACCESS_DENIED` | `FLTLIB.DLL` |
| `0x80070006` (`ERROR_INVALID_HANDLE`) | `STATUS_INVALID_PORT_HANDLE` on cookie mismatch, or `STATUS_PORT_DISCONNECTED` | `FLTLIB.DLL` |
| `E_OUTOFMEMORY` (`0x8007000E`) | `STATUS_NO_MEMORY`, Rust discriminant `2` | `FLTLIB.DLL` / `Esp::EnsureNtPath` / Rust map |
| `0x800705B4` (`ERROR_TIMEOUT`) | Client retry budget exhausted after 10 resizes | Client query loop, no kernel origin |
| `0x800700B7` (`ERROR_ALREADY_EXISTS`) | `STATUS_OBJECT_NAME_COLLISION` (`0xC0000035`) on duplicate `ClientId` or `Altitude` in `ClientManager::register` | `FLTLIB.DLL` |
| `0x8007139F` (`ERROR_INVALID_STATE`) | Driver `0xC000A003` on unregister with a live session or subrule `ENABLE`/`DISABLE` | `FLTLIB.DLL` (`RtlNtStatusToDosErrorNoTeb` -> `HRESULT_FROM_WIN32`) |
| `0xD000A099`-style codes | Unmapped NTSTATUS (`RtlNtStatusToDosErrorNoTeb` returns `317` `ERROR_MR_MID_NOT_FOUND`, e.g., `0xC000A099`) with `FACILITY_NT` (`0x10000000`) | `FLTLIB.DLL` / `Esp::EnsureNtPath` |

#### Debugging by Symptom

| Failure | Status | Likely cause | Defining section |
| :--- | :--- | :--- | :--- |
| Port connect refused before driver logic | `0x80070005` | Port DACL (Administrators and SYSTEM only) or caller integrity level below Medium | Layered Caller Authentication and Authorization (Gate A) |
| Claim, discriminator, or PPL check failed | `0xC0000022` | `WESP_CLAIMS_V1` tier; retail `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` or `AM-PPL` | Layered Caller Authentication and Authorization |
| Session connect for an unknown identity | `0x80070490` | Registration state (opcode `1` must precede opcode `3`) or GUID spelling | Client Identity Versus Session Connection |
| Valid handle used on the wrong channel | `0xC0000042` or `0x80070006` | Cookie type against kind (completion and payload only on the queue port; enumeration only on the admin port) | Connection Roles and Message Partitioning |
| Rule install rejected | `0x80070057` | Descriptor validation (`Action 1..9`, `Lifetime 1..4`, `EventModify`, `ESP_*_CONFIG` layout, or driver capability bits) | Rule, Filter, and ROBDD Decision Engine; Policy Enforcement, Disposition Tables, and Deny Flow |
| Subrule enable/disable/remove | `0xC000A003` / `0x8007139F`, `0x80070005`, or `0xC0000225` / `0x80070490` | `ENABLE`/`DISABLE` on a child subrule (`ERROR_INVALID_STATE`), `REMOVE` on a child subrule (`E_ACCESSDENIED`), or absent `RuleId` (`STATUS_NOT_FOUND`) | Rule Definition and Action Model; Client-Side Rule Pipeline |
| Notification arm rejected | `0x8007139F` (`ERROR_INVALID_STATE`) | Arm issued before delivery binding; bind via `EspConnectEventQueueWithCallback` or `EspConnectEventQueueWithIocp` first | Asynchronous Notification Pipeline and Memory Accounting; Client Library Architecture: espclient.dll |
| Reference or property target missing | `STATUS_NOT_FOUND`, `STATUS_INVALID_CID`, or `0x80070057` | Identifier validity and liveness (process exit, drained reference, disconnected client) | Reference Errors; Property Query and Resizing Protocol |
| No telemetry and no error | (none) | Per-event counter zero; `Action = 4` (`IGNORE`); `Action = 2` missing pre-op `RuleFlags \|= 0x2`; or `VOLUME_MOUNT` (`4000`) with `TargetFileObject` inclusion (`+960`) nonzero | Counter Gate and Rule Arming; Rule Definition and Action Model; Queue Quota Exhaustion and Memory Backpressure |
| Registration collision | `0x800700B7` | `ClientId` or `Altitude` already registered in a non-terminated state (`ClientManager::register`; `ClientName` is non-unique) | Client Identity Versus Session Connection |
| Unregister with a live session | `0x8007139F` | Disconnect the session before unregistering | Client Identity Versus Session Connection |

#### Operational Failure Modes and Recovery

The sections below cover WESP behavior and client recovery across seven operational failure modes:

##### Queue Quota Exhaustion and Memory Backpressure

Each `EventQueue` maintains an active memory accounting counter charging `(element_count << 16) | 0x1000` per queued notification (4,096-byte baseline plus 65,536 bytes per counted sub-element; see [Producer-Consumer Queue Architecture](#producer-consumer-queue-architecture)). Memory pressure transitions emit three state-change levels (saturation, elevated pressure, recovery) over the state-change channel. If a security agent delays completing notifications or stalls in payload retrieval, the queue accumulates buffered events.

When the memory charge reaches the configured limit:

- The driver rejects subsequent notifications with `STATUS_QUOTA_EXCEEDED` (`0xC0000044`).
- Under backpressure, interception callbacks drop telemetry rather than stalling system I/O.
- Recovery: Process in-flight events and call `EspCompleteEventNotification`, or flush queued entries (removing only queued/pending state `1` entries) via `EspClearEventQueue`.

##### Connection Saturation

`\EspFilterPort` supports up to 512 concurrent connections, counted as simultaneously open client port handles. If client applications repeatedly connect without closing handles:

- Subsequent `FilterConnectCommunicationPort` calls are rejected with `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`, enforced by Filter Manager's `MaxConnections` limit).
- Existing established connections continue operating normally without global degradation.
- Recovery: Applications must pair every `EspConnectClient` with `EspDisconnectClient`, and every queue connection with `EspCloseEventQueue`.

##### Multi-Client Rule Conflict and Override Precedence

When multiple clients attach to WESP and register overlapping rules on the same event type:

- Connected clients evaluate in descending `Altitude` order (`RtlCompareAltitudes`), and top-level rules within one client evaluate in ascending `OrderGroup` order.
- If a higher-altitude client matches `ESP_RULE_ACTION_BLOCK` (`5`), the operation terminates immediately across all clients and lower-altitude clients do not evaluate.
- If a client matches `ESP_RULE_ACTION_ALLOW` (`6`), evaluation terminates for **that client only**, while lower-altitude clients continue evaluating and may block (see [Rule Definition and Action Model](#rule-definition-and-action-model) for Build `10.0.29712.1013` `ALLOW` event scope and the kernel-internal `ForceAllow` variant).

##### Client Disconnection During In-Flight Payload Retrieval

If a client terminates or disconnects its Event Queue port while a notification envelope is held, or during a Stage 2 payload retrieval (message kind 28):

- Filter Manager signals port disconnection to `wesp::server`.
- The driver transitions the `EventQueue` from `Connected` to `Async`, **retaining** queued/pending state `1` entries for delivery on reconnect while removing all non-state-`1` entries (states `2`, `3`, and `4`).
- For each removed non-state-`1` entry, the driver explicitly refunds `((element_count << 16) | 0x1000)` against the queue's memory quota.
- Calls to `FilterSendMessage` from orphaned handles return `STATUS_PORT_DISCONNECTED` (`0xC0000037`).

##### Reconnect and Allowlist Synchronization

When an endpoint security service restarts:

- Existing kernel-side port handles are invalidated.
- The client library connects via `EspConnectClient`, and re-authenticates using its token security attributes.
- Client rules persisted in the system registry store are reloaded automatically by the driver during startup. The client library synchronizes active rule IDs via `EspEnumerateRuleIds`.

##### State-Change Channel Timeout Expiration

The dedicated state-change channel (see [Dedicated State-Change Channel](#dedicated-state-change-channel)) enforces a 30-second relative timeout (`-300,000,000` units) on each 4-byte state value:

- If the user-mode listener fails to service the state-change channel within 30 seconds, the 4-byte send times out and the dequeued value is lost silently; the worker frees the record before sending and ignores the `FltSendMessage` return.
- No driver cancel routine exists on this path and no timeout diagnostic is emitted.

##### Capability Boundary Violations

If a Tier 1 (`Restricted`, `Permissions == 1`) client attempts an operation reserved to Tier 0 (`Full`, `Permissions == 2`):

- **Tier 0-Only Properties and Context-Key Queries**: `Process:22` (`IS_WESP_CLIENT`), `Process:23` (`IS_WESP_CLIENT_SELF`), and all `0x80000000` context-key IDs fail in `CapabilityTier::thread_has_restricted_property` (rule install) and `CapabilityTier::verify_property_query` (live queries) with `STATUS_ACCESS_DENIED` (`0xC0000022`, translated to `HRESULT` `0x80070005`); the other 141 standard properties are permitted.
- **Enforcement Actions and `ESP_EVENT_MODIFY`**: `BLOCK` (`5`), `ALLOW` (`6`), and all four non-zero `ESP_EVENT_MODIFY` types (`1..4`) fail in `Rule::build` with `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Context-Key Mutation**: `EspSetEventObjectContextKey` (`Wire Tag 1`) and `EspSetClientContextKey` (`Wire Tag 14`) fail with `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Out-of-Band Object Reference Creation**: `EspCreate*Reference*` (`Wire Tag 3`) fails with `STATUS_ACCESS_DENIED` (`0xC0000022`); Tier 1 clients use embedded notification views only.
- **In-Memory Registration and Non-`CLIENT_SESSION` Lifetimes**: Tier 1 registrations remain in memory with a synthetic altitude, and non-`CLIENT_SESSION` lifetimes for rules, collections, or queues fail with `STATUS_ACCESS_DENIED` (`0xC0000022`) without mutating kernel state.

## Annexes and Reference Tables

### Complete Functional Event Surface

The driver standardizes intercepted activity into 47 distinct event types. Those types have two integer spaces for the same closed set.

**Sparse** `_ESP_EVENT_TYPE` is the public ABI integer. `EspCreateRule`, rule-update decode, and the client notification payload carry this value. Families occupy disjoint thousands so a later sibling can be added inside a family without colliding with the next family.

**Dense** is the packed ordinal `0` through `46`. Rule-update decode first accepts the sparse integer through `is_bit_valid`. The driver then calls `_ESP_EVENT_TYPE::to_index` and uses the result as an array index, bitmap slot, and counter key. Clients do not send dense ordinals. A descriptor `eventType` of `12` is sparse `12`, which `is_bit_valid` rejects; it is not `FS_CREATE_FILE_SECTION` (dense `12`, sparse `3000`).

```
EspCreateRule(eventType=1000)
        |
        v
wesp.sys is_bit_valid(1000) -> accepted
wesp.sys to_index(1000)     -> dense 4  (PROCESS_CREATE)
        |
        v
counters[4], dispatch tables, capability bits
```

`is_bit_valid` accepts only these sparse ranges: `0` through `3`, `1000` through `1002`, `2000` through `2004`, `3000` through `3011`, `4000` through `4002`, `5000`, `6000`, `7000` through `7014`, `8000`, `8001`, and `9000`. Every other integer is rejected. There is no family past `9000` on this build.

Event type `9000` (`BOOT_LOAD_DRIVER`) has no producer inside `wesp.sys`. No boot-driver rule-evaluation monomorph exists in `wesp.sys`. Image-load notifications are emitted as `1002`, not `9000`. The only path that carries a 9000 record is the serialized `\WespElamQueue` section populated by `wesp_elam.sys`, which the `wesp.sys` boot drain thread (`nt_types::system_thread::thread_entry`) maps, validates, remaps, and forwards to registered client event queues via `EventQueue::queue_async_notification_internal` without constructing the record locally (see [Early Launch Anti-Malware (ELAM) Synchronization](#early-launch-anti-malware-elam-synchronization)). Incrementing the `9000` counter slot registers no callback and produces no event on its own.

Symbolic names below come from `_ESP_EVENT_TYPE` format strings. The sparse column is the value `EspCreateRule` consumes. The dense column is `to_index(sparse)`.

| Dense | Sparse | Symbolic Identifier                             | Subsystem   | Description                                               |
| ----- | ------ | ----------------------------------------------- | ----------- | --------------------------------------------------------- |
| 0     | `0`    | `ESP_EVENT_TYPE_NONE`                           | Core        | Null or uninitialized event record.                       |
| 1     | `1`    | `ESP_EVENT_TYPE_THREAD_CREATE`                  | Thread      | Creation of an execution thread.                          |
| 2     | `2`    | `ESP_EVENT_TYPE_THREAD_START`                   | Thread      | Initial execution phase of a thread.                      |
| 3     | `3`    | `ESP_EVENT_TYPE_THREAD_TERMINATE`               | Thread      | Termination and exit cleanup of a thread.                 |
| 4     | `1000` | `ESP_EVENT_TYPE_PROCESS_CREATE`                 | Process     | Creation of a new user-mode process.                      |
| 5     | `1001` | `ESP_EVENT_TYPE_PROCESS_TERMINATE`              | Process     | Process exit and rundown.                                 |
| 6     | `1002` | `ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE`             | Process     | Executable image or module mapping into process memory.   |
| 7     | `2000` | `ESP_EVENT_TYPE_FO_CREATE`                      | File Object | File object creation callback.                            |
| 8     | `2001` | `ESP_EVENT_TYPE_FO_OPEN`                        | File Object | File object open callback.                                |
| 9     | `2002` | `ESP_EVENT_TYPE_FO_READ`                        | File Object | Read dispatch against an open file object.                |
| 10    | `2003` | `ESP_EVENT_TYPE_FO_WRITE`                       | File Object | Write dispatch against an open file object.               |
| 11    | `2004` | `ESP_EVENT_TYPE_FO_CLEANUP`                     | File Object | Cleanup processing for a file object handle.              |
| 12    | `3000` | `ESP_EVENT_TYPE_FS_CREATE_FILE_SECTION`         | Filesystem  | Creation of a memory-mapped section backed by a file.     |
| 13    | `3001` | `ESP_EVENT_TYPE_FS_QUERY_FILE_INFORMATION`      | Filesystem  | File metadata and attribute queries.                      |
| 14    | `3002` | `ESP_EVENT_TYPE_FS_SET_FILE_INFORMATION`        | Filesystem  | Modification of file metadata, disposition, or names.     |
| 15    | `3003` | `ESP_EVENT_TYPE_FS_SET_FILE_SECURITY`           | Filesystem  | Modification of security descriptors (DACL, SACL, Owner). |
| 16    | `3004` | `ESP_EVENT_TYPE_FS_QUERY_DIRECTORY_INFORMATION` | Filesystem  | Directory enumeration requests.                           |
| 17    | `3005` | `ESP_EVENT_TYPE_FS_FSCTL_FILE`                  | Filesystem  | Filesystem control (FSCTL) operations.                    |
| 18    | `3006` | `ESP_EVENT_TYPE_FS_SET_EA`                      | Filesystem  | Application of Extended Attributes to files.              |
| 19    | `3007` | `ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE`             | Filesystem  | Fast-path query open operations.                          |
| 20    | `3008` | `ESP_EVENT_TYPE_FS_LOCK_FILE`                   | Filesystem  | Acquisition of byte-range locks on a file.                |
| 21    | `3009` | `ESP_EVENT_TYPE_FS_UNLOCK_FILE`                 | Filesystem  | Release of byte-range locks on a file.                    |
| 22    | `3010` | `ESP_EVENT_TYPE_KTM_TRANSACTION_COMMIT`         | Transaction | Commit phase of a Kernel Transaction Manager transaction. |
| 23    | `3011` | `ESP_EVENT_TYPE_KTM_TRANSACTION_ROLLBACK`       | Transaction | Rollback phase of a KTM transaction.                      |
| 24    | `4000` | `ESP_EVENT_TYPE_VOLUME_MOUNT`                   | Volume      | Mounting of a filesystem volume.                          |
| 25    | `4001` | `ESP_EVENT_TYPE_VOLUME_DISMOUNT`                | Volume      | Dismounting of a filesystem volume.                       |
| 26    | `4002` | `ESP_EVENT_TYPE_VOLUME_FSCTL`                   | Volume      | Volume-targeted filesystem control operations.            |
| 27    | `5000` | `ESP_EVENT_TYPE_PIPE_CREATE`                    | IPC         | Creation of a named pipe instance.                        |
| 28    | `6000` | `ESP_EVENT_TYPE_MAILSLOT_CREATE`                | IPC         | Creation of a mailslot endpoint.                          |
| 29    | `7000` | `ESP_EVENT_TYPE_REG_CREATE_KEY`                 | Registry    | Registry key creation.                                    |
| 30    | `7001` | `ESP_EVENT_TYPE_REG_OPEN_KEY`                   | Registry    | Registry key open operation.                              |
| 31    | `7002` | `ESP_EVENT_TYPE_REG_DELETE_KEY`                 | Registry    | Registry key deletion.                                    |
| 32    | `7003` | `ESP_EVENT_TYPE_REG_SET_VALUE_KEY`              | Registry    | Registry value writing or modification.                   |
| 33    | `7004` | `ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY`           | Registry    | Deletion of a registry value.                             |
| 34    | `7005` | `ESP_EVENT_TYPE_REG_RENAME_KEY`                 | Registry    | Renaming of a registry key.                               |
| 35    | `7006` | `ESP_EVENT_TYPE_REG_REPLACE_KEY`                | Registry    | Hive key replacement.                                     |
| 36    | `7007` | `ESP_EVENT_TYPE_REG_RESTORE_KEY`                | Registry    | Registry hive restoration from backup file.               |
| 37    | `7008` | `ESP_EVENT_TYPE_REG_SET_KEY_SECURITY`           | Registry    | Security descriptor modification on a registry key.       |
| 38    | `7009` | `ESP_EVENT_TYPE_REG_QUERY_KEY`                  | Registry    | Registry key metadata query.                              |
| 39    | `7010` | `ESP_EVENT_TYPE_REG_QUERY_VALUE_KEY`            | Registry    | Querying data from a registry value.                      |
| 40    | `7011` | `ESP_EVENT_TYPE_REG_SAVE_KEY`                   | Registry    | Saving a registry hive to disk.                           |
| 41    | `7012` | `ESP_EVENT_TYPE_REG_LOAD_KEY`                   | Registry    | Dynamically mounting a registry hive.                     |
| 42    | `7013` | `ESP_EVENT_TYPE_REG_ENUM_KEY`                   | Registry    | Enumerating subkeys under a registry key.                 |
| 43    | `7014` | `ESP_EVENT_TYPE_REG_ENUM_VALUE_KEY`             | Registry    | Enumerating values under a registry key.                  |
| 44    | `8000` | `ESP_EVENT_TYPE_OB_CREATE_HANDLE`               | Handle      | Handle creation for process, thread, or desktop objects.  |
| 45    | `8001` | `ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE`            | Handle      | Handle duplication between process contexts.              |
| 46    | `9000` | `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`               | System      | Driver initialization during boot sequence.               |

#### Event Capability Bitmask

Each active `ESP_EVENT_TYPE` has a 12-byte `{ type, caps, extra }` entry in the static event capability table in `wesp.sys`. `EspGetEventCapabilities(Client, EventType, &Capabilities)` (`Wire Tag 10`) returns this raw static 4-byte `ESP_EVENT_CAPABILITIES` bitmask unconditionally (not intersected with client tier; tier gating is enforced in `Rule::build`):

| `ESP_EVENT_CAPABILITIES` Bit | Value | Gated Action / Feature | Binary Consumer |
| :--- | :---: | :--- | :--- |
| `ESP_EVENT_CAPABILITIES_MONITOR` | `0x01` | `NOTIFY` (`1`), `NO_NOTIFY` (`3`), `IGNORE` (`4`), `MATCH_SUBRULES` (`7`), `CONTINUE_*` (`8..9`) | Present on all 46 active events (Tier 0 and Tier 1). |
| `ESP_EVENT_CAPABILITIES_BLOCK` | `0x02` | `ESP_RULE_ACTION_BLOCK` (`5`, wire action `3`) | Tested in `RuleAction::from_incoming` (33 events; Tier 0 only). |
| `ESP_EVENT_CAPABILITIES_ALLOW` | `0x04` | `ESP_RULE_ACTION_ALLOW` (`6`, wire action `4`) | Set on `9000` (`BOOT_LOAD_DRIVER`) in the static capability table (note Build `29712.1013` `RuleAction::from_incoming` omits the `0x04` check at Tier 0). |
| `ESP_EVENT_CAPABILITIES_NOTIFY_ON_COMPLETION` | `0x08` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` (`2`, wire action `1`) | Tested in `RuleAction::from_incoming` (35 events; Tier 0 and Tier 1). |
| `ESP_EVENT_CAPABILITIES_MODIFY` | `0x10` | `ESP_EVENT_MODIFY` (`Type 1..4`) | Set on `2000, 3007, 7000, 7001, 8000, 8001` in the static capability table, while `EventModify::from_ffi` and `wesp.sys` `Rule::build` accept `{8000, 8001, 2000, 3007}`. |

Static capability masks partition the 46 active event types into seven groups (`extra` is `2` for `7000..7014`, `0` for `9000`, and `1` for all other events):

| Static `caps` | Sparse `ESP_EVENT_TYPE` Set |
| :---: | :--- |
| `0x01` | `1`, `2`, `3`, `1001`, `1002`, `3010`, `3011`, `4001` (8 events) |
| `0x03` | `1000`, `2001` (2 events) |
| `0x07` | `9000` (1 event) |
| `0x09` | `2004`, `3009` (2 events) |
| `0x0B` | `2002`, `2003`, `3000..3006`, `3008`, `4000`, `4002`, `5000`, `6000`, `7002..7014` (27 events) |
| `0x19` | `3007`, `8000`, `8001` (3 events) |
| `0x1B` | `2000`, `7000`, `7001` (3 events) |

### Complete Event Configuration and Notification Parameter Schemas

`ESP_EVENT_TYPE_NONE = 0` (dense index `0`) is the sentinel value. All 46 active `ESP_EVENT_TYPE` schemas (`espclient.dll` `EventConfig::new`, `esptypes.h`) are listed below. `ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` (`Lifetime = 4`) is supported on registry events `7000..7014` (without `FileConfig` on `7007` `REG_RESTORE_KEY` and `7011` `REG_SAVE_KEY`) and is mandatory on `9000` (`BOOT_LOAD_DRIVER`, paired with a persisted queue); events `1..6000` and `8000..8001` use lifetimes `1..3` (`CLIENT_SESSION`, `BOOT_SESSION`, `PERSISTED`). Minifilter I/O events (`2000..3009`, `4000`, `4002`, `5000`, `6000`) embed `ESP_IO_OPERATION_CONFIG OperationConfig` (1,384B) at `+0` of `CONFIG` and `ESP_IO_OPERATION Operation` (48B) at `+0` of `PARAMETERS`:

| `ESP_IO_OPERATION_CONFIG` (1,384B) | `ESP_IO_OPERATION` (48B) |
| :--- | :--- |
| `+0` `IoFlagsConfig` (16B) | `+0` `IoFlags` (4B + 4B pad: `0x1 = IRP`, `0x2 = FAST_IO`) |
| `+16` `RequestorThreadConfig` (520B) | `+8` `RequestorThread*` (8B) |
| `+536` `RequestorProcessConfig` (392B) | `+16` `RequestorProcess*` (8B) |
| `+928` `TargetFileObjectConfig` (392B) | `+24` `TargetFileObject*` (8B) |
| `+1320` `IrpFlagsConfig` (16B) | `+32` `IrpFlags` (4B) |
| `+1336` `OperationFlagsConfig` (16B) | `+36` `OperationFlags` (`UINT8` + 3B pad) |
| `+1352` `RequestorModeIsKernelModeConfig` (16B) | `+40` `RequestorModeIsKernelMode` (4B) |
| `+1368` `IoPriorityHintConfig` (16B) | `+44` `IoPriorityHint` (4B) |

| Sparse ID | `ESP_EVENT_TYPE` | Static `caps` | `Modify` | `ESP_<EVENT>_CONFIG` (`sizeof` & Field Offsets) | `ESP_<EVENT>_PARAMETERS` (`sizeof` & Field Offsets) |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `1` | `THREAD_CREATE` | `0x01` | `0` | 536B: `+0 ThreadConfig` (520B), `+520 FlagsConfig` (16B) | 48B: `+0 Thread` (40B), `+40 Flags` (4B `0x1=REMOTE` + 4B pad) |
| `2` | `THREAD_START` | `0x01` | `0` | 520B: `+0 ThreadConfig` (520B) | 40B: `+0 Thread` (40B) |
| `3` | `THREAD_TERMINATE` | `0x01` | `0` | 520B: `+0 ThreadConfig` (520B) | 40B: `+0 Thread` (40B) |
| `1000` | `PROCESS_CREATE` | `0x03` | `0` | 1,328B: `+0 ProcessConfig` (392B), `+392 FileObjectConfig` (392B), `+784 OriginalCommandLineConfig` (24B), `+808 CreatingThreadConfig` (520B) | 152B: `+0 Process` (48B), `+48 FileObject` (48B), `+96 OriginalCommandLine` (16B), `+112 CreatingThread` (40B) |
| `1001` | `PROCESS_TERMINATE` | `0x01` | `0` | 392B: `+0 ProcessConfig` (392B) | 48B: `+0 Process` (48B) |
| `1002` | `PROCESS_LOAD_IMAGE` | `0x01` | `0` | 880B: `+0 Process` (392B), `+392 ImageFile` (392B), `+784 ImageBase` (16B), `+800 ImageBaseBasic` (24B), `+824 ImageBaseMappedFilePath` (24B `ESP_PATH_CONFIG`), `+848 ImageSize` (16B), `+864 Properties` (16B) | 152B: `+0 Process` (48B), `+48 ImageFile` (48B), `+96 ImageBase` (`UINT64`), `+104 ImageBaseBasic*` (8B), `+112 ImageBaseMappedFilePath` (24B `ESP_PATH`), `+136 ImageSize` (`UINT64`), `+144 Properties` (4B + 4B pad) |
| `2000` | `FO_CREATE` | `0x1B` | `3` | 1,760B: `+0 OperationConfig` (1,384B), `+1384 DesiredAccess` (16B), `+1400 CreateOptions` (16B), `+1416 CreateDisposition` (16B), `+1432 FileAttributes` (16B), `+1448 ShareAccess` (16B), `+1464 AllocationSize` (16B), `+1480 EcpList` (24B), `+1504 RemoteClient` (88B), `+1592 AccessState` (152B), `+1744 CreateOutcome` (16B, completion-only) | 184B: `+0 Operation` (48B), `+48 DesiredAccess` (4B), `+52 CreateOptions` (4B), `+56 CreateDisposition` (4B), `+60 FileAttributes` (2B), `+62 ShareAccess` (2B), `+64 AllocationSize` (8B), `+72 EcpList` (16B), `+88 RemoteClient` (56B), `+144 AccessState` (32B), `+176 CreateOutcomeIsPresent` (4B), `+180 CreateOutcome` (4B) |
| `2001` | `FO_OPEN` | `0x03` | `0` | 1,728B: `+0 OperationConfig` (1,384B), `+1384 DesiredAccess` (16B), `+1400 CreateOptions` (16B), `+1416 CreateDisposition` (16B), `+1432 FileAttributes` (16B), `+1448 ShareAccess` (16B), `+1464 EcpList` (24B), `+1488 RemoteClient` (88B), `+1576 AccessState` (152B) | 168B: `+0 Operation` (48B), `+48 DesiredAccess` (4B), `+52 CreateOptions` (4B), `+56 CreateDisposition` (4B), `+60 FileAttributes` (2B), `+62 ShareAccess` (2B), `+64 EcpList` (16B), `+80 RemoteClient` (56B), `+136 AccessState` (32B) |
| `2002` | `FO_READ` | `0x0B` | `0` | 1,408B: `+0 OperationConfig` (1,384B), `+1384 ReadRangeConfig` (24B) | 64B: `+0 Operation` (48B), `+48 ReadRange` (16B `ESP_BYTE_RANGE`) |
| `2003` | `FO_WRITE` | `0x0B` | `0` | 1,448B: `+0 OperationConfig` (1,384B), `+1384 WriteRange` (24B), `+1408 WriteBufferSize` (16B), `+1424 WriteBuffer` (24B) | 80B: `+0 Operation` (48B), `+48 WriteRange` (16B), `+64 WriteBufferSize` (4B + 4B pad), `+72 WriteBuffer*` (8B, up to 64 KiB) |
| `2004` | `FO_CLEANUP` | `0x09` | `0` | 1,384B: `+0 OperationConfig` (1,384B) | 48B: `+0 Operation` (48B) |
| `3000` | `FS_CREATE_FILE_SECTION` | `0x0B` | `0` | 1,432B: `+0 OperationConfig` (1,384B), `+1384 PageProtection` (16B), `+1400 Flags` (16B), `+1416 DesiredReadAlignment` (16B) | 64B: `+0 Operation` (48B), `+48 PageProtection` (4B), `+52 Flags` (4B), `+56 DesiredReadAlignment` (4B + 4B pad) |
| `3001` | `FS_QUERY_FILE_INFORMATION` | `0x0B` | `0` | 1,400B: `+0 OperationConfig` (1,384B), `+1384 InformationClass` (16B) | 56B: `+0 Operation` (48B), `+48 InformationClass` (4B + 4B pad) |
| `3002` | `FS_SET_FILE_INFORMATION` | `0x0B` | `0` | 1,864B: `+0 OperationConfig` (1,384B), `+1384 InformationClass` (16B), `+1400 ParentOfTarget` (392B `ESP_FILE_OBJECT_CONFIG`), `+1792 ReplaceIfExists` (16B), `+1808 AdvanceOnly` (16B), `+1824 InformationBufferSize` (16B), `+1840 InformationBuffer` (24B) | 128B: `+0 Operation` (48B), `+48 InformationClass` (4B + 4B pad), `+56 ParentOfTarget` (48B), `+104 ReplaceIfExists` (4B), `+108 AdvanceOnly` (4B), `+112 InformationBufferSize` (4B + 4B pad), `+120 InformationBuffer*` (8B) |
| `3003` | `FS_SET_FILE_SECURITY` | `0x0B` | `0` | 1,424B: `+0 OperationConfig` (1,384B), `+1384 SecurityInformation` (16B), `+1400 SecurityDescriptor` (24B) | 64B: `+0 Operation` (48B), `+48 SecurityInformation` (4B + 4B pad), `+56 SecurityDescriptor*` (8B) |
| `3004` | `FS_QUERY_DIRECTORY_INFORMATION` | `0x0B` | `0` | 1,424B: `+0 OperationConfig` (1,384B), `+1384 FileNameMatch` (24B), `+1408 InformationClass` (16B) | 72B: `+0 Operation` (48B), `+48 FileNameMatch` (16B), `+64 InformationClass` (4B + 4B pad) |
| `3005` | `FS_FSCTL_FILE` | `0x0B` | `0` | 1,440B: `+0 OperationConfig` (1,384B), `+1384 ControlCode` (16B), `+1400 InputBufferSize` (16B), `+1416 InputBuffer` (24B) | 64B: `+0 Operation` (48B), `+48 ControlCode` (4B), `+52 InputBufferSize` (4B), `+56 InputBuffer*` (8B) |
| `3006` | `FS_SET_EA` | `0x0B` | `0` | 1,400B: `+0 OperationConfig` (1,384B), `+1384 ExtendedAttributes` (16B `ESP_EA_LIST_CONFIG`) | 64B: `+0 Operation` (48B), `+48 ExtendedAttributes` (16B `ESP_EA_LIST`) |
| `3007` | `FS_QUERY_OPEN_FILE` | `0x19` | `4` | 1,416B: `+0 OperationConfig` (1,384B), `+1384 InformationClass` (16B), `+1400 IsBindLink` (16B) | 56B: `+0 Operation` (48B), `+48 InformationClass` (4B), `+52 IsBindLink` (4B `BOOL`) |
| `3008` | `FS_LOCK_FILE` | `0x0B` | `0` | 1,848B: `+0 OperationConfig` (1,384B), `+1384 LockRange` (24B), `+1408 Key` (16B), `+1424 ProcessConfig` (392B), `+1816 FailImmediately` (16B), `+1832 ExclusiveLock` (16B) | 128B: `+0 Operation` (48B), `+48 LockRange` (16B), `+64 Key` (4B + 4B pad), `+72 Process` (48B), `+120 FailImmediately` (4B), `+124 ExclusiveLock` (4B) |
| `3009` | `FS_UNLOCK_FILE` | `0x09` | `0` | 1,832B: `+0 OperationConfig` (1,384B), `+1384 UnlockType` (16B), `+1400 LockRange` (24B), `+1424 Key` (16B), `+1440 ProcessConfig` (392B) | 128B: `+0 Operation` (48B), `+48 UnlockType` (4B `1=BY_RANGE, 2=BY_KEY, 3=ALL` + 4B pad), `+56 LockRange` (16B), `+72 Key` (4B + 4B pad), `+80 Process` (48B) |
| `3010` | `KTM_TRANSACTION_COMMIT` | `0x01` | `0` | 64B: `+0 TransactionConfig` (64B `ESP_KTM_TRANSACTION_CONFIG`, no `OperationConfig`) | 24B: `+0 Transaction` (24B `ESP_KTM_TRANSACTION_INFO`, no `Operation`) |
| `3011` | `KTM_TRANSACTION_ROLLBACK` | `0x01` | `0` | 64B: `+0 TransactionConfig` (64B, no `OperationConfig`) | 24B: `+0 Transaction` (24B, no `Operation`) |
| `4000` | `VOLUME_MOUNT` | `0x0B` | `0` | 1,528B: `+0 OperationConfig` (1,384B; keep `TargetFileObjectConfig.IncludeInNotification` at `+960` set to `0` because `FltObjects->FileObject == NULL` on mount—non-zero values evaluate `NotPresent` in filters and abort notification construction), `+1384 VolumeConfig` (128B), `+1512 DeviceType` (16B) | 88B: `+0 Operation` (48B), `+48 Volume` (32B `ESP_VOLUME_INFO`), `+80 DeviceType` (4B + 4B pad) |
| `4001` | `VOLUME_DISMOUNT` | `0x01` | `0` | 128B: `+0 VolumeConfig` (128B, no `OperationConfig`) | 32B: `+0 Volume` (32B, no `Operation`) |
| `4002` | `VOLUME_FSCTL` | `0x0B` | `0` | 1,568B: `+0 OperationConfig` (1,384B), `+1384 Volume` (128B), `+1512 ControlCode` (16B), `+1528 InputBufferSize` (16B), `+1544 InputBuffer` (24B) | 96B: `+0 Operation` (48B), `+48 Volume` (32B), `+80 ControlCode` (4B), `+84 InputBufferSize` (4B), `+88 InputBuffer*` (8B) |
| `5000` | `PIPE_CREATE` | `0x0B` | `0` | 1,680B: `+0 OperationConfig` (1,384B), `+1384 Pipe` (64B), `+1448 DesiredAccess` (16B), `+1464 CreateOptions` (16B), `+1480 ShareAccess` (16B), `+1496 NamedPipeType` (16B), `+1512 ReadMode` (16B), `+1528 AccessState` (152B) | 128B: `+0 Operation` (48B), `+48 Pipe` (24B), `+72 DesiredAccess` (4B), `+76 CreateOptions` (4B), `+80 ShareAccess` (2B + 2B pad), `+84 NamedPipeType` (4B), `+88 ReadMode` (4B + 4B pad), `+96 AccessState` (32B) |
| `6000` | `MAILSLOT_CREATE` | `0x0B` | `0` | 1,648B: `+0 OperationConfig` (1,384B), `+1384 Mailslot` (64B), `+1448 DesiredAccess` (16B), `+1464 CreateOptions` (16B), `+1480 ShareAccess` (16B), `+1496 AccessState` (152B) | 120B: `+0 Operation` (48B), `+48 Mailslot` (24B), `+72 DesiredAccess` (4B), `+76 CreateOptions` (4B), `+80 ShareAccess` (2B + 6B pad), `+88 AccessState` (32B) |
| `7000` | `REG_CREATE_KEY` | `0x1B` | `0` | 384B: `+0 RegistryKey` (64B), `+64 CreateOptions` (16B), `+80 Class` (24B), `+104 SecurityDescriptor` (24B), `+128 DesiredAccess` (16B), `+144 GrantedAccess` (16B, completion-only), `+160 Wow64Flags` (16B), `+176 Attributes` (16B), `+192 ResultObject` (192B, completion-only) | 112B: `+0 RegistryKey` (24B), `+24 CreateOptions` (4B + 4B pad), `+32 Class` (16B), `+48 SecurityDescriptor*` (8B), `+56 DesiredAccess` (4B), `+60 GrantedAccess` (4B), `+64 Wow64Flags` (4B), `+68 Attributes` (4B), `+72 ResultObject` (40B) |
| `7001` | `REG_OPEN_KEY` | `0x1B` | `0` | 336B: `+0 RegistryKey` (64B), `+64 Options` (16B), `+80 DesiredAccess` (16B), `+96 GrantedAccess` (16B, completion-only), `+112 Wow64Flags` (16B), `+128 Attributes` (16B), `+144 ResultObject` (192B, completion-only) | 88B: `+0 RegistryKey` (24B), `+24 Options` (4B), `+28 DesiredAccess` (4B), `+32 GrantedAccess` (4B), `+36 Wow64Flags` (4B), `+40 Attributes` (4B + 4B pad), `+48 ResultObject` (40B) |
| `7002` | `REG_DELETE_KEY` | `0x0B` | `0` | 192B: `+0 RegistryKeyObjectConfig` (192B) | 40B: `+0 RegistryKeyObject` (40B) |
| `7003` | `REG_SET_VALUE_KEY` | `0x0B` | `0` | 344B: `+0 RegistryKeyObject` (192B), `+192 ValueName` (24B), `+216 OldData` (64B `ESP_REG_VALUE_QUERY_CONFIG`), `+280 NewData` (64B) | 88B: `+0 RegistryKeyObject` (40B), `+40 ValueName` (16B), `+56 OldData` (16B `ESP_REG_VALUE_QUERY`), `+72 NewData` (16B) |
| `7004` | `REG_DELETE_VALUE_KEY` | `0x0B` | `0` | 280B: `+0 RegistryKeyObject` (192B), `+192 ValueName` (24B), `+216 Data` (64B) | 72B: `+0 RegistryKeyObject` (40B), `+40 ValueName` (16B), `+56 Data` (16B) |
| `7005` | `REG_RENAME_KEY` | `0x0B` | `0` | 216B: `+0 RegistryKeyObject` (192B), `+192 NewName` (24B) | 56B: `+0 RegistryKeyObject` (40B), `+40 NewName` (16B) |
| `7006` | `REG_REPLACE_KEY` | `0x0B` | `0` | 240B: `+0 RegistryKeyObject` (192B), `+192 OldFilePath` (24B `ESP_PATH_CONFIG`), `+216 NewFilePath` (24B) | 88B: `+0 RegistryKeyObject` (40B), `+40 OldFilePath` (24B `ESP_PATH`), `+64 NewFilePath` (24B) |
| `7007` | `REG_RESTORE_KEY` | `0x0B` | `0` | 600B: `+0 RegistryKeyObject` (192B), `+192 FileConfig` (392B), `+584 Flags` (16B) | 96B: `+0 RegistryKeyObject` (40B), `+40 File` (48B), `+88 Flags` (4B + 4B pad) |
| `7008` | `REG_SET_KEY_SECURITY` | `0x0B` | `0` | 232B: `+0 RegistryKeyObject` (192B), `+192 SecurityInformation` (16B), `+208 SecurityDescriptor` (24B) | 56B: `+0 RegistryKeyObject` (40B), `+40 SecurityInformation` (4B + 4B pad), `+48 SecurityDescriptor*` (8B) |
| `7009` | `REG_QUERY_KEY` | `0x0B` | `0` | 208B: `+0 RegistryKeyObject` (192B), `+192 InformationClass` (16B) | 48B: `+0 RegistryKeyObject` (40B), `+40 InformationClass` (4B + 4B pad) |
| `7010` | `REG_QUERY_VALUE_KEY` | `0x0B` | `0` | 232B: `+0 RegistryKeyObject` (192B), `+192 ValueName` (24B), `+216 InformationClass` (16B) | 64B: `+0 RegistryKeyObject` (40B), `+40 ValueName` (16B), `+56 InformationClass` (4B + 4B pad) |
| `7011` | `REG_SAVE_KEY` | `0x0B` | `0` | 600B: `+0 RegistryKeyObject` (192B), `+192 FileConfig` (392B), `+584 Format` (16B) | 96B: `+0 RegistryKeyObject` (40B), `+40 File` (48B), `+88 Format` (4B + 4B pad) |
| `7012` | `REG_LOAD_KEY` | `0x0B` | `0` | 320B: `+0 RegistryKeyObject` (192B), `+192 RootKeyName` (24B), `+216 SourceFilePath` (24B `ESP_PATH_CONFIG`), `+240 DesiredAccess` (16B), `+256 FileAccessToken` (64B `ESP_TOKEN_CONFIG`) | 112B: `+0 RegistryKeyObject` (40B), `+40 RootKeyName` (16B), `+56 SourceFilePath` (24B `ESP_PATH`), `+80 DesiredAccess` (4B + 4B pad), `+88 FileAccessToken` (24B) |
| `7013` | `REG_ENUM_KEY` | `0x0B` | `0` | 224B: `+0 RegistryKeyObject` (192B), `+192 Index` (16B), `+208 InformationClass` (16B) | 48B: `+0 RegistryKeyObject` (40B), `+40 Index` (4B), `+44 InformationClass` (4B) |
| `7014` | `REG_ENUM_VALUE_KEY` | `0x0B` | `0` | 224B: `+0 RegistryKeyObject` (192B), `+192 Index` (16B), `+208 InformationClass` (16B) | 48B: `+0 RegistryKeyObject` (40B), `+40 Index` (4B), `+44 InformationClass` (4B) |
| `8000` | `OB_CREATE_HANDLE` | `0x19` | `1` | 576B: `+0 TargetObjectType` (4B + 4B pad: `1=THREAD, 2=PROCESS, 10=DESKTOP`), `+8 TargetObject` (520B union), `+528 KernelHandle` (16B), `+544 DesiredAccess` (16B), `+560 OriginalDesiredAccess` (16B) | 72B: `+0 TargetObjectType` (4B + 4B pad), `+8 TargetObject` (48B union), `+56 KernelHandle` (4B), `+60 DesiredAccess` (4B), `+64 OriginalDesiredAccess` (4B + 4B pad) |
| `8001` | `OB_DUPLICATE_HANDLE` | `0x19` | `2` | 1,360B: `+0 TargetObjectType` (4B + 4B pad), `+8 TargetObject` (520B union), `+528 SourceProcess` (392B), `+920 TargetProcess` (392B), `+1312 KernelHandle` (16B), `+1328 DesiredAccess` (16B), `+1344 OriginalDesiredAccess` (16B) | 168B: `+0 TargetObjectType` (4B + 4B pad), `+8 TargetObject` (48B union), `+56 SourceProcess` (48B), `+104 TargetProcess` (48B), `+152 KernelHandle` (4B), `+156 DesiredAccess` (4B), `+160 OriginalDesiredAccess` (4B + 4B pad) |
| `9000` | `BOOT_LOAD_DRIVER` | `0x07` | `0` | 224B: `+0 ImageFlags` (16B), `+16 ImagePath` (24B), `+40 RegistryPath` (24B), `+64 CertificatePublisher` (24B), `+88 CertificateIssuer` (24B), `+112 ImageHashSize` (16B), `+128 ImageHash` (24B), `+152 CertificateThumbprintSize` (16B), `+168 CertificateThumbprint` (24B), `+192 ImageHashAlgorithm` (16B), `+208 ThumbprintHashAlgorithm` (16B) | 128B: `+0 ImageFlags` (4B + 4B pad), `+8 ImagePath` (24B), `+32 RegistryPath` (24B), `+56 CertificatePublisher` (16B), `+72 CertificateIssuer` (16B), `+88 ImageHashSize` (4B + 4B pad), `+96 ImageHash*` (8B), `+104 CertificateThumbprintSize` (4B + 4B pad), `+112 CertificateThumbprint*` (8B), `+120 ImageHashAlgorithm` (4B), `+124 ThumbprintHashAlgorithm` (4B) |

### Complete 16-Family, 143-Property, and Context-Key Catalog

The WESP SDK headers (`esptypes.h`) define **143 standard properties** across **16 property-ID namespaces**, plus **16 context-key property macros**. Tier 1 (`Restricted`) clients may filter and query 141 of the 143 standard properties (`Process:1..21` and all non-`Process` properties); only `Process:22`, `Process:23`, and all 16 `0x80000000` context-key macros require Tier 0 (`Full`):

| Family | Property Enum (`esptypes.h`) | Property Count | `ESP_EVENT_OBJECT_TYPE` | `EspCreate*Filter` (`Esp::FilterType`) | `EspIs*PropertySupported` (Rust FFI Code) | `wesp.sys` Wire Tag `6` Query Tag |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `Event` | `ESP_EVENT_PROPERTY_ID` | `3` | *(Event scope)* | `3` | `1` | *(Rule `EventConfig.Properties` only)* |
| `Client` | `ESP_CLIENT_PROPERTY_ID` | `1` | *(`ESP_CLIENT`)* | `2` | `2` | `12` (`PropertyQuery::execute_client`) |
| `Thread` | `ESP_THREAD_PROPERTY_ID` | `11` | `1` (`THREAD`) | `4` | `4` | `2` |
| `Process` | `ESP_PROCESS_PROPERTY_ID` | `23` | `2` (`PROCESS`) | `5` | `5` | `1` |
| `File` | `ESP_FILE_PROPERTY_ID` | `18` | `3` (`FILE`) | `6` | `7` | `7` |
| `FileObject` | `ESP_FILE_OBJECT_PROPERTY_ID` | `28` | `4` (`FILE_OBJECT`) | `7` | `8` | `5` |
| `FileStream` | `ESP_FILE_STREAM_PROPERTY_ID` | `4` | `5` (`FILE_STREAM`) | `8` | `6` | `6` |
| `Volume` | `ESP_VOLUME_PROPERTY_ID` | `16` | `6` (`VOLUME`) | `9` | `9` | `10` |
| `Disk` | `ESP_DISK_PROPERTY_ID` | `13` | `7` (`DISK`) | `10` | `10` | `11` |
| `RegistryKey` | `ESP_REGISTRY_KEY_PROPERTY_ID` | `4` | `8` (`REGISTRY_KEY`) | `11` | `11` | `3` |
| `RegistryKeyObject` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID` | `2` | `9` (`REGISTRY_KEY_OBJECT`) | `12` | `12` | `4` |
| `Desktop` | `ESP_DESKTOP_PROPERTY_ID` | `1` | `10` (`DESKTOP`) | `14` | `14` | `15` |
| `KtmTransaction` | `ESP_KTM_TRANSACTION_PROPERTY_ID` | `3` | `11` (`KTM_TRANSACTION`) | `15` | `15` | `14` |
| `Pipe` | `ESP_PIPE_PROPERTY_ID` | `2` | `12` (`PIPE`) | `16` | `16` | `8` |
| `Mailslot` | `ESP_MAILSLOT_PROPERTY_ID` | `2` | `13` (`MAILSLOT`) | `17` | `17` | `9` |
| `Token` | `ESP_TOKEN_PROPERTY_ID` | `12` | `14` (`TOKEN`) | `18` | `18` | `13` |

#### Execution and Security Families (`Event`, `Client`, `Thread`, `Process`, `Token`)

| Family | ID | `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Tier, Stage, and Binary Notes |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `Event` | `1` | `ESP_EVENT_PROPERTY_ID_PREVIOUS_MODE_IS_KERNEL_MODE` | `BOOL` (`2`) | `BOOL` (`2`) | `ExGetPreviousMode() == KernelMode`. |
| `Event` | `2` | `ESP_EVENT_PROPERTY_ID_NTSTATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | Filterable **only** on completion rules (`Action = 2` or completion flag); returns `STATUS_NOT_SUPPORTED` on the 11 pre-only events lacking `NOTIFY_ON_COMPLETION` (`0x08`: `1, 2, 3, 1000, 1001, 1002, 2001, 3010, 3011, 4001, 9000`). Both `8000` and `8001` carry `0x08` and supply `ReturnStatus` in `ob::post_ob_operation_callback`. |
| `Event` | `3` | `ESP_EVENT_PROPERTY_ID_EVENT_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | `KeQuerySystemTimePrecise` interception timestamp. |
| `Client` | `1` | `ESP_CLIENT_PROPERTY_ID_IS_CONNECTED` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` while owning client holds an active `EspConnectClient` session. |
| `Thread` | `1` | `ESP_THREAD_PROPERTY_ID_TID` | `UINT32` (`5`) | `INTEGER` (`3`) | `PsGetThreadId`. |
| `Thread` | `2` | `ESP_THREAD_PROPERTY_ID_CREATE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | `PsGetThreadCreateTime`. |
| `Thread` | `3` | `ESP_THREAD_PROPERTY_ID_IS_SYSTEM_THREAD` | `BOOL` (`2`) | `BOOL` (`2`) | `PsIsSystemThread`. |
| `Thread` | `4` | `ESP_THREAD_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `BOOL` (`2`) | `BOOL` (`2`) | `PsGetThreadServerSilo` + `PsIsHostSilo`. |
| `Thread` | `5` | `ESP_THREAD_PROPERTY_ID_BASE_PRIORITY` | `INT32` (`7`) | `INTEGER` (`3`) | Signed `KPRIORITY` (`ThreadBasicInformation`). |
| `Thread` | `6` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | `MemoryBasicInformation` on `ETHREAD` start address. |
| `Thread` | `7` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for thread start address (`ERROR_NOT_FOUND` on private memory). |
| `Thread` | `8` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file volume-GUID DOS path for thread start address. |
| `Thread` | `9` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | `MemoryBasicInformation` on `ThreadQuerySetWin32StartAddress`. |
| `Thread` | `10` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for Win32 start address. |
| `Thread` | `11` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file DOS path for Win32 start address. |
| `Process` | `1` | `ESP_PROCESS_PROPERTY_ID_COMMAND_LINE` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Process command line (`ProcessCommandLineInformation`). |
| `Process` | `2` | `ESP_PROCESS_PROPERTY_ID_CREATE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | `PsGetProcessCreateTimeQuadPart`. |
| `Process` | `3` | `ESP_PROCESS_PROPERTY_ID_IS_SYSTEM_PROCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `PsIsSystemProcess`. |
| `Process` | `4` | `ESP_PROCESS_PROPERTY_ID_IS_CRITICAL` | `BOOL` (`2`) | `BOOL` (`2`) | `PsIsProcessBreakOnTermination`. |
| `Process` | `5` | `ESP_PROCESS_PROPERTY_ID_IS_DEBUGGED` | `BOOL` (`2`) | `BOOL` (`2`) | `PsGetProcessDebugPort != NULL`. |
| `Process` | `6` | `ESP_PROCESS_PROPERTY_ID_PID` | `UINT32` (`5`) | `INTEGER` (`3`) | `PsGetProcessId`. |
| `Process` | `7` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_LEVEL` | `UINT8` (`3`) | `INTEGER` (`3`) | Full `PS_PROTECTION.Level` byte (`(Signer << 4) \| Type`). |
| `Process` | `8` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_TYPE` | `UINT8` (`3`) | `INTEGER` (`3`) | `PS_PROTECTION.Type` (`Level & 0x07`). |
| `Process` | `9` | `ESP_PROCESS_PROPERTY_ID_PROTECTION_SIGNER` | `UINT8` (`3`) | `INTEGER` (`3`) | `PS_PROTECTION.Signer` (`Level >> 4`). |
| `Process` | `10` | `ESP_PROCESS_PROPERTY_ID_ARCHITECTURE` | `UINT16` (`4`) | `INTEGER` (`3`) | `IMAGE_FILE_MACHINE_*` (`0x8664`, `0xAA64`, `0x014C`). |
| `Process` | `11` | `ESP_PROCESS_PROPERTY_ID_IS_WOW64` | `BOOL` (`2`) | `BOOL` (`2`) | `PsGetProcessWow64Process != NULL`. |
| `Process` | `12` | `ESP_PROCESS_PROPERTY_ID_SUBSYSTEM_TYPE` | `SUBSYSTEM_INFORMATION_TYPE` (`31`) | `INTEGER` (`3`) | `1 = WIN32`, `2 = WSL`. |
| `Process` | `13` | `ESP_PROCESS_PROPERTY_ID_SESSION_ID` | `UINT32` (`5`) | `INTEGER` (`3`) | `PsGetProcessSessionIdEx`. |
| `Process` | `14` | `ESP_PROCESS_PROPERTY_ID_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `PsGetProcessSignatureLevel` primary byte (1B inline). |
| `Process` | `15` | `ESP_PROCESS_PROPERTY_ID_SECTION_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `PsGetProcessSignatureLevel` section byte (1B inline). |
| `Process` | `16` | `ESP_PROCESS_PROPERTY_ID_EXTENDED_INFO_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | `PROCESS_EXTENDED_BASIC_INFORMATION.Flags`. |
| `Process` | `17` | `ESP_PROCESS_PROPERTY_ID_START_KEY` | `UINT64` (`6`) | `INTEGER` (`3`) | `PsGetProcessStartKey` monotonic 64-bit key. |
| `Process` | `18` | `ESP_PROCESS_PROPERTY_ID_PACKAGE_FAMILY_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Packaged app family name (`ERROR_NOT_FOUND` on unpackaged Win32 processes). |
| `Process` | `19` | `ESP_PROCESS_PROPERTY_ID_EXIT_STATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | `PsGetProcessExitStatus` (`STATUS_PENDING` `0x00000103` while running). |
| `Process` | `20` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT image path (`\Device\HarddiskVolume3\...`). |
| `Process` | `21` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume-GUID DOS image path (`\\?\Volume{...}\...`). |
| `Process` | `22` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT` | `BOOL` (`2`) | `BOOL` (`2`) | **Tier 0 (`Full`) only** (`CapabilityTier::thread_has_restricted_property` / `verify_property_query`); `TRUE` if connected as any WESP client. |
| `Process` | `23` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT_SELF` | `BOOL` (`2`) | `BOOL` (`2`) | **Tier 0 (`Full`) only** (`CapabilityTier::thread_has_restricted_property` / `verify_property_query`); `TRUE` if connected as the evaluating `ClientId`. |
| `Token` | `1` | `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` | `ACL` (`20`) | **None (`E_NOTIMPL`)** | Queryable (`ACL*`, may be `NULL`), **but `EspCreateTokenFilter` returns `0x80004001` (`E_NOTIMPL`)**. |
| `Token` | `2` | `ESP_TOKEN_PROPERTY_ID_IS_IMPERSONATING` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` when token is an impersonation token. |
| `Token` | `3` | `ESP_TOKEN_PROPERTY_ID_IMPERSONATION_LEVEL` | `IMPERSONATION_LEVEL` (`22`) | `INTEGER` (`3`) | `SECURITY_IMPERSONATION_LEVEL` (`0..3`; valid on impersonation tokens only). |
| `Token` | `4` | `ESP_TOKEN_PROPERTY_ID_GROUPS` | `TOKEN_GROUPS` (`24`) | `TOKEN_GROUPS` (`12`) | `TokenGroups` (`SID_AND_ATTRIBUTES[]`). |
| `Token` | `5` | `ESP_TOKEN_PROPERTY_ID_OWNER` | `SID` (`21`) | `SID` (`11`) | `TokenOwner` `SID*`. |
| `Token` | `6` | `ESP_TOKEN_PROPERTY_ID_PRIMARY_GROUP` | `SID` (`21`) | `SID` (`11`) | `TokenPrimaryGroup` `SID*`. |
| `Token` | `7` | `ESP_TOKEN_PROPERTY_ID_PRIVILEGES` | `TOKEN_PRIVILEGES` (`23`) | `TOKEN_PRIVILEGES` (`13`) | `TokenPrivileges` (`LUID_AND_ATTRIBUTES[]`). |
| `Token` | `8` | `ESP_TOKEN_PROPERTY_ID_SESSION_ID` | `UINT32` (`5`) | `INTEGER` (`3`) | `TokenSessionId`. |
| `Token` | `9` | `ESP_TOKEN_PROPERTY_ID_TOKEN_TYPE` | `TOKEN_TYPE` (`25`) | `INTEGER` (`3`) | `1 = TokenPrimary`, `2 = TokenImpersonation`. |
| `Token` | `10` | `ESP_TOKEN_PROPERTY_ID_USER_SID` | `SID` (`21`) | `SID` (`11`) | `TokenUser` `SID*`. |
| `Token` | `11` | `ESP_TOKEN_PROPERTY_ID_INTEGRITY_LEVEL` | `UINT32` (`5`) | `INTEGER` (`3`) | Integrity RID (`0x1000` Low, `0x2000` Medium, `0x3000` High, `0x4000` System). |
| `Token` | `12` | `ESP_TOKEN_PROPERTY_ID_ELEVATION_TYPE` | `TOKEN_ELEVATION_TYPE` (`26`) | `INTEGER` (`3`) | `1 = Default`, `2 = Full`, `3 = Limited`. |

#### File, Stream, FileObject, Volume, and Disk Families (`FileStream`, `File`, `FileObject`, `Volume`, `Disk`)

| Family | ID | `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Semantics |
| :--- | :---: | :--- | :--- | :--- | :--- |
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
| `File` | `16` | `ESP_FILE_PROPERTY_ID_CACHED_SIGNING_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `SeGetCachedSigningLevel` (1B inline). |
| `File` | `17` | `ESP_FILE_PROPERTY_ID_ADS_NAMES` | `STRING_LIST` (`18`) | `STRING_LIST` (`5`) | Alternate data stream names (`ESP_STRING_LIST`). |
| `File` | `18` | `ESP_FILE_PROPERTY_ID_USN` | `USN` (`13`) | `INTEGER` (`3`) | Update Sequence Number (`INT64`). |
| `FileObject` | `1` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT path (`FLT_FILE_NAME_NORMALIZED`). |
| `FileObject` | `2` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized volume-GUID DOS path. |
| `FileObject` | `3` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | SMB loopback resolved to local backing NT path. |
| `FileObject` | `4` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | SMB loopback resolved to local backing DOS path. |
| `FileObject` | `5` | `ESP_FILE_OBJECT_PROPERTY_ID_EXTENSION` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Filename extension without leading dot. |
| `FileObject` | `6` | `ESP_FILE_OBJECT_PROPERTY_ID_FINAL_COMPONENT` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Final filename and stream component. |
| `FileObject` | `7` | `ESP_FILE_OBJECT_PROPERTY_ID_RELATIVE_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume-relative path (`ParentDir` + `FinalComponent`). |
| `FileObject` | `8` | `ESP_FILE_OBJECT_PROPERTY_ID_FILE_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Raw `FILE_OBJECT.FileName`. |
| `FileObject` | `9` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_NT_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `FLT_FILE_NAME_OPENED` NT name. |
| `FileObject` | `10` | `ESP_FILE_OBJECT_PROPERTY_ID_OPENED_DOS_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | `FLT_FILE_NAME_OPENED` DOS name. |
| `FileObject` | `11` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `BOOL` (`2`) | `BOOL` (`2`) | Associated with a KTM transaction. |
| `FileObject` | `12` | `ESP_FILE_OBJECT_PROPERTY_ID_READ_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.ReadAccess`. |
| `FileObject` | `13` | `ESP_FILE_OBJECT_PROPERTY_ID_WRITE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.WriteAccess`. |
| `FileObject` | `14` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.DeleteAccess`. |
| `FileObject` | `15` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_READ_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.SharedRead`. |
| `FileObject` | `16` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_WRITE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.SharedWrite`. |
| `FileObject` | `17` | `ESP_FILE_OBJECT_PROPERTY_ID_SHARED_DELETE_ACCESS` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.SharedDelete`. |
| `FileObject` | `18` | `ESP_FILE_OBJECT_PROPERTY_ID_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | `FILE_OBJECT.Flags` (`FO_*`). |
| `FileObject` | `19` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCK_OPERATION` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.LockOperation`. |
| `FileObject` | `20` | `ESP_FILE_OBJECT_PROPERTY_ID_DELETE_PENDING` | `BOOL` (`2`) | `BOOL` (`2`) | `FILE_OBJECT.DeletePending`. |
| `FileObject` | `21` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `BOOL` (`2`) | `BOOL` (`2`) | `IoGetSiloParameters` host-silo check. |
| `FileObject` | `22` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_PAGING_FILE` | `BOOL` (`2`) | `BOOL` (`2`) | `FsRtlIsPagingFile`. |
| `FileObject` | `23` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_SYSTEM_PAGING_FILE` | `BOOL` (`2`) | `BOOL` (`2`) | `FsRtlIsSystemPagingFile`. |
| `FileObject` | `24` | `ESP_FILE_OBJECT_PROPERTY_ID_IS_IGNORING_SHARING` | `BOOL` (`2`) | `BOOL` (`2`) | `IoIsFileObjectIgnoringSharing`. |
| `FileObject` | `25` | `ESP_FILE_OBJECT_PROPERTY_ID_HAS_USER_WRITABLE_REFERENCES` | `BOOL` (`2`) | `BOOL` (`2`) | `MmDoesFileHaveUserWritableReferences`. |
| `FileObject` | `26` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_SOURCE` | `BOOL` (`2`) | `BOOL` (`2`) | `IoIsFileObjectOpenedAsCopySource`. |
| `FileObject` | `27` | `ESP_FILE_OBJECT_PROPERTY_ID_WAS_OPENED_AS_COPY_DESTINATION` | `BOOL` (`2`) | `BOOL` (`2`) | `IoIsFileObjectOpenedAsCopyDestination`. |
| `FileObject` | `28` | `ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE` | `FO_TARGET_OBJECT_TYPE` (`32`) | `INTEGER` (`3`) | `1 = FILE_STREAM, 2 = VOLUME, 3 = PIPE, 4 = MAILSLOT`. |
| `Volume` | `1` | `ESP_VOLUME_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume NT path (`\Device\HarddiskVolume3`). |
| `Volume` | `2` | `ESP_VOLUME_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume GUID DOS path (`\\?\Volume{...}`). |
| `Volume` | `3` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_TYPE` | `UINT32` (`5`) | `INTEGER` (`3`) | `FLT_FILESYSTEM_TYPE` (`NTFS`, `ReFS`, `FAT32`). |
| `Volume` | `4` | `ESP_VOLUME_PROPERTY_ID_DEVICE_TYPE` | `DEVICE_TYPE` (`30`) | `INTEGER` (`3`) | `FILE_DEVICE_*` type. |
| `Volume` | `5` | `ESP_VOLUME_PROPERTY_ID_SERIAL_NUMBER` | `UINT32` (`5`) | `INTEGER` (`3`) | `VolumeSerialNumber`. |
| `Volume` | `6` | `ESP_VOLUME_PROPERTY_ID_GUID` | `GUID` (`19`) | `BINARY` (`6`) | 16-byte volume `GUID`. |
| `Volume` | `7` | `ESP_VOLUME_PROPERTY_ID_LABEL` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume label string. |
| `Volume` | `8` | `ESP_VOLUME_PROPERTY_ID_IS_SNAPSHOT_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | `FltIsVolumeSnapshot` (VSS snapshot). |
| `Volume` | `9` | `ESP_VOLUME_PROPERTY_ID_IS_READ_ONLY_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | `!FltIsVolumeWritable`. |
| `Volume` | `10` | `ESP_VOLUME_PROPERTY_ID_IS_SYSTEM_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | Hosts `\SystemRoot`. |
| `Volume` | `11` | `ESP_VOLUME_PROPERTY_ID_IS_DEV_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | `FsRtlIsDevVolume` (Dev Drive). |
| `Volume` | `12` | `ESP_VOLUME_PROPERTY_ID_IS_TRUSTED_VOLUME` | `BOOL` (`2`) | `BOOL` (`2`) | `FLTFL_INSTANCE_SETUP_TRUSTED_VOLUME`. |
| `Volume` | `13` | `ESP_VOLUME_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `UINT32` (`5`) | `INTEGER` (`3`) | `DEVICE_OBJECT.Characteristics`. |
| `Volume` | `14` | `ESP_VOLUME_PROPERTY_ID_DEVICE_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | `DEVICE_OBJECT.Flags`. |
| `Volume` | `15` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_ATTRIBUTES` | `UINT32` (`5`) | `INTEGER` (`3`) | `FileSystemAttributes`. |
| `Volume` | `16` | `ESP_VOLUME_PROPERTY_ID_FILESYSTEM_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Filesystem driver name (`NTFS`, `ReFS`, `FAT32`). |
| `Disk` | `1` | `ESP_DISK_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Disk NT path (`\Device\Harddisk0\DR0`). |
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
| `Disk` | `12` | `ESP_DISK_PROPERTY_ID_DEVICE_CHARACTERISTICS` | `UINT32` (`5`) | `INTEGER` (`3`) | `DEVICE_OBJECT.Characteristics`. |
| `Disk` | `13` | `ESP_DISK_PROPERTY_ID_DEVICE_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | `DEVICE_OBJECT.Flags`. |

#### Registry, Desktop, Transaction, Pipe, and Mailslot Families (`RegistryKey`, `RegistryKeyObject`, `Desktop`, `KtmTransaction`, `Pipe`, `Mailslot`)

| Family | ID | `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Semantics |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `RegistryKey` | `1` | `ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Registry NT path (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\...`). |
| `RegistryKey` | `2` | `ESP_REGISTRY_KEY_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | User-mode registry path (`HKLM\...`, `HKU\...`). |
| `RegistryKey` | `3` | `ESP_REGISTRY_KEY_PROPERTY_ID_IS_SYMLINK` | `BOOL` (`2`) | `BOOL` (`2`) | `KEY_FLAGS_INFORMATION` `REG_FLAG_LINK` (`0x2`). |
| `RegistryKey` | `4` | `ESP_REGISTRY_KEY_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR` (`16`) | `SECURITY_DESCRIPTOR` (`18`) | Registry key `SECURITY_DESCRIPTOR*`. |
| `RegistryKeyObject` | `1` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `BOOL` (`2`) | `BOOL` (`2`) | `CmGetBoundTransaction != NULL`. |
| `RegistryKeyObject` | `2` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_OBJECT_ID` | `UINT64` (`6`) | `INTEGER` (`3`) | `CmCallbackGetKeyObjectIDEx` 64-bit key object ID. |
| `Desktop` | `1` | `ESP_DESKTOP_PROPERTY_ID_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Relative desktop name (`ObQueryNameString` with leading `\` stripped). |
| `KtmTransaction` | `1` | `ESP_KTM_TRANSACTION_PROPERTY_ID_TRANSACTION_ID` | `GUID` (`19`) | `BINARY` (`6`) | `TmGetTransactionId` 16-byte UOW `GUID`. |
| `KtmTransaction` | `2` | `ESP_KTM_TRANSACTION_PROPERTY_ID_STATE` | `TRANSACTION_STATE` (`28`) | `INTEGER` (`3`) | `1 = Normal`, `2 = Indoubt`, `3 = CommittedNotify`. |
| `KtmTransaction` | `3` | `ESP_KTM_TRANSACTION_PROPERTY_ID_OUTCOME` | `TRANSACTION_OUTCOME` (`27`) | `INTEGER` (`3`) | `1 = Undetermined`, `2 = Committed`, `3 = Aborted`. |
| `Pipe` | `1` | `ESP_PIPE_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe NT path (`\Device\NamedPipe\<name>`). |
| `Pipe` | `2` | `ESP_PIPE_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe DOS path (`\\?\pipe\<name>`). |
| `Mailslot` | `1` | `ESP_MAILSLOT_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot NT path (`\Device\Mailslot\<name>`). |
| `Mailslot` | `2` | `ESP_MAILSLOT_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot DOS path (`\\?\mailslot\<name>`). |

#### Context-Key Property Macros (16 Families)

All 16 families in the summary table above define `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` expanding to `((UINT32)(key) | 0x80000000U)` (`key < 0x80000000U`). In filters, these IDs pair with `ESP_COMPARISON_TYPE_CONTEXT_KEY` (`1`); in queries, they return `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO` (`1`) or `0x80070490` (`ERROR_NOT_FOUND`) when unset. All 16 macros require Tier 0 (`Full`) in both filters and live queries.

### Complete 33 Variant Types and Inline Property Accessors

Every `ESP_PROPERTY` (16B: `+0 UINT32 PropertyId`, `+4 ESP_VARIANT_TYPE Type`, `+8 ESP_VARIANT_VALUE Value`) is decoded by one of the **33 header-only `inline` `EspGetProperty*` accessors** in `esptypes.h` / `espclient.h` (20 inline scalars, 8 shallow-copied fixed-size `T*` headers, and 5 variable-length OS security `T**` out-pointers). In `espclient.dll` `walk_config_graph`, property bindings use 8 internal `BoundValue` discriminants (`0..7`, with `0 = CONTEXT_KEY` bound via `0x80000000 | key`)—distinct from the 4-value public `ESP_BINDING_KEY_DATA_TYPE` (`0 = NONE`, `1 = INTEGER`, `2 = STRING`, `3 = BINARY`). The five compound types (`EA_LIST` `15`, `STRING_LIST` `18`, `ACL` `20`, `TOKEN_PRIVILEGES` `23`, and `TOKEN_GROUPS` `24`) cannot be bound (`None`):

| `Type` | `ESP_VARIANT_TYPE` | Storage at `ESP_PROPERTY + 8` (`Value`) | Inline Accessor Signature | Internal `BoundValue` Kind (`0..7`) |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `ESP_VARIANT_TYPE_ERROR` | Inline 4B `HRESULT` | `EspGetPropertyError(const ESP_PROPERTY*, HRESULT*)` | None |
| `1` | `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO` | 8B ptr to 32B `ESP_CONTEXT_KEY_INFO` | `EspGetPropertyContextKeyInfo(const ESP_PROPERTY*, ESP_CONTEXT_KEY_INFO*)` | `CONTEXT_KEY` (`0`) |
| `2` | `ESP_VARIANT_TYPE_BOOL` | **Inline 4B `BOOL` (`0` or `1`)** | `EspGetPropertyBool(const ESP_PROPERTY*, BOOL*)` | `BOOL` (`2`) |
| `3` | `ESP_VARIANT_TYPE_UINT8` | **Inline 1B `UINT8`** | `EspGetPropertyUint8(const ESP_PROPERTY*, UINT8*)` | `INTEGER` (`1`) |
| `4` | `ESP_VARIANT_TYPE_UINT16` | Inline 2B `UINT16` | `EspGetPropertyUint16(const ESP_PROPERTY*, UINT16*)` | `INTEGER` (`1`) |
| `5` | `ESP_VARIANT_TYPE_UINT32` | Inline 4B `UINT32` | `EspGetPropertyUint32(const ESP_PROPERTY*, UINT32*)` | `INTEGER` (`1`) |
| `6` | `ESP_VARIANT_TYPE_UINT64` | Inline 8B `UINT64` | `EspGetPropertyUint64(const ESP_PROPERTY*, UINT64*)` | `INTEGER` (`1`) |
| `7` | `ESP_VARIANT_TYPE_INT32` | Inline 4B `INT32` | `EspGetPropertyInt32(const ESP_PROPERTY*, INT32*)` | `INTEGER` (`1`) |
| `8` | `ESP_VARIANT_TYPE_UNICODE_STRING` | 8B ptr to 16B `ESP_UNICODE_STRING` | `EspGetPropertyUnicodeString(const ESP_PROPERTY*, ESP_UNICODE_STRING*)` | `STRING` (`3`) |
| `9` | `ESP_VARIANT_TYPE_NTSTATUS` | Inline 4B `NTSTATUS` | `EspGetPropertyNtStatus(const ESP_PROPERTY*, NTSTATUS*)` | `INTEGER` (`1`) |
| `10` | `ESP_VARIANT_TYPE_FILETIME` | Inline 8B `FILETIME` | `EspGetPropertyFileTime(const ESP_PROPERTY*, FILETIME*)` | `INTEGER` (`1`) |
| `11` | `ESP_VARIANT_TYPE_MEMORY_ADDRESS_BASIC` | 8B ptr to 48B `ESP_MEMORY_ADDRESS_BASIC` | `EspGetPropertyMemoryAddressBasic(const ESP_PROPERTY*, ESP_MEMORY_ADDRESS_BASIC*)` | `MEMORY_ADDRESS_BASIC` (`7`) |
| `12` | `ESP_VARIANT_TYPE_FILE_ID_128` | 8B ptr to 16B `FILE_ID_128` | `EspGetPropertyFileId128(const ESP_PROPERTY*, FILE_ID_128*)` | `BINARY` (`4`) |
| `13` | `ESP_VARIANT_TYPE_USN` | Inline 8B `USN` (`INT64`) | `EspGetPropertyUsn(const ESP_PROPERTY*, USN*)` | `INTEGER` (`1`) |
| `14` | `ESP_VARIANT_TYPE_SIGNING_LEVEL` | **Inline 1B `SE_SIGNING_LEVEL`** | `EspGetPropertySigningLevel(const ESP_PROPERTY*, SE_SIGNING_LEVEL*)` | `INTEGER` (`1`) |
| `15` | `ESP_VARIANT_TYPE_EA_LIST` | 8B ptr to 16B `ESP_EA_LIST` (32B entries) | `EspGetPropertyEaList(const ESP_PROPERTY*, ESP_EA_LIST*)` | None |
| `16` | `ESP_VARIANT_TYPE_SECURITY_DESCRIPTOR` | 8B ptr to self-relative `SECURITY_DESCRIPTOR` | `EspGetPropertySecurityDescriptor(const ESP_PROPERTY*, SECURITY_DESCRIPTOR**)` | `SECURITY_DESCRIPTOR` (`6`) |
| `17` | `ESP_VARIANT_TYPE_BUFFER` | 8B ptr to 16B `ESP_BUFFER` | `EspGetPropertyBuffer(const ESP_PROPERTY*, ESP_BUFFER*)` | `BINARY` (`4`) |
| `18` | `ESP_VARIANT_TYPE_STRING_LIST` | 8B ptr to 16B `ESP_STRING_LIST` | `EspGetPropertyStringList(const ESP_PROPERTY*, ESP_STRING_LIST*)` | None |
| `19` | `ESP_VARIANT_TYPE_GUID` | 8B ptr to 16B `GUID` | `EspGetPropertyGuid(const ESP_PROPERTY*, GUID*)` | `BINARY` (`4`) |
| `20` | `ESP_VARIANT_TYPE_ACL` | 8B ptr to `ACL` (may be `NULL` on null DACL) | `EspGetPropertyAcl(const ESP_PROPERTY*, ACL**)` | None |
| `21` | `ESP_VARIANT_TYPE_SID` | 8B ptr to `SID` | `EspGetPropertySid(const ESP_PROPERTY*, SID**)` | `SID` (`5`) |
| `22` | `ESP_VARIANT_TYPE_IMPERSONATION_LEVEL` | Inline 4B `SECURITY_IMPERSONATION_LEVEL` | `EspGetPropertyImpersonationLevel(const ESP_PROPERTY*, SECURITY_IMPERSONATION_LEVEL*)` | `INTEGER` (`1`) |
| `23` | `ESP_VARIANT_TYPE_TOKEN_PRIVILEGES` | 8B ptr to `TOKEN_PRIVILEGES` | `EspGetPropertyTokenPrivileges(const ESP_PROPERTY*, TOKEN_PRIVILEGES**)` | None |
| `24` | `ESP_VARIANT_TYPE_TOKEN_GROUPS` | 8B ptr to `TOKEN_GROUPS` | `EspGetPropertyTokenGroups(const ESP_PROPERTY*, TOKEN_GROUPS**)` | None |
| `25` | `ESP_VARIANT_TYPE_TOKEN_TYPE` | Inline 4B `TOKEN_TYPE` | `EspGetPropertyTokenType(const ESP_PROPERTY*, TOKEN_TYPE*)` | `INTEGER` (`1`) |
| `26` | `ESP_VARIANT_TYPE_TOKEN_ELEVATION_TYPE` | Inline 4B `TOKEN_ELEVATION_TYPE` | `EspGetPropertyTokenElevationType(const ESP_PROPERTY*, TOKEN_ELEVATION_TYPE*)` | `INTEGER` (`1`) |
| `27` | `ESP_VARIANT_TYPE_TRANSACTION_OUTCOME` | Inline 4B `TRANSACTION_OUTCOME` | `EspGetPropertyTransactionOutcome(const ESP_PROPERTY*, TRANSACTION_OUTCOME*)` | `INTEGER` (`1`) |
| `28` | `ESP_VARIANT_TYPE_TRANSACTION_STATE` | Inline 4B `TRANSACTION_STATE` | `EspGetPropertyTransactionState(const ESP_PROPERTY*, TRANSACTION_STATE*)` | `INTEGER` (`1`) |
| `29` | `ESP_VARIANT_TYPE_STORAGE_BUS_TYPE` | Inline 4B `STORAGE_BUS_TYPE` | `EspGetPropertyStorageBusType(const ESP_PROPERTY*, STORAGE_BUS_TYPE*)` | `INTEGER` (`1`) |
| `30` | `ESP_VARIANT_TYPE_DEVICE_TYPE` | Inline 4B `DEVICE_TYPE` | `EspGetPropertyDeviceType(const ESP_PROPERTY*, DEVICE_TYPE*)` | `INTEGER` (`1`) |
| `31` | `ESP_VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE` | Inline 4B `ESP_SUBSYSTEM_INFORMATION_TYPE` | `EspGetPropertySubsystemInformationType(const ESP_PROPERTY*, ESP_SUBSYSTEM_INFORMATION_TYPE*)` | `INTEGER` (`1`) |
| `32` | `ESP_VARIANT_TYPE_FO_TARGET_OBJECT_TYPE` | Inline 4B `ESP_FO_TARGET_OBJECT_TYPE` | `EspGetPropertyFoTargetObjectType(const ESP_PROPERTY*, ESP_FO_TARGET_OBJECT_TYPE*)` | `INTEGER` (`1`) |

All 33 inline accessors return `E_POINTER` (`0x80004003`) if `Property == NULL` or `Value == NULL`. When `Property->Type == ESP_VARIANT_TYPE_ERROR` (`0`), `EspGetPropertyError` writes `*Value = Property->Value.Error` and returns `S_OK`, while the other 32 accessors return `Property->Value.Error` directly (`E_UNEXPECTED` if `SUCCEEDED(Error)`). When `Property->Type` mismatches the accessor, `E_INVALIDARG` (`0x80070057`) is returned. Pointee buffers borrow lifetime from the owning `ESP_PROPERTY` array (`EspFreeMemory`) or `ESP_EVENT_NOTIFICATION` (`EspFreeEventNotification`).

### Official MSDN Documentation vs Build 10.0.29712.1013 Comparison Matrix

Cross-examining the Microsoft WESP SDK documentation (`espclient.h` and `esptypes.h`) against Windows 11 Insider Preview Build `10.0.29712.1013` identifies twelve substantive divergences:

| # | Domain | SDK Documentation Specification | Build `10.0.29712.1013` Binary Behavior | Client Integration Guidance |
| :---: | :--- | :--- | :--- | :--- |
| `1` | IFEO `WespPermissions` Debug Tagging | Debug-tagging docs specify `IFEO\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`) stamping `WESP_CLAIMS_V1` (`DebugAttributes = 1`) on `.9818+` (`25H2 26200.9818` / `26H2 26300.9818`) when Secure Boot is off, `testsigning` is on, `/INTEGRITYCHECK` is set, and HVCI is off. | Absent in Build `29712.1013` `ntoskrnl.exe` and `ci.dll`; instead, `wesp.sys` (`ClientManager::handle_connect_request`) grants Tier 0 (`Full`) to unattributed tokens whenever `testsigning` (`0x02`) is active, even with HVCI (`0x400`) enabled. | On Build `29712.1013`, stamp `WESP_CLAIMS_V1` (`Flags 0x41`) via `NtSetInformationToken` under `SYSTEM` or rely on unattributed `testsigning`; use IFEO `WespPermissions` on `.9818+` hosts. |
| `2` | Retail MVI `ClientId.Data1` Gate | Client SDK docs describe `ESP_CLIENT_DESCRIPTOR.ClientId` as a caller-selected `GUID` without prefix constraints. | Under retail (`!testsigning`), `wesp.sys` `ClientManager::handle_connect_request` enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`, returning `STATUS_ACCESS_DENIED` otherwise. | Use `ClientId.Data1 == 0x4D564900` for retail Tier 0 (`Permissions = 2` + `AM-PPL`) and avoid `0x4D564900` for retail Tier 1 (`Permissions = 1`). |
| `3` | `EspCreateFileStreamReferenceById` Validation | File-object SDK docs require `FILE_ID_DESCRIPTOR` with `Type == ExtendedFileIdType` (`2`). | Unlike `EspCreateFileReferenceById`, `EspCreateFileStreamReferenceById` omits `return E_INVALIDARG` when `FileId->Type != 2` (substituting 16 zero bytes) and unconditionally prepends `:` to non-null `StreamName` (see [Object Reference Subsystem](#object-reference-subsystem)). | Validate `FileId->Type == 2` and `dwSize >= 24`, and strip any leading `:` from `StreamName` before calling `EspCreateFileStreamReferenceById`. |
| `4` | `EspInitUnicodeString` & `ESP_CONSTANT_UNICODE_STRING(L"")` | Common-utilities docs provide both helpers for constructing 16-byte `ESP_UNICODE_STRING`. | On `L""`, both produce `{ Length = 0, Buffer != NULL }`, and `EspInitUnicodeString` leaves padding `+2..+7` uninitialized; `EspRsStringMatchesPattern` and `ContextKeyUpdate::parse_context_key_value_data` reject `{ 0, non-NULL }` with `0x80070057` (while `StringComparison::try_from_raw` rejects `Buffer == NULL` even when `Length == 0`). | Zero-initialize `ESP_UNICODE_STRING` structs and normalize empty strings to match the target API's `Buffer` expectation. |
| `5` | `EspCreateDiskReference` Volume-Path Resolution | Storage-object docs specify disk device paths (`\Device\Harddisk0\DR0` or `\\?\PhysicalDrive0`). | `wesp.sys` (`EventObjectManager::get_event_object_by_key`, Key `9`) passes `DiskPath` to `EspFltGetVolumeFromName` + `FltGetDiskDeviceObject`, failing physical-drive paths (`STATUS_FLT_VOLUME_NOT_FOUND` / `0x80070015`) while succeeding on mounted volume paths (`C:` or `\Device\HarddiskVolume3`). Fixed in Build `10.0.29728.1002`, which also accepts raw `\\.\PhysicalDrive0` and `\Device\Harddisk0\DR0` paths. | Supply mounted volume paths on Build `29712.1013` when resolving disk references, and expect `0x80070015` on raw `PhysicalDrive` paths. |
| `6` | `Token:1` (`DEFAULT_DACL`) Filter Rejection | Execution-property docs list `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` without prose warning (only the C enum comment notes `// [no filter support]`). | `EspQueryTokenProperties` and `EspIsTokenPropertySupported` accept `Token:1`, whereas `EspCreateTokenFilter` fails with `0x80004001` (`E_NOTIMPL`). | Use `Token:1` only in live property queries, not in `EspCreateTokenFilter` calls. |
| `7` | `Process:22, 23` & Context-Key Tier 0 Gate | `Process:22, 23` appear in `esptypes.h` but are omitted from the SDK prose table; context-key queries omit tier restrictions. | `wesp.sys` permits `Process:1..21` at Tier 1 (141 standard properties total) and gates only `Process:22`, `Process:23`, and all `0x80000000` `CONTEXT_KEY` IDs to Tier 0. | Gate `Process:22, 23` and `0x80000000` context-key IDs to Tier 0 sessions. |
| `8` | `ESP_RULE_ACTION_ALLOW` (`6`) Event Scope | Rule-management docs restrict `ALLOW` (`6`) to `9000` (`BOOT_LOAD_DRIVER`, static `caps = 0x07`). | `wesp.sys` (`RuleAction::from_incoming`, `case 4`) omits the `(caps & 0x04)` check, accepting `Action = 6` across all 46 active events at Tier 0. | Treat `9000` as the documented `ALLOW` target for cross-build compatibility while noting Build `29712.1013` kernel acceptance. |
| `9` | Rule Action `AsyncEventQueue` Optionality | Rule-management prose describes `AsyncEventQueue` as optional on `Notify` (`1`) and `NotifyOnCompletion` (`2`) and mentions async notify on `ContinueMatchingNextRule` (`8`). | `EspRsCreateRule` and `wesp.sys` `RuleAction::from_incoming` require non-`NULL` `AsyncEventQueue` on `1` and `2`, permit optional `AsyncEventQueue` on `5` (`BLOCK`) and `6` (`ALLOW`), and read no queue on `8`. `Action = 2` fires only when paired with a same-client pre-op rule setting `RuleFlags \|= 0x2`. | Supply non-`NULL` queues on `1` and `2`, optional queues on `5` and `6`, no queue on `8`, and pair `Action = 2` with pre-op `RuleFlags \|= 0x2`. |
| `10` | Wildcard Pattern Grammar & Case Polarity | Common-utilities docs omit pattern syntax and `EspStringMatchesPattern` case-sensitivity; scalar-comparison docs misstate `8`/`10` flag prose as `"clear bits in RHS"`. | `string_match` implements `*` (crosses `\`/`/`), `*{N}` (`0..65535` separator crossings), `?`, and `\|` escape (never alternation); `EspStringMatchesPattern` is case-sensitive; `INTEGER` ops `8` and `10` evaluate `(lhs & rhs) == 0` and `(lhs & rhs) != rhs`. | Use `\|` only as an escape prefix, normalize case in user mode when case-insensitive matching is needed with `EspStringMatchesPattern`, and apply exact bitmask formulas. |
| `11` | `4000` (`VOLUME_MOUNT`) `+960` Invariant | `ESP_VOLUME_MOUNT_CONFIG` embeds `ESP_IO_OPERATION_CONFIG` (1,384B) with `TargetFileObjectConfig` at `+928`. | On `4000`, `FltObjects->FileObject == NULL`: a non-zero `TargetFileObjectConfig.IncludeInNotification` (`+960`) evaluates `NotPresent` in filters and aborts notification construction (`RelatedObjectCollection`). | Keep `ESP_IO_OPERATION_CONFIG.TargetFileObjectConfig.IncludeInNotification` (`+960`) at `0` on `4000` rules. |
| `12` | `3010`, `7000`/`7001`, & Stale Modify/Context Prose | SDK prose mentions `3010` `Block`, registry access-mask modify, and persisted context keys; `esptypes.h` defines `ESP_SECURITY_DESCRIPTOR_FORMAT`. | `3010` static capability table is `0x01`; `EventModify` implements only `{8000, 8001, 2000, 3007}`; `ESP_CONTEXT_KEY_LIFETIME` is `1..2` only; `ESP_SECURITY_DESCRIPTOR_FORMAT` is an unused orphan enum. | Restrict `EventModify` to `1..4` and context lifetimes to `1..2`, and treat `3010` as monitor-only on Build `29712.1013`. |

**Minor SDK Documentation Errata**: Execution-property header comments write `ESP_MEMORY_ADDRESS_BASIC_QUERY` instead of `ESP_MEMORY_ADDRESS_BASIC` on `Thread:6` and `Thread:9`; other-property docs write `"pipe NT/DOS path"` in the `ESP_MAILSLOT_PROPERTY_ID` descriptions; object-reference remarks refer to `EspCreateEventObjectReferenceById` as `EspCreateEventObjectReference`; and file-object docs write `ESP_EVENT_OBJECT_TYPE_NONE` instead of `ESP_FO_TARGET_OBJECT_TYPE_NONE`. Additional kernel-internal quotas, timeouts, and wire-protocol invariants not covered in user-mode SDK documentation are cataloged in [Consolidated Wire Protocol Matrix](#consolidated-wire-protocol-matrix) and [Platform Constants Reference](#platform-constants-reference).

### Public C API Catalog

The SDK headers (`espclient.h` and `esptypes.h`) expose **120 PE function exports** in `espclient.dll`, **33 header-only `inline` `EspGetProperty*` accessors** (cataloged in [Complete 33 Variant Types and Inline Property Accessors](#complete-33-variant-types-and-inline-property-accessors)), and **2 callback typedefs** (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`). The 120 PE exports partition across ten domains:

#### Client Identity and Session Lifecycle

| Function Name         | Return Type | Architectural Purpose                                                                                                                                                                            |
| :-------------------- | :---------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspRegisterClient`   | `HRESULT`   | Ephemeral registration of 32B `ESP_CLIENT_DESCRIPTOR` (`ClientId`, `ClientName`, `Altitude`) via Opcode 1 (`ClientManager::register`; uniqueness on `ClientId` and `Altitude` only, dynamically growing `ClientCollection`; Tier `0` persists to `PersistedStore`, Tier `1` is in-memory with synthetic `"0.<counter>"` altitude). |
| `EspUnregisterClient` | `HRESULT`   | Ephemeral unregistration removing client metadata, queues, collections, and persisted rules via Opcode 2. Requires disconnected state (`0x8007139F` if connected).                               |
| `EspConnectClient`    | `HRESULT`   | Persistent session connection establishing Role 1 communication port (`Cookie 1`) via Opcode 3. Returns `ESP_CLIENT` handle.                                                                     |
| `EspDisconnectClient` | `HRESULT`   | Closes the active client session port handle locally (no wire message), resets connection state to registered (State 2), and releases the control block. Server-side cleanup runs on port close. |

#### Client Discovery and Metadata Enumeration

| Function Name                   | Return Type | Architectural Purpose                                                                                                                                             |
| :------------------------------ | :---------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspEnumerateRegisteredClients` | `HRESULT`   | Queries allowlist snapshot of all registered client GUIDs via Opcode 5 control port and Kind 7 (freed via `EspFreeMemory`).                                       |
| `EspEnumerateConnectedClients`  | `HRESULT`   | Queries array of currently active client session GUIDs via Opcode 5 control port and Kind 8 (freed via `EspFreeMemory`).                                          |
| `EspQueryClientDescriptor`      | `HRESULT`   | Queries single-block `ESP_CLIENT_DESCRIPTOR` (32B header plus embedded UTF-16 `ClientName` and `Altitude` strings) via Kind 9, freed with one `EspFreeMemory`. |

#### Event Queue Management and Delivery Binding

| Function Name                            | Return Type | Architectural Purpose                                                                                                                                                                     |
| :--------------------------------------- | :---------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspCreateEventQueue`                    | `HRESULT`   | Allocates kernel event queue from 32B `ESP_EVENT_QUEUE_DESCRIPTOR` via Kind 25 (`1 = ASYNC`, `Lifetime 1..3`) and returns `ESP_EVENT_QUEUE`.                                            |
| `EspOpenEventQueue`                      | `HRESULT`   | Opens existing `BOOT_SESSION` or `PERSISTED` event queue by `GUID` via Kind 26.                                                                                                           |
| `EspCloseEventQueue`                     | `HRESULT`   | Disconnects the queue immediately (300,000 ms drain timeout) and transmits Kind 27 inside `Esp::EventQueue::~EventQueue` when the final strong reference drops.                         |
| `EspClearEventQueue`                     | `HRESULT`   | Flushes queued/pending events (state 1) from kernel queue via Kind 23.                                                                                                                    |
| `EspDisconnectEventQueue`                | `HRESULT`   | Initiates orderly listener teardown (`BeginDisconnect` + `CompleteDisconnect` canceling pending I/O; sends no port message).                                                              |
| `EspConnectEventQueueWithCallback`       | `HRESULT`   | Binds `ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` via Opcode 4 (`Cookie 2`, taking `Queue, MaxWorkerThreadCount, Callback, Context`).                                                        |
| `EspConnectEventQueueWithIocp`           | `HRESULT`   | Connects the queue to a new IOCP via Opcode 4 (`Cookie 2`, taking `Queue, MaxWorkerThreadCount, &IocpHandle`; caller owns `CloseHandle`, keys `0 = NOTIFICATION`, `1 = TEARDOWN`).        |
| `EspGetEventQueueId`                     | `HRESULT`   | Retrieves 16-byte `GUID` associated with an `ESP_EVENT_QUEUE` handle.                                                                                                                   |
| `EspEnumerateEventQueueIds`              | `HRESULT`   | Enumerates queue GUIDs belonging to the calling client via Kind 24 (`Client, Lifetime, &Count, &Ids`).                                                                                  |
| `EspSetEventQueueStateChangeCallback`    | `HRESULT`   | Opens Opcode 6 (`Cookie 3`) to receive `ESP_EVENT_QUEUE_STATE` updates (`1=FULL, 2=THRESHOLD, 3=RECOVERED`; takes `Queue, Callback, Context, MemoryThresholdPercent, RecoveryThresholdPercent`). |
| `EspRemoveEventQueueStateChangeCallback` | `HRESULT`   | Tears down dedicated state-change channel listener and closes port handle.                                                                                                                |

#### Telemetry Notification Handling and Relocation

| Function Name                  | Return Type               | Architectural Purpose                                                                                                                                     |
| :----------------------------- | :------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspAllocateEventNotification` | `ESP_EVENT_NOTIFICATION*` | Zero-arg allocator returning 32B `ESP_EVENT_NOTIFICATION*` (`NULL` on OOM) backed by a 4,112-byte (`0x1010`) Stage 1 receive buffer.                  |
| `EspArmEventNotification`      | `HRESULT`                 | Posts an overlapped `FilterGetMessage` read (`Queue, Notification`; `Queue` may be `NULL` when re-arming the same queue). Does not auto-re-arm.           |
| `EspCompleteEventNotification` | `HRESULT`                 | Issues synchronous Kind 2 acknowledgment to kernel, releasing tracking entry and refunding memory quota (no kernel deadline).                             |
| `EspFreeEventNotification`     | `VOID`                    | Frees user-mode notification envelope and overflow payload buffers (must never be called while `Notification` remains armed).                             |

#### Filter and Predicate Construction

| Function Name                      | Return Type | Architectural Purpose                                                                 |
| :--------------------------------- | :---------- | :------------------------------------------------------------------------------------ |
| `EspCreateFilter`                  | `HRESULT`   | Base filter constructor allocating generic comparison filter (Type 1).                |
| `EspCreateAndFilter`               | `HRESULT`   | Binary combinator creating logical AND composite filter inheriting left operand type. |
| `EspCreateOrFilter`                | `HRESULT`   | Binary combinator creating logical OR composite filter inheriting left operand type.  |
| `EspCreateXorFilter`               | `HRESULT`   | Binary combinator creating logical XOR composite filter inheriting left operand type. |
| `EspCreateNotFilter`               | `HRESULT`   | Unary combinator creating logical NOT inversion filter inheriting operand type.       |
| `EspCreateClientFilter`            | `HRESULT`   | Constructs client-scoped property filter (Type 2).                                    |
| `EspCreateEventFilter`             | `HRESULT`   | Constructs event metadata filter (Type 3).                                            |
| `EspCreateThreadFilter`            | `HRESULT`   | Constructs execution thread attribute filter (Type 4).                                |
| `EspCreateProcessFilter`           | `HRESULT`   | Constructs process attribute and image name filter (Type 5).                          |
| `EspCreateFileFilter`              | `HRESULT`   | Constructs physical file identity filter (Type 6).                                    |
| `EspCreateFileObjectFilter`        | `HRESULT`   | Constructs transient file object handle filter (Type 7).                              |
| `EspCreateFileStreamFilter`        | `HRESULT`   | Constructs file data stream filter (Type 8).                                          |
| `EspCreateVolumeFilter`            | `HRESULT`   | Constructs volume attribute filter (Type 9).                                          |
| `EspCreateDiskFilter`              | `HRESULT`   | Constructs physical disk device filter (Type 10).                                     |
| `EspCreateRegistryKeyFilter`       | `HRESULT`   | Constructs registry key path filter (Type 11).                                        |
| `EspCreateRegistryKeyObjectFilter` | `HRESULT`   | Constructs registry key object filter (Type 12).                                      |
| `EspCreateDesktopFilter`           | `HRESULT`   | Constructs desktop object filter (Type 14).                                           |
| `EspCreateKtmTransactionFilter`    | `HRESULT`   | Constructs Kernel Transaction Manager filter (Type 15).                               |
| `EspCreatePipeFilter`              | `HRESULT`   | Constructs named pipe endpoint filter (Type 16).                                      |
| `EspCreateMailslotFilter`          | `HRESULT`   | Constructs mailslot endpoint filter (Type 17).                                        |
| `EspCreateTokenFilter`             | `HRESULT`   | Constructs security token and privilege filter (Type 18).                             |
| `EspCloseFilter`                   | `HRESULT`   | Decrements strong reference counter on filter handle and frees handle object.         |

#### Rule Definition and Deployment

| Function Name                   | Return Type | Architectural Purpose                                                                                        |
| :------------------------------ | :---------- | :----------------------------------------------------------------------------------------------------------- |
| `EspCreateRule`                 | `HRESULT`   | Validates descriptor fail-closed and constructs in-process rule handle. Sends no port message.               |
| `EspUpdateRules`                | `HRESULT`   | Flattens batch, compiles predicates into ROBDD decision graphs, and transmits Kind 0 update batch to driver. |
| `EspCloseRule`                  | `HRESULT`   | Decrements strong reference counter on rule handle. Does not uninstall rule from driver.                     |
| `EspGetRuleId`                  | `HRESULT`   | Retrieves 16-byte rule GUID from rule handle body.                                                           |
| `EspEnumerateRuleIds`           | `HRESULT`   | Queries array of active rule GUIDs configured for client via Kind 11.                                        |
| `EspEnumerateAllRulesForClient` | `HRESULT`   | Returns an array of top-level rule GUIDs across all lifetimes configured for the calling client via Kind 11 (excludes child subrules). |
| `EspRemoveAllRulesForClient`    | `HRESULT`   | Transmits Kind 12 message deleting every rule belonging to client and updating event counters.               |
| `EspRemoveRulesForClient`       | `HRESULT`   | Transmits Kind 13 message deleting rules filtered by lifetime category.                                      |

#### Collections Management

| Function Name                   | Return Type | Architectural Purpose                                                                          |
| :------------------------------ | :---------- | :--------------------------------------------------------------------------------------------- |
| `EspCreateCollection`           | `HRESULT`   | Allocates client-scoped collection (Type 1 Integer, Type 2 String, Type 3 Binary) via Kind 17. |
| `EspOpenCollection`             | `HRESULT`   | Binds to existing client collection by GUID via Kind 18.                                       |
| `EspCloseCollection`            | `HRESULT`   | Decrements handle refcount; transmits Kind 19 inside `Esp::Collection::~Collection` when the final strong reference drops. |
| `EspUpdateCollection`           | `HRESULT`   | Serializes and adds or removes collection entries via Kind 20 using `StableCollectionUpdates`. |
| `EspGetCollectionId`            | `HRESULT`   | Retrieves 16-byte collection GUID from collection handle.                                      |
| `EspGetCollectionType`          | `HRESULT`   | Queries collection data type code (1, 2, or 3).                                                |
| `EspEnumerateCollectionIds`     | `HRESULT`   | Lists collection GUIDs belonging to client via Kind 21.                                        |
| `EspEnumerateCollectionEntries` | `HRESULT`   | Retrieves stored entry data from collection via Kind 22.                                       |

#### Correlation Context Keys

| Function Name                           | Return Type | Architectural Purpose                                                                       |
| :-------------------------------------- | :---------- | :------------------------------------------------------------------------------------------ |
| `EspSetClientContextKey`                | `HRESULT`   | Attaches a `CLIENT_SESSION` or `BOOT_SESSION` correlation key to calling client object via Kind 14 (Full Trust only; no persisted lifetime). An update carrying no key payload is rejected with `E_INVALIDARG` (`0x80070057`). |
| `EspEnumerateAllClientContextKeys`      | `HRESULT`   | Retrieves all context keys defined on client object via Kind 15.                            |
| `EspSetEventObjectContextKey`           | `HRESULT`   | Attaches correlation key to specific kernel event object via Kind 1 (Full Trust only).      |
| `EspEnumerateAllEventObjectContextKeys` | `HRESULT`   | Retrieves all context keys defined on event object via Kind 16.                             |

#### Object References, Views, and Property Queries

All 15 `EspQuery*Properties` exports transmit Wire Tag `6` (`Query Object Properties`) using the standard 256-byte / 10-attempt resize-negotiation loop (`EspFreeMemory` releases the returned buffer). All 16 `EspIs*PropertySupported` exports run static user-mode property-ID probes without port IPC (`EspRsIsPropertyTypeSupported`).

| Function Name                             | Return Type | Architectural Purpose                                                                                  |
| :---------------------------------------- | :---------- | :----------------------------------------------------------------------------------------------------- |
| `EspCreateProcessReference`               | `HRESULT`   | References process object by 32-bit PID via Kind 3 (Key 2, Size 4). Mints 32-byte reply.               |
| `EspCreateThreadReference`                | `HRESULT`   | References thread object by 32-bit TID via Kind 3 (Key 3, Size 4). Mints 32-byte reply.                |
| `EspCreateProcessTokenReference`          | `HRESULT`   | References primary token of process via Kind 3 (Key 13, Size 4).                                       |
| `EspCreateThreadTokenReference`           | `HRESULT`   | References impersonation token of thread via Kind 3 (Key 14, Size 4). Fails if no impersonation token. |
| `EspCreateFileReferenceByPath`            | `HRESULT`   | References physical file from 24B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 4, 16B wire `UNICODE_STRING`). |
| `EspCreateFileReferenceById`              | `HRESULT`   | References physical file by `GUID*` and `FILE_ID_DESCRIPTOR*` (non-null pointers, `Type == 2`, non-null `VolumeGuid`; does not check `dwSize >= 24`) via Kind 3 (Key 5, 32B). |
| `EspCreateFileStreamReferenceByPath`      | `HRESULT`   | References file stream from 24B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 6, 16B wire `UNICODE_STRING`). |
| `EspCreateFileStreamReferenceById`        | `HRESULT`   | References a file stream by volume GUID, 128-bit file ID, and stream name via Kind 3 (Key 7, 48B; see [Object Reference Subsystem](#object-reference-subsystem) for Build `29712.1013` validation quirks). |
| `EspCreatePipeReference`                  | `HRESULT`   | References named pipe endpoint from 24B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 10, 16B wire `UNICODE_STRING`). |
| `EspCreateMailslotReference`              | `HRESULT`   | References mailslot endpoint from 24B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 11, 16B wire `UNICODE_STRING`). |
| `EspCreateVolumeReference`                | `HRESULT`   | References mounted volume by 16-byte `GUID*` via Kind 3 (Key 8, 16B). |
| `EspCreateDiskReference`                  | `HRESULT`   | References disk from 24B `ESP_PATH` via Kind 3 (Key 9, 16B wire `UNICODE_STRING`; Build `29712.1013` `EventObjectManager::get_event_object_by_key` requires a mounted volume path). |
| `EspCreateRegistryKeyReference`           | `HRESULT`   | Mints reference for 24B `ESP_PATH` (`2=NT` `\REGISTRY\...` or `1=DOS` restricted to `HKLM`/`HKU` in `Esp::EnsureNtRegistryPath`) via Kind 3 (Key 12, 16B wire `UNICODE_STRING`) without opening key handle. |
| `EspCreateDesktopReference`               | `HRESULT`   | Opens the named desktop via `USER32!OpenDesktopW` (`dwDesiredAccess = 0`) in user mode, sends `HDESK` via Kind 3 (Key 15, 8B), and calls `CloseDesktop`. |
| `EspCreateEventObjectReference`           | `HRESULT`   | Promotes a non-owning `ESP_EVENT_OBJECT` view into an owning reference via Kind 3 (Key 1, Size 8). |
| `EspCreateEventObjectReferenceById`       | `HRESULT`   | References any active kernel event object directly by 64-bit `EventObjectId` via Kind 3 (Key 1, Size 8). |
| `EspDuplicateEventObjectReference`        | `HRESULT`   | Clones reference with independent refcount control block via Kind 3 (Key 1, same ID, fresh CloseKey).  |
| `EspCloseEventObjectReference`            | `HRESULT`   | Unlinks table entry and releases reference via Kind 4 transmitting `CloseKey`.                         |
| `EspGetEventObjectFromReference`          | `HRESULT`   | Extracts non-owning view (`EventObjectId`, `TypeCode`, ClientPtr) from reference handle body. No IPC.  |
| `EspGetEventObjectId`                     | `HRESULT`   | Returns 64-bit monotonic `EventObjectId` from view.                                                    |
| `EspGetEventObjectType`                   | `HRESULT`   | Returns the 32-bit `TypeCode` from the view.                                                           |
| `EspQueryClientProperties`                | `HRESULT`   | Target: `ESP_CLIENT` session handle directly (wire selector `12`).                                     |
| `EspQueryProcessProperties`               | `HRESULT`   | Target: `Process` view (wire selector `1`; `Process:22..23` Tier 0 only).                              |
| `EspQueryThreadProperties`                | `HRESULT`   | Target: `Thread` view (wire selector `2`; 24B wire entries).                                           |
| `EspQueryTokenProperties`                 | `HRESULT`   | Target: `Token` view (wire selector `13`; includes `Token:1` `DEFAULT_DACL`).                          |
| `EspQueryFileProperties`                  | `HRESULT`   | Target: `File` view (wire selector `7`).                                                               |
| `EspQueryFileObjectProperties`            | `HRESULT`   | Target: `FileObject` view (wire selector `5`).                                                         |
| `EspQueryFileStreamProperties`            | `HRESULT`   | Target: `FileStream` view (wire selector `6`).                                                         |
| `EspQueryPipeProperties`                  | `HRESULT`   | Target: `Pipe` view (wire selector `8`).                                                               |
| `EspQueryMailslotProperties`              | `HRESULT`   | Target: `Mailslot` view (wire selector `9`).                                                           |
| `EspQueryVolumeProperties`                | `HRESULT`   | Target: `Volume` view (wire selector `10`).                                                            |
| `EspQueryDiskProperties`                  | `HRESULT`   | Target: `Disk` view (wire selector `11`).                                                              |
| `EspQueryRegistryKeyProperties`           | `HRESULT`   | Target: `RegistryKey` view (wire selector `3`).                                                        |
| `EspQueryRegistryKeyObjectProperties`     | `HRESULT`   | Target: `RegistryKeyObject` view (wire selector `4`).                                                  |
| `EspQueryDesktopProperties`               | `HRESULT`   | Target: `Desktop` view (wire selector `15`).                                                           |
| `EspQueryKtmTransactionProperties`        | `HRESULT`   | Target: `KtmTransaction` view (wire selector `14`).                                                    |
| `EspIsClientPropertySupported`            | `HRESULT`   | Probes `ESP_CLIENT_PROPERTY_ID` (`1`).                                                                 |
| `EspIsProcessPropertySupported`           | `HRESULT`   | Probes `ESP_PROCESS_PROPERTY_ID` (`1..23`).                                                            |
| `EspIsThreadPropertySupported`            | `HRESULT`   | Probes `ESP_THREAD_PROPERTY_ID` (`1..11`).                                                             |
| `EspIsTokenPropertySupported`             | `HRESULT`   | Probes `ESP_TOKEN_PROPERTY_ID` (`1..12`, including query-only `Token:1`).                              |
| `EspIsFilePropertySupported`              | `HRESULT`   | Probes `ESP_FILE_PROPERTY_ID` (`1..18`).                                                               |
| `EspIsFileObjectPropertySupported`        | `HRESULT`   | Probes `ESP_FILE_OBJECT_PROPERTY_ID` (`1..28`).                                                        |
| `EspIsFileStreamPropertySupported`        | `HRESULT`   | Probes `ESP_FILE_STREAM_PROPERTY_ID` (`1..4`).                                                         |
| `EspIsPipePropertySupported`              | `HRESULT`   | Probes `ESP_PIPE_PROPERTY_ID` (`1..2`).                                                                |
| `EspIsMailslotPropertySupported`          | `HRESULT`   | Probes `ESP_MAILSLOT_PROPERTY_ID` (`1..2`).                                                            |
| `EspIsVolumePropertySupported`            | `HRESULT`   | Probes `ESP_VOLUME_PROPERTY_ID` (`1..16`).                                                             |
| `EspIsDiskPropertySupported`              | `HRESULT`   | Probes `ESP_DISK_PROPERTY_ID` (`1..13`).                                                               |
| `EspIsRegistryKeyPropertySupported`       | `HRESULT`   | Probes `ESP_REGISTRY_KEY_PROPERTY_ID` (`1..4`).                                                        |
| `EspIsRegistryKeyObjectPropertySupported` | `HRESULT`   | Probes `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID` (`1..2`).                                                 |
| `EspIsDesktopPropertySupported`           | `HRESULT`   | Probes `ESP_DESKTOP_PROPERTY_ID` (`1`).                                                                |
| `EspIsKtmTransactionPropertySupported`    | `HRESULT`   | Probes `ESP_KTM_TRANSACTION_PROPERTY_ID` (`1..3`).                                                     |
| `EspIsEventPropertySupported`             | `HRESULT`   | Probes `ESP_EVENT_PROPERTY_ID` (`1..3`).                                                               |

#### Utilities and Capability Probing

| Function Name             | Return Type | Architectural Purpose                                                                                                                                      |
| :------------------------ | :---------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspGetEventCapabilities` | `HRESULT`   | Queries the 4-byte `ESP_EVENT_CAPABILITIES` bitmask for an `ESP_EVENT_TYPE` via Kind 10 (`Cookie 1` session).                                              |
| `EspInitUnicodeString`    | `HRESULT`   | Initializes 16B `ESP_UNICODE_STRING` from `PCWSTR` (`<= 0x7FFF` wide chars; `L""` sets `{0, non-NULL}` and leaves `+2..+7` uninitialized).                 |
| `EspStringMatchesPattern` | `HRESULT`   | Executes case-sensitive wildcard matching (`*`, `*{N}`, `?`, `\|` escape) across `(String, Pattern, &IsMatch)`.                                            |
| `EspFreeMemory`           | `VOID`      | Releases heap allocations returned by `EspQueryClientDescriptor`, `EspEnumerate*`, and `EspQuery*Properties` via `operator delete`.                         |

### Module Security Postures and Import Boundaries

All three WESP binaries implement standard operating system security mitigations and constrained import boundaries:

| Security Mitigation or Attribute          | Kernel Driver (`wesp.sys`)              | ELAM Producer (`wesp_elam.sys`) | User-Mode Client (`espclient.dll`)                                                                                      |
| ----------------------------------------- | --------------------------------------- | ------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Address Space Layout Randomization (ASLR) | Enabled                                 | Enabled                         | Enabled                                                                                                                 |
| Data Execution Prevention (DEP / NX)      | Enabled                                 | Enabled                         | Enabled                                                                                                                 |
| Control Flow Guard (CFG)                  | Enabled                                 | Enabled                         | Enabled                                                                                                                 |
| Structured Exception Handling (SEH)       | Present                                 | Present                         | Present                                                                                                                 |
| Stack Canary (/GS) Coverage               | 73.0% (2,986 / 4,093)                   | 62.6% (976 / 1,558)             | 38.2% (586 / 1,533)                                                                                                     |
| Imported Modules                          | `FLTMGR.sys`, `ntoskrnl.exe`, `HAL.dll` | `ntoskrnl.exe`                  | `ADVAPI32.dll`, `KERNEL32.dll`, `kernelbase.dll`, `ntdll.dll`, `ucrtbase.dll`, `FLTLIB.dll`, `RPCRT4.dll`, `USER32.dll` |

Differences in `/GS` stack-canary coverage across the three images (`73.0%` in `wesp.sys`, `62.6%` in `wesp_elam.sys`, and `38.2%` in `espclient.dll`) reflect per-function stack-buffer eligibility and differing stack-protector heuristics across MSVC C/C++ and Rust/LLVM compilation units rather than absent protection. The kernel import surfaces stay within core kernel services, with zero dependencies on network, RPC, or user-mode APIs; the sole `HAL.dll` import in `wesp.sys` is `KeQueryPerformanceCounter`, used to seed the antimalware-engine cookie.

### Platform Constants Reference

Key numerical constants, bitmasks, and operational boundaries across WESP. `ALL_CAPS` identifiers without an `ESP_`, `FLT_`, or `WNF_` prefix are descriptive reference labels rather than exported SDK macros:

| Constant or Identifier              | Value                        | Domain               | Architectural Purpose                                                                                                                                    |
| ----------------------------------- | ---------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FLT_MINIFILTER_ALTITUDE`           | `329500`                     | Kernel / FltMgr      | Minifilter load altitude in `FSFilter Anti-Virus` group (above `WdFilter.sys` at `328010`).                                                              |
| `MAX_FILTER_CONNECTIONS`            | `512`                        | Kernel / FltMgr      | Maximum concurrent connection ports on `\EspFilterPort`.                                                                                                 |
| `TIER1_SYNTHETIC_ALTITUDE`          | `"0.<10-digit counter>"`     | Security / Clients   | Auto-generated in-memory altitude for Tier 1 (`Restricted`) clients in `ClientObject::new`.                                                              |
| `FULL_TRUST_PERMISSION`             | `2`                          | Security / Token     | `WESP_CLAIMS_V1.Permissions` value granting Tier 0 (`Full` / MVI) capabilities.                                                                          |
| `RESTRICTED_TRUST_PERMISSION`       | `1`                          | Security / Token     | `WESP_CLAIMS_V1.Permissions` value granting Tier 1 (`Restricted`) capabilities.                                                                          |
| `MVI_CLIENT_ID_DATA1_PREFIX`        | `0x4D564900` (`"MVI\0"`)     | Security / Protocol  | Retail (`!testsigning`) gate in `ClientManager::handle_connect_request`: enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`.                |
| `CAPABILITY_PERMIT_SENTINEL`        | `8`                          | Security / Protocol  | Internal `verify_capabilities` return code authorizing message dispatch.                                                                                 |
| `CODEINTEGRITY_TESTSIGN_BIT`        | `0x2`                        | Security / CI        | `CODEINTEGRITY_OPTION_TESTSIGN` bit queried via `ZwQuerySystemInformation(0x67)`.                                                                         |
| `NOTIFICATION_ENVELOPE_SIZE`        | `4,112` (`0x1010` bytes)     | Telemetry / Buffer   | Size of Stage 1 receive buffer (24-byte transport prefix plus 4,088 bytes; `EspAllocateEventNotification` returns `base + 24`).                      |
| `NOTIFICATION_HEADER_SIZE`          | `120` (`0x78` bytes)         | Telemetry / Buffer   | Size of internal Stage 1 notification wire framing header.                                                                                               |
| `USER_NOTIFICATION_SIZE`            | `32` (`0x20` bytes)          | Telemetry / SDK      | Size of user-mode `ESP_EVENT_NOTIFICATION` (`GUID EventQueueId`, `Version`, `NotificationData*`).                                                        |
| `NOTIFICATION_DATA_SIZE`            | `168` (`0xA8` bytes)         | Telemetry / SDK      | Size of `ESP_EVENT_NOTIFICATION_DATA_V1`.                                                                                                                |
| `POINTER_FIXUP_ENTRY_SIZE`          | 24 bytes (`< 2,731` / env) | Telemetry / Buffer   | Size of individual pointer-fixup relocation record (`try_reserve_slice` caps at `2,730 * 24 = 65,520` bytes per 64 KiB slab).                          |
| `DEFAULT_EVENT_QUEUE_MAX_CAPACITY`  | 100 MiB (104,857,600B)   | Telemetry / Queue    | Kernel default queue capacity applied by `ClientObject::create_event_queue` when `MaxCapacityBytes == 0`.                                                |
| `BDD_NODE_RECORD_SIZE`              | 32 bytes                   | Rule Engine / BDD    | Size of individual `BddNode` decision record (`Rule::build` validates byte-overflow, branch-index bounds, and DAG acyclicity).                           |
| `STORED_PREDICATE_SIZE`             | 272 bytes                  | Rule Engine / Schema | Size of compiled `StoredPredicate` record.                                                                                                               |
| `RULE_UPDATE_RECORD_SIZE`           | `248` (`0xF8` bytes)         | Rule Engine / Wire   | Size of serialized `RuleUpdate` batch entry record.                                                                                                      |
| `RULE_CONFIG_BLOB_SIZE`             | `1,052` (`0x41C` bytes)      | Rule Engine / Client | 4B alignment pad (`+36..+39`) plus 1,048B `ESP_RULE_CONFIG` (`+40..+1087`) copied by `EspRsCreateRule`.                                              |
| `RULE_DESCRIPTOR_SIZE`              | `1,128` (`0x468` bytes)      | Rule Engine / SDK    | Exact `sizeof(ESP_RULE_DESCRIPTOR)` in `esptypes.h` and `EspRsCreateRule`.                                                                               |
| `MAX_COLLECTION_BYTES_PER_COLLECTION` | 100 MiB (`0x6400000`)    | Collections          | Per-collection kernel memory budget (`StringCollection::new`, `BinaryCollection::new`, `IntegerCollection::new`).                                        |
| `MAX_STRING_COLLECTION_ENTRY_CHARS` | `32,767` (`0x7FFF` WCHARs)   | Collections          | Maximum UTF-16 code units per individual string collection entry.                                                                                        |
| `MAX_BINARY_COLLECTION_ENTRY_BYTES` | 1 MiB (`0x100000` bytes)   | Collections          | Maximum byte length per individual binary collection entry (`BinaryCollection::new`, `Collection::apply_updates`).                                       |
| `FS_IO_BUFFER_CAPTURE_CAP`          | 1 MiB (`0x100000` bytes)   | Filesystem / Buffer  | Hard cap on captured filesystem I/O buffer bytes in `FsIoBuffer::capture`.                                                                               |
| `CONTEXT_KEY_PROPERTY_BIT`          | `0x80000000`                 | Properties / SDK     | High bit set by `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` across all 16 families (Tier 0 only; full 31-bit key space `0..0x7FFFFFFF`).                 |
| `EVENT_TYPE_DENSE_COUNT`            | `47` (`0` + 46 active)       | Rule Engine / Event  | Packed ordinals `0..46` after `_ESP_EVENT_TYPE::to_index`.                                                                                               |
| `CORRELATION_TABLE_CAPACITY`        | 1,024 entries              | Dispatcher / State   | Active generation threshold triggering correlation table rotation.                                                                                       |
| `THREAD_TRACKER_CAPACITY`           | 256 initial entries (512 buckets) | Dispatcher / State | Initial preallocated capacity of the dynamic `hashbrown::HashMap` active-thread tracker.                                                                 |
| `STATE_CHANGE_TIMEOUT`              | 30 seconds                 | Transport / Queue    | Relative kernel timeout (`-300,000,000` 100-ns units) on state-change channel.                                                                           |
| `DISCONNECT_DRAIN_TIMEOUT`          | 300,000 ms (5 minutes)   | Client / Listener    | Unbiased-time drain bound in `PortListener::CompleteDisconnect` (triggers fail-fast process termination on timeout).                                     |
| `PROPERTY_RETRY_BUDGET`             | 10 attempts                | Client / Query       | Maximum resize negotiation attempts in `EspQuery*Properties` before `0x800705B4`.                                                                        |
| `WNF_BOOT_STATE_NAME`               | `0x418B0D3EA3BC0875`         | Boot / WNF           | Passed from static read-only data to `ExSubscribeWnfStateChange` in `DriverEntry`; payload `3` stamps `boot_id`.                                         |
| `KERNEL_STACK_THRESHOLD`            | `0x4000` (16,384 bytes)    | Rule Engine / Stack  | Free kernel stack below which `RuleEngine::process_event_internal` invokes `KeExpandKernelStackAndCalloutEx`.                                            |
| `KERNEL_STACK_EXPAND_SIZE`          | `0x6000` (24,576 bytes)      | Rule Engine / Stack  | Stack guarantee passed to `KeExpandKernelStackAndCalloutEx` on the slow path.                                                                            |

`ClientCollection`, `ClientContextKeys`, and `EventContextKeys` are pool-backed dynamic containers bounded only by available kernel pool (and, for active sessions, `MAX_FILTER_CONNECTIONS`).

### Module Provenance and Architectural Component Map

The three WESP binaries organize into the following architectural crates and components:

#### Platform Modules

- **`wesp.sys`**: Core kernel-mode minifilter and event mediation engine (hybrid Rust `wesp_lib` workspace plus compiled `EspFlt*` minifilter bridge and exported `EspFs*`/`EspKtm*` callback trampolines).
- **`wesp_elam.sys`**: Early-boot ELAM policy-evaluation and telemetry staging driver (standalone Rust kernel image linking solely against `ntoskrnl.exe`).
- **`espclient.dll`**: User-mode client SDK runtime (exported C API, internal C++ `Esp::` handle/listener runtime, and statically linked `espclient_rs` Rust core).

#### Kernel Driver Crate and Component Breakdown (`wesp.sys`)

- **Filter Manager Integration (`fltmgr` crate)**: Minifilter callback dispatchers (`pre_create_callback`, `post_create_callback`, `pre_query_open_callback`), port lifecycle, and context registrations.
- **Filesystem Identity (`fs` crate)**: File object argument parsing, volume identity resolution, and path formatting.
- **Decision Diagram Engine (`bdd` crate)**: ROBDD unique-table management, canonical graph construction, and iterative traversal.
- **ELAM Interoperability (`elam-interop` crate)**: Shared `\WespElamQueue` notification structures and wire-record layout.
- **Kernel Stack Guard (`nt_types` crate)**: Kernel-stack-expansion callout guard (`KernelStack`, enforcing single-execution callout semantics).
- **Port Server & Wire Decoding (`sys` server module)**: Communication port connection handling, role partitioning, and zero-copy message decoding.
- **Rule & Policy Core (`wesp_lib` modules)**: Rule tables, subrule finalization (`RuleTable::finalize_subrules`), registry callback synchronization, in-memory rule overrides, event-queue memory quota accounting, and ELAM boot remapping and synchronization.
- **Embedded TraceLogging (`tracelogging` 1.2.4 crate)**: Native ETW provider registration and TraceLogging event emission.

#### User-Mode Client Library Component Breakdown (`espclient.dll`)

- **Exported C API Layer (`api`)**: Exported `Esp*` argument validation, activity tracing scopes, and boundary status translation.
- **Session & Core Runtime (`client`, `core`, `service`, `message`)**: Client connection, registration, and dispatch; core intrusive handle management; on-demand `wesp` service auto-start via SCM (`Esp::WespDriver::StartIfNeeded`); and synchronous port send and resize-retry loops.
- **Collections & Event Queues (`collection`, `eventqueue`)**: Client-side collection wrappers, event queue lifecycle, `Esp::PortListener` thread-pool I/O, and callback/IOCP dispatch.
- **Filters, Rules, & FFI Bridges (`filter`, `rustfilter`, `rule`, `rustrule`, `rustexports`, Rust `exports`)**: Composite filter allocation, rule handle initialization, C++-to-Rust FFI bridges (38 `EspRs*` shims), C++ reverse-callback shims (6 `EspCpp*` routines), and the `espclient_rs` Rust FFI export surface.
- **Error Handling & RAII Resource Runtime (`wil/result.h`, `wil/resource.h`)**: Windows Implementation Library RAII resource wrappers, error propagation helpers, and global failure callback bridging to `WespClientProvider`.

### Functional Data Structures Catalog

Core user-mode SDK structures (`esptypes.h`) and kernel-internal wire/engine structures:

#### `WESP_CLAIMS_V1` and `TOKEN_SECURITY_ATTRIBUTE_V1`

- `TOKEN_SECURITY_ATTRIBUTE_V1` (`WESP://Permission`): `ValueType = 0x10` (`CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING`), kernel claim flags `0x41` (`NON_INHERITABLE | SYSTEM`), `ValueCount >= 1`, `Length >= 16`.
- `WESP_CLAIMS_V1` (16B octet payload): `+0 UINT32 Version` (`1`), `+4 UINT32 Permissions` (`1 = Restricted`, `2 = Full`), `+8 UINT32 DebugAttributes` (`1` via IFEO `WespPermissions`, `0` via retail CI policy), `+12 UINT32 Reserved` (`0`).

#### `ESP_EVENT_NOTIFICATION` (32 Bytes) and Internal Notification Header (120 Bytes)

- `ESP_EVENT_NOTIFICATION` (32B user-mode envelope): `+0 GUID EventQueueId` (16B), `+16 ESP_EVENT_NOTIFICATION_VERSION Version` (`1`, `+4`B pad), `+24 PVOID NotificationData` (`ESP_EVENT_NOTIFICATION_DATA_V1*`).
- Internal Notification Header (120B Stage 1 wire framing): tracks running cursor, kernel notification correlation cookie, total payload length, and 24B pointer-fixup relocation descriptors.

#### `ESP_EVENT_NOTIFICATION_DATA_V1` (168 Bytes)

- `+0 UINT64 EventId`, `+8 GUID RuleId` (16B), `+24 ESP_RULE_ACTION RuleAction` (`1..9`), `+28 ESP_EVENT_NOTIFICATION_FLAGS NotificationFlags` (`0x1 = DISCONNECTED`), `+32 ESP_THREAD_INFO CurrentThread` (40B), `+72 ESP_PROCESS_INFO CurrentProcess` (48B), `+120 ESP_EVENT_TYPE EventType` (sparse ID, `+4`B pad), `+128 ESP_PROPERTY_QUERY ClientQuery` (16B), `+144 ESP_PROPERTY_QUERY EventQuery` (16B), `+160 const void* EventParameters` (`ESP_<EVENT>_PARAMETERS*`).

#### Pointer-Fixup Relocation Entry (24 Bytes)

- Each entry stores `+0 BOOLEAN IsEventObject` (1B flag + 7B pad), `+8 UINT64 PointerOffset` (offset of the 8-byte pointer slot being patched), and `+16 UINT64 TargetOffset` (offset of the pointed-to target object, stamped with the user-mode client pointer at target `+0` when `IsEventObject != 0`). `EspRsInitNotification` consumes this table to convert kernel-written relative offsets into user-mode pointers across the Stage 1 envelope and optional Stage 2 overflow heap buffer (`try_reserve_slice` caps counts at `< 2,731` entries / 65,520 bytes per envelope).

#### `ESP_RULE_DESCRIPTOR` (1,128 Bytes) and `ESP_RULE_UPDATE_ENTRY` (24 Bytes)

- `ESP_RULE_DESCRIPTOR` (1,128B): Complete byte-offset table (`+0 RuleId`, `+16 OrderGroup`, `+24 Lifetime`, `+28 RuleFlags`, `+32 EventType`, `+40 RuleConfig` [1,048B], `+1088 EventModify`, `+1104 Action`, `+1112 union u`) is defined in [Rule Definition and Action Model](#rule-definition-and-action-model).
- `ESP_RULE_UPDATE_ENTRY` (24B): `+0 ESP_RULE_UPDATE_TYPE UpdateType` (`1 = ADD`, `2 = ADD_OR_REPLACE` taking `ESP_RULE` at `+8`; `3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE` taking 16-byte `GUID RuleId` at `+8..+23`).

#### `BddNode` (32 Bytes) and Persisted `VersionedRuleFilter`

- `BddNode` (32B): `Tag` (`0 = terminal`, `1 = decision`), `VariableIndex`, `LowBranchIndex`, `HighBranchIndex` (validated in `Rule::build` for byte-overflow, branch-index bounds, and DAG acyclicity).
- Persisted Filter (`VersionedRuleFilter`): 6-byte TLV framing (16-bit version `0`, 32-bit length, payload) storing 32-byte `BddNode` and 272-byte `StoredPredicate` records.

#### `ESP_COLLECTION_DESCRIPTOR` (28 Bytes)

- Field layout (`+0 CollectionId`, `+16 CollectionType`, `+20 Lifetime`, `+24 StringFlags`) and memory caps are defined in [Collections](#collections). Public `ESP_COLLECTION_TYPE` values remap across wire creation (`Kind 17`) and kernel/update (`Kind 20`) tags as follows:

| Public `ESP_COLLECTION_TYPE` | Wire Tag `17` (`EspRsSendCreateCollection`) | Kernel `CollectionKind` / Wire Tag `20` (`EspRsSendUpdateCollection`) |
| :--- | :---: | :---: |
| `1 = INTEGER` | `2` | `2` |
| `2 = STRING` | `0` | `1` |
| `3 = BINARY` | `1` | `0` |

#### `ESP_CONTEXT_KEY_UPDATE` (40 Bytes) and `ESP_CONTEXT_KEY_INFO` (32 Bytes)

- `ESP_CONTEXT_KEY_UPDATE` (40B, `alignas(8)`): `+0 UINT32 ContextKey` (`< 0x80000000`), `+4 ESP_CONTEXT_KEY_LIFETIME Lifetime` (`1..2`), `+8 ESP_CONTEXT_KEY_UPDATE_TYPE UpdateType` (`1=CREATE, 2=CREATE_OR_REPLACE, 3=CREATE_IF_NOT_FOUND, 4=REMOVE, 5=MODIFY`), `+12 Flags` (`0`), `+16 ESP_NUMERICAL_TRANSFORM_TYPE TransformType` (`0` or `1..9`), `+20 ESP_CONTEXT_KEY_VALUE_TYPE ValueType` (`1=INTEGER, 2=STRING, 3=BINARY, 4=BINDING_KEY`), `+24..+39 Value`.
- `ESP_CONTEXT_KEY_INFO` (32B): `+0 UINT32 ContextKey`, `+4 ESP_CONTEXT_KEY_LIFETIME Lifetime`, `+8 ESP_CONTEXT_KEY_VALUE_TYPE ValueType` (`+4`B pad), `+16..+31 Value`.

#### `ESP_NUMERICAL_TRANSFORM` (16 Bytes)

- `+0 ESP_NUMERICAL_TRANSFORM_TYPE Type` (1-based FFI `1=ADD..9=BITWISE_NOT`, mapped to 0-based internal discriminants `0..8`), `+8 UINT64 Value`.

#### `OBJECT_ATTRIBUTES` Flag Values

- `0x240`: `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE`, used for the service key, communication port, and ELAM section/events.
- `0x340`: `0x240` plus `OBJ_OPENLINK` (`0x100`), used across `open_path`, `WriteNode::ensure_descendant`, `Backend::new_registry` (`PersistedStore`), and optional `Policy` registry calls.
- `0x200`: `OBJ_KERNEL_HANDLE`, used for `PsCreateSystemThread` and lightweight registry transactions (`ZwCreateRegistryTransaction`).

Constant `UNICODE_STRING` initializers used during driver startup—such as `\EspFilterPort` (14 WCHARs), the `ObRegisterCallbacks` altitude `1234` and `Boot` (4 WCHARs), the `CmRegisterCallbackEx` altitude `1000001` and `boot_id` (7 WCHARs), the 36-WCHAR `\Registry\Machine\System\Wesp\Policy` key path, and the 29-WCHAR `\Registry\Machine\System\Wesp` root key path—place adjacent 16-bit `Length` and `MaximumLength` fields at offsets `+0`/`+2`, which x64 compilers commonly emit as a single coalesced 32-bit `(MaximumLength << 16) | Length` store (`0x001C001C`, `0x00080008`, `0x000E000E`, `0x00480048`, `0x003A003A`).

### Error Model and Status Conversion

Error translation across WESP spans `FLTLIB.DLL` at the kernel-port boundary, `espclient.dll`'s internal `NTSTATUS`/`HRESULT` helpers for path conversion and WIL telemetry, and the `espclient_rs` Rust FFI mapping.

#### NTSTATUS to HRESULT Conversion

- **Filter Manager Port Boundary (`FLTLIB.DLL`)**: `FilterConnectCommunicationPort`, `FilterSendMessage`, and `FilterGetMessage` already translate kernel `NTSTATUS` values returned by `wesp.sys` into `HRESULT` and return `HRESULT` directly to `espclient.dll`. `espclient.dll` consumes those `HRESULT`s directly (for example, testing `FilterSendMessage` directly against `0x8007007A` in buffer-resize loops and forwarding non-zero `HRESULT`s through `espclient_rs` error-conversion discriminant `7`).
- **Client Path Conversion (`Esp::EnsureNtPath`)**: Inside `espclient.dll`, the `NTSTATUS`-to-`HRESULT` conversion helper has one inbound application caller: `Esp::EnsureNtPath`, which converts `NTSTATUS` failures returned by `ntdll!RtlDosPathNameToNtPathName_U_WithStatus`.

Both translation paths apply the same Win32/`FACILITY_NT` mapping rules:

- Success (`STATUS_SUCCESS` / `0x00000000`): Returns `S_OK` (`0x00000000`).
- Memory Exhaustion (`STATUS_NO_MEMORY` / `0xC0000017`): Returns `E_OUTOFMEMORY` (`0x8007000E`).
- Standard Conversion: Converted via `RtlNtStatusToDosErrorNoTeb` and formatted with `HRESULT_FROM_WIN32`:
  - `STATUS_INVALID_PARAMETER` (`0xC000000D`) maps to `E_INVALIDARG` (`0x80070057`).
  - `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) maps to `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (`0x8007007A`).
  - `STATUS_ACCESS_DENIED` (`0xC0000022`) maps to `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)` (`0x80070005`).
  - `STATUS_PORT_DISCONNECTED` (`0xC0000037`) maps to `HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)` (`0x80070006`).
  - `0xC000A003` maps to `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)` (`0x8007139F`).
- Unmapped Statuses: When `RtlNtStatusToDosErrorNoTeb` returns `317` (`ERROR_MR_MID_NOT_FOUND`), the `NTSTATUS` is preserved by asserting the `FACILITY_NT` bit (`status | 0x10000000`, e.g., `0xC000A099 -> 0xD000A099`), allowing custom status codes to reach callers without data loss.

#### HRESULT to NTSTATUS Conversion

Inside `espclient.dll`, the `HRESULT`-to-`NTSTATUS` conversion helper feeds only internal WIL failure-reporting diagnostics emitted through `WespClientProvider::wil_error`:

- `E_INVALIDARG` (`0x80070057`) maps to `STATUS_INVALID_PARAMETER` (`0xC000000D`).
- `E_OUTOFMEMORY` (`0x8007000E`) maps to `STATUS_NO_MEMORY` (`0xC0000017`).
- `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (`0x8007007A`) maps to `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
- `E_FAIL` (`0x80004005`) maps to `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- `FACILITY_NT` codes (`hr & 0x10000000`): Clears the facility bit, restoring the original NTSTATUS.

#### Rust Internal Error Mapping

The Rust core maps internal result discriminants to HRESULTs before crossing the FFI boundary:

- Discriminant 0 maps to `S_OK` (`0x00000000`).
- Discriminant 1 maps to `E_INVALIDARG` (`0x80070057`).
- Discriminant 2 maps to `E_OUTOFMEMORY` (`0x8007000E`).
- Discriminant 3 maps to `E_NOTIMPL` (`0x80004001`).
- Discriminant 4 maps to `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (`0x8007007A`).
- Discriminant 5 maps to `E_FAIL` (`0x80004005`).
- Discriminant 6 maps to `HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)` (`0x80070032`).
- Discriminant 7 maps to a preserved parameterized Win32 error code.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Client API
participant ErrLayer as espclient.dll<br/>Error Helpers
participant Rust as espclient.dll<br/>Rust Core<br/>(espclient_rs)
participant FltLib as FLTLIB.DLL & FltMgr.sys<br/>\\EspFilterPort<br/>(Port & NTSTATUS Translation)
participant Driver as wesp.sys<br/>Kernel Driver

    rect rgb(240, 245, 255)
        Note over App,Driver: Flow A: Kernel Driver NTSTATUS Translated to HRESULT by FLTLIB.DLL
        Driver->>FltLib: Return NTSTATUS (e.g., STATUS_BUFFER_TOO_SMALL / 0xC0000023)
        activate FltLib
        FltLib->>FltLib: RtlNtStatusToDosErrorNoTeb(0xC0000023)<br/>Returns Win32 122 (ERROR_INSUFFICIENT_BUFFER)
        FltLib->>FltLib: Format HRESULT_FROM_WIN32(122)<br/>Produces 0x8007007A
        FltLib-->>Client: FilterSendMessage returns HRESULT 0x8007007A directly
        deactivate FltLib
        activate Client
        Note over Client: Resize loop checks HRESULT 0x8007007A directly,<br/>reallocates buffer, and retries.
        deactivate Client
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Flow B: Unmapped NTSTATUS Preservation (FACILITY_NT in FLTLIB.DLL)
        Driver->>FltLib: Return Unmapped NTSTATUS (e.g., 0xC000A099)
        activate FltLib
        FltLib->>FltLib: RtlNtStatusToDosErrorNoTeb(0xC000A099)<br/>Returns 317 (ERROR_MR_MID_NOT_FOUND)
        FltLib->>FltLib: Assert FACILITY_NT Bit:<br/>(Status | 0x10000000) yields 0xD000A099
        FltLib-->>Client: FilterSendMessage returns HRESULT 0xD000A099 directly
        deactivate FltLib
        activate Client
        Client-->>App: Return HRESULT 0xD000A099 (Status preserved without loss)
        deactivate Client
    end

    rect rgb(250, 245, 255)
        Note over App,Driver: Flow C: Client-Internal Helpers (Esp::EnsureNtPath & WIL Failure Telemetry)
        activate Client
        Client->>ErrLayer: Esp::EnsureNtPath converts RtlDosPathNameToNtPathName_U_WithStatus NTSTATUS
        activate ErrLayer
        ErrLayer->>ErrLayer: RtlNtStatusToDosErrorNoTeb -> HRESULT_FROM_WIN32<br/>(or Status | 0x10000000 when Win32 317)
        ErrLayer-->>Client: Return HRESULT to Esp::EnsureNtPath
        deactivate ErrLayer
        Client->>ErrLayer: Internal WIL failure reporting converts HRESULT (e.g., 0x80070057) to NTSTATUS
        activate ErrLayer
        ErrLayer->>ErrLayer: Map HRESULT to diagnostic NTSTATUS (0xC000000D)<br/>Populate WespClientProvider::wil_error
        ErrLayer-->>Client: Failure telemetry emitted
        deactivate ErrLayer
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Driver: Flow D: Rust Core Internal Discriminant to HRESULT
        activate Client
        Client->>Rust: FFI Function (e.g., Filter Construction)
        activate Rust
        Rust->>Rust: Validation Fails (Missing Parameter)
        Rust->>Rust: Map Discriminant 1 -> E_INVALIDARG (0x80070057)
        Rust-->>Client: Return HRESULT 0x80070057
        deactivate Rust
        Client-->>App: Return E_INVALIDARG (0x80070057)
        deactivate Client
    end
```

### Glossary of Terms

The table below defines terms as used in this specification; the defining section follows each definition.

| Term | Definition |
| :--- | :--- |
| cookie (`0`–`3`) | First QWORD of the 40-byte inner session object; the connection-type tag that `message_notify` switches on (`0` = admin, `1` = session, `2` = event-queue port, `3` = state-change port). (§ Connection Cookies and Port Model) |
| wire tag | The kind number carried on the wire in a `FilterSendMessage` request (tags `0`–`28`); the external message identifier. (§ Wire Tag to Internal Discriminant Mapping) |
| internal discriminant | The decoded in-memory message variant selector; the value the capability gate and dispatch switch test (tags `0`–`6` identity including tag `6` property query, tags `7`–`9` control-port tags, tag `10` capability query -> `7`, tags `11`–`27` minus 3 -> `8..24`, tag `28` payload retrieval -> `25`, tags `>= 29` reserved). (§ Wire Tag to Internal Discriminant Mapping) |
| BDD (Binary Decision Diagram) | Client-compiled Reduced Ordered BDD of 32-byte `BddNode` records that the kernel walks iteratively to evaluate predicate trees without recursion; string predicates allocate per-evaluation scratch buffers from a pool-backed lookaside list. (§ Binary Decision Diagram (BDD) Acceleration) |
| ELAM (Early Launch Anti-Malware) | Boot-time coordination in which `wesp_elam.sys` registers a boot-driver callback (`IoRegisterBootDriverCallback`) and a registry callback (altitude `1000000`), evaluates load records against platform rules, stages evaluated notifications in the `\WespElamQueue` section, and a one-shot `wesp.sys` thread waits on `\WespElamQueueDrained`, maps the section, and remaps boot identifiers into client-visible references. (§ Early Launch Anti-Malware (ELAM) Synchronization) |
| ECP (Extra Create Parameter) | Create-time parameter list resolvable by the comparand engine (`resolve_ecp_list`); a kernel-mode ECP also triggers the `EspFltPreCreate` early-exit skip. (§ Core and Optional Resolver Arms; Filesystem Minifilter Major-Function Surface) |
| PPL (Protected Process Light) | Process-protection requirement for Full Trust: signer Antimalware with type ProtectedLight, queried via `ProcessProtectionInformation` (class `0x3D`). (§ Connect-Time Authentication and Permission Tiers) |
| IL | Windows mandatory integrity level (e.g., Low, Medium); Gate A on `\EspFilterPort` defaults to Medium and rejects Low-IL connects with `0x80070005`. (§ Layered Caller Authentication and Authorization) |
| SID (Security Identifier) | Windows identity value resolved by `resolve_sid` and carried in binary SID leaf payloads for token slots, group membership, and SD owner/group fields. (§ Event Object Identity and Argument Resolution; Complete 18-Variant `ESP_COMPARISON_TYPE` Reference) |
| DACL (Discretionary Access Control List) | The access-granting half of a security descriptor; the port DACL `D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)` admits only Administrators and SYSTEM (Gate A). (§ Layered Caller Authentication and Authorization) |
| SACL (System Access Control List) | The auditing half of a security descriptor; `wesp.sys` does not construct one for `\EspFilterPort`, and FS/registry set-security events cover DACL, SACL, and Owner together. (§ Layered Caller Authentication and Authorization; Complete Functional Event Surface) |
| IRP major function | The I/O request class the minifilter registers for; the driver registers 18 majors (e.g., `CREATE`, `READ`, `FSCTL`); only `READ` and `SET_EA` skip paging I/O. (§ Filesystem Minifilter Major-Function Surface) |
| IOCP (I/O Completion Port) | Delivery mode 2: the listener posts ready notifications via `PostQueuedCompletionStatus` and the application dequeues them with `GetQueuedCompletionStatus` on its own threads. (§ Delivery Modes and Thread-Pool I/O) |
| `APC_LEVEL` | The IRQL ceiling for pageable buffer variants: user/kernel buffer gates require `KeGetCurrentIrql() <= APC_LEVEL`. (§ Streaming and Input Output Buffers) |
| `PASSIVE_LEVEL` | The IRQL at which KTM queries run and at which a `SYNCHRONIZE` post-operation is forced to execute in the caller thread context. (§ Kernel Transaction Manager Integration; Disposition Determination and Disposition Tables) |
| rundown protection | `EX_RUNDOWN_REF` domains (`EspState`, `EspCore`, and the internal ETW tracing-slot rundown domain) that callbacks acquire on entry and release on exit so teardown drains in-flight work before freeing state. (§ Object Hierarchy and Rundown Protection) |
| lookaside list | Pre-allocated nonpaged slabs for hot paths: notification envelopes use a 4 KiB slab, overflow payloads use a 64 KiB slab, and string matching draws scratch buffers from its own lookaside. (§ Notification Formatting, Pointer Relocation, and Official Envelope ABI) |
| minifilter altitude | Installation-time Filter Manager ordering key (service-key property, not compiled in); `wesp.sys` attaches at `329500` (`FSFilter Anti-Virus`), above `WdFilter.sys` at `328010`. (§ Operating Environment and Altitudes) |
| `WdFilter` | The standard Windows Defender minifilter (`WdFilter.sys`, altitude `328010`) that `wesp.sys` (`329500`) pre-processes; the embedded `EspFlt*` minifilter bridge inside `wesp.sys` is a specialized fork of its engine rather than an import dependency. (§ Operating Environment and Altitudes; Antimalware Engine Bridge (EspFlt)) |
| `MpRtp` | Defender Real-Time Protection plugin (`MpRtp.dll`, build `4.18.26110.4`), delay-importing 15 `espclient.dll` exports, client GUID `{EDCF342B-E484-43A0-A8A6-A76C7ACAE8BF}`, altitude `328000`. (§ Target Host Integration) |
| `MsMpEng` | The Defender antimalware service engine process hosting `MpRtp.dll` under the `WinDefend` service identity (protected process environment). (§ Target Host Integration) |
| disposition | The per-family `NTSTATUS` outcome table entry (index `0`–`4` selects one of five statuses) that a callback consumes to fail an operation (1 filesystem/KTM packed table, 1 process table, and 15 per-event registry tables for `7000..7014`). (§ Disposition Determination and Disposition Tables) |
| verdict | The `EspFltPreCreate` bridge return (emits `1`, `5`, `6`) that the wrapper maps to `FLT_PREOP_*` statuses (`1` = complete-with-status blocking path). (§ Pre-Create Bridge and Verdict Mapping) |
| counter gate | The conjunction of the wildcard in-flight slot and the 47 typed `LONG` slots: a pre-operation proceeds when either is nonzero and early-outs only when both are zero. (§ Counter Gate and Rule Arming) |
| allowlist | The altitude-sorted, descriptor-validated in-memory client collection (`RtlCompareAltitudes` ordering; collision rejects) consulted after authentication at session connect. (§ Connect-Time Authentication and Permission Tiers) |
| persist store (`PersistedStore`) | Driver-owned registry subtree (`Clients`, `Rules`, `Collections`, `EventQueues` category subkeys; per-object GUID subkeys with `REG_BINARY`) holding durable Tier 0 client/rule state across reboot. (§ Connect-Time Authentication and Permission Tiers) |
| envelope | The fixed 4,112-byte (`0x1010`) Stage 1 delivery buffer: 24-byte transport prefix plus 4,088-byte data region carrying the 120-byte internal header, IDs, fixup table, and inline payload together (the 4,096B `0x1000` envelope slab reserves the 120B header first and packs remaining inline data into 3,976B, overflowing to Stage 2 when the combined notification exceeds Stage 1). (§ Two-Stage Retrieval Protocol; Platform Constants Reference) |
| fixup (pointer fixup) | 24-byte pointer-fixup relocation records (`+0 IsEventObject`, `+8 PointerOffset`, `+16 TargetOffset`) that `EspRsInitNotification` applies across envelope and payload bases to rebuild user-mode pointers. (§ Notification Formatting, Pointer Relocation, and Official Envelope ABI) |
| `CloseKey` | Per-client ascending-counter value returned in the 32-byte reference-reply blob; the handle by which kind `4` closes one reference (unknown/replayed/zero keys fail identically). (§ Reply Blob, All 14 `ESP_EVENT_OBJECT_TYPE` Schemas, and Views; Close Keys and Release) |
| `TypeCode` (`ESP_EVENT_OBJECT_TYPE`) | 32-bit object-type enumerator (`1 = THREAD`, `2 = PROCESS`, `3 = FILE`, `4 = FILE_OBJECT`, `5 = FILE_STREAM`, `6 = VOLUME`, `7 = DISK`, `8 = REGISTRY_KEY`, `9 = REGISTRY_KEY_OBJECT`, `10 = DESKTOP`, `11 = KTM_TRANSACTION`, `12 = PIPE`, `13 = MAILSLOT`, `14 = TOKEN`) returned in the 32-byte reference-reply blob and `EspGetEventObjectType`. (§ Reply Blob, All 14 `ESP_EVENT_OBJECT_TYPE` Schemas, and Views) |
| order key | The explicit integer (`OrderGroup`) that orders rules within one client (clients order by altitude); install path `OrderGroupedRules::insert_or_replace(OrderKey)`. (§ Rule Definition and Action Model) |
| BDD bucket | The serialized per-rule BDD node set produced by `RuleBddBuilder` at `EspUpdateRules` time and shipped inside the kind-`0` batch. (§ Client-Side Rule Pipeline) |
| stable items arena (`StableItems`) | Client-side pointer-stability store (`StableItems::stash`) where comparison RHS values are copied so their addresses stay valid during serialization. (§ Client-Side Rule Pipeline) |
| `ForceAllow` (in-memory override) | Kernel-internal selector `9` in `RuleAction::from_incoming` mapping to internal discriminant `11` (user-mode wire deserialization rejects actions `> 8`); `Rule::to_persisted` panics on discriminant `11`, preventing registry persistence. (§ Rule Definition and Action Model; Design Observations) |
| `BootMonitor` | The WNF subscription registered at `DriverEntry` that stamps the persisted `boot_id` from the live system boot generation counter when a boot-state WNF payload equals `3`. (§ Boot-Time Persisted-Store Recovery and WNF BootMonitor) |
| `boot_id` | A 4-byte value under `HKLM\SYSTEM\Wesp\Boot` recording the live system boot generation counter (registry type need not be `REG_DWORD`). A missing value, a length other than 4 bytes, or a gap of 4 or more discards stale persisted state. (§ Boot-Time Persisted-Store Recovery and WNF BootMonitor) |
| WNF (Windows Notification Facility) | Kernel notification mechanism (`ExSubscribeWnfStateChange` / `ExQueryWnfStateData`) the driver uses to detect boot completion and trigger the `boot_id` refresh; distinct from the `RtlQueryFeatureConfiguration` feature gate. (§ Boot-Time Persisted-Store Recovery and WNF BootMonitor) |
| `RecoveryMonitor` | `recovery_needed` compares `boot_id` under `HKLM\SYSTEM\Wesp\Boot` against the live system boot generation counter and triggers a persisted-store rebuild under the `boot_id` gap and validity rules. (§ Boot-Time Persisted-Store Recovery and WNF BootMonitor) |
| kernel stack expansion | The `IoGetStackLimits` plus `KeExpandKernelStackAndCalloutEx` guard that re-dispatches rule evaluation onto a fresh 24 KiB stack when less than 16 KiB of kernel stack remains. (§ Kernel Stack Expansion in Rule Evaluation) |

### Easily Confused Pairs

The table below separates terms that share namespaces, integer ranges, or names.

| Pair | Distinguisher | See |
| :--- | :--- | :--- |
| Connect **opcode** vs send **kind** | Opcodes `1`–`6` ride the `FilterConnectCommunicationPort` context (opcode `3` connects a session); kinds `0`–`28` ride the `FilterSendMessage` header (kind `2` completes a notification); the same small integers live in separate namespaces. | Connect-Context Opcode Catalog (Opcodes 1 to 6); Request Message Framing and Tag-Specific Notes (Tags 0 to 28) |
| **Sparse** vs **dense** event IDs | Sparse (`0`–`3`, `1000`–`1002`, ...) is the public ABI integer the client sends; dense (`0`–`46`) is the packed `to_index` ordinal the driver uses for arrays, bitmaps, and counters; never send a dense value. | Complete Functional Event Surface |
| `ESP_RULE_ACTION` **4** vs **5** vs **6** | `4 = IGNORE` skips context-key updates and notification queuing and stops top-level evaluation for the current client (while still applying `EventModify` and `RuleFlags & 0x2` completion arming); `5 = BLOCK` fails the OS operation in-kernel across all clients (`u.Block.Reason 1..5`); `6 = ALLOW` exempts the current client from blocking while lower-altitude clients continue evaluating. | Rule Definition and Action Model; Interaction Between BLOCK and EventModify |
| Wire action **0** vs **1** | Wire action `0` (`NOTIFY`, public `1`) requires bit `0x01`; wire action `1` (`NOTIFY_ON_COMPLETION`, public `2`) requires bit `0x08` and a matching same-client pre-op rule with `RuleFlags \|= 0x2`. | Rule Definition and Action Model; Event Capability Bitmask |
| The three **capabilities** | Connect/session capability (whether this process may open this cookie/kind) vs event capability (12-byte `{type, caps, extra}` record gating actions) vs Filter Manager filtering capability (`FLT_REGISTRATION` majors); only the first two live on the port. | Three Meanings of Capability |
| Client **tier** vs client **state** | The capability gate treats low-byte values `0` (`Full`) and `1` (`Restricted`) as connected trust tiers, whereas values `>= 2` represent non-connected or terminal lifecycle states (`2` = registered-disconnected, `4` = disconnecting, `5`/`6` = unregistering/terminal) that fail dispatch. | Per-Message Capability Gate (`ClientMessage::verify_capabilities`); Connection Cookies and Port Model |
| **Register** vs **connect** | Register (opcode `1`) is an ephemeral identity insert (Tier `0` persists to the durable allowlist; Tier `1` registers in memory only with a synthetic altitude; port closes immediately); connect (opcode `3`) opens the persistent Role `1` session port that carries all later messages. | Client Identity Versus Session Connection |
| **Notify** vs **deny** | Notify enqueues telemetry and lets the operation complete; deny fails the operation in-kernel via a disposition-table status write; a successful rule install proves neither. | Policy Enforcement, Disposition Tables, and Deny Flow |
| **Rule** vs **filter** | A filter is one typed predicate leaf (or combinator tree); a rule is the subscription bundle—event type, predicate, action, order key, and queue binding—carried by `ESP_RULE_DESCRIPTOR`. | Rule Definition and Action Model; Functional Filter Type Space (Types 1 to 18) |
| **Queue** vs **session** | The session (cookie `1`, opcode `3`) is the control channel for rules and queries; the queue (cookie `2`, opcode `4` plus kind `25`) is the telemetry channel holding notifications; a product client holds both plus the state port. | Connection Cookies and Port Model; Producer-Consumer Queue Architecture |
| **Cookie** vs **role** | The cookie (`0`–`3`) is the per-connection type minted by the connect opcode; the role (`0`/`1`/`2`/`3`) is the message partition the connection enforces; cookie `3` (state port) accepts no messages. | Connection Cookies and Port Model; Connection Roles and Message Partitioning |
| Property-query **discriminant 15** vs **wire selector 15** | Internal discriminant `15` is the `Option::None` niche for empty (`property_count == 0`) Wire Tag `6` queries (permitted at the gate and failing execution with `0xC000000D`), whereas wire selector `15` (`Desktop`) maps to internal discriminant `14` and is gated by `verify_property_query`. | Per-Message Capability Gate (`ClientMessage::verify_capabilities`) |
| Property query (**kind 6**) vs event capabilities (**kind 10**) | Wire Tag `6` (internal discriminant `6`) queries live object properties across 15 families (`EspQuery*Properties`), whereas Wire Tag `10` (internal discriminant `7`) reads the static 4-byte `ESP_EVENT_CAPABILITIES` mask (`EspGetEventCapabilities`). | Request Message Framing and Tag-Specific Notes (Tags 0 to 28); Event Capability Bitmask |
