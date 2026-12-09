Windows Endpoint Security Platform: Reverse-Engineered Architecture and Official SDK Reference

# Table of Contents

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
  - [Consolidated Wire Protocol Matrix Reference](#consolidated-wire-protocol-matrix-reference)
  - [Public C API Catalog](#public-c-api-catalog)
  - [Module Security Postures and Import Boundaries](#module-security-postures-and-import-boundaries)
  - [Platform Constants Reference](#platform-constants-reference)
  - [Retrieved Panic String and PDB Path Inventory](#retrieved-panic-string-and-pdb-path-inventory)
  - [Functional Data Structures Catalog](#functional-data-structures-catalog)
  - [Error Model and Status Conversion](#error-model-and-status-conversion)
  - [Glossary of Terms](#glossary-of-terms)
  - [Easily Confused Pairs](#easily-confused-pairs)

# Overview

The Windows Endpoint Security Platform (WESP) is an operating system subsystem introduced in Windows 11 25H2, 26H2, and Windows 11 Insider Preview builds. This specification synthesizes two primary sources: official Microsoft WESP SDK documentation for `espclient.h` and `esptypes.h` (155 callable SDK items comprising 120 `espclient.dll` PE exports, 33 header-only inline `EspGetProperty*` accessors, and 2 callback function-pointer typedefs), and static plus live reverse engineering of the binaries extracted from Windows 11 Insider Preview Build 10.0.29712.1013 (`29712.1000.amd64fre.rs_prerelease.261112-1710`, kernel binaries compiled on 2026-10-14). It provides endpoint security products with a unified, kernel-level activity telemetry pipeline and real-time policy enforcement capabilities.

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

### Subsystem Goals and Deliverables

WESP delivers five primary architectural capabilities:

- **Low-Latency In-Kernel Enforcement**: Evaluates complex security rules inside pre-operation callbacks, returning definitive allow, block, or modify dispositions before operations reach target drivers.
- **Unified Multi-Subsystem Observation**: Consolidates telemetry across five distinct kernel subsystems (Process Manager, Object Manager, Configuration Manager, Filter Manager, and Kernel Transaction Manager) into a standardized event stream of 47 event types.
- **Deterministic Evaluation Paths**: Replaces runtime rule parsing with user-mode compiled Reduced Ordered Binary Decision Diagrams (ROBDDs) that the kernel traverses iteratively without stack recursion.
- **Quota-Driven System Protection**: Maintains system availability under telemetry floods by enforcing strict per-queue memory budgets, dropping excess telemetry rather than exhausting non-paged pool or throttling monitored applications.
- **Multi-Client Isolation and Ordering**: Enables multiple concurrent security consumers to operate independently, executing policy in relative altitude order with transactional registry persistence.

### Primary Use Cases

WESP serves three primary operational use cases:

- **Asynchronous EDR Telemetry Streaming**: Endpoint detection and response (EDR) sensors consume multi-subsystem process lineage, thread injection, registry mutation, and file access telemetry through asynchronous completion ports without degrading operating system performance.
- **Real-Time Malicious Activity Prevention**: Security products deploy in-kernel rules to block unauthorized process execution, prevent file creation in sensitive directories, or deny critical registry modifications at the point of origin.
- **Targeted Live Object Inspection**: Security agents query live, validated properties of active kernel entities (tokens, security descriptors, file streams, processes) using stable 64-bit opaque identifiers without holding dangerous raw pointer references.

### High-Level Architectural Model

WESP organizes endpoint security into three functional planes:

- **Control Plane**: Operates over Filter Manager communication port `\EspFilterPort`. It handles client registration, token security attribute verification, Protected Process Light (PPL) auditing, ahead-of-time user-space rule compilation into binary ROBDD blobs, rule deployment via synchronous message batches, collection management, and lifecycle teardown.
- **Data Plane**: Operates entirely in kernel mode. It intercepts operations across kernel subsystems, applies fast counter-based gating, executes iterative non-recursive traversals of the pre-compiled in-kernel BDD decision graphs, applies access-mask modifications, and enforces blocking verdicts in real time without user-mode IPC.
- **Telemetry Plane**: Mediates non-blocking event transfer. It delivers event envelopes across kernel queues to user-mode listeners using a two-stage retrieval protocol that separates fixed metadata headers from variable-length payloads. Boot-time telemetry enters through the `wesp_elam.sys` producer queue.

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
        Port->>Driver: Query code integrity, then the token and the protection check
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
        Client->>Port: FilterSendMessage(Kind 28: Retrieve Variable Payload)
        Port->>Driver: Fetch Payload Bytes for NotificationId
        Driver-->>Client: Return Variable-Length Payload
        Client->>Client: EspRsInitNotification(): Apply Pointer Relocations
        Client->>Agent: Dispatch Event (Application Callback or IOCP)
        deactivate Client
        activate Agent
        Agent->>Client: EspCompleteEventNotification(NotificationId)
        deactivate Agent
        activate Client
        Client->>Port: FilterSendMessage(Kind 2: Complete Notification)
        Port->>Driver: Release Kernel Tracking Entry and Refund Memory Quota
        Driver-->>Client: Acknowledged (0 bytes)
        deactivate Client
    end
```

### Platform Binaries and Operating Environment

The platform is delivered through three coordinated binaries:

- **`wesp.sys` (Kernel Engine)**: A kernel-mode filesystem minifilter driver and event mediation engine. It attaches within Filter Manager at altitude `329500` (in the `FSFilter Anti-Virus` load order group), positioning it directly above the Windows Defender minifilter (`WdFilter.sys` at altitude `328010`). It intercepts system activity and executes in-kernel policy.
- **`wesp_elam.sys` (Early-Boot Policy-Evaluation Node)**: A kernel-mode driver that evaluates boot-driver load records and registry activity against locally loaded platform rules, writes verdicts back through the boot callback, and stages evaluated notifications in the 64MB shared queue section for draining by `wesp.sys`.
- **`espclient.dll` (User-Mode Client Runtime)**: A client library providing an exported C application programming interface (API) and internal C++ handle management runtime. It compiles rule trees into binary decision graphs, manages event queue listener threads, and marshals communication across `\EspFilterPort`.

### Core Architectural Principles

The architecture of WESP is governed by six core architectural principles:

- **Compile Once in User Space, Evaluate Many in Kernel**: Complex detection policies compile in user mode (`espclient.dll`) into Reduced Ordered Binary Decision Diagrams (ROBDDs) and string pattern matching structures. The resulting binary decision graph is serialized and transmitted to the kernel once as a pre-compiled blob. The kernel driver (`wesp.sys`) executes pure iterative BDD traversals without recursion, drawing scratch memory from pre-allocated lookaside lists.
- **Decoupled Telemetry and Enforcement**: Asynchronous telemetry delivery is decoupled from active policy enforcement. Notification delivery never stalls kernel I/O, and completion messages are quota acknowledgments rather than synchronous replies.
- **Hierarchical Evaluation Order**: In-path evaluation enforces strict ordering: connected clients evaluate in descending altitude order; within a client, rules partition by event type and evaluate by explicit order keys, resolving ties by insertion order.
- **Stable Object Identity Abstraction**: Kernel virtual addresses are shielded from user space through opaque 64-bit event object identifiers drawn from a monotonic counter, maintaining stable identity across the lifetime of held references.
- **Quota-Driven Backpressure**: Kernel notification queues enforce strict memory quotas computed as a 4,096-byte baseline per notification plus 65,536 bytes per variable payload element. Under queue saturation, subsequent telemetry is dropped to protect host non-paged pool memory.
- **Multi-Layered Trust Boundary**: Access to the platform is guarded by port access control, a code-integrity query, the `WESP://Permission` token attribute, the protection check, an altitude-sorted allowlist, and per-message capability gates.

### Specification Scope and Purpose

This document establishes the self-contained high-level architectural specification, functional contracts, and component interaction models for WESP, derived through reverse engineering of the platform binaries. It serves as the authoritative conceptual reference for the platform, defining system architecture, communication protocols, enforcement primitives, and data structures.

## Build Provenance, Official SDK Corpus, and Target Environment Identity

The primary specification baseline is Windows 11 Insider Preview Build 10.0.29712.1013 (`29712.1000.amd64fre.rs_prerelease.261112-1710`), reconciled byte-for-byte against the official Microsoft WESP Win32 SDK reference (`espclient.h` and `esptypes.h`). Official public preview support begins with the October 2026 (`10D`) Windows 11 client releases (`25H2` OS build `26200.9818` and `26H2` OS build `26300.9818`). Builds `10.0.29641.0` and `10.0.29667.1000` are earlier Insider baselines retained only where historical comparisons clarify layout evolution.

| Binary | System Path | Size (Bytes) | FileVersion | PE Timestamp (UTC / Hex) | SHA-256 Digest | Verified Structure Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `wesp.sys` | `C:\Windows\System32\drivers\wesp.sys` | `4,151,432` | `0.1.0.160494635` (raw `0.1.0.0`) | `2026-10-14 10:20:52` (`0x6ACF5784`) | `38aa27e14d761c22a0a43daecac09eb06817575c7d67f9eb2caed3b92ac005e2` | `SizeOfImage = 4,165,632` (`0x3F9000`), `4,093` functions, `50` PE exports across `45` distinct RVAs, `138` `EspFlt*` engine functions |
| `wesp_elam.sys` | `C:\Windows\System32\drivers\wesp_elam.sys` | `1,464,240` | `0.1.0.160494635` (raw `0.1.0.0`) | `2026-10-14 10:22:08` (`0x6ACF57D0`) | `753b5d76f1563874b3cbaa0d1d59f7368260cfb772ed17e8661988261d03e469` | `SizeOfImage = 1,470,464` (`0x167000`), `1,558` functions, `5` PE exports (`DriverEntry` + CRT) |
| `espclient.dll` | `C:\Windows\System32\espclient.dll` | `1,115,280` | `0.1.0.160494635` (raw `0.1.0.0`) | `2070-05-17 12:17:07` (`0xBCCD0C43`) | `ff6c1d1b1993a5e0091f86f0dcca1291ae0183e600940bfc6e15ecd7573a7b08` | `SizeOfImage = 1,118,208` (`0x111000`), `1,533` functions, `120` PE exports (`ordinals 1..120`) |
| `ntoskrnl.exe` | `C:\Windows\System32\ntoskrnl.exe` | `13,768,872` | `10.0.29712.1013` | `2038-05-18 03:41:56` (`0x809CE904`) | `6b5682adb09b473f8aca3ce780abd70c99e4057db1783fd5e862bfd626156834` | `3,453` exports; implements `IoRegisterBootDriverCallback` and `BDCB_CLASSIFICATION` enforcement |
| `ci.dll` | `C:\Windows\System32\ci.dll` | `1,212,912` | `10.0.29712.1000` | `2011-12-24 11:37:08` (`0x4EF5B964`) | `93b27c5f2234f0365957b32dd18e25b4b35aafba9bd9c67a8819cab7fa812704` | Implements `SIPolicyIsEndpointSecurityPolicy` (`{60fd87f8-4593-44a0-91b0-2e0da022f248}`) |
| `fltmgr.sys` | `C:\Windows\System32\drivers\fltmgr.sys` | `637,088` | `10.0.29712.1010` | `2088-10-06 19:28:16` (`0xDF64DCD0`) | `d219cf42365c8e6b7f3ba722411fa38ce85cd6c51057ee47ae957eac56e7e3d2` | Hosts `wesp` at altitude `329500` and `\EspFilterPort` |
| `WdFilter.sys` | `C:\Windows\System32\drivers\wd\WdFilter.sys` | `699,416` | `4.18.26110.4` | `2011-12-05 11:54:52` (`0x4EDCB10C`) | `0a92e85995e55357ffd4d7d986108797a3e727ca6e5e0dfa048347d759b309e6` | Defender minifilter at altitude `328010` |
| `MpRtp.dll` | `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.4-0\MpRtp.dll` | `1,443,904` | `4.18.26110.4` | `2087-02-27 12:05:31` (`0xDC5E948B`) | `2e6c26cc419d81cbca8a1b4aa438c1b8281cdf9b1c76011e8a54b7bdf4d1a9e4` | Delay-imports `15` `espclient.dll` exports at `RVA 0x140038` (`hmod_rva = 0x1497D0`) |
| `MpClient.dll` | `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.4-0\MpClient.dll` | `2,058,264` | `4.18.26110.4` | `2022-07-02 00:47:37` (`0x62BF95A9`) | `813414fad893c5ba5ae062db8bd919639e735e4b1cb7fee216ab1293668ea33b` | Defender client runtime (`291` exports) |

The official Microsoft WESP SDK specification partitions into five contract domains:
1. **Portal, Overview, Onboarding, Debug Tagging, and API Index**: `10D` `.9818` OS baseline, Azure Artifact Signing plus `/INTEGRITYCHECK`, IFEO `WespPermissions` debug process tagging, and the `155`-entry callable API index (`120` PE exports in `espclient.h`, `2` callback typedefs in `esptypes.h`, and `33` header-only inline `EspGetProperty*` accessors).
2. **Clients, Utilities, Collections, Context Keys, Queues, and Notifications**: `ESP_CLIENT_DESCRIPTOR` (`32`B), `ESP_UNICODE_STRING` (`16`B), `ESP_PATH` (`24`B, `1 = DOS, 2 = NT`), `ESP_COLLECTION_DESCRIPTOR` (`28`B), `ESP_CONTEXT_KEY_UPDATE` (`40`B), `ESP_CONTEXT_KEY_INFO` (`32`B), `ESP_EVENT_QUEUE_DESCRIPTOR` (`32`B), `ESP_EVENT_NOTIFICATION` (`32`B), and `ESP_EVENT_NOTIFICATION_DATA_V1` (`168`B).
3. **Filters, Rules, Value Configurations, and Event Modifications**: `18` `ESP_COMPARISON_TYPE` structs (`16`B to `448`B), `ESP_RULE_DESCRIPTOR` (`1,128`B), `19` `ESP_*_CONFIG` rule value and composite structs, `ESP_RULE_ACTION` (`1..9`), `ESP_RULE_UPDATE_TYPE` (`1..5`), and `ESP_EVENT_MODIFY` (`0..4`).
4. **Per-Event Schemas**: All `47` `ESP_EVENT_TYPE` values (`0 = NONE` plus `46` active events), `46` `ESP_<EVENT>_CONFIG` (`64`B to `1,864`B), and `46` `ESP_<EVENT>_PARAMETERS` (`24`B to `184`B) structures.
5. **Event Objects, Property Identifiers, Queries, and Accessors**: `21` object-reference and view exports, `14` `ESP_<OBJECT>_CONFIG` and `ESP_<OBJECT>_INFO` pairs, `143` positive property IDs across `16` families, `16` `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` macros (`0x80000000`), `ESP_PROPERTY` (`16`B), and `33` `ESP_VARIANT_TYPE` (`0..32`) storage classes.

## Dual-Language Architecture and Schema Invariants

Both platform binaries implement a hybrid C++ and Rust software architecture combining type safety with native Windows executive compatibility:

- **Kernel Driver (`wesp.sys`)**: Built primarily in Rust (representing 99.7 percent of internal class methods) under the `wesp_lib` crate. A thin C++ wrapper layer exports standard driver entry points, exception handlers, and 45 exported `EspFs*` and `EspKtm*` callback trampolines (`38` `EspFs*`, `2` `EspKtm*`, plus `5` aliased ordinals) alongside `138` statically compiled `EspFlt*` minifilter bridge functions. The PE export table carries `50` entries (`ordinals 1..50`) resolving to `45` distinct RVAs: `DriverEntry` (`ordinal 1`), the `45` `EspFs*` and `EspKtm*` callback ordinals (`ordinals 2..46`, where `5` ordinals alias `EspFsVolumePreDismount` at `0x180025DD0` returning `STATUS_NOT_IMPLEMENTED`), and four CRT and exception-handling helpers (`__CxxFrameHandler3`, `__CxxFrameHandler4`, `__GSHandlerCheck_EH4`, `_fltused`).
- **User-Mode Client (`espclient.dll`)**: Implements `120` exported C API functions (`ordinals 1..120`, declared in `espclient.h`, alongside the non-exported PE entry point `_DllMainCRTStartup`) and an internal C++ handle management layer (`Esp::` namespace) wrapping the Rust core (`espclient_rs` crate) across a boundary of `38` `EspRs*` shims and `6` `EspCpp*` reverse callbacks. The public SDK headers supplement the `120` DLL exports with `2` callback typedefs (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`) and `33` header-only inline `EspGetProperty*` accessors, totaling `155` callable SDK entries.
- **Shared Schema (`wesp_api_types`)**: Both binaries compile the common `wesp_api_types` Rust crate. This guarantees byte-level synchronization of binary serialization formats, structure alignments, and opcode definitions.
- **Fail-Closed Wire Validation**: Binary decoding routines enforce zero-copy validation rules (`is_bit_valid`). If an untrusted caller transmits an unrecognized enum discriminant or malformed byte sequence, the parser rejects the message before it reaches the rule engine or dispatch tables.

The reference-build driver leaves 40 functions unnamed. These are statically linked Rust `core` and `alloc` runtime glue rather than application logic: 21 are `core::fmt` and `core::str` formatting primitives (SIMD UTF-8 validation, integer-to-decimal and hex formatting, `Debug` struct formatters), and 19 are panic and allocation-failure shims that funnel into `wesp::panic`.

The kernel interception path is a three-layer chain. Filter Manager invokes the Rust `fltmgr::callback::*` stubs registered in `FLT_REGISTRATION`; those stubs call the non-exported `EspFltPre*` and `EspFltPost*` C adapters (part of the `138`-function `EspFlt*` bridge); the adapters call the exported `EspFs*` and `EspKtm*` bodies at PE ordinals 2 through 46. Registry, object, and process interception bypass that chain and enter through their own Rust stubs (`cm::callback::*`, `ob::*`, `ps::*`).

Five exports share a single stub body at `0x180025DD0` (`ID=152`, returning `STATUS_NOT_IMPLEMENTED`): `EspFsPipePreCreate`, `EspFsMailslotPreCreate`, `EspFsVolumePostDismount`, `EspKtmTransactionPostCommit`, and `EspKtmTransactionPostRollback` all alias `EspFsVolumePreDismount` (ordinal 40), yielding `45` distinct export RVAs across `50` PE exports. Pipe and mailslot pre-create perform no work on the pre path; those events are generated on the post path by `EspFsPipePostCreate` and `EspFsMailslotPostCreate`.

## Source Tree and Build Provenance

Recovered PDB paths and embedded compiler diagnostic strings establish the original source organization across both binaries:

- **Driver Crate Architecture (`wesp.sys`)**: Structured as a modular Rust workspace under `wesp_lib`. Core crates handle Filter Manager callback trampolines (`crates\fltmgr`), process notification hooks (`crates\ps`), file object argument containers (`crates\fs`), ROBDD compilation and deduplication (`crates\bdd`), ELAM boot interop (`crates\elam-interop`), and communication port server dispatch (`sys\src\server.rs`). Internal modules manage rule tables, in-flight quota accounting, and registry callback synchronization.
- **Client Architecture (`espclient.dll`)**: Structured as a dual-layer runtime where an exported C API layer (`client\dll\api.cpp`) and an internal C++ handle management library (`client\lib\`) wrap the compiled Rust core (`espclient_rs`) across 38 FFI shims and 6 reverse callbacks.

For the exhaustive inventory of recovered panic strings, assertion diagnostics, and PDB file paths, refer to [Annexes and Reference Tables](#annexes-and-reference-tables) ([Retrieved Panic String and PDB Path Inventory](#retrieved-panic-string-and-pdb-path-inventory)).

Analysis of Windows 11 Insider Preview Build 10.0.29712.1013 identifies the primary in-box consumer of WESP as the Microsoft Defender antivirus subsystem.

## Target Host Integration

On Windows 11 Insider Preview Build 10.0.29712.1013 (Defender Platform `4.18.26110.4`), the in-box binary linking against `espclient.dll` is `MpRtp.dll` (Defender Real-Time Protection SideBand plugin, hosted inside `MsMpEng.exe` under the `WinDefend` service identity). In Defender Platform `4.18.26110.4`, `MpRtp.dll` delay-imports `15` functions from `espclient.dll` via `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` at `RVA 0x140038` (`224` bytes, `hmod_rva = 0x1497D0`, alongside `5` delay-imported `FLTLIB.DLL` functions; earlier `4.18.26080.3` builds linked the identical `15` functions via standard IAT entries):

- **Connection and Registration**: `EspRegisterClient`, `EspConnectClient`, `EspDisconnectClient`.
- **Event Queue Management**: `EspCreateEventQueue`, `EspConnectEventQueueWithCallback`, `EspCloseEventQueue`.
- **Rule and Filter Configuration**: `EspCreateFileObjectFilter`, `EspCloseFilter`, `EspCreateRule`, `EspCloseRule`, `EspUpdateRules`.
- **Notification Processing**: `EspAllocateEventNotification`, `EspArmEventNotification`, `EspCompleteEventNotification`, `EspFreeEventNotification`.

This 15-function set implements an end-to-end telemetry lifecycle: registering as an authorized consumer at altitude `328000` with client GUID `{EDCF342B-E484-43A0-A8A6-A76C7ACAE8BF}`, creating an asynchronous event queue, installing in-kernel file object filter rules with `OrderGroup = 100`, consuming notifications via callback, and acknowledging completion. In `4.18.26060`, `MpRtp.dll` filtered pipe opens using the pattern `\Device\NamedPipe\*`; in `4.18.26080+`, it filters `ESP_FILE_OBJECT_PROPERTY_ID_TARGET_OBJECT_TYPE` (`FileObject:28`) equal to `ESP_FO_TARGET_OBJECT_TYPE_PIPE` (`3`). `MpRtp.dll` does not invoke the object-reference, property-query, collection, or context-key exports of `espclient.dll`.

## Research Harness (`esptool`)

The companion C++20 CLI and XML rule compiler (`esptool`) exercises all `120` PE exports of `espclient.dll`, all `46` active `ESP_EVENT_TYPE` schemas (including `ESP_IO_OPERATION_CONFIG` base value slots across all `18` I/O events, `ESP_ACCESS_STATE_CONFIG` + `SubjectToken`, `ESP_ECP_LIST_CONFIG` descriptors, nested domain object slots, object `Flags` / `SKIP_IF_OBJECT_ABSENT`, and `ESP_PROCESS_CONFIG` parent-chain ancestry walks with verified MSDN `0x08 = FILTER_MATCH_ANY_PARENT` / `0x10 = FILTER_MATCH_ALL_PARENTS` parity), all `16` object families (`143` official properties plus `16` `0x80000000` context-key macros), all `18` `ESP_COMPARISON_TYPE` comparands (including composite sub-predicate operators/transforms/slices), all `9` `ESP_RULE_ACTION` selectors, all `5` `ESP_RULE_UPDATE_TYPE` operations, all `4` `ESP_EVENT_MODIFY` types, all `46` typed `ESP_<EVENT>_PARAMETERS` decoders (with `ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED = 0x1` sentinel handling), and all `33` `ESP_VARIANT_TYPE` decoders. Unpatched `espclient.dll` on Build `10.0.29712.1013` natively builds `ESP_RULE_ACTION_BLOCK` (`Action = 5`, `u.Block.Reason = 1..5`, optional `u.Block.AsyncEventQueue` at `+1120`) whenever `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`), supporting native in-kernel blocking across all `33` block-capable events (`32` runtime `0x02` events plus `9000` `BOOT_LOAD_DRIVER`) with zero binary patching. The legacy `--enforce-compat` flag is retained in `esptool` solely as a deprecated backward-compatible CLI no-op.

## Sensor Platform Gating

WESP functionality within Defender is controlled through an explicit feature flag: `MpFC_EnableSensorPlatformWespSideBand`. This wide-string configuration token is present across multiple Defender support modules, including `WdFilter.sys`, `MpSvc.dll`, `MpDlp.dll`, and `MpDefenderCoreService.exe`.

## Onboarding, Artifact Signing, and Debug Process Tagging Skew

Official Microsoft WESP onboarding documentation (`wesp-requirements.md`, `wesp-debug-process-tagging.md`) defines both the retail Code Integrity provisioning path and the October 2026 (`10D`, `.9818+`) developer debug-tagging path, while Build `10.0.29712.1013` exhibits specific Insider build-skew behavior:

- **Retail Onboarding (`26200.9818` / `26300.9818+`, `!testsigning`)**: Partners enroll in the Microsoft Virus Initiative (`MVI`, required in the initial `10D` release for Full tier; Restricted tier opens to non-MVI partners in subsequent updates) and create an Azure **Artifact Signing** Public Trust certificate profile in the Azure portal with program type `Windows endpoint security platform`. Each profile receives a unique Enhanced Key Usage (`EKU`) OID that Microsoft ships in a Windows-serviced Code Integrity policy (`ci.dll` `SIPolicyIsEndpointSecurityPolicy`, policy GUID `{60fd87f8-4593-44a0-91b0-2e0da022f248}`; no air-gapped sideload mechanism exists). The main WESP executable must carry an **embedded** signature from that profile and link with `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`, `0x0080`); catalog signing does not authorize WESP access.
- **`WESP_CLAIMS_V1` Token Security Attribute (`WESP://Permission`)**: Code Integrity (on retail) or IFEO debug tagging (on `.9818+`) stamps a `16`-byte `CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE` (`ValueType = 0x10`, kernel claim flags `0x41` = `TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE (0x01) | TOKEN_SECURITY_ATTRIBUTE_SYSTEM (0x40)`) onto the primary process token:
  ```c
  typedef struct _WESP_CLAIMS_V1 {
      UINT32 Version;          // +0:  Must be 1
      UINT32 Permissions;      // +4:  1 = Restricted (Tier 1), 2 = Full (Tier 0 / MVI)
      UINT32 DebugAttributes;  // +8:  1 via IFEO debug path, 0 via retail CI policy
      UINT32 Reserved;         // +12: 0
  } WESP_CLAIMS_V1; // sizeof == 16 bytes
  ```
- **IFEO `WespPermissions` Debug Process Tagging (`.9818+` vs Build `10.0.29712.1013`)**: On `.9818+` (`10D`) builds, setting `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`) stamps `WESP_CLAIMS_V1` (`DebugAttributes = 1`) onto a test-signed `/INTEGRITYCHECK` executable when Secure Boot is disabled, `bcdedit /set testsigning on` is enabled, and HVCI Memory Integrity is disabled. Build `10.0.29712.1013` predates `WespPermissions` in `ntoskrnl.exe` and `ci.dll` (`SeSetSecurityAttributesToken` is imported only by `WdFilter.sys` and `appid.sys` on `29712.1013`). Instead, under `testsigning` (`CodeIntegrityOptions & 0x02`), `wesp.sys` `ClientManager::handle_connect_request` (`ID=3012`) admits unattributed tokens directly at **Full** trust (`Tier 0`), while `NtSetInformationToken` (`TokenSecurityAttributes = 39`, requiring `SeTcbPrivilege` under `NT AUTHORITY\SYSTEM`) stamps `WESP://Permission` (`Permissions = 1` or `2`, `Flags = 0x41`) to test explicit `Restricted` or `Full` tiers even when HVCI (`0x400`) is active concurrently with `testsigning`.

# Operating Environment and Altitudes

The operating environment of WESP is governed by Windows Filter Manager altitude mechanics, installation-time service configurations, client altitude hierarchies, and strict communication port quotas.

### Minifilter Altitude and Load Order Group

The `wesp.sys` kernel driver attaches to storage volumes within the Filter Manager framework at altitude `329500`, assigned to the `FSFilter Anti-Virus` load order group. In the Windows I/O filtering model:

- **Altitude Band**: The `FSFilter Anti-Virus` group spans altitudes `320000` to `329999`. Within this band, higher numerical altitudes evaluate pre-operation callbacks earlier and post-operation callbacks later.
- **Precedence over Windows Defender**: The standard Windows Defender minifilter (`WdFilter.sys`) operates at altitude `328010`. Operating at altitude `329500` positions `wesp.sys` strictly above `WdFilter.sys`. During pre-operation processing, `wesp.sys` inspects and enforces policy on incoming I/O requests before `WdFilter.sys` receives the callback data. Conversely, during post-operation completion, `wesp.sys` executes after `WdFilter.sys` has finalized its inspection.
- **Service Configuration**: Minifilter altitudes and load order groups are installation-time properties configured under the driver's service key (`HKLM\SYSTEM\CurrentControlSet\Services\Wesp\Instances\wesp Instance`) through the `Altitude` and `Flags` values. They are not hardcoded into the driver PE image. A running system exposes these values via `fltmc instances` and registry enumeration.

### Client Registration Altitudes and Multi-Client Arbitration

While `wesp.sys` holds a single minifilter altitude in the kernel, user-mode security clients register their own operational altitudes during identity registration via the `32`-byte `ESP_CLIENT_DESCRIPTOR` (`{ +0 GUID ClientId, +16 PCWSTR ClientName, +24 PCWSTR Altitude }`):

- **Client Altitude Ordering and Tier Bounds**: Each registered client specifies an arbitrary-precision decimal altitude string (`1` to `256` UTF-16 characters, distinct from `FltMgr` band formatting; higher decimal values evaluate before lower values, for example `"100.1" > "100" > "50"`, while `MpRtp.dll` registers `"328000"`). Full-trust (`Tier 0`) clients may register any valid decimal string; Restricted (`Tier 1`) clients are constrained to decimal range `320000..329998` (`wesp.sys` `ID=3005`). The driver stores up to `64` registered clients (`wesp.sys` `ID=2980`) sorted via `RtlCompareAltitudes`.
- **Precedence in Evaluation**: When an intercepted event occurs, the kernel dispatcher traverses connected clients in descending altitude order. If a higher-altitude client returns `ESP_RULE_ACTION_BLOCK` (`FLT_PREOP_COMPLETE`), the operation terminates immediately across all clients; if a higher-altitude client returns `ESP_RULE_ACTION_ALLOW`, evaluation ends only for that client while lower-altitude clients continue evaluating.
- **Uniqueness Contract (`ClientId` and `Altitude` Only)**: Per `wesp-clients.md` and `wesp.sys` `ClientManager::register` (`ID=3013`), uniqueness (`STATUS_OBJECT_NAME_COLLISION` `0xC0000035`, surfacing as `ERROR_ALREADY_EXISTS` `0x800700B7`) is enforced on `ClientId` and `Altitude` only; `ClientName` (`1..256` characters) is non-unique.

### Communication Port Architecture and Connection Limits

User-mode communication with `wesp.sys` traverses a dedicated Filter Manager communication port named `\EspFilterPort`:

- **Connection Ceiling (`MaxConnections`)**: The port is initialized via `FltCreateCommunicationPort` with `MaxConnections` set to `512`. This limit bounds the number of simultaneous active `PFLT_PORT` handles maintained by the kernel driver across all client sessions, event queues, and state-change channels.
- **Exhaustion Behavior**: If client processes leak port handles and reach the 512-connection ceiling, subsequent `FilterConnectCommunicationPort` requests fail with `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A` / `0x8007000E`). Existing connections continue operating normally without global degradation.
- **Security Descriptor**: The port object is created with a strict security descriptor (`D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)`) granting `FLT_PORT_ALL_ACCESS` only to `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`. Unprivileged callers are rejected at the object manager layer with `0x80070005` (`ERROR_ACCESS_DENIED`) before driver connect callbacks execute.

# Wire Protocol, Connection Roles, and Communication Ports

Communication between `espclient.dll` and `wesp.sys` relies on three Windows Filter Manager communication primitives:

- `FilterConnectCommunicationPort`: Establishes control, event queue, and state-change communication channels using tag-prefixed connection contexts.
- `FilterSendMessage`: Synchronously transmits client requests (rule updates, object queries, handle operations) and receives immediate kernel responses.
- `FilterGetMessage`: Asynchronously receives notification envelopes from kernel queues into client-provided buffers.

`FilterConnectCommunicationPort` is not a named-pipe open. The user-mode library issues an `NtCreateFile` of `\Global??\FltMgrMsg` whose named extended attribute (`FLTPORT`) carries the filter name and the `ConnectionContext`. Filter Manager checks the port object security descriptor, allocates a `PFLT_PORT`, and calls the filter's connect notify callback with that context. Later sends call the message notify callback on the same cookie, and `FilterGetMessage` parks an IRP that kernel `FltSendMessage` completes.

The communication port is a control and telemetry channel only. Opening it, connecting a session, or sending rule updates never attaches or detaches a minifilter instance; the port mutates an in-memory client table and the active event counters that already-attached callbacks consult. Attaching is performed solely by Filter Manager at `FltStartFiltering` and at volume arrival.

A primary architectural design element of WESP is the omission of `FilterReplyMessage`. In legacy antivirus minifilter architectures, a driver intercepts an I/O request, calls `FltSendMessage`, and synchronously blocks the calling thread while waiting for a user-mode `FilterReplyMessage` before allowing the I/O to proceed. This model introduces thread pool latency, deadlocks during system paging, and system unresponsiveness if the user-mode agent hangs.

In WESP, `FilterReplyMessage` is neither imported nor called. The kernel driver never blocks in an I/O path waiting for user-mode analysis. Decisions execute strictly in-kernel using compiled rule trees, while user-mode notification delivery is completely decoupled:

- Minifilter callbacks return an immediate disposition to Filter Manager.
- Notifications are enqueued into non-paged kernel queues.
- User-mode agents retrieve telemetry through worker threads or I/O Completion Ports.
- Completion messages (`EspCompleteEventNotification`) are lifecycle acknowledgments that release kernel tracking quotas; they cannot alter or reverse an already-completed kernel I/O operation.
- The driver also omits `FltCompletePendedPreOperation` and `FltCompletePendedPostOperation` from its import surface: no code path pends an I/O operation for later in-kernel completion, so every interception decision is finalized inside the originating callback.

Communication across `\EspFilterPort` is governed by strict framing conventions and role-based request handling.

### Connection Roles and Message Partitioning

A connection established over `\EspFilterPort` operates within one of three mutually exclusive connection roles:

- **Role 0 (Control Port)**: Created during initial client management. It handles client enumeration and metadata discovery. Valid wire message tags are restricted to tags 7, 8, 9, and error sentinel 30.
- **Role 1 (Client Message Port)**: Created for active client sessions. It handles rule deployment, object referencing, property queries, and collection/context-key updates. Wire tags 0 through 5 parse to internal discriminants 0 through 5; wire tag 6 carries the object-property query with an unresolved driver discriminant; wire tags 7, 8, and 9 are control-port tags rejected at decode; wire tag 10 carries the event-capability query; wire tags 11 and 12 carry enumerate-shaped and remove-all-shaped operations; wire tags 13 through 27 map to internal discriminants 10 through 24 as a structural mapping; wire tag 28 carries payload retrieval; wire tags 29 and 30 are reserved and return `0x80070057` uniformly. The role guard requires `verify_capabilities == 8` (any other value rejects with `0xC0000022`); `0xC0000042` was never observed because decode-layer rejections surface first.
- **Role 2 (Event Queue Port)**: Created specifically for event queue instances. It accepts notification completion acknowledgments (wire tag 2 / internal discriminant 2) and variable payload retrieval requests (wire tag 28). Queue-port retrieval was not exercised, so that half of the accepted set is structural only.

Requests that violate the role partition fail at two distinct layers. Control-port-only tags (7, 8, 9) received on a Role 1 port fail at the decode layer and surface in user mode as `HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION)` (`0x80070001`); the decode routine returns `STATUS_NOT_IMPLEMENTED` (`0xC0000002`), which the client-side `RtlNtStatusToDosError` conversion maps to `ERROR_INVALID_FUNCTION` (`1`) and then to that HRESULT. Reserved tags 29 and 30 return `E_INVALIDARG` (`0x80070057`) uniformly on all roles. Separately, capability-gate denials return `STATUS_ACCESS_DENIED` (`0xC0000022`); the `STATUS_INVALID_PORT_HANDLE` (`0xC0000042`) path was never observed because decode-layer rejections surface first. A fourth role value (3) exists in the role decode switch and is rejected unconditionally with that status; opcode 6 mints cookie 3 (the held state-change port), and all sends on it are rejected with that status.

### Wire Tag to Internal Discriminant Mapping

At the decode layer, wire message tags undergo translation to internal Rust message discriminants. The wire tag is the kind number carried on the wire; the internal discriminant is the variant selector of the decoded in-memory message, and it is the value the capability gate and the dispatch switch test:

- Wire Tags 0 through 5: Mapped directly to internal discriminants 0 through 5 (Identity mapping).
- Wire Tag 6: Object-property query on the session plane; the driver discriminant is unresolved and no internal value is asserted.
- Wire Tags 7, 8, 9: Reserved for Control Port (Role 0); rejected at decode if received on Role 1.
- Wire Tag 10: Event-capability query (4-byte mask).
- Wire Tags 11 and 12: Enumerate-shaped and remove-all-shaped operations.
- Wire Tags 13 through 27: Translated by subtracting 3 (`internal_discriminant = wire_tag - 3`), giving discriminants 10 through 24. This is the structural mapping; per-wire behavior is not re-verified.
- Wire Tag 28: Payload retrieval.
- Wire Tags 29 and 30: Reserved; both return `0x80070057` uniformly on all roles.

### Connect-Context Opcode Catalog (Opcodes 1 to 6)

Supplied in the connection context buffer of `FilterConnectCommunicationPort`:

- **Opcode 1 (Client Registration)**: Context size 24 bytes base plus string buffers. Transmits client GUID, name length, altitude length, wide name string, and wide altitude string. Registers client in durable allowlist.
- **Opcode 2 (Client Unregistration)**: Context size 20 bytes. Transmits opcode 2 followed by the 16-byte client GUID. Deletes client and associated rules from registry store.
- **Opcode 3 (Client Connection)**: Context size 20 bytes. Transmits opcode 3 followed by the 16-byte client GUID. Establishes a persistent client session on Role 1.
- **Opcode 4 (Event Queue Connection)**: Context size 36 bytes. Transmits opcode 4, 16-byte client handle pair, and 16-byte queue GUID. Establishes an event delivery port on Role 2.
- **Opcode 5 (Client Descriptor Query)**: Context size 12 bytes on the client (the driver accepts any length of at least 4 for opcode 5). Transmits opcode 5 and establishes an ephemeral control connection; the descriptor query itself rides the message channel (kind 9) after the connection is up. It mints cookie type `0` and does not enter the `WESP://Permission`, PPL, or code-integrity path (gate D); it is the only opcode that bypasses the claim check, so it is the unauthenticated administrative and enumeration plane (kinds 7, 8, and 9).
- **Opcode 6 (State-Change Channel Connection)**: Context size 40 bytes. Transmits opcode 6, client reference, queue GUID, and two configuration option bytes. Establishes the dedicated 4-byte state-change channel.

The opcode determines the cookie type that `message_notify` later switches on. Opcode 1, opcode 2, and opcode 5 mint cookie type `0` (the admin plane), opcode 3 mints cookie type `1` (the session, which carries rule updates and the kind 0 path), opcode 4 mints cookie type `2` (the event-queue port, which accepts only notification completion and payload retrieval), and opcode 6 mints cookie type `3` (the state-change port, which accepts no messages). Opcode 2 is client unregistration, not a reattach; the attach-to-existing-identity path is opcode 3.

### Connection Cookies and Port Model

The cookie type is the first QWORD of the 40-byte inner session object, and `message_notify` switches on it. Two allocations back each connection: a 24-byte Filter Manager connection cookie (holding the inner session-object pointer, the engine state, and the port handle) and the 40-byte inner session object that the switch reads.

| Cookie | Minted by         | Parser                                            | Allowed kinds                                                                                |
| ------ | ----------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `0`    | Opcode 1, 2, or 5 | raw `ClientRequest`                               | Wire 7, 8, and 9 only (enumerate). No `verify_capabilities`.                                 |
| `1`    | Opcode 3          | `try_read_buffer` plus `verify_capabilities == 8` | Wire tags 0 through 6 and 10 through 28 (tags 7, 8, 9 decode-rejected; tags 29, 30 reserved) |
| `2`    | Opcode 4          | same                                              | Wire tags 2 and 28 only (notification complete and payload retrieval)                        |
| `3`    | Opcode 6          | none                                              | none (`0xC0000042`)                                                                          |

A fully armed product client holds up to four Filter Manager connections at once, one per cookie: the opcode-3 session port (cookie 1, which carries `EspUpdateRules` kind 0), the opcode-4 queue port (cookie 2, which carries completion kind 2 and payload kind 28), the opcode-6 state-change port (cookie 3), and, transiently, the opcode-1 registration port or the opcode-5 admin port (cookie 0, closed immediately after the enumeration).

The lifecycles differ:

| Operation         | Survives process exit                              | Survives reboot                      |
| ----------------- | -------------------------------------------------- | ------------------------------------ |
| Opcode 1 register | Yes, in the client table                           | Yes, if the persist blob was written |
| Opcode 3 session  | No; the cookie dies on `CloseHandle` or disconnect | No                                   |
| Opcode 4 queue    | No                                                 | No                                   |
| Kind 0 rules      | Yes, for the registered client                     | Yes, if persist was committed        |

The session tier is the low byte of the client session trust tier:

| Value | Writer                                                                                                                           | Message plane                                                                            |
| ----- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `0`   | Full-tier connect                                                                                                                | Tier 0, all kinds                                                                        |
| `1`   | Restricted-tier connect                                                                                                          | Tier 1, gated                                                                            |
| `2`   | Initial value (sentinel `2`; `ClientState::new` attribution is unisolated; the `disconnect_client` reset path writes this value) | Deny                                                                                     |
| `3`   | Reserved (no producer in code)                                                                                                   | Passes the shared wait-gate with connected states; excluded from connected enumerations  |
| `4`   | `disconnect_client` entry                                                                                                        | Disconnect-in-progress; state readers block on the condvar until disconnect restores `2` |
| `5`   | `start_unregister`                                                                                                               | Deny                                                                                     |
| `6`   | `finish_unregister`                                                                                                              | Deny (terminal)                                                                          |

`verify_capabilities` treats any value greater than `1` as deny-all. A shared normalization maps raw states 0, 1, and 3 to the connected group, state 2 to disconnected, and state 4 to a condvar wait; `disconnect_client` panics with an "already disconnected" message when the prior state is 2 or higher. Unregister succeeds only when the target rests in state 2; any other state fails in the driver with `0xC000A003`, which `FilterConnectCommunicationPort` renders as `0x8007139F` (`ERROR_INVALID_STATE`). `FltCreateCommunicationPort` is created with `MaxConnections` 512, which bounds simultaneous `PFLT_PORT` objects rather than registered clients; opcode 1, opcode 2, and opcode 5 handles close within the issuing call and hold it only briefly.

On the reference build, opcode 5 with a 4-byte or 12-byte context returns `S_OK` and a handle, and kind 8 on that handle returns `S_OK` with a zero GUID count; opcode 3 with a fresh random GUID returns `0x80070490`; a Low-IL opcode 3 returns `0x80070005`; and kind 0 on the admin handle returns `0x80070006`.

### Consolidated Wire Protocol Matrix

| Wire Tag | Internal Discr. |  Permitted Role  | Operation / Message Name           | Input Payload Structure                             | Output / Reply Structure                                                | Capability / Trust Gate                                             |
| :------: | :-------------: | :--------------: | :--------------------------------- | :-------------------------------------------------- | :---------------------------------------------------------------------- | :------------------------------------------------------------------ |
|   `0`    |       `0`       | Role 1 (Session) | Rule Update Batch                  | 64B `ClientRequest` + array of `RuleUpdate` records | 0B (`STATUS_SUCCESS`)                                                   | Tier 0 & Tier 1 (All connected clients)                             |
|   `1`    |       `1`       | Role 1 (Session) | Set Event Object Context Key       | 64B `ClientRequest` (event object id, key, value)   | 0B                                                                      | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `2`    |       `2`       |  Role 2 (Queue)  | Complete Asynchronous Notification | 64B `ClientRequest` (notification id)               | 0B (releases tracking & quota)                                          | Role 2 only (rejected on Role 1)                                    |
|   `3`    |       `3`       | Role 1 (Session) | Reference Event Object             | 64B `ClientRequest` (key kind 1-15, payload)        | 32B reply blob (`CloseKey`, IDs, `TypeCode`)                            | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `4`    |       `4`       | Role 1 (Session) | Close Event Object Reference       | 64B `ClientRequest` (`CloseKey`)                    | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `5`    |       `5`       | Role 1 (Session) | Reserved (no sender)               | 64B `ClientRequest` (any payload)                   | Driver arm writes a diagnostic ETW event and returns                    | No `Esp*` export sends wire tag 5                                   |
|   `6`    |       N/A       | Role 1 (Session) | Query Object Properties            | 64B `ClientRequest` + output buffer (256B initial)  | Property Data Bytes (resize on `0x8007007A`); invalid refs `0x80070057` | Tier 0 (`143` + context keys) / Tier 1 (`141` props; `Process:22,23` & `0x80000000` denied) |
|   `7`    |       N/A       | Role 0 (Control) | Enumerate Registered Clients       | 64B `ClientRequest` (kind 7)                        | Array of Client GUIDs + trailing u32 count                              | Role 0 only (rejected on Role 1)                                    |
|   `8`    |       N/A       | Role 0 (Control) | Enumerate Connected Clients        | 64B `ClientRequest` (kind 8)                        | Array of Active Client GUIDs + count                                    | Role 0 only (rejected on Role 1)                                    |
|   `9`    |       N/A       | Role 0 (Control) | Query Client Descriptor            | 64B `ClientRequest` (target client GUID)            | 32B header + UTF-16 Name & Altitude                                     | Role 0 only (rejected on Role 1)                                    |
|   `10`   |       `7`       | Role 1 (Session) | Get Event Capabilities             | 64B `ClientRequest` (sparse event type)             | 4B capability bitmask (`BytesReturned == 4`)                            | Tier 0 & Tier 1                                                     |
|   `11`   |       `8`       | Role 1 (Session) | Enumerate Client Rules             | 64B `ClientRequest` (kind 11)                       | Array of Rule GUIDs + trailing count                                    | Tier 0 & Tier 1                                                     |
|   `12`   |       `9`       | Role 1 (Session) | Remove All Client Rules            | 64B `ClientRequest` (kind 12)                       | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `13`   |      `10`       | Role 1 (Session) | Remove Client Rules (by lifetime)  | 64B `ClientRequest` (lifetime filter)               | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `14`   |      `11`       | Role 1 (Session) | Set Client Context Key             | 64B `ClientRequest` (key identifier, value)         | 0B                                                                      | Full Trust (Tier 0 only; Tier 1 denied)                             |
|   `15`   |      `12`       | Role 1 (Session) | Enumerate All Client Context Keys  | 64B `ClientRequest` (kind 15)                       | Array of client context key entries                                     | Tier 0 & Tier 1                                                     |
|   `16`   |      `13`       | Role 1 (Session) | Enumerate All Event Object Keys    | 64B `ClientRequest` (event object id)               | Array of event object context keys                                      | Tier 0 & Tier 1                                                     |
|   `17`   |      `14`       | Role 1 (Session) | Create Collection                  | 64B `ClientRequest` (collection type 1-3, flags)    | 32B collection-output struct (GUID + handle)                            | Tier 0 (all flags) / Tier 1 (flags == 0)                            |
|   `18`   |      `15`       | Role 1 (Session) | Open Collection                    | 64B `ClientRequest` (collection GUID)               | Collection handle                                                       | Tier 0 & Tier 1                                                     |
|   `19`   |      `16`       | Role 1 (Session) | Close Collection                   | 64B `ClientRequest` (collection GUID)               | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `20`   |      `17`       | Role 1 (Session) | Update Collection Entries          | 64B `ClientRequest` + serialized entries vector     | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `21`   |      `18`       | Role 1 (Session) | Enumerate Collection IDs           | 64B `ClientRequest` (kind 21)                       | Array of Collection GUIDs + trailing count                              | Tier 0 & Tier 1                                                     |
|   `22`   |      `19`       | Role 1 (Session) | Enumerate Collection Entries       | 64B `ClientRequest` (collection GUID)               | Serialized collection entries array                                     | Tier 0 & Tier 1                                                     |
|   `23`   |      `20`       | Role 1 (Session) | Clear Event Queue                  | 64B `ClientRequest` (queue GUID)                    | 0B (flushes entries in buffered state 1)                                | Tier 0 & Tier 1                                                     |
|   `24`   |      `21`       | Role 1 (Session) | Enumerate Event Queue IDs          | 64B `ClientRequest` (kind 24)                       | Array of Queue GUIDs + trailing count                                   | Tier 0 & Tier 1                                                     |
|   `25`   |      `22`       | Role 1 (Session) | Create Event Queue                 | 64B `ClientRequest` (queue GUID, flags)             | 8B queue handle                                                         | Tier 0 (all flags) / Tier 1 (flags == 0)                            |
|   `26`   |      `23`       | Role 1 (Session) | Open Event Queue                   | 64B `ClientRequest` (queue GUID)                    | Event queue handle                                                      | Tier 0 & Tier 1                                                     |
|   `27`   |      `24`       | Role 1 (Session) | Close Event Queue                  | 64B `ClientRequest` (queue GUID)                    | 0B                                                                      | Tier 0 & Tier 1                                                     |
|   `28`   |       N/A       |  Role 2 (Queue)  | Retrieve Variable Payload          | 64B `ClientRequest` (notification id, length)       | Variable-length payload bytes                                           | Role 2 (Queue); Role 1 validates params (`0x80070057`/`0x80070006`) |
|   `29`   |       N/A       |    Role 0 & 1    | Reserved                           | 64B `ClientRequest` (any payload)                   | `0x80070057` uniform                                                    | None (always rejected)                                              |
|   `30`   |       N/A       |    Role 0 & 1    | Reserved                           | 64B `ClientRequest` (any payload)                   | `0x80070057` uniform                                                    | None (always rejected)                                              |

### Request Message Wire-Tag Catalog (Tags 0 to 28)

The connect context and the send buffer are separate namespaces, and the same small integers carry different meanings in each. Connect opcode `3` is `EspConnectClient`; send kind `2` is `EspCompleteEventNotification`. The connect context opcode and the synchronous request message kind represent separate integer namespaces.

Every `FilterSendMessage` request uses a 64-byte `ClientRequest` in-buffer. The kind is stored as a QWORD in the request header kind field; the kind-specific fields follow at the kind-specific payload area and are zero-padded to the end of the 64-byte request header. Kind 0 carries a separate serialized rule blob outside the 64 bytes.

Supplied in Header Word 0 of synchronous `FilterSendMessage` requests:

- `0`: **Rule Update Batch**: Transmits an array of `RuleUpdate` structures to add, modify, or remove in-kernel rules. Identity mapped to internal discriminant 0.
- `1`: **Set Event Object Context Key**: Attaches a context key to a specific event object (`EspRsSendSetEventObjectContext`). Identity mapped to internal discriminant 1. Client disconnect (`EspDisconnectClient`) sends no wire message; it closes the port handle locally.
- `2`: **Complete Asynchronous Notification**: Acknowledges processing completion for a notification identifier. Identity mapped to internal discriminant 2.
- `3`: **Reference Event Object**: Creates or duplicates an event object reference from a reference key (`EspRsSendReferenceEventObject`, 15-way key switch). Identity mapped to internal discriminant 3.
- `4`: **Close Event Object Reference**: Releases a previously created event object reference (`EspRsSendCloseEventObjectReference` transmitting `CloseKey`). Identity mapped to internal discriminant 4.
- `5`: **Reserved**: No `Esp*` export sends wire tag 5. The driver discriminant-5 arm writes a diagnostic ETW event and returns. Identity mapped to internal discriminant 5.
- `6`: **Query Object Properties**: Dispatches an on-demand property query against an `ESP_EVENT_OBJECT` view or `ESP_CLIENT` handle (`EspQuery*Properties`, `15` PE exports; `Event` properties are rule `EventQuery` only). Invalid references fail with `0x80070057`. Verified wire object-query selector tags in `wesp.sys` (`1..15`) map to: `1 = Process`, `2 = Thread`, `3 = Token`, `4 = FileObject`, `5 = FileStream`, `6 = File`, `7 = Pipe`, `8 = Mailslot`, `9 = Volume`, `10 = RegistryKey`, `11 = Disk`, `12 = Client` (`execute_client`), `13 = Desktop`, `14 = KtmTransaction`, and `15 = RegistryKeyObject`. Per-property errors populate `ESP_PROPERTY` (`16`B) with `Type = ESP_VARIANT_TYPE_ERROR` (`0`) rather than failing the batch, except Tier 1 capability rejections (`Process:22`, `Process:23`, and all `0x80000000` context-key IDs in `wesp.sys` `ID=2755`), which fail the request with `STATUS_ACCESS_DENIED` / `STATUS_PRIVILEGE_NOT_HELD`.
- `7`: **Enumerate Registered Clients**: Returns an array of GUIDs for all registered clients (Role 0 only).
- `8`: **Enumerate Connected Clients**: Returns an array of GUIDs for all currently active connections (Role 0 only).
- `9`: **Query Client Descriptor**: Returns the variable-length registration descriptor for a client GUID: 32-byte header (GUID echo plus name and altitude pointers) followed by UTF-16 name and altitude, minimum 36 bytes (Role 0 only). The 64-byte request carries the kind at the request header kind field and the target GUID at the target client GUID field; the 40-byte trailing padding area is copied and never read. Cookie-1 and cookie-2 delivery fail with `0xC0000002`; short input returns `0xC0000023`; unknown GUID returns `0xC0000225`; undersized output returns `0xC0000023` with the required count.
- `10` (Internal Discriminant 7): **Get Event Capabilities**: Queries supported capability bitmasks for an event type. The client pre-checks the type against 47 sparse values and aborts the process unless `BytesReturned` equals 4; the driver re-validates with `is_bit_valid`, admits tiers 0 and 1 on cookie-1 sessions, and dispatches through a per-type switch to the static capability-record table in read-only data (46 static 12-byte records, stride `0xC`), copying the flags field of each capability record. Capability flags are `2000` = `0x1B`, `3007` = `0x19`, `9000` = `0x07`, and `0x01` for the eight mask-table gaps. Type 0 passes both validators and is rejected at dispatch with `0xC000000D`.
- `11` (Internal Discriminant 8): **Enumerate Client Rules**: Returns an array of rule GUIDs configured for a client.
- `12` (Internal Discriminant 9): **Remove All Client Rules**: Deletes every rule belonging to the calling client; reply is 0 bytes; Tier 0 and Tier 1.
- `13` (Internal Discriminant 10): **Remove Client Rules**: Deletes rules filtered by lifetime category.
- `14` (Internal Discriminant 11): **Set Client Context Key**: Sets a persistent context key on the calling client object.
- `15` (Internal Discriminant 12): **Enumerate All Client Context Keys**: Retrieves all context keys defined on the client.
- `16` (Internal Discriminant 13): **Enumerate All Event Object Context Keys**: Retrieves all context keys defined on an event object.
- `17` (Internal Discriminant 14): **Create Collection**: Allocates a new client collection of a given type.
- `18` (Internal Discriminant 15): **Open Collection**: Binds to an existing collection by GUID.
- `19` (Internal Discriminant 16): **Close Collection**: Releases a collection handle.
- `20` (Internal Discriminant 17): **Update Collection Entries**: Adds or removes entries in a collection.
- `21` (Internal Discriminant 18): **Enumerate Collection IDs**: Lists collection GUIDs belonging to a client.
- `22` (Internal Discriminant 19): **Enumerate Collection Entries**: Retrieves entry data stored within a collection.
- `23` (Internal Discriminant 20): **Clear Event Queue**: Flushes pending buffered events from a kernel queue.
- `24` (Internal Discriminant 21): **Enumerate Event Queue IDs**: Lists event queue GUIDs belonging to a client.
- `25` (Internal Discriminant 22): **Create Event Queue**: Allocates a kernel event queue.
- `26` (Internal Discriminant 23): **Open Event Queue**: Binds to an existing event queue by GUID.
- `27` (Internal Discriminant 24): **Close Event Queue**: Disconnects and releases an event queue.
- `28`: **Retrieve Notification Payload**: Fetches the variable-length payload of an event envelope. Wire tag 28 carries the retrieval; no internal discriminant is asserted. Session-plane sends validate parameters (`0x80070057` for zeroed requests, `0x80070006` for invalid references) without returning payload bytes; tags 29 and 30 are reserved and return `0x80070057` uniformly.

The enumeration kinds share byte-identical request and reply layouts.

### Serialization Contracts and Zero-Copy Invariants

- **Reader and Writer Contracts**: Binary decoding uses a three-word cursor tracking base, length, and offset. Cursor additions enforce overflow checks before advancing. Unaligned wide-character reads are rejected.
- **Counted Arrays**: Enumerate responses append an unsigned 32-bit element count to the tail of the data buffer (`buffer[size - 4]`).
- **Zero-Copy Invariant Validation**: Enum fields are validated using `is_bit_valid` predicates generated by `zerocopy`. Unrecognized discriminants fail parsing before reaching the rule engine.
- **Persisted TLV records**: On-disk rule, client, collection, and queue payloads are `REG_BINARY` TLV records. Each record starts with a 16-bit version tag that must be 0, then a 32-bit length, then the payload. A nonzero tag is rejected. There is no `layout` version other than 0, and these blobs do not carry the 32-bit `WESP` magic used by older notes.
- **Message-to-Rule Deserialization**: The reference build deserializes a rule-update batch through `RuleUpdateCommand_::try_from_message`, which dispatches on the command tag and calls `Rule::from_message` for the rule body and `RuleAction_::from_incoming` for the action list. `Rule::from_message` reads context-key updates, the notification configuration, event-object sources, access-mask modifications, and the predicate via `stored_predicate_from_msg`. That routine dispatches on the predicate property and comparison RHS kinds to per-comparand parsers (`stored_numeric_comparand_from_msg`, `stored_binary_comparand_from_msg`, `stored_string_comparand_from_msg`, `stored_boolean_comparand_from_msg`) and to `read_numeric_transforms`, which parses the 16-byte `NumericTransform` operator/operand list. Enum discriminants are validated by `is_bit_valid` predicates and, in the zero-copy reader (`Reader::read_zerocopy_*`), by bit-test predicates over the operator tag set.
- **Structured Probe-and-Copy Primitives**: The probe layer is expressed as `probe_and_read_vec_u8_` and `probe_and_read_vec_u16_` (null check, `probe_for_read` over the full byte range, checked allocation, `copy_user_memory`, and, for `u16`, an alignment re-check) plus `probe_and_read_with_*` monomorphs over typed wire structs. `read_numeric_transforms` rejects a count at or above `2^60` with `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).

### User-Pointer Probe Layer and Message Trust Boundary

The kernel communication port callback enforces strict memory validation before deserializing client-provided buffers:

- Alignment and Range Verification: Every user-mode buffer is probed via `ProbeForRead` using an alignment requirement of 1 byte across the entire declared buffer length before any structure field is read.
- Integer Overflow Guards: When processing arrays of client structures (such as `RuleUpdate` batches), total allocation lengths are validated using integer multiplication checks (`is_mul_ok`). If computing the buffer size causes arithmetic overflow, the operation aborts with `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
- Memory Isolation: Inbound payloads are copied into kernel-managed memory structures using safe memory copy routines (`copy_user_memory`). Output response buffers are probed via `ProbeForWrite` prior to copying data to user mode.

# Kernel Infrastructure and Driver Lifecycle

## Driver Lifecycle, Global State, and Publication Barriers

The `wesp.sys` driver initializes through an ordered sequence: the `DriverEntry` wrapper initializes the stack cookie and delegates to the Rust driver initialization entry point, which checks safe mode and feature `54098957`, then opens its communication port, then registers kernel callbacks. `DriverEntry` does not query code integrity. `DriverEntry` is the PE entry point (export ordinal 1); `main` returns a Rust `Result` out-struct whose result status byte selects `Ok` (1, publish globals) or `Err` (2, return the NTSTATUS in the error status field with no globals written).

### Driver Initialization Sequence

The entry steps run in the fixed order below. A step that fails returns an `Err` discriminant, and `DriverEntry` then returns the NTSTATUS without publishing globals:

1. **ETW Provider Registration**: Calls `EtwRegister` with provider identity `ProviderId` and the `ProviderContextInner::outer_callback` TraceLogging callback, publishes provider traits via `EtwSetInformation`, and initializes activity tracking via `EtwActivityIdControl(3)` (`EVENT_ACTIVITY_CTRL_CREATE_ID`). Registration is guarded by the ETW single-registration guard; a register failure skips trait publication but does not abort initialization.
2. **Context Registrations**: Allocates the 448-byte context registration array (`ExAllocatePool2`, `NonPagedPoolNx`, tag `rust`) via `context_registrations_for_wesp`: five 56-byte records with per-type sizes from `EspFltGetContextSize`, defining handlers for instance, stream, stream-handle, transaction, and section contexts, terminated by `FLT_CONTEXT_END` (`0xFFFF`) in the terminator record.
3. **Minifilter Registration**: Calls `FltRegisterFilter` with the configured `FLT_REGISTRATION` block (header constant `0x0000000702030070`: size `0x70`, version `0x0203`, flags `7`) and context array. The altitude (`329500`) and load order group (`FSFilter Anti-Virus`) under which instances attach are installation-time registry properties consumed by Filter Manager, not parameters to this call.
4. **Antimalware Engine Initialization**: Calls `EspFltInitialize` to attach the pool-allocated `EspFltData` engine state (`0x500` bytes, tag `0x64664645`, the filter handle field of the engine state, the instance list head of the engine state) to the filter instance, running `EspFltObRundownInitialize`, `EspFltInitializeGlobals`, `EspFltTxfInitialize`, then `EspFltInitializeFltMgr`. The antimalware engine cookie must be zero to initialize; it is then set from `KeQueryPerformanceCounter` plus two `RtlRandomEx` outputs. Initialization refuses with `0xC000035F` when `InitSafeBootMode` is set, and with `STATUS_UNSUCCESSFUL` when the cookie is already set.
5. **Configuration Manager Callback**: Registers the registry notification routine via `CmRegisterCallbackEx` at altitude `1000001` (a Configuration Manager altitude in the Activity Monitor range, not the `329500` filter altitude; `Length = MaximumLength = 14`) with context value `1` and reserved `NULL`, storing the cookie in the registry callback cookie field.
6. **Worker Thread Creation**: Spawns the one-shot ELAM drain system thread, which waits for the filesystem/registry/object-manager readiness flag to read 2, walks the `\WespElamQueue` section records for kinds 0-4, then terminates itself with `PsTerminateSystemThread(0)`. The connect-time `FltSendMessage` workers are separate long-lived threads, not this boot drain.
7. **Communication Port Creation**: Creates the communication port via `FltCreateCommunicationPort` with `MaxConnections` 512 (enforced against simultaneous `PFLT_PORT` objects, not registered clients) and a default security descriptor from `FltBuildDefaultSecurityDescriptor(0x1F0001)` granting SYSTEM and Administrators. User-mode callers connect with `L"\EspFilterPort"` through `\Global??\FltMgrMsg`; the kernel-side name buffer is a 14-`WCHAR` `UNICODE_STRING` sized exactly for `EspFilterPort`. The port registers connect, disconnect, and message callbacks.
8. **Executive Notification Callbacks**: Registers process, thread, and image callbacks through `ps::register_ps_notify_routines` in order (process Ex2 type 0, thread subsystems type 1, thread nonsystem type 0, image Ex flags 1), unwinding earlier registrations in reverse order on failure.
9. **Object Manager Callbacks**: Registers handle pre-operation and post-operation callbacks via `ObRegisterCallbacks` with one registration block (version `0x30100`, context 1, 4-`WCHAR` object-manager callback altitude string (recorded as `L"1234"`)): three entries for process, thread, and desktop types, each with operation 3 (create plus duplicate) and the shared pre/post pair.
10. **Filter Start**: Calls `FltStartFiltering` once through the `start_filtering` wrapper (guarded by the start-filtering guard flag) to begin active filesystem mediation; any non-zero return panics instead of unwinding.

Before filter registration, the driver performs state initialization in the following order (step 1 above runs first inside this phase; step 2 is built last, just before step 3):

- Arms the ETW rundown guard (compare-exchange 0 to 1, store 2) and registers the ETW provider.
- Does not query code integrity. That 8-byte query runs on the connect path, before the token walk.
- Probes the optional Policy key: a read-only `ZwOpenKey` (`KEY_READ` `0x20019`) issued from two sites, whose status serves only as a close guard and whose handle is never queried. No code path creates the key, and observation on a real VM reports the Policy key absent across connect, persist, and reboot legs.
- Allocates the object-identity hash tables and the engine core (272-byte `EventObjectManager` pool allocation, tag `rust`).
- Opens policy state under `\Registry\Machine\System\Wesp`. The persisted store and the boot-identity key live under that root, not under `CurrentControlSet\Services\Wesp`.
- Creates two built-in client objects. One name is the 15-character string `internal_client`. The second name is a single character taken from the same name buffer. The name `internal_client0` is not present.
- Seeds internal rules `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`) through `InternalClient::protected_path_rule`, then calls `update_rules`. When the update result is not 3, `apply_counter_changes` runs.
- Registers the DriverEntry thread as a trusted thread via `InternalClient::register_trusted_thread`, binding the calling thread to a `ThreadEventObjectRef` keyed by thread object and create time.
- Loads persisted clients from `\Registry\Machine\System\Wesp\PersistedStore\Clients`. The store `Version` value must be 0. Each client payload is one TLV blob. A missing store is treated as empty.

The persist load completes before `FltRegisterFilter` runs.

Teardown unwinds the sequence in reverse order, with the stage-5 exception noted below.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant OS as ntoskrnl.exe<br/>Windows OS Loader
participant Driver as wesp.sys<br/>DriverEntry / main
participant FltMgr as FltMgr.sys<br/>Filter Manager
participant EspFltEngine as wesp.sys<br/>Antimalware Engine<br/>(EspFltInitialize)
participant Cm as ntoskrnl.exe<br/>Configuration Manager<br/>(CmRegisterCallbackEx)
participant Exec as ntoskrnl.exe<br/>Executive Subsystems<br/>(Ps & Ob Callbacks)
participant State as wesp.sys<br/>Global Driver State<br/>(EspState / EspCore)

    rect rgb(245, 247, 250)
        OS->>Driver: DriverEntry(DriverObject, RegistryPath)
        activate Driver
        Driver->>Driver: EtwRegister(ProviderId)<br/>Publish Traits via EtwSetInformation
        Driver->>Driver: Refuse safe mode (0xC000035F)<br/>RtlQueryFeatureConfiguration(Feature 54098957)
        alt status is 0 and (flags & 0x30) == 0x10
            Driver->>Driver: Abort load (0xC00000BB)
        else status is 0x80000022
            Driver->>Driver: Leave gate byte unchanged and continue
        else other status, or success with any other mask
            Driver->>Driver: Set gate byte = 1 and continue
        end
        Driver->>Driver: Open \\Registry\\Machine\\System\\Wesp
        Driver->>Driver: Seed rules 7000/7001<br/>update_rules then apply_counter_changes
        Driver->>Driver: Load persisted clients from PersistedStore\\Clients<br/>apply_counter_changes
        Driver->>FltMgr: FltRegisterFilter(<br/>  FLT_REGISTRATION: 5 Context Types,<br/>  No-Unload Policy, NPFS/MSFS + DAX Support<br/>)
        activate FltMgr
        FltMgr-->>Driver: Filter Handle (PFLT_FILTER)
        deactivate FltMgr
        Driver->>EspFltEngine: EspFltInitialize(FilterHandle)
        activate EspFltEngine
        EspFltEngine->>EspFltEngine: Refuse SafeMode boot (0xC000035F)
        EspFltEngine->>EspFltEngine: Allocate EspFltData (Tag 0x64664645, 0x500 bytes) & Lookasides
        EspFltEngine-->>Driver: Engine Attached
        deactivate EspFltEngine
        Driver->>Cm: CmRegisterCallbackEx(<br/>  Altitude: 1000001, Context: 1<br/>)
        activate Cm
        Cm-->>Driver: Registry Callback Cookie
        deactivate Cm
        Driver->>Driver: PsCreateSystemThread(<br/>  Spawn ELAM Drain Thread (one-shot)<br/>)
        Driver->>FltMgr: FltCreateCommunicationPort(<br/>  Name: \\EspFilterPort, MaxConnections: 512<br/>)
        activate FltMgr
        FltMgr-->>Driver: Server Port Handle
        deactivate FltMgr
        Driver->>Exec: ps::register_ps_notify_routines()<br/>PsSetCreateProcessNotifyRoutineEx2<br/>PsSetCreateThreadNotifyRoutineEx (Types 1 & 0)<br/>PsSetLoadImageNotifyRoutineEx
        activate Exec
        Exec-->>Driver: Executive Callbacks Active
        deactivate Exec
        Driver->>Exec: ob::register_callback_wesp()<br/>ObRegisterCallbacks(Operation 3: Process, Thread, Desktop)
        activate Exec
        Exec-->>Driver: Ob Callbacks Active
        deactivate Exec
        Driver->>FltMgr: FltStartFiltering(FilterHandle)
        activate FltMgr
        FltMgr-->>Driver: Minifilter Active
        deactivate FltMgr
        Driver->>State: Initialize Rundown Protection Domains<br/>Publish EspState and EspCore Handles
        Driver-->>OS: STATUS_SUCCESS
        deactivate Driver
    end
```

### Boot-State Arming Gate

`DriverEntry` returns `0xC000035F` when `InitSafeBootMode` is set, before any feature query. It then calls `RtlQueryFeatureConfiguration` with feature identifier `54098957`.

A successful `RtlQueryFeatureConfiguration` aborts load with `0xC00000BB` (`STATUS_NOT_SUPPORTED`) only when `(configuration flags & 0x30) == 0x10`. A successful query with any other masked value continues. Any status other than success and other than `0x80000022` (`STATUS_NO_DATA_DETECTED`) continues. The same feature identifier and the same compare gate `wesp_elam.sys`.

`ZwQuerySystemInformation` with information class `0x67` (System Code Integrity Information) does not run in `DriverEntry`. The connect path issues that 8-byte query before it walks the token.

The gate byte governs driver load. Enforcement callbacks separately wait on a readiness flag reading `2` before executing (see Publication Barriers):

- **Ready (`2`)**: Minifilter pre-operation and post-operation callbacks, executive notifications, port connect requests, and message dispatches execute normally.
- **Not ready**: Registered enforcement callbacks return immediately without processing. Port connection requests are denied with `STATUS_ACCESS_DENIED` (`0xC0000022`), and minifilter callbacks return `FLT_PREOP_SUCCESS_NO_CALLBACK` or `FLT_POSTOP_FINISHED_PROCESSING`.

This check is distinct from caller authentication: it validates whether the kernel driver itself is permitted to execute active enforcement on the host.

### Boot-Time Persisted-Store Recovery and WNF BootMonitor

The reference build contains a boot-generation recovery gate and a Windows Notification Facility (WNF) subscription. The two mechanisms detect a reboot and discard stale persisted client state before rule evaluation begins.

**WNF boot subscription (`0x418B0D3EA3BC0875`) and `0x340` `PersistedStore` flags.** After the feature gate, `DriverEntry` (`0x1800015DF`) passes `&unk_1803B5738` (storing the 64-bit WNF state name `0x418B0D3EA3BC0875` in `.rdata`) to `ExSubscribeWnfStateChange_0` and queries existing state via `ExQueryWnfStateData_0`. When the WNF payload length is `4` bytes and the first `DWORD` equals `3`, `wesp.sys` writes the live `KUSER_SHARED_DATA.BootId` as `boot_id` under `HKLM\SYSTEM\Wesp\Boot` (`wesp_elam.sys` never writes `boot_id`). Registry opens in `wesp_persistence::backend::registry::open_path` (`ID=3464`) and the optional `Policy` key probe pass `OBJECT_ATTRIBUTES.Attributes = 0x340` (`OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_OPENLINK`) to prevent registry symlink redirection, while `PersistedStore` subkey creation uses `0x240` (`OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE`) inside KTM registry transactions (`ZwCreateTransaction` with `0x200` `OBJ_KERNEL_HANDLE` in `PersistedStore::create_transaction`, `ID=3461`). Both `HKLM\SYSTEM\Wesp\Boot` and `HKLM\SYSTEM\Wesp\PersistedStore` restrict DACL access to `NT AUTHORITY\SYSTEM` (`S-1-5-18`). The feature gate controls whether the driver loads, and the WNF subscription controls when `boot_id` is refreshed.

**Reboot detection and store recovery.** `recovery_needed` reads the stored boot value and compares its data length with 4. It does not require the registry type to be `REG_DWORD`. The distance is `BootId` minus the stored id when the stored id is less than or equal to `BootId`. When the stored id is ahead of `BootId`, the subtrahend is 0. Recovery runs when that distance is 4 or greater, and when the value is missing or not 4 bytes long. There is no `recover_persisted_store` routine and no one-boot tolerance. `init_core` deletes the `Version` value and the subtree, then creates the store again with `Version` equal to 0, when recovery is required and when the open result is layout error 26. Any other open failure is returned as an NTSTATUS and does not rebuild the store. `DriverEntry` returns `0xC0000489` only when `BootMarker` was created on this call and the persisted-client read fails or returns an empty set. Opening an existing `BootMarker` does not take that failure path.

**Persisted client load.** When the boot-id gate passes, the driver enumerates `PersistedStore\Clients`. Each GUID subkey holds a TLV blob with the altitude and client-name strings. There is no per-client `version` DWORD that must equal 1. The store `Version` dword must be 0. `boot_id` is not stored in this subtree.

Per-rule records under `Rules\{rule-guid}` are TLV `REG_BINARY` values, not a set of `REG_DWORD` fields named `version`, `lifetime`, and `order_group`, and not a fixed 32-byte `action` blob. The version tag must be 0.

### Filter Manager Registration Contract

The `FLT_REGISTRATION` configuration specifies strict operational constraints:

- **Service Stop Policy**: Flags explicitly mandate that service stops are not supported (`DO_NOT_SUPPORT_SERVICE_STOP`).
- **Filesystem Support**: Flags mandate support for Named Pipe and Mailslot filesystems (`SUPPORT_NPFS_MSFS`) and Direct Access storage volumes (`SUPPORT_DAX_VOLUME`).
- **Unload Routine**: The unload callback pointer is null, so Filter Manager has no unload path to invoke. No `DriverUnload` assignment exists in `main`.
- **Instance Callback Set**: Defines instance setup (gated on armed state), instance query-teardown (which unconditionally returns `0xC01C0010` to refuse dynamic detachment), instance teardown-complete, and transaction notifications.
- **Registration Layout**: The `0x70`-byte structure carries size `0x0070` and version `0x0203`. The unload callback slot is null, the instance setup callback slot is populated, the instance query-teardown callback slot is populated, the teardown-start slot is null, the instance teardown-complete callback slot is populated, the transaction notification callback slot is populated, and the section notification callback slot is null. The name-provider slots are null, so the driver is not a name provider. Teardown-complete chains through `EspFltInstanceTeardownComplete` to `EspFsInstanceTeardownComplete`; transaction notifications chain through `EspFltTxfCallback` to `EspKtmTransactionPreCommit` and `PreRollback`.
- **Operation Table**: A 50-candidate builder (major function equals index minus 22) registers 18 live IRP pairs plus the terminator; Filter Manager copies the array at registration time. Each row is 32 bytes with the major function code field, the skip flags field, the pre-operation callback field, and the post-operation callback field. A `MajorFunction` value of `0x80` terminates the array, and paging-I/O skip applies only to READ and SET_EA. Registration does not attach an instance and does not start I/O; attachment happens later, when `FltStartFiltering` walks the live volumes.

### Counter Gate and Rule Arming

Registering the filter, the registry callback, the object callbacks, and the four notify routines arms the operating system to invoke the driver on every matching operation for the life of the module. Rules do not add registrations. A rule update writes an interlocked delta into a typed counter, and every already-registered callback tests those counters before it reads a filename, a security descriptor, a key path, or an FSCTL.

`EventTypeCounterGuard::apply_counter_changes` performs the update. It calls none of `FltRegisterFilter`, `FltStartFiltering`, `CmRegisterCallbackEx`, `ObRegisterCallbacks`, or any `PsSet*` routine; it only performs interlocked adds on the counter table: 47 `LONG` slots plus the wildcard in-flight event counter.

| Counter slot                                                                     | Sparse type              | Event                                                                                                            |
| -------------------------------------------------------------------------------- | ------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| the none event counter                                                           | `0`                      | None (slot 0)                                                                                                    |
| the thread create (subsystems), create (nonsystem), and terminate event counters | `1` / `2` / `3`          | Thread create (subsystems) / create (nonsystem) / terminate                                                      |
| the process create, terminate, and load-image event counters                     | `1000` / `1001` / `1002` | Process create / terminate / load image                                                                          |
| the file-object family event counters (create, open, read, write, cleanup)       | `2000` to `2004`         | File-object create / open / read / write / cleanup                                                               |
| the filesystem family event counters (section through unlock)                    | `3000` to `3009`         | Filesystem section, query-information, set-information, security, directory, FSCTL, EA, query-open, lock, unlock |
| the transaction commit and rollback event counters                               | `3010` / `3011`          | Kernel transaction commit / rollback                                                                             |
| the volume mount, dismount, and FSCTL event counters                             | `4000` / `4001` / `4002` | Volume mount / dismount / FSCTL                                                                                  |
| the named-pipe create event counter                                              | `5000`                   | Named pipe create                                                                                                |
| the mailslot create event counter                                                | `6000`                   | Mailslot create                                                                                                  |
| the registry family event counters                                               | `7000` to `7014`         | Registry family                                                                                                  |
| the object handle create and duplicate event counters                            | `8000` / `8001`          | Object handle create / duplicate                                                                                 |
| the boot load driver event counter                                               | `9000`                   | Boot load driver                                                                                                 |
| the wildcard in-flight event counter                                             | none                     | Wildcard / in-flight                                                                                             |

The delta encoding is `0` for increment, `1` for decrement, and `2` for no operation, saturating at `0x7FFFFFFF` and `0x80000000`. A kind-0 batch also increments and decrements the wildcard in-flight event counter for the duration of the update, so every pre-operation evaluates while the batch is in flight. Type `9000` (the boot load driver event counter) has no live OS producer in the driver; only the external ELAM writer feeds that slot.

Two properties follow. First, the gate is a conjunction: a callback proceeds when the wildcard slot or its typed slot is nonzero, and returns early only when both are zero. Second, `active_event_types` keys off flagged comparand presence in the per-type bucket, so activation requires at least one flagged comparand and a rule with an empty comparand list does not arm its slot.

The gate applies to pre-operations. Post-operation callbacks do not re-check the counters; they consume their correlation record instead. The object-manager post callback uses its `CallContext`, and the registry post classes use `get_post_correlation`.

The driver also seeds two rules without a port client. The two built-in client objects register internal rules `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`) at boot through `InternalClient::protected_path_rule`, which then calls `update_rules` and, when the result byte is not 3, `apply_counter_changes`. A predicate byte of 0 increments the selected counter slot. A predicate byte of 2 skips the add. The full path pattern is not stored as one string literal in this image, so the old `\Registry\Machine\System\ControlSet*\Services\Wesp\PersistedStore*` scope is not the current literal. Client-identity creation still has a route that does not pass the port gates. The driver's own store writes run on trusted threads.

### Context Type Registrations

The driver registers five typed context definitions with Filter Manager, built by `context_registrations_for_wesp` in the 448-byte pool allocation: the five context definition records (five 56-byte records), a `0xFFFF` terminator heading the terminator record (a zeroed sixth record), and 112 bytes of slack. Each definition carries an allocation size and cleanup callback:

- **Instance Context**: Associated with volume mounts, holding `EspFltInstanceContextInfo`.
- **Stream Context**: Associated with open file streams, tracking stream flags and identifiers.
- **Stream Handle Context**: Associated with individual file handles, tracking direct volume writes (cleanup routine is a no-op).
- **Transaction Context**: Associated with Kernel Transaction Manager enlistments.
- **Section Context**: Associated with memory-mapped file sections.

Each context registration is a 56-byte record carrying its type, allocation size (supplied by `EspFltGetContextSize`), pool tag, and cleanup callback:

| Context       | Type | Size | Pool tag | Cleanup                                                         |
| ------------- | ---- | ---- | -------- | --------------------------------------------------------------- |
| Instance      | `2`  | 368  | `Fpic`   | `EspFltDeleteInstanceContext`                                   |
| Stream        | `8`  | 112  | `Fpsc`   | `EspFltDeleteStreamContext` to `EspFsDeleteStream`              |
| Stream handle | `16` | 24   | `Fphc`   | empty                                                           |
| Transaction   | `32` | 176  | `Fptc`   | `EspFltTxfDeleteContext` to `EspFsKtmTransactionContextDeleted` |
| Section       | `64` | 8    | `FpSC`   | `EspFltDeleteSectionContext`                                    |

No file or volume context is registered.

### Instance Attachment and Data-Scan Enlistment

Filter Manager invokes the instance setup callback when `FltStartFiltering` walks the live volumes and when a volume arrives later. The callback always calls `EspFltInstanceSetup`. A negative status is returned unchanged, and a non-negative result is normalized to `0`. `EspFltInstanceSetup` refuses attachment with `STATUS_FLT_DO_NOT_ATTACH` (`0xC01C000F`) when the volume is already on the engine instance list, the instance-context allocation fails, or the volume carries Cluster Shared Volumes. The compare against 2 in that function is the NTFS filesystem type, not a code-integrity gate. The driver does not reject Named Pipe, Mailslot, or MUP volumes; combined with the `SUPPORT_NPFS_MSFS` registration flag, it attaches to NPFS, MSFS, disk filesystems, and MUP. The instance query-teardown callback always returns `STATUS_FLT_DO_NOT_DETACH` (`0xC01C0010`).

On a successful instance-context allocation, the driver calls `FltRegisterForDataScan` (resolved via `EspFltGetSystemRoutines` into the data-scan registration routine pointer) for volumes whose filesystem type passes the bitmask `0x1840203C` and whose type is at most `0x1C`. A zero return sets bit `2` of the instance flags field. This is the only extra Filter Manager enlistment after `FltRegisterFilter`; it is per volume and is not a second filter registration. `FltCreateSectionForDataScan` and `FltCloseSectionForDataScan` are resolved at initialization (into the data-scan section-creation routine pointer and the data-scan section-close routine pointer (the second routine of the pair)) but are never invoked. Transaction enlistment happens on first sight of each `KTRANSACTION` via `FltEnlistInTransaction` with mask `0x4000000C` (commit, rollback, commit-finalize); `TmEnableCallbacks` is not imported. The instance query-teardown callback always returns `STATUS_FLT_DO_NOT_DETACH` (`0xC01C0010`), so a user-mode detach request cannot remove an instance.

### Object Hierarchy and Rundown Protection

Kernel state is managed through a hierarchical ownership tree:

- **`EspCore`**: The root engine record holding the client manager, event queues, and dispatch tables. The 208-byte record (`ExAllocatePool2(64, 208, rust)`) carries the EspCore reference count and excludes the filter handle, which is stored in the filter handle field and published beside `EspCore` in the global block.
- **`EspState`**: A 56-byte reference-counted wrapper around `EspCore` (`ExAllocatePool2(64, 56, rust)`): the inner EspCore pointer, the push-lock field, the validity flag gating the `ZwClose` of the stored handle, the registry callback cookie, the constant field (holding constant 1), and the reference count (set to 1, then incremented to 2).
- **Three Rundown Domains**: Three distinct `EX_RUNDOWN_REF` structures protect global state during concurrent callback processing: the EspState rundown guard for `EspState`, the EspCore rundown guard for `EspCore`, and the boot-initialization rundown guard for early boot initialization. `main` initializes all three; teardown completes all three (two directly, one inside `static_cleanup`). Callbacks acquire rundown protection upon entry and release it on exit: filter, registry, and object callbacks acquire the EspState rundown guard, while process, thread, and image callbacks acquire the EspCore rundown guard, while dispatcher and correlation paths execute under the calling callback's rundown guard, and the boot-initialization rundown guard pairs initialization completion with teardown and has no callback acquirers.
- **Teardown Synchronization**: Teardown uses a guard byte with idle (0) and claimed (1) states. No distinct completed value is defined for this byte; the teardown thread signals completion by calling `ExRundownCompleted`. The teardown thread executes `_InterlockedCompareExchange8(flag, 1, 0)` to claim the state, waits for active rundown references to drain via `ExWaitForRundownProtectionRelease`, and calls `ExRundownCompleted`. Racing threads observing the claimed state return immediately without executing cleanup handlers.
- **Dual Arc Reference Models**: The driver implements two reference-counting layouts: payload-first (strong counter placed immediately after the payload) for `EspState`, `EspCore`, `Rule`, and `ClientObject`; and count-first (counter placed at the beginning of the control header) for `EventQueue` (the leading reference count of the event queue decrements). `wesp_lib::collection::Collection` is count-first (the leading reference count of the Collection decrements in the Collection implementation block), while the distinct type `wesp_lib::client::manager::ClientCollection` constructs payload-first (64-byte allocation with the ClientCollection reference count).

### Publication Barriers and Rundown Domains

The driver publishes its global state through readiness bytes paired with `EX_RUNDOWN_REF` guards and `ExBlockOnAddressPushLock` waits. Callback families arm at different points in `DriverEntry`, so no single lifecycle flag gates all interception. OS-level arming is instant on register success; the address-wait only synchronizes the driver's own callback bodies with cookie and rundown publication.

| Byte                                                  | Armed when                                              | Callback family that waits on it                                                                                                                      |
| ----------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| the filesystem/registry/object-manager readiness flag | After `CmRegisterCallbackEx` and `EspState` allocation  | Filesystem, registry, and object-manager pre-operations; ELAM drain thread                                                                            |
| the test-sign gate byte                         | Set from the connect-path code-integrity query          | Checked (not waited) by the `Mp*`, `cm::*`, `ps::*`, and `ob::*` engines                                                                                                                      |
| the process/thread/image notify readiness flag        | After `EspCore` allocation                              | Process, thread, and image notify routines                                                                                                            |
| the ETW rundown guard                                 | Before `EtwRegister` (compare-exchange 0 to 1, store 2) | ETW write paths contain no wait on the ETW rundown guard; the paths use level guards instead; the barrier is the guard transition and rundown pairing |

A callback acquires rundown protection after the wait so that unload cannot free the Arc while the callback body executes. `DriverEntry` publishes into the global state block only after `main` returns an `Ok` discriminant. The published fields are the Ob handle in the registration-handle field (`RegistrationHandle`), the 16-byte server port (`PFLT_PORT` plus cookie pointer), the `EspState` Arc, the `EspCore` and filter handle pair (`RunRef`), and the driver installed-state sentinel.

Each callback family applies a conjunction of gates rather than testing one byte.

| Plane                                               | Gate conjunction                                                                                                                                                                   |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Filesystem, registry, object-manager pre-operations | Wait on the filesystem/registry/object-manager readiness flag; require the readiness flag armed (2); then typed slot or the wildcard in-flight event counter nonzero |
| Registry (additional)                               | `wait_for_elam_cm_stop` ELAM barrier (idempotent via the ELAM synchronization barrier flag) before the counter check                                                               |
| Process, thread, image notify                       | Wait on the process/thread/image notify readiness flag; require the readiness flag to read 2; then the corresponding typed event counter                             |
| Object handle create or duplicate                   | The object handle create counter slot or the object handle duplicate counter slot, or the wildcard in-flight event counter                                                         |
| Port connect                                        | The readiness flag reads 2 at connect; the claim and PPL or CI check follows                                                                                         |

### Driver Unload and Teardown Sequence

With no unload routine registered, teardown runs at system shutdown, on initialization-failure rollback, and on reload (see below), following the 7-stage order with the stage-5 exception noted:

1. Unregister image-load, thread (subsystems and nonsystem), and process notify routines (process notify unregisters with removal flag set).
2. Unregister Object Manager callbacks via `ObUnRegisterCallbacks`.
3. Close `\EspFilterPort` via `FltCloseCommunicationPort`.
4. Release the port-cookie Arc reference (the guarded close, unregister, and free in that block do not fire while the global reference is live).
5. Unregister minifilter via `FltUnregisterFilter`, then call `EspFltUninitialize` (bugchecking with `0x108` if the instance list head is still populated). This order holds for the `DriverEntry` teardown path; the `main` initialization-failure rollback reverses the pair (`EspFltUninitialize` before `FltUnregisterFilter`).
6. Execute static cleanup on `EspState`: claim the wrapper flag, drain rundown, drop the `EspCore`, close the stored handle via `ZwClose`, unregister the Configuration Manager callback via `CmUnRegisterCallback`, free the allocation, and complete rundown.
7. Unregister ETW provider via `EtwUnregister` and complete rundown references.

Initialization-failure rollback in `main` unwinds in reverse: the Ps routines drop, then the `EspState` Arc and `static_cleanup`, then `EspFltUninitialize` before `FltUnregisterFilter`, then the `EspCore` Arc drop, keeping only the `EspCore` rundown completion last. `DriverEntry` also runs a reload-teardown before it publishes new globals. When a previous publication exists, it unregisters the prior image, thread, process, object, port, filter, and provider registrations, then copies the new 72-byte result structure (four `OWORD` values plus one `QWORD`) into the global block. On a first boot the driver installed-state sentinel carries its data-section initializer (the value 2), so the reload path is skipped and the null-handle unregister calls are not reached.

`FltStartFiltering` does not participate in this rollback. A non-zero return from `FltStartFiltering` (including informational `STATUS_*` codes) fails the `start_filtering` assertion and panics via `wesp::panic` (`KeBugCheckEx` `0x52555354`) instead of rolling back.

### Connected Process Tracking

Connected process tracking (`ConnectedClientProcesses`) is maintained by `ClientManager` as a two-level container mapping monitored process structures to sets of client GUIDs (`Process` mapped to a `HashSet<ClientGuid>`). Insertion into the map happens at session connect through identifier lookup plus process attach; this mapping establishes process attribution: when an operation is evaluated, the driver verifies whether the calling process is authorized to submit requests on behalf of the target client identity. During client disconnection (`EspDisconnectClient`), the driver removes the client GUID from the process entry. When the inner client set becomes empty, the outer process entry is unlinked and the kernel process object reference is released. Full client removal splices the client out of the altitude-sorted collection, then runs `start_unregister` (state 5), waits with `ExWaitForRundownProtectionRelease` so in-flight rule updates cannot mutate the dying client, and finishes with `finish_unregister` (state 6, terminal); a repeat removal reports `0xC000A003`. Lifecycle state progresses from 2 at creation, to 5 while unregister rundown drains, to 6 as the terminal state.

## Kernel Interception Callbacks

The `wesp.sys` driver establishes interception hooks across multiple Windows executive subsystems to assemble a unified system event stream.

### Executive Notification Callbacks

- **Process Creation and Rundown**: Registered via `PsSetCreateProcessNotifyRoutineEx2` (subsystem creation notify, type 0). The creation callback intercepts process startup, resolves the backing executable file object, inspects command line arguments; image signing levels resolve lazily during rule evaluation. If policy rules dictate process denial, the driver writes the failure status directly into the process creation information block, causing the Windows process manager to terminate initialization.
- **Thread Creation and Termination**: Registered via `PsSetCreateThreadNotifyRoutineEx` across two distinct callback routines:
  - Subsystem Threads (type 1): Intercepts user-mode subsystem threads, generating `ThreadCreate` and `ThreadTerminate` events. It evaluates thread process identity against the calling process, asserting a cross-process flag (`CurrentProcess != TargetProcess`) to identify remote thread injection.
  - Non-System Threads (type 0): Intercepts native non-system thread creation, generating `ThreadStart` events.
- **Image Load Interception**: Registered via `PsSetLoadImageNotifyRoutineEx`. It captures executable and DLL module mappings. When process identifier `0` is passed, the driver normalizes the value to the System process identifier (`4`). The driver inspects image properties; if the system-mode image flag is set, it extracts the backing file object to link image execution with filesystem origin.
- **Object Manager Handle Interception**: Registered via `ObRegisterCallbacks` (the altitude string supplied with this registration is a 4-character value recorded as `L"1234"`). It registers pre-operation and post-operation callbacks covering `PsProcessType`, `PsThreadType`, and `ExDesktopObjectType` for both `OB_OPERATION_HANDLE_CREATE` and `OB_OPERATION_HANDLE_DUPLICATE` (operation mask 3). The pre-operation callback evaluates requested access masks against policy, and its mask store reaches the `DesiredAccess` field: both guarded stores (conditional on action `1` or `2`) write the computed mask into the `DesiredAccess` field of the operation parameters for handle creation and duplication. The post-operation callback reports the status stored with the operation. It does not read `GrantedAccess` from the parameter block. When intercepting operations on `ExDesktopObjectType`, desktop objects are managed through an internal `DesktopMarker` borrow; the driver resolves desktop object names via `ObQueryNameString`, initiating with a 1,024-byte stack buffer and dynamically allocating a non-paged pool buffer if `STATUS_BUFFER_TOO_SMALL` is returned.
- **Configuration Manager Registry Interception**: Registered via `CmRegisterCallbackEx` at altitude `1000001`. It maps the registry notify classes through a 31-slot jump table. Callbacks synchronize with ELAM boot state through an idempotent barrier (`wait_for_elam_cm_stop`).

A kernel-side constraint applies to three of the four notify registrations. `PsSetCreateProcessNotifyRoutineEx2`, `PsSetCreateThreadNotifyRoutineEx`, and `ObRegisterCallbacks` require the registering image to be signed (`MmVerifyCallbackFunctionCheckFlags`) and fail with `STATUS_ACCESS_DENIED` otherwise. `PsSetLoadImageNotifyRoutineEx` does not perform this check.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Caller as External Process<br/>Caller Process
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
        Note over Caller,Target: Scenario B: Handle Duplication (evaluated, telemetry enqueued)
        Caller->>WinExec: OpenProcess / DuplicateHandle(<br/>  TargetProcess, DesiredAccess: PROCESS_ALL_ACCESS<br/>)
        activate WinExec
        WinExec->>Driver: ObRegisterCallbacks Pre-Operation(<br/>  Operation: DuplicateHandle, Parameters<br/>)
        activate Driver
        Driver->>Driver: Verify Lifecycle State == Armed (2)
        Driver->>Engine: Evaluate Rules for ObHandleDuplicate
        activate Engine
        Engine-->>Driver: Engine-Supplied Mask Computed
        deactivate Engine
        Driver->>Driver: Mask Store Writes Computed Mask<br/>into DesiredAccess Field
        Driver->>Driver: Insert Correlation Entry into CorrelationTable
        Driver-->>WinExec: Return Pre-Operation Callback
        deactivate Driver
        WinExec->>Target: Create Handle with Requested Access Mask
        Target-->>WinExec: Handle Granted
        WinExec->>Driver: ObRegisterCallbacks Post-Operation(<br/>  Operation: DuplicateHandle, Correlated Mask<br/>)
        activate Driver
        Driver->>Driver: Resolve Correlated Final Mask (ReturnStatus-gated,<br/>duplicate path reads GrantedAccess)
        Driver->>Driver: Remove Thread Context from ThreadTracker
        Driver->>Driver: Enqueue Event Telemetry Notification
        Driver-->>WinExec: Return Post-Operation Callback
        deactivate Driver
        WinExec-->>Caller: Handle (Granted As Requested)
        deactivate WinExec
    end
```

### Filesystem Minifilter Major-Function Surface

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

The section acquire path carries an additional gate. `EspFltPreAcquireSectionSync` returns `FLT_PREOP_SUCCESS_NO_CALLBACK` unless all of the following hold: the synchronization type is section-create (`Parameters.Read.Length == 1`), the volume supports stream contexts, the operation is not a prefetch, there is no top-level IRP, and a stream context already exists. When it proceeds, a page protection of `PAGE_READWRITE` or `PAGE_EXECUTE_READWRITE` sets bit `0x20` in the stream-context page-protection flag field.

Several pre-operations require an existing stream context before they reach the engine: read, write, query-information, set-information, set-security, set-EA, FSCTL, lock-control, cleanup, and section-create. `EspFltPreCreate` additionally skips a null or stack `FILE_OBJECT`, an `OperationFlags` value with bit `2` or bit `4` set, and a kernel-mode ECP when the engine feature bit is present. These skips are independent of the rule counters.

### Kernel Transaction Manager Integration

The driver integrates with the Kernel Transaction Manager (KTM) to track atomic operations:

- Pre-operation and post-operation handlers intercept transaction commit and rollback phases.
- The driver queries transaction basic information (`TransactionBasicInformation`) at `PASSIVE_LEVEL`, resolving transaction GUIDs. The driver issues no parent-UOW, superior-transaction, or nesting query, so parent-child relationship resolution is unproven.
- Transaction deletion callbacks automatically clean up in-memory transaction contexts and associated event objects.

Enlistment is not performed at initialization. `TmEnableCallbacks` is not imported. The driver stores the transaction notification callback at registration and enlists each transaction the first time it observes a `KTRANSACTION` object, with the notification mask `0x4000000C` (`TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK | TRANSACTION_NOTIFY_COMMIT_FINALIZE`). Commit applies stored stream snapshots and tears down the transaction stream list; rollback raises `EspKtmTransactionPreRollback` and then runs the same teardown; commit-finalize raises `EspKtmTransactionPreCommit` only. The prepare, pre-prepare, single-phase-commit, and recovery notifications are not requested.

Savepoint events are not part of that mask. `EspFltTxfPreSavepointNotification` and `EspFltTxfPostSavepointNotification` fire from the FSCTL pre- and post-operations when the FSCTL code is `0x98178` (`FSCTL_TXFS_SAVEPOINT_INFORMATION`). The pre path references the transaction object by handle; the post path sets a flag when the savepoint type is `2`.

### Kernel System Threads

The driver creates four system threads.

| Thread               | Created by                        | Lifetime                                 | Purpose                                                        |
| -------------------- | --------------------------------- | ---------------------------------------- | -------------------------------------------------------------- |
| ELAM drain           | `DriverEntry`                     | One shot, then `PsTerminateSystemThread` | Map the ELAM queue section and inject boot notifications       |
| Event-queue worker   | Connect (opcode mapping untraced) | Per connected event queue                | Wait on the queue and issue `FltSendMessage` for notifications |
| State-change worker  | Connect (opcode mapping untraced) | Per state-change port                    | Deliver 4-byte state-change pings                              |
| Disk identity worker | On demand                         | Short                                    | Query the disk instance identifier                             |

No timer, DPC, or work-item polling loop is registered. `DriverEntry` does not call `ZwQuerySystemInformation` for code integrity. That query is on the connect path.

### Absent OS Listeners

The driver does not subscribe to several operating system notification families. The following APIs are neither imported nor called.

- Network: `Fwps*` / `Wfp*`, NDIS, and TDI.
- Plug and Play and power: `IoRegisterPlugPlayNotification`, `PoRegisterPowerSettingCallback`, and any other `PoRegister*`.
- Token and logon: `SeRegisterLogonSessionTerminatedRoutine` and any other `SeRegister*`.
- Classic filesystem and UNC: `IoRegisterFileSystem`, `IoRegisterFsRegistrationChange`, `FsRtlRegisterUncProvider`, and `FsRtlRegisterFileSystemFilterCallbacks`.
- Kernel Transaction Manager callback API: `TmEnableCallbacks`; enlistment is performed through Filter Manager instead.
- Code Integrity and ELAM callbacks: `SeRegisterImageVerificationCallback` and `CiRegister*`. Boot-driver load visibility is registered by `wesp_elam.sys` through a boot-driver callback (`IoRegisterBootDriverCallback`) that evaluates each load record against platform rules and returns a verdict per notification. `wesp.sys` itself holds no boot-driver callback registration and consumes boot telemetry only through the shared queue drain.
- ETW consumer and system telemetry: `EtwRegisterTraceGuids`, `EtwRegisterEventCallback`, `IoWMI*`, `PcwRegister`, and `WheaRegister*`. The driver is an ETW producer only.
- Timers and deferred execution: `KeSetTimer`, `KeInitializeTimer`, and `KeInitializeDpc`.
- Filter Manager content input and output: `FltReadFile`, `FltWriteFile`, `FltDeviceIoControlFile`, `FltPerformSynchronousIo`, `FltLockUserBuffer`, and `FltAllocateCallbackData` are neither imported nor called, extending the pended-completion omission above. The sole Flt create primitive is `FltCreateFileEx2`, called only from `EspFltCreateFileInternal` for name-based reopen marked with an internal ECP, so file content arrives in callback-data buffers.

`FsRtlIsPagingFile` and `FsRtlIsSystemPagingFile` are queries. `CmGetBoundTransaction` is used by registry comparand resolvers in the registry event path. `IoGetTransactionParameterBlock` is used only by the filesystem file-object helpers `is_transacted` and `transaction`, not by the registry callback.

### Streaming and Input Output Buffers

The driver mediates memory transfers between user and kernel address spaces during filesystem I/O using a discriminated buffer abstraction (`FsIoBuffer`). It supports five operational variants (variants 0 through 4):

- Variant 0: Provides direct kernel memory access without IRQL restrictions.
- Variant 1: Enforces a caller IRQL gate (`KeGetCurrentIrql() <= APC_LEVEL`) for kernel memory buffers.
- Variant 2: Maps locked buffer pages into system address space via a Memory Descriptor List (`MDL`) using `EspFltMapMdlSafe` clamped to `EspFltGetMdlByteCount`.
- Variant 3: Gates user-mode addresses at `APC_LEVEL`, validating the range with `ProbeForRead` and `copy_user_memory`.
- Variant 4: Represents an unsupported buffer state that is rejected immediately upon inspection.

Storage device path resolution and disk identity queries use `EspFltString`, an owned Unicode string allocated from paged pool with tag `MPvn` (`0x6E76504D`).

### IRQL and Execution Context

All interception callbacks execute at PASSIVE_LEVEL in the calling thread. Asynchronous post-operations that can arrive above passive either defer through `FltDoCompletionProcessingWhenSafe` or skip engine work behind an IRQL gate. `FltSendMessage` never runs in a callback; dedicated system threads own all sends. No timer, DPC, or work-item polling loop exists; all waits are event or pushlock driven with explicit timeouts.

| Callback family                                                                            | IRQL                                                                                                        | Blocks                                                                                                               | Paged memory                                                         | Context                                                                                                                                            |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Filesystem pre-operation (all registered majors)                                           | PASSIVE_LEVEL                                                                                               | Yes: readiness pushlock wait plus rundown acquisition on entry; `FltGetFileNameInformation` on name paths            | Yes: paged lookaside allocations                                     | Caller thread                                                                                                                                      |
| Filesystem post-operation, synchronous                                                     | PASSIVE_LEVEL                                                                                               | Yes: same entry waits                                                                                                | Yes                                                                  | Caller thread; the pre-operation selected synchronous completion                                                                                   |
| Filesystem post-operation for read and write, asynchronous                                 | Defers when `KeGetCurrentIrql() > 1` or a DPC is executing                                                  | After deferral, yes                                                                                                  | Yes                                                                  | Safe worker context after `FltDoCompletionProcessingWhenSafe`; `EspFltPostWrite` defers write-context release through one Filter Manager work item |
| Filesystem post-operation for mount and dismount                                           | Gated: engine work runs only below dispatch level (mount) or at or below APC_LEVEL outside a DPC (dismount) | On the gated path, yes                                                                                               | None observed                                                        | Caller or notifier thread                                                                                                                          |
| Registry pre-operation and post-operation                                                  | PASSIVE_LEVEL                                                                                               | Yes: one-shot ELAM event wait, pushlock and rundown waits, `ZwOpenKey` and `ZwQuerySecurityObject` on property paths | None observed: flag-64 pool only                                     | Caller thread                                                                                                                                      |
| Registry context cleanup (class 40)                                                        | PASSIVE_LEVEL                                                                                               | Locks only: skips the ELAM wait, keeps pushlock and rundown                                                          | None observed                                                        | Caller thread                                                                                                                                      |
| Object pre-operation and post-operation                                                    | PASSIVE_LEVEL                                                                                               | Yes: pushlock and rundown waits; `ObQueryNameString` and handle reference on desktop paths                           | None observed: flag-64 pool only                                     | Caller thread                                                                                                                                      |
| Process, thread, and image notify                                                          | PASSIVE_LEVEL                                                                                               | Yes: readiness pushlock wait, rundown acquisition, `PsLookup*`                                                       | None in the notify bodies                                            | Creator thread                                                                                                                                     |
| KTM commit and rollback notify                                                             | PASSIVE_LEVEL                                                                                               | Yes: ERESOURCE plus pushlock and rundown                                                                             | Yes: paged lookaside use                                             | Notifier thread; transaction queries run lazily during rule evaluation and return without querying when IRQL is nonzero                            |
| Port connect, message, and disconnect                                                      | PASSIVE_LEVEL                                                                                               | Yes: token queries, registry transactions, pushlock and rundown waits                                                | Yes: user-buffer probe and copy in caller context                    | Caller thread; disconnect can arrive on an arbitrary thread                                                                                        |
| Instance setup and teardown                                                                | PASSIVE_LEVEL                                                                                               | Yes: ERESOURCE plus `Flt*` volume queries                                                                            | Yes: paged lookasides                                                | Caller thread                                                                                                                                      |
| System worker threads (ELAM drain, event-queue sender, state-change sender, disk identity) | PASSIVE_LEVEL                                                                                               | Yes: infinite event waits; sends use an infinite timeout except the 30-second state-change send                      | Yes: section mapping and paged string use on the ELAM and disk paths | Dedicated system threads; the ELAM drain and disk identity threads are one-shot                                                                    |

Four properties follow from this table. First, the buffer abstraction enforces its own ceiling: `FsIoBuffer` variants 1 and 3 refuse work above APC_LEVEL, and variant 3 additionally requires caller process context for user addresses. Second, pre-operations that need a post view return the synchronize disposition, which forces the post-operation to run synchronously in the caller at passive level. Third, every `FltSendMessage` call site runs on a worker thread; callbacks evaluate inline and hand telemetry to those threads. Fourth, the only waits without a timeout are event and pushlock waits on worker and boot paths; no callback spins on a retry loop.

Paged-pool use is concentrated in the filesystem, KTM, port, and instance paths; the registry, object, and notify bodies allocate from the flag-64 pool and non-paged lookasides only.

The `wesp.sys` driver contains an integrated antimalware minifilter bridge comprising `138` `EspFlt*` functions (alongside `38` `EspFs*` and `2` `EspKtm*` callback bodies) in Build `10.0.29712.1013` (`129` `Mp*` functions in earlier baseline fork builds).

### Engine Architecture and Feature Flags

The engine operates on a central state allocation (`EspFltData`) that coordinates operational capabilities:

- **Static Architecture**: All `138` `EspFlt*` engine functions in Build `10.0.29712.1013` (`129` `Mp*` functions in the earlier baseline fork analysis) are compiled directly into `wesp.sys`. The binary does not import or link against `WdFilter.sys`.
- **Engine Provenance**: Fork analysis identifies the bridge as a statically compiled, feature-trimmed derivative of the Defender `WdFilter.sys` engine (`68` shared names and `4` instruction-identical functions modulo image base in the `129`-function baseline, where both referenced `MpData` and pool tag `0x7375704D` while routing filesystem events to `EspFs*`). Control comparisons of adjacent `WdFilter` builds show `99.5` percent instruction identity, confirming a deliberate fork. Build `10.0.29712.1013` renames the prefix from `Mp*` to `EspFlt*` (pool tag `0x64664645`, `MpInitializeFltMgr` renamed to `EspFltInitialize`) and expands the compiled `EspFlt*` symbol set to `138` functions.
- **Safe-Boot Refusal**: Engine initialization checks `InitSafeBootMode`; when a safe-mode boot is detected, initialization is refused with status `0xC000035F`.
- **Dynamic Kernel Binding**: The engine probes operating system build levels, dynamically resolving kernel routines including signing level queries (`SeGetCachedSigningLevel`), kernel-mode extended attribute setting (`FsRtlSetKernelEaFile`), and section scan registration (`FltRegisterForDataScan`).
- **Volume Context Caching (`EspFltInstanceContextInfo`)**: Per-volume characteristics (filesystem type, device characteristics, volume serial numbers) are cached in a 0x88-byte structure stored inside a `OnceCell`. Initialization executes once per volume; re-entrant initialization raises an unrecoverable panic. Volume properties are cached per volume in a separate `FileQueryBuffer` `OnceCell` holding the full `FLT_VOLUME_PROPERTIES` buffer.

### Pre-Create Bridge and Verdict Mapping

The minifilter pre-create callback delegates inspection to the internal engine bridge `EspFltPreCreate`. The bridge evaluates caller attributes and returns an operational verdict; the callback wrapper maps verdicts 1 through 7 to Filter Manager dispositions, although `EspFltPreCreate` emits only verdicts `1`, `5`, and `6`:

- `Verdict 1`: Complete with status. The callback writes the engine-supplied status into `CallbackData->IoStatus.Status` and returns `FLT_PREOP_COMPLETE`, terminating the create request before it reaches the filesystem. This is the blocking path.
- `Verdict 2`: Disallow Fast I/O. Callback returns `FLT_PREOP_DISALLOW_FASTIO`, forcing the request onto the IRP-based path.
- `Verdict 3`: Pending. Callback returns `FLT_PREOP_PENDING`.
- `Verdict 4`: Success with callback. Callback returns `FLT_PREOP_SUCCESS_WITH_CALLBACK` and attaches a completion context. This arm is defined by the wrapper but is not emitted by `EspFltPreCreate`; the non-blocking path returns verdict `6`.
- `Verdict 5`: Success without callback. Callback returns `FLT_PREOP_SUCCESS_NO_CALLBACK` and explicitly clears the completion context pointer.
- `Verdict 6`: Synchronize. Callback returns `FLT_PREOP_SYNCHRONIZE`, forcing the post-operation callback to execute in the context of the calling thread. This is the path that enables post-open cancellation.
- `Verdict 7`: Disallow FSFilter I/O. Callback returns `FLT_PREOP_DISALLOW_FSFILTER_IO`.
- `Verdict 0`: Unreachable state; triggers an engine panic.

### ELAM Producer Driver (`wesp_elam.sys`)

The `wesp_elam.sys` driver (1,464,240 bytes, 1,558 functions, 22 classes, 5 exports, compiled 2026-10-14) is the early-boot telemetry producer for the platform. It builds the 64MB shared queue section, records boot-time activity into it, and stages it for draining by `wesp.sys`. It is a sensor, not a trust provider: it links only against `ntoskrnl`, exposes `DriverEntry` as its sole code export (the remaining exports are CRT handlers and `_fltused`), exposes no `Elam*` exports, and creates no device object.

This extraction of `wesp_elam.sys` is SHA-256 `753b5d76f1563874b3cbaa0d1d59f7368260cfb772ed17e8661988261d03e469`, MD5 `3a8d8caa4f21eeecf678fc1d488b487b`, compiled `2026-10-14`, 1,464,240 bytes, and 1,558 functions. An earlier image, not this extraction, is MD5 `5d20bc643e672aea9aaf56434ea86c9e`, SHA-256 `2cf98638904ab9c6bef8e13504b5f114e9ae9b73dcd80bf976bb0acbf17296ef`, compiled `2026-08-31 18:42:18`, with 1,363 functions.

`DriverEntry` refuses safe mode before allocation and evaluates feature identifier `54098957` before creating state. It creates state under `\Registry\Machine\System\Wesp`, including `Boot` and a volatile `ElamMarker` key. An existing `ElamMarker` returns `0xC0000510`. A `BootId` gap of 4 or more aborts entry with `0xC0000227`. There is no recovery-mode `0x35` branch. The `Policy` subtree opens read-only. The driver maps the 64MB queue, loads persisted clients, registers a registry callback at altitude `1000000`, and registers the boot-driver callback. Unload signals `\WespElamQueueDrained`, waits up to 120 seconds for `\WespBootDoneReadingElamQueue`, and destroys the queue only if that wait succeeds.

Queue records carry kinds `0` through `4` (thread, process, registry key object, token, registry path); the producer never emits kind `5` or above (panic path, no error return). The append path hashes the incoming notification identifier and probes the per-queue in-flight table; on a hit it drops the incoming entry, retains the existing entry, and returns `0xC0000017`.

The producer creates the four events and the section while the consumer opens them. The producer creates `\WespStarted` and waits on it while the consumer sets it; the consumer opens all four events with `SYNCHRONIZE` access. All signaling uses `ZwSetEvent` with sticky signaled state; no pulse primitive exists.

Registry state lives under `\Registry\Machine\System\Wesp`. The `Policy` subtree opens read-only, and `PersistedStore` is written with full access through registry transactions. The boot-driver callback (`wesp_lib::provider::boot::boot_driver_callback<wesp_elam::EspElamState>`, `ID=63`, registered via `IoRegisterBootDriverCallback`) handles class-1 (`BdCbInitializeImage`) notifications: it gates on driver initialization state, evaluates each `ESP_EVENT_TYPE_BOOT_LOAD_DRIVER` (`9000`) load record against `PERSISTED_EARLY_BOOT` (`Lifetime = 4`) rules, and writes a `BDCB_CLASSIFICATION` `DWORD` into `BDCB_IMAGE_INFORMATION.Classification` (`*(_DWORD *)a3`). Internal outcome `6` (`ESP_RULE_ACTION_ALLOW`) stores `1` (`BdCbClassificationKnownGoodImage`); outcome `4` (`ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL = 5`) stores `3` (`BdCbClassificationBadCriticalImage`); outcome `5` (no rule match or failed stack expansion) abstains, leaving `Classification = 0` (`BdCbClassificationUnknownImage`); and outcomes `0, 1, 2, 3`, and `7..255` (`ESP_BLOCK_REASON_BAD_IMAGE = 4`) store `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`). In `ntoskrnl.exe` (`PnpNotifyEarlyLaunchImageLoad` `ID=36214`, `PnpEarlyLaunchImageNotificationPostProcess` `ID=36211`, and `PnpDoPolicyCheck` `ID=35893`), `PnpEarlyLaunchImageNotificationPostProcess` selects the highest-severity classification across registered boot-driver callbacks via `PnpClassificationRank`, and `PnpDoPolicyCheck` enforces `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`, blocked unless `PnpDriverImageLoadPolicy & 4` overrides) and `3` (`BdCbClassificationBadCriticalImage`, blocked on non-critical drivers or unless `PnpDriverImageLoadPolicy & 2` overrides) directly inside `IopInitializeBootDrivers`. On Windows 11 Insider Preview Build 10.0.29712.1013, `wesp_elam.sys` is staged passively on disk (`WdBoot.sys` is the active ELAM service unless `wesp_elam` is registered). The producer registry callback at altitude `1000000` and the `wesp.sys` callback at altitude `1000001` are independent instruments on the same registry stream.

#### Local rule evaluation

`wesp_elam.sys` evaluates policy locally and is not a pure telemetry forwarder. The driver compiles in the full rule/filter/BDD stack: `RuleEngine::process_event_internal` in 14 monomorphs covering `BootDriverLoad` plus 13 registry operations, `FilterBdd::evaluate` over compiled predicate BDDs, `RuleTable`, `OrderGroupedRules`, and `ClientRules::update_rules`. Callbacks run through `EventDispatcher::enter` with per-thread tracking, resolve clients per event type under a shared lock, and build a notification on match. Predicates are content-comparison only; no signature verification exists in the driver. Direct calls run with at least `0x4000` bytes of stack, otherwise the driver trampolines through `KeExpandKernelStackAndCalloutEx`.

#### Initialization and teardown

Initialization refuses safe-mode boot before allocation, evaluates the feature kill-switch (feature identifier `54098957`), refuses on a pre-existing volatile `ElamMarker` key (`0xC0000510`). A `BootId` gap of 4 or more aborts with `0xC0000227`. There is no recovery-mode `0x35` branch. The `Policy` subtree opens read-only and its failure degrades without aborting. Callbacks, worker progress, and teardown block until the init flag reaches state `2`. `DriverEntry` assigns `DriverUnload`, creates registry state, allocates client, event, lookaside, tracker, and core state, creates and maps the queue section, conditionally loads persisted clients, registers the registry callback at altitude `1000000`, publishes state under rundown protection, spawns the single one-shot worker thread, registers the boot-driver callback, and returns success. Teardown is idempotent: boot-callback unregister, `\WespElamQueueDrained` signal with the queue frozen first, waits up to 120 seconds on `\WespBootDoneReadingElamQueue`, queue destroy, handle close, rundown release.

#### Queue fill policy

The section fills linearly until full. The cursor word advances monotonically with each committed record; no wrap, no eviction, and no blocking wait exist. An append that does not fit fails with `(33, 0xC0000023)` and rolls back the in-flight reservation. The append path deduplicates by `EventId` with FNV-1a-64 over the notification identity key: on a hit in the in-flight table it drops the incoming entry, retains the existing entry, and returns out-code `25` with `0xC0000017`.

#### Section and record layout

The section object name is exactly `\WespElamQueue` (the decompiler renders an adjacent `.rdata` literal as a `1000000` tail that is not part of the name). `ElamQueue::create` calls `ZwCreateSection` with `SECTION_ALL_ACCESS` (`0xF001F`), `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE` (`0x240`) attributes, `PAGE_READWRITE` page protection, `SEC_COMMIT` (`0x8000000`) allocation, and `MaximumSize = 0x4000000` (64 MiB). After mapping with `MmMapViewInSystemSpace`, the section header stores the size `0x4000000` in the first QWORD and `32` in the second QWORD. Records are contiguous and 8-aligned: an 80-byte header followed by 24-byte entries. Kind `0` carries a thread object, kind `1` a process object, kind `2` a registry key object, kind `3` a token object, and kind `4` a registry path Unicode blob. Class-1 boot-driver load records carry 4 `UNICODE_STRING` pointer/length pairs (image path, second path/registry string, two signer strings), DWORD flags, two pointer-plus-length hash/certificate blobs, and control fields; malformed strings are zeroed, not rejected.

#### Registry map

Registry state for both drivers lives under `\Registry\Machine\System\Wesp`. The `Policy` subtree opens read-only. `PersistedStore` holds `Clients`, `Rules`, `Collections`, and `EventQueues` as TLV `REG_BINARY` values whose version tag must be 0. The store `Version` dword must be 0. `boot_id` lives under `Boot`, not under `PersistedStore`. Each driver loads its own copy of persisted clients at its own `DriverEntry`.

#### Ownership and synchronization

Ownership uses reference-counted `Arc` instances (`Arc<EspElamState>`, `Arc<EspCore>`, client, rule, event-object, queue, and notification-entry Arcs) with weak back-references; no COM interfaces and no C++ vtables exist, and the only dynamic dispatch is `FnOnce` closure and formatting-trait slots. Module boundaries are `extern-C` (`DriverEntry`, callback routines, thread entry). All callback work runs on caller threads at `PASSIVE_LEVEL` with pushlocks and two rundown domains; no spinlocks, ERESOURCE locks, mutexes, or semaphores exist. Exactly one worker thread exists: it creates the four events, publishes slots, waits on `\WespStarted`, unregisters the registry callback, signals `\WespElamStoppedCmWatch`, and terminates.

#### Cross-driver contract

`wesp.sys` is the sole consumer: the NULL security descriptor plus kernel-handle attributes restrict openers to kernel mode, and no device object, IOCTL, or user-mode interface exists on either side. The contract is the shared section plus the four-event handshake plus the persisted-schema handoff, with no direct calls in either direction and no in-band version negotiation. The producer callback at altitude `1000000` and the consumer callback at altitude `1000001` are independent instruments with producer-first invocation order. Neither WESP driver links against or references `WdBoot` in either direction. The exposed surface is kernel-only: creation and signaling use owned handles, and the section has no user-mode mapping path.

### Early Launch Anti-Malware (ELAM) Synchronization

During boot, `wesp.sys` coordinates with early-launch drivers using a dedicated system thread:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Wesp as wesp.sys<br/>Boot Sync Thread
    participant Events as ntoskrnl.exe<br/>Kernel Event Subsystem
    participant Elam as wesp_elam.sys<br/>ELAM Producer
    participant Cm as ntoskrnl.exe<br/>Registry Subsystem<br/>(Cm Callbacks)

    rect rgb(240, 245, 255)
        Note over Elam,Events: wesp_elam.sys creates the section and the 4 events
        Note over Wesp,Cm: Stage 1: Event Synchronization Handshake
        Wesp->>Events: Open Named Events (4):<br/>\\WespStarted<br/>\\WespElamStoppedCmWatch<br/>\\WespElamQueueDrained<br/>\\WespBootDoneReadingElamQueue
        Wesp->>Events: Open Named Section:<br/>\\WespElamQueue
        Wesp->>Events: SetEvent(\\WespStarted)
        Events->>Elam: \\WespStarted Signaled
        Elam->>Events: SetEvent(\\WespElamStoppedCmWatch)
        Wesp->>Wesp: Store \\WespElamStoppedCmWatch handle for Cm callbacks (no thread wait)
        Elam->>Events: SetEvent(\\WespElamQueueDrained)
        Wesp->>Events: WaitForSingleObject(\\WespElamQueueDrained)
    end

    rect rgb(255, 250, 240)
        Note over Wesp,Cm: Stage 2: Registry Callback Unblocking
        Events->>Cm: Signal ELAM Watch Stopped
        Note over Cm: Registry callbacks were blocked in<br/>wait_for_elam_cm_stop().<br/>Barrier clears, Cm callbacks proceed.
    end

    rect rgb(240, 255, 245)
        Note over Wesp,Cm: Stage 3: Boot Queue Drainage & Remapping
        Elam->>Events: Populate \\WespElamQueue (Shared Section)
        Wesp->>Events: MmMapViewInSystemSpace(\\WespElamQueue)
        loop For Each Boot Event in Queue
            Wesp->>Wesp: Ingest ElamNotification
            Wesp->>Wesp: Map ElamEventObjectId to RemapEntry<br/>(SortedMap<ElamEventObjectId, RemapEntry>)
            Wesp->>Wesp: Enqueue Asynchronous Notifications<br/>for Connected Clients
        end
        Wesp->>Events: SetEvent(\\WespBootDoneReadingElamQueue)
        Wesp->>Wesp: Unmap Section & Terminate Sync Thread
    end
```

The boot synchronization thread sets `\WespStarted`, then executes its single wait on `\WespElamQueueDrained` before mapping the section. The `\WespElamStoppedCmWatch` handle is stored for registry callbacks and the thread does not wait on it. The producer signals `\WespElamStoppedCmWatch` with a set operation that leaves a sticky signaled state, so a consumer that opens the event after the signal still observes it. Partial open failure panics with an inconsistent-state message; total absence of all four events on the `wesp.sys` consumer side exits quietly with status `0` (the `wesp_elam.sys` producer thread creates rather than opens the events: any creation failure terminates with `0xC0000001`, success with `0`); section-open failure skips the drain block, still sets the done event, and terminates with status `0`. Once `\WespElamQueue` is mapped into system space, the driver ingests early-boot notifications and remaps boot-time identifiers into client-visible references via a sorted remapping vector (`SortedMap<ElamEventObjectId, RemapEntry>`). The producer is `wesp_elam.sys`: `ElamQueue::create` creates the 64MB `\WespElamQueue` section, its event thread creates the 4 named events, and its boot-driver and registry callbacks feed boot notifications. Both `WdBoot` images are refuted as `\WespElamQueue` producers (9 stub-only functions each, zero `\WespElamQueue` section or `\Wesp*` event references). As detailed above, `wesp_elam.sys` (`ID=63`) writes `BDCB_CLASSIFICATION` (`1 = KnownGoodImage`, `2 = BadImage`, `3 = BadCriticalImage`) into `BDCB_IMAGE_INFORMATION.Classification`, and `ntoskrnl.exe` `PnpDoPolicyCheck` (`ID=35893`) enforces the resulting load block inside `IopInitializeBootDrivers`. At append time the producer rejects a per-queue duplicate notification identifier: the queue-append routine hashes the incoming notification identifier and, on a hit in the in-flight table, drops the incoming entry with `0xC0000017` while the existing entry is retained.

The remap covers five object kinds: `0` thread, `1` process, `2` registry key object, `3` token, and `4` registry path (a Unicode string carried in the extra blob). A record with a kind of `5` or greater is never emitted by the producer (the producer switch panics on kind `5` and above with no error return); invalid-kind records are skipped consumer-side at drain. There is no image, file, or driver related-object kind; driver-load payloads remain inside the serialized record.

`\WespElamQueue` is opened and its boot-time event-object IDs are remapped inside `nt_types::system_thread::thread_entry`. This image has no symbol named `patch_event_object_ids`. The section is 64MB. The drain requires a header of at least 32 bytes, records of at least 80 bytes, and entries of 24 bytes. `wesp::server::TraceEventQueueClear` is telemetry only and is not part of the drain path.

There is no replay for late-connecting clients. The boot thread performs a single pass over the mapped queue and delivers each boot notification only to a client already registered with an openable event queue; otherwise the notification is freed and nothing is retained. Delivery to client event queues rejects duplicate `NotificationId` values; per-queue FIFO order and cross-queue ordering are not established.

The Configuration Manager callback (`CmRegisterCallbackEx`) monitors and enforces registry security policies.

### Intercepted Registry Classes

The single Configuration Manager callback maps `REG_NOTIFY_CLASS` values through a jump table with 31 implemented slots. The class numbering is the official `wdm.h` numbering; post-operation classes begin at 15 rather than interleaving with the pre-operation classes.

| Class                          | Name                                | Counter slot                                | Event                |
| ------------------------------ | ----------------------------------- | ------------------------------------------- | -------------------- |
| 0                              | `RegNtPreDeleteKey`                 | the active registry delete-key counter      | `RegDeleteKey`       |
| 1                              | `RegNtPreSetValueKey`               | the active registry set-value counter       | `RegSetValueKey`     |
| 2                              | `RegNtPreDeleteValueKey`            | the active registry delete-value counter    | `RegDeleteValueKey`  |
| 4                              | `RegNtPreRenameKey`                 | the active registry rename-key counter      | `RegRenameKey`       |
| 5                              | `RegNtPreEnumerateKey`              | the active registry enumerate-key counter   | `RegEnumKey`         |
| 6                              | `RegNtPreEnumerateValueKey`         | the active registry enumerate-value counter | `RegEnumValueKey`    |
| 7                              | `RegNtPreQueryKey`                  | the active registry query-key counter       | `RegQueryKey`        |
| 8                              | `RegNtPreQueryValueKey`             | the active registry query-value counter     | `RegQueryValueKey`   |
| 15, 16, 17, 19, 20, 21, 22, 23 | `RegNtPost*`                        | none                                        | post-operation pairs |
| 26                             | `RegNtPreCreateKeyEx`               | the create-key counter slot                 | `RegCreateKey`       |
| 27                             | `RegNtPostCreateKeyEx`              | none                                        | post                 |
| 28                             | `RegNtPreOpenKeyEx`                 | the active registry open-key counter        | `RegOpenKey`         |
| 29                             | `RegNtPostOpenKeyEx`                | none                                        | post                 |
| 32                             | `RegNtPreLoadKey`                   | the active registry load-key counter        | `RegLoadKey`         |
| 33                             | `RegNtPostLoadKey`                  | none                                        | post                 |
| 38                             | `RegNtPreSetKeySecurity`            | the active registry set-security counter    | `RegSetKeySecurity`  |
| 39                             | `RegNtPostSetKeySecurity`           | none                                        | post                 |
| 40                             | `RegNtCallbackObjectContextCleanup` | none                                        | context teardown     |
| 41                             | `RegNtPreRestoreKey`                | the active registry restore-key counter     | `RegRestoreKey`      |
| 42                             | `RegNtPostRestoreKey`               | none                                        | post                 |
| 43                             | `RegNtPreSaveKey`                   | the active registry save-key counter        | `RegSaveKey`         |
| 44                             | `RegNtPostSaveKey`                  | none                                        | post                 |
| 45                             | `RegNtPreReplaceKey`                | the active registry replace-key counter     | `RegReplaceKey`      |
| 46                             | `RegNtPostReplaceKey`               | none                                        | post                 |

`RegNtPreSetInformationKey` (3), `RegNtPreQueryMultipleValueKey` (9), the XP create and open classes (10 to 13), `RegNtPreKeyHandleClose` (14), and the flush classes (30 and 31) are not implemented. Classes 18 (post set-information), 24 (post query-multiple), 25 (post handle-close), 34 and 35 (unload pair), 36 and 37 (query-security pair), and 47 and 48 (query-key-name pair) are also not implemented. Create and open operations on modern Windows reach the callback through the Ex classes (26 to 29) only. Every pre-operation class also tests the wildcard in-flight event counter; post-operation classes do not re-check counters and consume their correlation record instead.

Create-key and open-key are not telemetry-only. After `process_rules<RegCreateKey>` or `process_rules<RegOpenKey>`, an action index in `0` through `4` selects the create-key disposition table (class 26) or the open-key disposition table (class 28) and the callback returns that `NTSTATUS`. All 15 pre-operation classes have a per-class 0 to 4 disposition table with a flag-guarded return. The deny model, runtime table contents, and the unmatched `7000` canary are documented in [Policy Enforcement, Disposition Tables, and Deny Flow](#policy-enforcement-disposition-tables-and-deny-flow) and [Operational Verification and Target Host Findings](#operational-verification-and-target-host-findings).

The category summary is:

- Key creation and opening: pre-operation and post-operation callbacks for `RegCreateKeyEx` and `RegOpenKeyEx`. Non-Ex variants are bypassed.
- Key deletion: `RegDeleteKey`.
- Value mutation: `RegSetValueKey` and `RegDeleteValueKey`.
- Key renaming: `RegRenameKey` and `RegReplaceKey`.
- Key enumeration: subkey and value enumeration (`RegEnumKey`, `RegEnumValueKey`).
- Security modification: `RegSetKeySecurity`, validating modified DACLs and SACLs.
- Key queries: `RegQueryKey` and `RegQueryValueKey`.
- Hive management: hive loading, saving, and restoration (`RegLoadKey`, `RegSaveKey`, `RegRestoreKey`).
- Object context cleanup: `RegNtCallbackObjectContextCleanup`, which destroys tracking context without generating a telemetry event.

### Registry Execution Frame

Each registry callback executes within a standardized execution frame:

1. **Arming Gate Check**: Verifies global boot state byte equals `2`.
2. **ELAM Barrier Check**: Executes `wait_for_elam_cm_stop`. The thread waits on an internal synchronization event until the ELAM boot thread signals that early boot watch is complete.
3. **Thread Registration**: Calls `EventDispatcher::enter` to record thread execution context.
4. **Path Materialization (create and open only)**: Cases 26 and 28 resolve target paths via `to_full_path_tuple`. If a relative path is supplied with a parent key handle, the driver queries `CmCallbackGetKeyObjectIDEx` to resolve the root key name, concatenating it with the relative subkey name. All other pre classes build object-based arguments (`RegistryKeyObjectArgument`).
5. **DOS to NT Path Normalization**: The driver performs no DOS-to-NT prefix mapping. No `HKEY_*` string exists in `wesp.sys`, neither path constructor performs prefix mapping, and kernel callbacks supply NT names natively.
6. **Security Descriptor Handling (lazy and class-specific)**: `query_security_descriptor` calls `ZwQuerySecurityObject` with `SecurityInformation 0xF`, retries up to 10 times on `STATUS_BUFFER_TOO_SMALL`, and runs lazily through `read_security_descriptor` on a freshly opened handle, not on the callback key handle. Callback-level `RtlValidRelativeSecurityDescriptor` calls exist only in cases 26, 27, 38, and 39 and validate caller-supplied descriptors from `Argument2`. Case 41 performs no query and no validation.
7. **Hive Restoration File Binding**: On `RegRestoreKey` and `RegSaveKey`, the driver references the target backup file handle using `ObReferenceObjectByHandle` with `IoFileObjectType`, packaging it into a `FileObjectArgument` to bind filesystem provenance to the registry event.

Case 40 skips the helper-form ELAM barrier and thread registration; it still executes the arming gate wait.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant Caller as External Process<br/>Caller Process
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
        Barrier->>Barrier: Wait readiness byte 2, stopped flag nonzero, wait CmWatch event
        Barrier-->>Driver: Barrier Cleared
        deactivate Barrier

        Driver->>Driver: EventDispatcher::enter()<br/>Register Thread in ThreadTracker

        Note over Driver: No to_full_path_tuple call, restore uses object-based arguments

        Driver->>Objects: ObReferenceObjectByHandle(<br/>  BackupFileHandle, IoFileObjectType<br/>)
        activate Objects
        Objects-->>Driver: Target Backup FileObject
        deactivate Objects
        Driver->>Driver: Package FileObjectArgument & RegistryKeyObjectArgument

        Driver->>Engine: Evaluate Rules for RegRestoreKey (telemetry enqueue runs inside rule processing)
        activate Engine
        Engine-->>Driver: Action index, if index is 0 to 4 return the restore-key disposition entry for the action index
        deactivate Engine

        Driver->>Driver: Insert Correlation Entry into CorrelationTable
        Driver-->>Cm: Return table NTSTATUS or STATUS_SUCCESS
        deactivate Driver
    end

    rect rgb(240, 255, 245)
        Cm->>Cm: Perform Hive Restoration I/O

        Cm->>Driver: cm::callback::registry_callback_wesp(<br/>  RegNtPostRestoreKey, Argument2<br/>)
        activate Driver
        Driver->>Driver: get_post_correlation() (Consume-Once)
        Driver->>Objects: ObReferenceObjectByHandle(<br/>  BackupFileHandle, IoFileObjectType<br/>)
        Driver->>Driver: Remove Thread Context from ThreadTracker
        Driver->>Engine: Evaluate Rules for RegRestoreKey (post)
        Driver-->>Cm: Return STATUS_SUCCESS (Post-Operation)
        deactivate Driver

        Cm-->>Caller: Success (Hive Restored)
        deactivate Cm
    end
```

## Event Object Identity and Argument Resolution

To prevent user-mode clients from relying on unstable kernel virtual addresses, WESP manages a dual-table object identity model.

### Universal Event Object Identification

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

### Reference Counting and Table Entry Lifecycle

The object identity table implements a dual-stage reference model:

- **Weak Table References**: Entries in secondary key tables hold weak references. A weak reference ensures key lookups succeed without preventing object reclamation if the underlying kernel resource closes.
- **Strong References**: Returned to callers via `ensure_object`. As long as at least one strong reference exists, the event object remains active and linked to its client context pins.
- **Strong Zero Transition**: When the strong reference counter falls to zero, the driver unlinks the key from secondary tables, disconnects associated client context keys, and releases references to the underlying native executive object (`PEPROCESS`, `PETHREAD`, `PFILE_OBJECT`).
- **Weak Zero Transition**: When all weak references clear, the entry allocation is returned to the non-paged pool.

### Thread Tracking and Correlation Infrastructure

The driver decouples pre-operation rule evaluation from post-operation processing via two dedicated tracking engines:

- **Current Thread Tracker (`ThreadTracker`)**: A 256-bucket open-addressed hash table keyed by the tuple `(ThreadId, ThreadCreateTime)` using FNV-1a hashing. Upon callback entry, `EventDispatcher::enter` registers the active thread. If the key is already present in the table, it returns an empty guard to prevent recursive re-entrancy. The creation timestamp check guarantees that if a thread identifier is recycled while processing an event, state collision cannot occur.
- **Pre/Post Correlation Table (`CorrelationTable`)**: `CorrelationTable::insert` copies a 192-byte payload and stores the 64-bit `EventId` in front of that copy. The lookup stride is 200 bytes. When pre-operation rules require post-operation telemetry, a correlation entry is inserted. To bound memory usage, the table implements a two-generation swap at 1,024 entries, retiring older entries. Post-operation lookups perform a consume-once removal.
- **Post-Operation Client Tracking (`PostOperationClientMap`)**: An open-addressed table mapping client GUIDs to active post-operation interest states. Clients lacking post-operation interest for a specific event (indicated by sentinel state 2) are skipped during post-callback dispatch.

WESP processes intercepted operations through a lazy argument resolution model that minimizes evaluation overhead.

### Lazy Resolution Architecture

When an executive callback fires, the driver does not immediately extract all object metadata. Instead, it constructs a lightweight event argument container holding borrowed pointers to kernel structures:

1. **Initial Borrow**: The callback captures native parameters (e.g., `PFLT_CALLBACK_DATA`, `FILE_OBJECT`, `IO_SECURITY_CONTEXT`).
2. **Identity Registration**: The argument resolves its identity through `ensure_event_object`, minting an `EventObjectId` if none exists.
3. **On-Demand Property Materialization**: Specific attributes (such as full paths, security descriptors, or process tokens) are materialized only when an active predicate rule queries that property.
4. **Result Packaging**: Accessors return a tagged result structure indicating whether the property is valid, uninitialized, or inaccessible, avoiding raw kernel null pointer dereferences.

The reference build includes a process-image attribution arm: `ProcessArgument::image_file` resolves a process's executable `FILE_OBJECT` through the `PsReferenceProcessFilePointer` import (function ID 3589) and wraps it in a `FileStreamArgument`. This arm feeds the process-chain builders (`collect_process_chain` and the per-event `NotificationBuilder_*::init_process_chain_*` methods), attaching the executable path, signing level, and file identity of each ancestor process to every event.

### Three-Level Filesystem Identity

Filesystem operations are categorized into three hierarchical argument types:

- **`FileObjectArgument`**: Represents the transient handle context. It captures the `FILE_OBJECT` pointer, associated minifilter instance, and the open flags word.
- **`FileStreamArgument`**: Represents an individual data stream within a file. It captures stream names, stream kinds, and alternate data streams (ADS).
- **`FileArgument`**: Represents the underlying physical file identity on disk. It captures the volume GUID and 128-bit file reference number (`FILE_ID_128`), ensuring rules match files across renames and handle closures.

### Create-Path Metadata Containers

For filesystem creation, the driver extracts specialized metadata wrappers:

- **`AccessStateInfo`**: Captures security context data. It validates the relative security descriptor, captures a single token with impersonation preference (the client token field, falling back to the primary token field), and copies remaining desired access rights.
- **`IoOperationInfo`**: Captures operational attributes, distinguishing IRP-based I/O from Fast I/O, recording I/O priority hints, and preserving driver requestor modes.
- **`RemoteClientInfo`**: Captures network client attributes during SMB/NFS opens. If a remote open is detected, it validates and stores the caller network SID and transport address. `RemoteClientInfo` carries no protocol-version field, so that sub-claim is unproven.

The comparand resolver mediates between predicate rules and runtime event properties. It translates requested field identifiers into typed comparison values across the 45 observed operational event types plus reserved codes (including event type 9000, reserved boot code).

### Core and Optional Resolver Arms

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
- **Optional Arms**:
  - `resolve_byte_range` is present for `KtmTransactionCommit` and `RegSaveKey`. It is absent for `ThreadTerminate` and `RegEnumKey`.
  - `resolve_ecp_list` is present for `KtmTransactionCommit` and `RegSaveKey`. It is absent for `ThreadStart` and `RegEnumValueKey`.
  - `resolve_ip_address` is present for `KtmTransactionCommit`, `ThreadStart`, `RegEnumKey`, and `RegRestoreKey`. It is absent for `ThreadTerminate`.

### Field Resolution Cache

To eliminate redundant extraction during complex rule evaluation, the resolver employs an open-addressed field cache (`FieldCache`):

- Keyed by a 32-bit field identifier combined with FNV-1a hashing.
- Memoizes derived objects. Process-structure and access-mask memoization holds in `fetch_process` and `cached_access_mask`; token and parent memoization is unenumerated.
- Field entries are consume-once within an evaluation cycle: the first fetch takes the entry, and a later same-field query re-materializes the value.

### Comparand Transformation Operations

Numeric comparands (`ESP_INTEGER_COMPARISON`, `56` bytes) and numeric context-key updates (`ESP_CONTEXT_KEY_UPDATE_TYPE_MODIFY = 5`) support sequential `16`-byte `ESP_NUMERICAL_TRANSFORM` operations (`{ +0 ESP_NUMERICAL_TRANSFORM_TYPE Type, +4 pad[4], +8 UINT64 Value }`). Public FFI enums in `esptypes.h` are 1-based (`1..9` and `1..11`), which `espclient.dll` (`ID=132`) translates to 0-based internal Rust discriminants (`0..8` and `0..10`) for `wesp.sys` (`ID=2705`):

- **Arithmetic Transform Operators (`ESP_NUMERICAL_TRANSFORM_TYPE` `1..5`, internal `0..4`)**: `1 = ADD` (internal `0`), `2 = SUBTRACT` (`1`), `3 = MULTIPLY` (`2`), `4 = DIVIDE` (`3`), and `5 = MODULO` (`4`). Arithmetic uses wrapping 64-bit semantics on overflow; `DIVIDE` and `MODULO` reject `Value == 0` at filter/context construction in `espclient.dll` (`ID=132`).
- **Bitwise Transform Operators (`ESP_NUMERICAL_TRANSFORM_TYPE` `6..9`, internal `5..8`)**: `6 = BITWISE_AND` (`5`), `7 = BITWISE_OR` (`6`), `8 = BITWISE_XOR` (`7`), and `9 = BITWISE_NOT` (`8`, unary complement where `Value` is ignored).
- **Integer Comparison Operators (`ESP_INTEGER_COMPARISON_TYPE` `1..11`, internal `0..10`)**: `1 = EQUALS` (`0`), `2 = NOT_EQUALS` (`1`), `3 = LESS_THAN` (`2`), `4 = LESS_THAN_OR_EQUALS` (`3`), `5 = GREATER_THAN` (`4`), `6 = GREATER_THAN_OR_EQUALS` (`5`), `7 = ARE_ALL_FLAGS_SET` (`6`, `(lhs & rhs) == rhs`), `8 = ARE_ALL_FLAGS_CLEAR` (`7`, `(lhs & rhs) == 0`), `9 = IS_ANY_FLAG_SET` (`8`, `(lhs & rhs) != 0`), `10 = IS_ANY_FLAG_CLEAR` (`9`, `(lhs & rhs) != rhs`), and `11 = IS_IN_COLLECTION` (`10`, membership in `ESP_COLLECTION_TYPE_INTEGER`); internal operator `11` handles inclusive port/address range comparisons.
- **Width Scaling**: Division and modulo operators in `wesp.sys` dynamically select 32-bit or 64-bit unsigned division paths based on operand magnitude.

# Security, Authentication, and Access Control

## Layered Caller Authentication and Authorization

The `wesp.sys` driver implements a seven-layer authorization model covering caller authentication at connect time and message authorization at dispatch time, plus thread attribution for administrative mutations:

- Layer 1: Code Integrity Query (8-byte system query, test-sign bit `0x2`), before the token walk.
- Layer 2: Token Security Attribute Verification (`WESP://Permission` on the primary token).
- Layer 3: Permission Tier Determination (Full Trust `2` vs Restricted Trust `1`), including the `0x4D564900` discriminator when test signing is off.
- Layer 4: Process Protection Audit, one byte, `(protection & 0xF7) == 0x31`, only for full trust with test signing off and a matching discriminator.
- Layer 5: Client Descriptor Validation (`ClientId` and `Altitude` uniqueness; `64`-client cap) and Altitude-Sorted Allowlist.
- Layer 6: Per-Message Capability Gate (Tier 0 Full vs Tier 1 Restricted vs Tier 2+ Denied with sentinel code `8`).
- Layer 7: Per-Property Query and Rule Restriction (`wesp.sys` `ID=2754` and `ID=2755`: Tier 1 callers may query and filter `141` of `143` standard properties, including all `Process:1..21` because `espclient.dll` `ID=362` maps both `Process:20` and `Process:21` to internal `tag = 20`; only `Process:22` `IS_WESP_CLIENT`, `Process:23` `IS_WESP_CLIENT_SELF`, and all `16` `0x80000000` `CONTEXT_KEY` IDs require Tier 0).
- Thread attribution (not an authorization layer): `register_trusted_thread` records the calling thread (object, creation timestamp, exit status) and binds a thread event object, so administrative mutations and registry persistence are attributable to a stable thread identity. It verifies the thread against nothing and denies nothing.

The seven layers compose into a five-gate chain that a connection traverses in order. The failure status identifies which gate rejected it.

| Gate | Check                                                                                                                                 | Failure                                                                                                 |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| A    | Port DACL (`FLT_PORT_ALL_ACCESS` for Administrators `S-1-5-32-544` and SYSTEM `S-1-5-18`) and mandatory integrity on `\EspFilterPort` | `0x80070005`                                                                                            |
| B    | Driver armed: the readiness flag reads 2                                                                                | `0xC0000022`                                                                                            |
| C    | Opcode parse and cookie mint                                                                                                          | `0xC000000D`, `0xC0000023`, or `0xC0000017` (allocation failure)                                        |
| D    | `WESP://Permission` claim plus PPL-antimalware or the CI test-sign fallback, then the allowlist lookup                                | `0xC0000022` (claim or PPL), `0x80070490` (allowlist miss)                                              |
| E    | Per-message cookie type, then the wire parser, then `verify_capabilities == 8`, then dispatch including the event-capability bitmask  | `0xC0000022` (capability), `0xC0000042` (wrong cookie), `0x80070006` (illegal kind on the admin handle) |

The discriminator is the field diagnostic. `0x80070005` means the port DACL refused before the allowlist was consulted. `0xC0000022` means the readiness flag is not armed, or the claim or PPL check failed. `0x80070490` means authentication passed and the client GUID was not registered.

`0x80070006` or `0xC0000042` means a valid handle was used with the wrong cookie type. Opcode 5 stops after gate C and does not enter gate D. The `0x8007xxxx` values are user-mode HRESULT layer values with driver-side anchors (`0x80070490` corresponds to `0xC0000225`; `0x80070006` corresponds to `0xC0000042`); no `0x8007xxxx` constant exists in driver code.

Gate A decomposes further. The port DACL is exactly `D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)`, constructed by `FltBuildDefaultSecurityDescriptor` with mask `0x1F0001` (`FLT_PORT_ALL_ACCESS`); neither `wesp.sys` nor `fltMgr.sys` constructs a SACL or label, and the live object is `\EspFilterPort` at the object-manager root. An 8-cell integrity/membership matrix measured on a real VM separates three gates: object-manager DACL (Administrators/SYSTEM only), default-Medium mandatory integrity (denial cutoff between Low and Medium, matching generic unlabeled-object behavior), and gate-A framing (`0x80070057` on empty input; on the opcode-5 path, claimless non-PPL calls succeed under testsigning). Owner/group is `O:BA G:SY` per the default-owner rule (owner bytes not directly read).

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
        Note over Caller,Auth: Test signing is already known
        alt Permission == 2 and test signing is off
            alt Discriminator == 0x4D564900
                Auth->>Token: One-byte protection query
                alt (byte and 0xF7) == 0x31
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
        Auth->>Policy: Commit Client Store (ZwCreateRegistryTransaction)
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
                Auth-->>Caller: STATUS_ACCESS_DENIED / STATUS_PRIVILEGE_NOT_HELD
            end
        end
    end
    rect rgb(240, 255, 245)
        Note over Auth,Token: Trusted-Thread Binding
        Auth->>Token: Bind Context to Active Thread<br/>(register_trusted_thread)
        Auth->>Auth: Attribute Transactions to Thread Identity
    end
```

### Decision Path Pseudocode

The two security-critical decision paths are pinned below as direct transliterations of the driver logic as implemented. They are normative: where prose and pseudocode disagree, the pseudocode wins.

```c
// Connect-time authentication (wesp::server::connect)
NTSTATUS OnConnect(port, context, connection):
    if (g_readiness_flag != 2)                       // readiness gate
        return STATUS_ACCESS_DENIED;                   // readiness flag not armed on this host

    test_sign = QueryCodeIntegrity();                // 8-byte query, bit 0x2, before the token walk
    token = PsReferencePrimaryToken(connecting_process);      // impersonation tokens bypassed
    attrs = QueryToken(token, TokenSecurityAttributes);       // information class 39
    attr  = find(attrs, name == "WESP://Permission");         // 34-byte compare, no terminator

    if (attr present and well-formed) {                // OCTET_STRING (0x10), >= 16 bytes, value tag == 1
        permission = attr.value.u32[1];
        if (permission == 2) {                             // full trust
            if (CodeIntegrityTestSignEnabled())        // class 0x67, bit 0x2, queried first
                tier = FULL_TRUST;                     // no discriminator, no PPL query
            else if (request_field != 0x4D564900)
                return STATUS_ACCESS_DENIED;           // no process query
            else {
                level = QueryProcess(1-byte protection); // class rendered as ProcessProtectionInformation
                if ((level & 0xF7) != 0x31)            // Antimalware signer, ProtectedLight, audit bit ignored
                    return STATUS_ACCESS_DENIED;       // query failure denies, no second test-sign check
                tier = FULL_TRUST;
            }
        } else if (permission == 1) {                  // restricted trust
            if (CodeIntegrityTestSignEnabled())
                tier = RESTRICTED;                     // no discriminator, no PPL query
            else if (request_field == 0x4D564900)
                return STATUS_ACCESS_DENIED;
            else
                tier = RESTRICTED;
        } else {
            return STATUS_INVALID_PARAMETER;           // test signing does not rescue this value
        }
    } else {
        if (!CodeIntegrityTestSignEnabled())           // laboratory fallback
            return STATUS_ACCESS_DENIED;
        tier = FULL_TRUST;                             // test signing admits full trust and does not call ZwQueryInformationProcess
    }

    ValidateDescriptor(guid, name, altitude);          // GUID not all-zero/all-0xFF; strings <= 0x100 chars
    InsertAllowlist(client, RtlCompareAltitudes);      // altitude collision -> reject
    PersistClient();                                   // transactional registry store
    return STATUS_SUCCESS;
```

```c
// Per-message capability gate (ClientMessage::verify_capabilities)
u8 VerifyCapabilities(client, msg):
    if (client.state.tier > 1)                         // tier byte is kernel state, not caller input
        return 1;                                      // tier 2 and above: never dispatched

    switch (msg.internal_discriminant) {               // tags 0-5 identity, 6 query, 7/8/9 control, 10 caps, 11-27 minus 3, 28 payload, 29/30 reserved
        case 1:  case 11:                              // event-object / client context key update
            return tier == 0 ? 8 : 6;
        case 3:                                        // event object reference creation
            return tier == 0 ? 8 : 7;
        case 14:                                       // create collection
            return (msg.selector_flags == 0 || tier == 0) ? 8 : 5;
        case 22:                                       // create event queue
            return (msg.selector_flags == 0 || tier == 0) ? 8 : 5;
        case 6:                                        // property query
            if (msg.query_variant == 15)
                return 8;                              // variant 15 is ungated
            return VerifyPropertyQuery(tier, msg);     // per-variant scans; the byte-array
                                                       // variant enforces property kinds 1..20
        default:
            return 8;
    }
// Dispatch proceeds only when the verifier returns exactly 8 (the permit sentinel).
// Any other value, including the deny codes 1, 5, 6, and 7, rejects the message
// with STATUS_ACCESS_DENIED.
```

Variant `15` is permitted by this gate at restricted tier but is not the event-capability query; its execute path returns `0xC000000D`. The capability query is wire kind `10`, handled by `case 7` after the remap.

### Token Security Attribute Verification (`WESP_CLAIMS_V1`)

When a connection arrives (`wesp.sys` `ClientManager::handle_connect_request`, `ID=3012`, `0x180303A8E..0x180303D9C`), `wesp.sys` obtains the primary token of the connecting process via `PsReferencePrimaryToken`. Thread impersonation tokens are bypassed to prevent privilege spoofing through temporary impersonation. The driver opens the primary token with `TOKEN_QUERY` access and queries information class `TokenSecurityAttributes` (information class `39`).

The driver walks the returned `TOKEN_SECURITY_ATTRIBUTE_V1` records, searching for an attribute whose name matches `WESP://Permission` (`17` UTF-16 code units, `34` bytes, compared without a NUL terminator). Official Microsoft documentation (`wesp-debug-process-tagging.md`) defines the `16`-byte payload as `WESP_CLAIMS_V1`:

- **Format**: `OCTET_STRING` (`TOKEN_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING`, code `0x10`), stamped with kernel claim flags `0x41` (`TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE (0x01) | TOKEN_SECURITY_ATTRIBUTE_SYSTEM (0x40)`) by CI policy and IFEO `WespPermissions`.
- **Value Count and Size**: Minimum `1` element, minimum octet length `16` bytes.
- **`+0 UINT32 Version`**: Must equal `1`.
- **`+4 UINT32 Permissions`**: `1` = Restricted (`Tier 1`), `2` = Full (`Tier 0` / MVI).
- **`+8 UINT32 DebugAttributes` and `+12 UINT32 Reserved`**: Set to `1` on IFEO debug-tagged tokens (`0` on retail CI tokens); ignored by `wesp.sys` `ID=3012` on Build `10.0.29712.1013`.

Connect-time validation in `29712.1013` reads the attribute name, `ValueType`, `ValueCount`, length, `Version`, and `Permissions` without reading `TOKEN_SECURITY_ATTRIBUTE_V1.Flags`, so child-process non-inheritance relies on the provisioner setting `TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE` (`0x01`, included in `0x41`).

### Permission Tier Determination and Retail `0x4D564900` Gate

The `Permissions` field at `+4` of `WESP_CLAIMS_V1` assigns the caller to an operational trust tier (`wesp.sys` `ID=3012`, `0x180303B20..0x180303B38`):

- **Retail Enforce Mode (`!testsigning`, `(CodeIntegrityOptions & 0x02) == 0`)**: Strictly enforces the biconditional `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` (`cmp Data1, 0x4D564900; setz cl; xor cl, al; jnz STATUS_ACCESS_DENIED`):
  - **Full Trust (`Permissions == 2`)**: Requires `ClientId.Data1 == 0x4D564900` (`"MVI\0"` in little-endian ASCII context) **and** Antimalware Protected Process Light (`(PsProtection & 0xF7) == 0x31`, admitting `0x31` and audit `0x39`); any other `Data1` or non-`AM-PPL` process returns `STATUS_ACCESS_DENIED` (`0xC0000022`).
  - **Restricted Trust (`Permissions == 1`)**: Forbids `ClientId.Data1 == 0x4D564900` (`STATUS_ACCESS_DENIED` if equal) and skips the `AM-PPL` check for any other non-zero `ClientId`.
- **Test-Signing Mode (`testsigning`, `(CodeIntegrityOptions & 0x02) != 0`)**: On Build `10.0.29712.1013`, `ID=3012` skips both the `0x4D564900` `ClientId.Data1` check and the `AM-PPL` check (`0x180303B20: jnz loc_180303D9C`). A token carrying `Permissions = 1` or `2` connects at that exact tier; an unattributed token connects directly at Full Trust (`Tier 0`).
- **Invalid `Permissions` Value**: Any `Permissions` value outside `{1, 2}` returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) regardless of `testsigning`.

| Capability Dimension | Tier 0 (`Permissions = 2` / Full, or `29712` `testsigning` unattributed) | Tier 1 (`Permissions = 1` / Restricted) |
| :--- | :--- | :--- |
| Altitude (`EspRegisterClient`) | Any valid arbitrary-precision decimal string (`1..256` chars; `MpRtp` uses `"328000"`) | Decimal range `320000..329998` (`wesp.sys` `ID=3005`) |
| Uniqueness & Capacity (`EspRegisterClient`) | Unique `ClientId` and `Altitude` (`ClientName` non-unique; `ID=3013`); `64` clients max (`ID=2980`) | Same (`ClientId.Data1 != 0x4D564900` on retail) |
| Rule actions (`ESP_RULE_ACTION`) | All `1..9` (`NOTIFY`, `NOTIFY_ON_COMPLETION`, `NO_NOTIFY`, `IGNORE`, `BLOCK`, `ALLOW`, `MATCH_SUBRULES`, `CONTINUE_MATCHING_NEXT_RULE`, `CONTINUE_MATCHING_NEXT_SUBRULE`) | `1..4`, `7..9` (`BLOCK = 5` and `ALLOW = 6` rejected with error `67` / `E_ACCESSDENIED`) |
| Event modifications (`ESP_EVENT_MODIFY`) | All `0..4` (`NONE`, `OB_CREATE_HANDLE`, `OB_DUPLICATE_HANDLE`, `FO_CREATE`, `FS_QUERY_OPEN_FILE`) | `0..2`, `4` (`FO_CREATE = 3` rejected with `E_ACCESSDENIED`) |
| Object references (`EspCreate*Reference*`) | All `17` reference-creation exports allowed (`Wire Tag 3`) | Rejected (`STATUS_ACCESS_DENIED`; notification `ESP_EVENT_OBJECT` views only) |
| Property filters & queries (`143` + `16` `CONTEXT_KEY`) | All `143` standard properties + `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` across all `16` families | `141` standard properties (`Process:1..21` all allowed; **only** `Process:22` `IS_WESP_CLIENT`, `Process:23` `IS_WESP_CLIENT_SELF`, and all `0x80000000` `CONTEXT_KEY` IDs denied in `ID=2754`, `ID=2755`) |
| Context key set / update / enumerate | Allowed (`64` keys per object, `1 = CLIENT_SESSION` or `2 = BOOT_SESSION` lifetime) | Set/update/query rejected across rules, direct APIs, and property queries |

### Process Protection Audit

Callers that reach the retail Full Trust protection query must satisfy Windows Protected Process Light (`AM-PPL`). The driver issues a 1-byte `ProcessProtectionInformation` query (`0x3D`) and requires `(protection & 0xF7) == 0x31` (`PsProtectedSignerAntimalware = 3`, `PsProtectedTypeProtectedLight = 1`, audit bit `0x08` ignored). A failed query returns `STATUS_ACCESS_DENIED` without consulting `testsigning` a second time.

### Code Integrity Fallback

`DriverEntry` does not query code integrity; the connect path (`ID=3012`) issues an 8-byte `ZwQuerySystemInformation(SystemCodeIntegrityInformation = 0x67)` query before walking the primary token and tests bit `0x02` (`CODEINTEGRITY_OPTION_TESTSIGN`). When `testsigning` is set on Build `10.0.29712.1013`, an unattributed token connects as Full Trust (`Tier 0`), and attributed tokens (`Permissions = 1` or `2`) skip the `0x4D564900` and `AM-PPL` checks (even when `CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED = 0x400` is simultaneously active).

### Client Descriptor Validation and Durable Allowlist

Following authentication, `ClientManager::register` (`ID=3013`) and `Rule::build` (`ID=2980`) enforce descriptor and store invariants:

- **Unique Identifier and Capacity**: `ClientId` must not be `GUID_NULL` or all `0xFF`; total registered clients cannot exceed `64`.
- **String Bounds and Uniqueness**: `ClientName` and `Altitude` are non-`NULL`, `1` to `256` UTF-16 characters (`0x100`). Uniqueness is enforced on `ClientId` and `Altitude` (`RtlCompareAltitudes`) only; `ClientName` is non-unique.
- **Durable Store**: Client identity and persisted rules/queues/collections are committed transactionally under `HKLM\SYSTEM\Wesp\PersistedStore` (`Clients`, `Rules`, `Collections`, `EventQueues` subkeys storing version-`0` TLV `REG_BINARY` blobs; `boot_id` lives separately under `HKLM\SYSTEM\Wesp\Boot`).

### Per-Message Capability Gate and Post-Connect Escalation Barrier

Every `FilterSendMessage` request on Role 1 is filtered through `ClientMessage::verify_capabilities` switching on the internal message discriminant:

- **Tier 0 (`Full`)**: Authorized for all Role 1 message operations (`sentinel == 8`).
- **Tier 1 (`Restricted`)**: Denied sensitive operations:
  - Event-object context key updates (`wire tag 1` / discriminant `1`) and client context key updates (`wire tag 14` / discriminant `11`): Rejected (`code 6`).
  - Event object reference creation (`wire tag 3` / discriminant `3`): Rejected (`code 7`).
  - Persisted/flagged collection or queue creation (`wire tags 17, 25` / discriminants `14, 22` when `selector_flags != 0`): Rejected (`code 5`).
  - Property queries (`wire tag 6`): Delegated to `CapabilityTier::verify_property_query` (`ID=2755`).
- **Tier 2 and Above (Disconnected / Unregistering)**: All operations denied (`code 1`).

Dispatch proceeds only when `verify_capabilities` returns `8`; otherwise the dispatcher frees decoded heap structures and returns `STATUS_ACCESS_DENIED` (`0xC0000022`).

### Per-Property Query and Rule Restriction (`Process:1..21` Tier 1 Parity)

In `espclient.dll`, `ProcessPropertyQuery::new` (`ID=362`) maps FFI `Process:20` (`ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH`) to internal `{tag = 20, fmt = 0}` and FFI `Process:21` (`ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH`) to internal `{tag = 20, fmt = 1}`, shifting FFI `Process:22` (`IS_WESP_CLIENT`) to `tag = 21`, FFI `Process:23` (`IS_WESP_CLIENT_SELF`) to `tag = 22`, and `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`0x80000000 | key`) to `tag = 0`. In `wesp.sys`, both `CapabilityTier::verify_property_query` (`ID=2755`, `(uint8_t)(tag - 21) < 0xEC`) and `CapabilityTier::thread_has_restricted_property` (`ID=2754`, scanning embedded `ESP_PROCESS_CONFIG` / `ESP_THREAD_CONFIG` property arrays for `(uint32_t)(tag - 21) < 0xFFFFFFEC`) pass whenever `1 <= tag <= 20` and reject only `tag == 0` (`CONTEXT_KEY`) or `tag >= 21` (FFI `Process:22` and `Process:23`). Consequently, Tier 1 clients have full access to `Process:1..21` (including both NT and DOS process image paths) and `141` of the `143` standard properties across all `16` families; **only** `Process:22`, `Process:23`, and all `16` `0x80000000` context-key macros require Tier 0.

### Trusted-Thread Binding

For administrative mutations and registry persistence, the driver binds operations to identified execution threads using `register_trusted_thread`. The driver resolves the calling thread object, captures its creation timestamp and exit status, and creates an associated thread event object. Registration verifies the thread against nothing and denies nothing; it is attribution rather than authorization.

### Privilege Requirements for Token Stamping

Because `WESP://Permission` is a token security attribute, user-mode applications cannot stamp it onto a token via `NtSetInformationToken` (`TokenSecurityAttributes = 39`) without `SeTcbPrivilege`:

- **Administrator Context (without `SeTcbPrivilege`)**: Returns `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`).
- **`NT AUTHORITY\SYSTEM` Context (with `SeTcbPrivilege`)**: Succeeds (`STATUS_SUCCESS`).

### Three Meanings of Capability

The platform enforces three distinct mechanisms termed capabilities: connection capabilities, event capabilities, and filtering capabilities.

| Term | Gate | Scope Determined |
| :--- | :--- | :--- |
| Connect or session capability | Claim and tier check at connect (Gates A through D) | Which cookie types and wire message kinds the caller process may invoke |
| Event capability (`ESP_EVENT_CAPABILITIES`) | 12-byte `{type, caps, extra}` `.rdata` record intersected with client tier (`EspGetEventCapabilities`, wire kind `10`) | Which actions (`0x01 = MONITOR`, `0x02 = BLOCK`, `0x04 = ALLOW`, `0x08 = NOTIFY_ON_COMPLETION`, `0x10 = MODIFY`) an event supports for that client |
| Filtering capability (Filter Manager sense) | `FLT_REGISTRATION` at boot | Which IRP major functions the minifilter intercepts |

The first two are enforced on `\EspFilterPort`. The third is an install-time Filter Manager registration contract.

## Trust Boundaries, Attack Vantages, and Capability Model

The authorization model defines five hard trust boundaries separating caller processes, port channels, kernel parsers, durable registry state, and asynchronous notification consumers.

### Boundary Inventory

- **Boundary 1: Process to Port**. Any local process can attempt `FilterConnectCommunicationPort` on `\EspFilterPort`. The port DACL restricts openers to `Administrators` and `SYSTEM` at Medium+ integrity, and the connect callback queries code integrity, `WESP://Permission`, `0x4D564900`, and `AM-PPL`.
- **Boundary 2: Connection to Message Dispatch**. Every `FilterSendMessage` request passes `verify_capabilities`, requiring sentinel `8` based on kernel-held session tier state.
- **Boundary 3: User Buffers to Kernel Parsers**. Request buffers are probed via `ProbeForRead`, checked with overflow-safe arithmetic (`is_mul_ok`), copied into kernel memory, and validated via `zerocopy` `is_bit_valid` predicates.
- **Boundary 4: Session to Durable State**. Registry persistence executes inside KTM transactions under `SYSTEM`-only DACLs (`HKLM\SYSTEM\Wesp\PersistedStore`), enforcing `64`-client and altitude-uniqueness invariants.
- **Boundary 5: Driver to Consumer (Reverse Direction)**. `FltSendMessage` uses no synchronous reply channel and `FilterReplyMessage` is absent; user-mode consumers cannot stall kernel I/O.

### Vantage Analysis

| Attacker Position | Reachable Surface | Governing Checks | Residual Capability |
| :--- | :--- | :--- | :--- |
| Unprivileged local process, retail host | Port connect attempt only | Port DACL (`BA` / `SY` only) refuses before driver callback | None (`0x80070005`) |
| Administrator without `SeTcbPrivilege`, retail host | Opcode 5 read-only client discovery | Cannot self-stamp `WESP://Permission` (`0xC0000061`); lacks Artifact Signing EKU | Read-only client enumeration (`Kinds 7, 8, 9`); session/register denied |
| Test-signed `/INTEGRITYCHECK` process with IFEO `WespPermissions` (`.9818+`) or `testsigning` (`29712.1013`) | Tier 1 or Tier 0 surface | Requires Secure Boot off and `testsigning` on (plus HVCI off for `.9818+` IFEO hook) | Full laboratory control matching assigned `Permissions` tier |
| Restricted-tier client (`Permissions = 1`, non-PPL) | Role 1 monitoring and non-FO-create modify | `BLOCK` (`5`), `ALLOW` (`6`), `FO_CREATE` modify (`3`), references, context keys, and `Process:22,23` denied | Monitoring rules, `OB_*` / `FS_QUERY_OPEN_FILE` modify, collections, `141` standard property queries |
| Full-trust client (`Permissions = 2` + `0x4D564900` + `AM-PPL`) | Complete WESP API surface | Sentinel gate and fail-closed `zerocopy` / `EventConfig` validation | Full enforcement (`33` `BLOCK` events, `ALLOW`, `FO_CREATE` modify), object references, context keys, all `143` + `CONTEXT_KEY` properties |

### Design Observations

- **Load arming and connect authentication use independent checks.** `DriverEntry` checks safe mode and Velocity feature `54098957` (`(flags & 0x30) == 0x10` aborts with `0xC00000BB`), whereas `ID=3012` queries `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`) on each connect.
- **Session connect requires prior registration.** `EspConnectClient` (Opcode 3) performs `find_by_id` and returns `STATUS_NOT_FOUND` (`0xC0000225` / `0x80070490`) for unregistered GUIDs, distinct from `STATUS_ACCESS_DENIED` (`0xC0000022` / `0x80070005`) on credential failure.
- **Onboarding skew between `.9818+` and `29712.1013`.** October 2026 (`10D`, `.9818+`) builds provision `WESP_CLAIMS_V1` via retail CI policy `{60fd87f8-4593-44a0-91b0-2e0da022f248}` or IFEO `WespPermissions`, whereas Build `10.0.29712.1013` relies on its `testsigning` Tier 0 fallback or `SYSTEM` `NtSetInformationToken` stamping.
- **Enforcement never waits on user mode.** Omitting `FilterReplyMessage` and pended I/O completion eliminates user-mode hang and paging-deadlock hazards; all enforcement compiles ahead of time into in-kernel ROBDD graphs (`100,000`-node cap in `wesp.sys` `ID=3150`).
- **Telemetry loss is preferred over I/O backpressure.** Queue saturation drops notifications with `STATUS_QUOTA_EXCEEDED` (`0xC0000044`) and signals `ESP_EVENT_QUEUE_STATE_FULL` (`1`) rather than stalling monitored threads.
- **Unexposed internal wire actions (`SoftBlock` and `ForceAllow`).** Alongside the `9` public `ESP_RULE_ACTION` values (`1..9`), `wesp.sys` `RuleAction::from_incoming` (`ID=2975`) contains internal wire arms for `SoftBlock` and in-memory `ForceAllow` (wire selector `9`, internal discriminant `11`, which panics in `Rule::to_persisted` if persisted); neither is exposed by `espclient.dll` `EspRsCreateRule` (`ID=202`).
- **`0x4D564900` is `ClientId.Data1`.** Under retail (`!testsigning`), `ID=3012` enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`.

# Rule Engine and In-Kernel Policy Enforcement

## Rule, Filter, and ROBDD Decision Engine

The WESP rule engine compiles high-level security policies into in-kernel evaluation structures designed for deterministic execution times.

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
        App->>Client: EspCreateFilter(Type, Comparison, Comparand)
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
        Driver->>Driver: Ingest RuleUpdate Records
        Driver->>Driver: RuleTable::insert(RuleGuid, Replace)
        Driver->>Driver: finalize_subrules() (Resolve Subrule Hierarchy)
        Driver->>Driver: OrderGroupedRules::insert_or_replace(OrderKey)
        Driver->>Driver: Update Per-Event Type Client Counters (0-46)
        Driver->>Store: Persist Rules to Registry (ZwCreateRegistryTransaction)
        Driver-->>Port: Success (0-byte reply)
        deactivate Driver
        Port-->>Client: Success
        deactivate Port
        Client-->>App: Rules Active in Kernel
        deactivate Client
    end
```

### Rule Definition and Action Model

Each rule in `espclient.h` and `esptypes.h` is constructed in user mode via `EspCreateRule(const ESP_RULE_DESCRIPTOR* RuleDescriptor, ESP_RULE* Rule)` (`espclient.dll` `EspRsCreateRule`, `ID=202`) from a `1,128`-byte (`0x468`-byte) `ESP_RULE_DESCRIPTOR` structure:

| Byte Offset | Size | Official `ESP_RULE_DESCRIPTOR` Field | Official Type | Verified Binary and SDK Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `+0` | `16`B | `RuleId` | `GUID` | Rule identifier; `GUID_NULL` instructs `espclient.dll` to generate a random `GUID`. |
| `+16` | `8`B | `OrderGroup` | `UINT64` | Intra-client ascending evaluation precedence (lower `OrderGroup` evaluates first; order within an identical `OrderGroup` is unspecified; ignored on subrules). |
| `+24` | `4`B | `Lifetime` | `ESP_RULE_LIFETIME` | `1 = ESP_RULE_LIFETIME_CLIENT_SESSION` (removed on client disconnect), `2 = ESP_RULE_LIFETIME_BOOT_SESSION` (survives disconnect until reboot), `3 = ESP_RULE_LIFETIME_PERSISTED` (survives reboot), `4 = ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` (persisted plus ELAM early-boot active; restricted to `7000..7014` without file configs and `9000` with a persisted queue). Value `0` fails in `EspRsCreateRule` with error tag `91` (`0x80070057`). |
| `+28` | `4`B | `RuleFlags` | `ESP_RULE_FLAGS` | Bitmask: `0x0 = ESP_RULE_FLAGS_NONE`, `0x1 = ESP_RULE_FLAGS_DISABLED` (installed in disabled state), `0x2 = ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION` (arms `PostOperationClientMap` on pre-operation match so a completion rule of the same client can fire). |
| `+32` | `4`B | `EventType` | `ESP_EVENT_TYPE` | Sparse active event ID (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`); bytes `+36..+39` are `4` bytes of alignment padding. |
| `+40` | `64`B | `RuleConfig.EventConfig` | `ESP_EVENT_CONFIG` | `+40 EventObjectConfig` (`40`B: `+40 Filter`, `+48 ContextConfig` [`16`B], `+64 IncludeInNotification`, `+68 BindingsCount`, `+72 Bindings`), `+80 PropertiesCount`, `+88 Properties`, `+96 EventTypeConfig` (`const void*` to `ESP_<EVENT>_CONFIG` or `NULL`). |
| `+104` | `56`B | `RuleConfig.ClientConfig` | `ESP_CLIENT_CONFIG` | `+104 Filter`, `+112 ContextConfig` (`16`B), `+128 PropertiesCount`, `+136 Properties`, `+144 BindingsCount`, `+152 Bindings`. |
| `+160` | `520`B | `RuleConfig.CurrentThreadConfig` | `ESP_THREAD_CONFIG` | Configuration and filter over `PsGetCurrentThread`. |
| `+680` | `392`B | `RuleConfig.CurrentProcessConfig` | `ESP_PROCESS_CONFIG` | Configuration and filter over `PsGetCurrentProcess`. |
| `+1072` | `16`B | `RuleConfig.ExtensionsCount` / `Extensions` | `UINT32` + `const ESP_RULE_CONFIG_EXTENSION*` | Reserved rule-configuration extension array (`ESP_RULE_CONFIG_EXTENSION_TYPE_NONE = 0`); `EspRsCreateRule` requires `ExtensionsCount == 0` and `Extensions == NULL` (rejecting non-empty arrays with tag `90`). |
| `+1088` | `16`B | `EventModify` | `ESP_EVENT_MODIFY` | `+1088 Type` (`ESP_EVENT_MODIFY_TYPE` `0..4`), `+1092 DataSize` (`UINT32`), `+1096 Data` (`const void*`). |
| `+1104` | `4`B | `Action` | `ESP_RULE_ACTION` | Public action selector `1..9` (`0` and `>= 10` rejected with tags `90` and `88`); bytes `+1108..+1111` are `4` bytes of alignment padding. |
| `+1112` | `16`B | `u` | Action union | Action-dependent tail across `+1112..+1127` (`Notify`, `NotifyOnCompletion`, `Allow`, `Block`, or `MatchSubrules`). |

The `9` public `ESP_RULE_ACTION` enumerators (`1..9` in `esptypes.h`) and the kernel-internal wire selector `9` (`ForceAllow` in `wesp.sys` `RuleAction::from_incoming`, `ID=2823`) map across FFI, wire, and in-kernel state as follows:

| Public `ESP_RULE_ACTION` | Wire Tag | Kernel Variant | Descriptor Tail `u` (`+1112..+1127`) | Required Capability / Tier | Operational Semantics |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `1 = ESP_RULE_ACTION_NOTIFY` | `0` | `2` | `+1112 u.Notify.AsyncEventQueue` (non-`NULL`) | `MONITOR` (`0x01`), Tier 0/1 | Enqueues an asynchronous notification on `AsyncEventQueue`, applies `EventModify` and context updates, and stops top-level rule evaluation for the current client. |
| `2 = ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `1` | `3` | `+1112 u.NotifyOnCompletion.AsyncEventQueue` (non-`NULL`) | `NOTIFY_ON_COMPLETION` (`0x08`), Tier 0/1 | Fires at post-operation completion only if a pre-operation rule of the **same client** matched the operation with `RuleFlags` bit `0x2` (`ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION`) set in `PostOperationClientMap`. |
| `3 = ESP_RULE_ACTION_NO_NOTIFY` | `2` | `4` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Applies context-key updates, property bindings, and `EventModify` without enqueuing a notification, then ends top-level evaluation for the current client. |
| `4 = ESP_RULE_ACTION_IGNORE` | `5` | `7` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Terminates evaluation immediately for the current client with **no** notification, **no** context-key updates, and **no** completion arming (used for trusted-process exclusions). |
| `5 = ESP_RULE_ACTION_BLOCK` | `3` | `5` | `+1112 u.Block.Reason` (`1..5`), `+1120 u.Block.AsyncEventQueue` (optional) | `BLOCK` (`0x02`), Tier 0 (`Full`) | Blocks the operation in-kernel (`Reason 1..3` on runtime events; `Reason 4..5` on `9000`), optionally enqueues a block notification when `AsyncEventQueue != NULL`, skips `EventModify`, and stops evaluation across **all** clients. |
| `6 = ESP_RULE_ACTION_ALLOW` | `4` | `6` | `+1112 u.Allow.AsyncEventQueue` (optional) | `ALLOW` (`0x04`), Tier 0 (`Full`) | Explicitly exempts the operation from blocking by subsequent rules of the **current client** (lower-altitude clients still evaluate and may block), with optional notification on `AsyncEventQueue`. MSDN scopes `ALLOW` to `9000`, whereas Build `29712.1013` `wesp.sys` (`ID=2975`) omits the `0x04` check and accepts `ALLOW` across all `46` events at Tier 0. |
| `7 = ESP_RULE_ACTION_MATCH_SUBRULES` | `7` | `0` | `+1112 u.MatchSubrules.SubrulesCount` (`>= 1`), `+1120 u.MatchSubrules.Subrules` (`const ESP_RULE*`) | `MONITOR` (`0x01`), Tier 0/1 | Evaluates child `Subrules` in array order (`SubrulesCount == 0` fails in `espclient.dll` `ID=288`). Subrules must share `EventType` with the parent, cannot be submitted as top-level `ADD` rules, and finalize in `wesp.sys` via `RuleTable::finalize_subrules`. |
| `8 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `6` | `8` | Unused (non-queue in `ID=202` and `ID=2975`) | `MONITOR` (`0x01`), Tier 0/1 | Applies context-key updates, property bindings, `EventModify`, and `0x2` completion opt-in without taking a queue handle, then continues evaluating subsequent top-level rules of the same client. |
| `9 = ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `8` | `10` | Unused | `MONITOR` (`0x01`), Tier 0/1 | Valid only inside a child subrule (top-level rules with `Action = 9` fail in `wesp.sys` with `0xC0040023`); applies context updates and continues to the next sibling in the parent `Subrules` array. |
| *(Internal unexposed `ForceAllow`)* | `9` | `11` | Kernel-internal only | Tier 0 (`Full`) | Unreachable through `EspCreateRule` (`Action <= 9` cap); `Rule::to_persisted` panics on variant `11`, preventing registry persistence. |

Official `ESP_BLOCK_REASON` values at `u.Block.Reason` (`+1112`, `1`-based in `esptypes.h` and decremented to `0`-based indices `0..4` on the wire) partition by event family (`wesp.sys` `RuleAction::from_incoming`, `ID=2823`):

- `1 = ESP_BLOCK_REASON_VIRUS_INFECTED` (wire index `0`, `STATUS_VIRUS_INFECTED` `0xC0000906`): runtime `0x02` events (`!= 9000`).
- `2 = ESP_BLOCK_REASON_ACCESS_DENIED` (wire index `1`, `STATUS_ACCESS_DENIED` `0xC0000022`): runtime `0x02` events (`!= 9000`).
- `3 = ESP_BLOCK_REASON_NOT_FOUND` (wire index `2`, `STATUS_NOT_FOUND` `0xC0000225`): runtime `0x02` events (`!= 9000`).
- `4 = ESP_BLOCK_REASON_BAD_IMAGE` (wire index `3`, `BDCB_CLASSIFICATION = 2` `BdCbClassificationBadImage` on `9000`): valid **only** on `9000` (`ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`).
- `5 = ESP_BLOCK_REASON_BAD_IMAGE_BOOT_CRITICAL` (wire index `4`, blocks even boot-critical drivers on `9000`): valid **only** on `9000` (`ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`). Passing `Reason` `4..5` on non-`9000` events or `1..3` on `9000` fails in `RuleAction::from_incoming` with error tag `46`.

### Functional Filter Type Space (Types 1 to 18)

`espclient.h` (`wesp-filter-creation.md`) declares **22** filter functions: `EspCloseFilter`, **4** boolean combinators (`EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `EspCreateNotFilter`), **1** untyped value-filter constructor `EspCreateFilter(ComparisonType, Comparison, &Filter)`, and **16** typed object-property constructors `EspCreate<Object>Filter(PropertyId, ComparisonType, Comparison, &Filter)`. Internally, `Esp::Details::CreateFilterInternal` maps 18 public filter-type numbers (`1..18`) onto 18 FFI descriptor kinds (`1..18`) consumed by `espclient_rs::filter::Filter::new`:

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
| `13` | *(Unexported in `espclient.dll`)* | `13` | Internal `network::NetworkConnectionFilterDescriptor` (`try_from_bytes` present; no `EspCreateNetworkFilter` export) |
| `14` | `EspCreateDesktopFilter` | `14` | `Desktop` (`ESP_DESKTOP_PROPERTY_ID`, 1 property + `CONTEXT_KEY`) |
| `15` | `EspCreateKtmTransactionFilter` | `15` | `KtmTransaction` (`ESP_KTM_TRANSACTION_PROPERTY_ID`, 3 properties + `CONTEXT_KEY`) |
| `16` | `EspCreatePipeFilter` | `16` | `Pipe` (`ESP_PIPE_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `17` | `EspCreateMailslotFilter` | `17` | `Mailslot` (`ESP_MAILSLOT_PROPERTY_ID`, 2 properties + `CONTEXT_KEY`) |
| `18` | `EspCreateTokenFilter` | `18` | `Token` (`ESP_TOKEN_PROPERTY_ID`, 12 properties + `CONTEXT_KEY`; `Token:1` returns `E_NOTIMPL` `0x80004001` as a filter) |

Public filter types `1`, `3`, `6`, `7`, and `8` permute into FFI descriptor kinds `3`, `1`, `7`, `8`, and `6`, while all other filter types maintain identity mapping. Note that inside `EspFilterSchema.h`, untyped `EspCreateFilter` corresponds to `FFI 3` and `EspCreateEventFilter` corresponds to `FFI 1` (tagged `FFI 3` vs typed `Event` in caller schema tables); `ESP_COMPARISON_TYPE_PATH` (`14`) is accepted **strictly** on untyped `EspCreateFilter` (`PropertyId == 0`) for `ESP_PATH_CONFIG` fields and never on typed object-property constructors, whereas `ESP_COMPARISON_TYPE_CONTEXT_KEY` (`1`) requires a typed `EspCreate<Object>Filter` call with `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` (`0x80000000U | (UINT32)(UINT16)(key)`) and is rejected on `EspCreateFilter`.

### Complete 18-Variant `ESP_COMPARISON_TYPE` Reference

Every `ESP_COMPARISON_TYPE` discriminant (`1..18` in `esptypes.h` and `wesp-filter-comparison-types.md`) matches `espclient.dll` `ComparisonFilterDescriptor::try_from_bytes` (`ID=142`) in exact discriminant order, field layout, and byte size:

| ID | Official `ESP_COMPARISON_TYPE` | Official Struct (`esptypes.h`) | `sizeof` | Verified Field Offsets, Operators, and Binary Constraints (`espclient.dll` `ID=113..146`, `wesp.sys` `ID=2695..2710`) |
| :---: | :--- | :--- | :---: | :--- |
| `1` | `CONTEXT_KEY` | `ESP_CONTEXT_KEY_COMPARISON` | `64`B | `+0 ComparisonType`: `1 = KEY_EXISTS`, `2 = KEY_NOT_FOUND`, `3 = INTEGER` (`+8..+63`), `4 = STRING` (`+8..+39`), `5 = BINARY` (`+8..+55`). Requires `PropertyId = 0x80000000 \| key` on a typed `EspCreate<Object>Filter` call; rejected on Tier 1 clients (`0x80070057`). |
| `2` | `BOOL` | `ESP_BOOL_COMPARISON` | `16`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`); `+4 ESP_VALUE_SOURCE_TYPE SourceType` (`1 = RAW` `BOOL` at `+8`, `2 = BINDING_KEY` `UINT64` at `+8`). |
| `3` | `INTEGER` | `ESP_INTEGER_COMPARISON` | `56`B | `+0 ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = LESS_THAN`, `4 = LESS_THAN_OR_EQUALS`, `5 = GREATER_THAN`, `6 = GREATER_THAN_OR_EQUALS`, `7 = ARE_ALL_FLAGS_SET` (`(lhs & rhs) == rhs`), `8 = ARE_ALL_FLAGS_CLEAR` (`(lhs & rhs) == 0`), `9 = IS_ANY_FLAG_SET` (`(lhs & rhs) != 0`), `10 = IS_ANY_FLAG_CLEAR` (`(lhs & rhs) != rhs`), `11 = IS_IN_COLLECTION`. `+8..+23 ESP_NUMERICAL_TRANSFORM_LIST LhsTransformList`; `+24`: `ESP_COLLECTION` (`INTEGER=1`, for `11`) or `ESP_INTEGER_VALUE_SOURCE` (`+24 SourceType`, `+32..+47 TransformList`, `+48 Raw/BindingKey`). |
| `4` | `STRING` | `ESP_STRING_COMPARISON` | `32`B | `+0 ComparisonType`: `1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION`. `+8`: `ESP_COLLECTION` (`STRING=2`, for `4`) or `ESP_STRING_VALUE_SOURCE` (`+8 SourceType`, **`+12 BOOL CaseSensitive`** [`1` = case-sensitive, `0` = case-insensitive], `+16..+31 ESP_UNICODE_STRING Raw` or `UINT64 BindingKey`). |
| `5` | `STRING_LIST` | `ESP_STRING_LIST_COMPARISON` | `40`B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+39 ESP_STRING_COMPARISON String`. |
| `6` | `BINARY` | `ESP_BINARY_COMPARISON` | `48`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = IS_IN_COLLECTION`); `+4 UINT32 LhsOffset`; `+8 UINT32 LhsLength` (`0` = to end); `+16`: `ESP_COLLECTION` (`BINARY=3`, for `3`) or `ESP_BINARY_VALUE_SOURCE` (`+16 SourceType`, `+20 Offset`, `+24 Length`, `+32..+47 ESP_BUFFER Raw` or `UINT64 BindingKey`). |
| `7` | `EA_LIST` | `ESP_EA_LIST_COMPARISON` | `104`B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON EaName`; `+56..+103 ESP_BINARY_COMPARISON EaValue`. |
| `8` | `ECP_LIST` | `ESP_ECP_LIST_COMPARISON` | `120`B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON Ecp` (`16`-byte `GUID`); `+56..+71 ESP_BOOL_COMPARISON IsFromUserMode`; `+72..+119 ESP_BINARY_COMPARISON Contents`. |
| `9` | `BYTE_RANGE` | `ESP_BYTE_RANGE_COMPARISON` | `24`B | `+0 ComparisonType`: `1 = SUBSET` (`LHS` subset of `RHS`), `2 = INTERSECTING`, `3 = DISJOINT`; `+8 UINT64 Offset`; `+16 UINT64 Length` (`> 0`, no `u64` overflow). |
| `10` | `REG_DATA` | `ESP_REG_DATA_COMPARISON` | `64`B | `+0 ComparisonType`: `1 = INTEGER` (`+8..+63`), `2 = STRING` (`+8..+39`), `3 = BINARY` (`+8..+55`). |
| `11` | `SID` | `ESP_SID_COMPARISON` | `16`B | `+0 ComparisonType` (`1 = EQUALS`, `2 = NOT_EQUALS`); `+4 ESP_SID_FORMAT Format`: `1 = BINDING_KEY` (`UINT64` at `+8`), `2 = RAW` (`const SID*` at `+8`), `3 = SDDL` (`PCWSTR` at `+8`, parsed via `ConvertStringSidToSidW`). |
| `12` | `TOKEN_GROUPS` | `ESP_TOKEN_GROUPS_COMPARISON` | `80`B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+23 ESP_SID_COMPARISON SidComparison`; `+24..+79 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `13` | `TOKEN_PRIVILEGES` | `ESP_TOKEN_PRIVILEGES_COMPARISON` | `112`B | `+0 ComparisonType`: **`1 = CONTAINS`**, **`2 = DOES_NOT_CONTAIN`**; `+8..+55 ESP_BINARY_COMPARISON LuidComparison` (`8`-byte `LUID`); `+56..+111 ESP_INTEGER_COMPARISON AttributesComparison`. |
| `14` | `PATH` | `ESP_PATH_COMPARISON` | `40`B | **`+0 ESP_PATH_FORMAT Format`** (`1 = ESP_PATH_FORMAT_DOS`, `2 = ESP_PATH_FORMAT_NT`); `+8..+39 ESP_STRING_COMPARISON Comparison`. Valid strictly on untyped `EspCreateFilter` (`ESP_PATH_CONFIG.Filter`). |
| `15` | `NETWORK_IP_ADDRESS` | `ESP_NETWORK_IP_ADDRESS_COMPARISON` | `56`B | `+0 ComparisonType`: `1 = INCLUDES` (`20`B `ESP_NETWORK_IP_ADDRESS`: `1=IPV4`, `2=IPV6`), `2 = RANGE` (`44`B `ESP_NETWORK_IP_ADDRESS_RANGE`: `1=SPAN`, `2=SUBNET`), `3 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_BINARY = 3`** containing `4`-byte `IN_ADDR` or `16`-byte `IN6_ADDR` buffers). |
| `16` | `NETWORK_PORT` | `ESP_NETWORK_PORT_COMPARISON` | `16`B | `+0 ComparisonType`: `1 = EQUALS` (`UINT16 Port`, host byte order), `2 = NOT_EQUALS` (`UINT16 Port`), `3 = RANGE` (`UINT16 StartPort`, `UINT16 EndPort` inclusive, host byte order), `4 = IS_IN_COLLECTION` (requires **`ESP_COLLECTION_TYPE_INTEGER = 1`** containing host-order `UINT64` ports). |
| `17` | `MEMORY_ADDRESS_BASIC` | `ESP_MEMORY_ADDRESS_BASIC_COMPARISON` | `448`B | Eight contiguous `56`-byte `ESP_INTEGER_COMPARISON` fields: `+0 BaseAddress`, `+56 AllocationBase`, `+112 AllocationProtect`, **`+168 PartitionId`**, `+224 RegionSize`, `+280 State`, `+336 Protect`, `+392 Type`. |
| `18` | `SECURITY_DESCRIPTOR` | `ESP_SECURITY_DESCRIPTOR_COMPARISON` | `80`B | `+0..+15 ESP_SID_COMPARISON Owner`; `+16..+31 ESP_SID_COMPARISON PrimaryGroup`; `+32..+79 ESP_BINARY_COMPARISON Raw`. (`ESP_SECURITY_DESCRIPTOR_FORMAT` in `esptypes.h` is an orphan enum unused by this struct.) |

`ESP_NUMERICAL_TRANSFORM` (`16`B: `+0 ESP_NUMERICAL_TRANSFORM_TYPE Type`, `+8 UINT64 Value`) applies sequential wrapping `UINT64` arithmetic transforms to LHS or RHS integer operands via `1`-based FFI discriminants: `1 = ADD`, `2 = SUBTRACT`, `3 = MULTIPLY`, `4 = DIVIDE` (`Value == 0` rejected in `espclient.dll` `ID=132`), `5 = MODULO` (`Value == 0` rejected in `ID=132`), `6 = BITWISE_AND`, `7 = BITWISE_OR`, `8 = BITWISE_XOR`, and `9 = BITWISE_NOT` (`Value` ignored).

### Composite Filter Construction Rules

When combining filters through homogeneous composite constructors (`EspCreateAndFilter`, `EspCreateOrFilter`, `EspCreateXorFilter`, `espclient.dll` `Filter::new_composite`, `ID=308`):

- **Binary Arity**: Combinator constructors accept two non-null operand filters.
- **Homogeneous Type Compatibility**: Typed object-property filters combine only with filters targeting the **same** object family (`ESP_FILTER_TYPE`); untyped `EspCreateFilter` leaves combine only with untyped filters having the **same** `ESP_COMPARISON_TYPE`. Cross-family combination returns `E_INVALIDARG`; rules combine cross-object conditions by attaching separate filter roots to each object's `ESP_*_CONFIG.Filter` slot within `ESP_RULE_DESCRIPTOR`.
- **Type Inheritance**: The composite filter inherits the `Esp::FilterType` and configuration parameters of its left operand.
- **Unary Negation (`EspCreateNotFilter`)**: Accepts a single operand filter, inheriting the target filter type and configuration parameters while inverting the evaluated boolean outcome. If WESP cannot evaluate a filter leaf or the target data does not exist on the intercepted event, the leaf evaluates to `FALSE` (`non-matching`).

### Binary Decision Diagram (BDD) Acceleration

To evaluate complex predicate trees containing multiple `And`, `Or`, `Xor`, and `Not` combinators without recursive stack consumption, WESP compiles predicate logic into Reduced Ordered Binary Decision Diagrams (`100,000`-node cap in `wesp.sys` `Bdd::from_incoming`):

- **Shared Subgraph Compression**: Isomorphic predicate subtrees across rules collapse into a canonical directed acyclic graph.
- **Decision Nodes (`BddNode`)**: `32`-byte structures encoding node tags, target property variable indices, and low/high branch indices. Tag `0` represents a terminal leaf node carrying a boolean outcome; Tag `1` represents an internal decision node.
- **Hash-Consing Unique Table**: BDD nodes are deduplicated using an FNV-1a hash table. If an equivalent decision node already exists, the engine reuses the existing node index.
- **Reduction and Level Ordering**: The `Bdd::apply` construction loop uses unique-table insertion, computed-table lookup, and FNV hashing.
- **Iterative Evaluation**: At runtime, `Filter::evaluate` walks the compiled BDD iteratively from the root index, branching on the truth value returned by each individual predicate without stack recursion.

### Kernel Stack Expansion in Rule Evaluation

Every per-event evaluation entry point (`RuleEngine::process_event_internal_<Event>`, 45 monomorphs) is dispatched through a kernel-stack guard (`nt_types::stack::KernelStack`, source `crates\nt_types\src\stack.rs`) in `EventDispatcher::process_rules_with_current_thread_process_<Event>`. The guard calls `IoGetStackLimits` and compares the free stack (current stack pointer minus the low limit) against `0x4000` (16,384 bytes). When at least `0x4000` bytes remain, the dispatcher calls `process_event_internal_<Event>` directly on the current stack. When less remains, the dispatcher calls `KeExpandKernelStackAndCalloutEx` with a `0x6000`-byte (24,576-byte) guarantee, a wait flag of TRUE, and a `KernelStack::callout_closure_<...process_event...>` trampoline as the callout. The callout enforces a single-execution invariant and re-enters `process_event_internal_<Event>` on the expanded stack.

The guard does not imply recursion. `Filter::evaluate` walks the compiled BDD iteratively, `Predicate::evaluate` dispatches through a jump table, and `bdd::Bdd::apply` uses explicit loops. The guard exists because the rule-evaluation call tree has a large aggregate stack footprint (an approximately 3,000-byte dispatcher frame plus an approximately 1,500-byte core frame, before predicate, comparison, and notification-building frames). The `0x4000` free-stack threshold matches the threshold the ELAM producer path uses; the reference build applies it uniformly across the 45-event data-plane dispatch.

### String Pattern Matching Engine

String comparisons (`ESP_STRING_COMPARISON_TYPE_PATTERN_MATCH = 3`, string collections with `ESP_STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH = 0x2`, and `EspStringMatchesPattern`) compile and execute through the shared `string_match` crate (`espclient.dll` `ID=238`, `wesp.sys` `ID=112`):

- **Exact Wildcard and Escape Grammar**:
  - `*` matches `0` or more UTF-16 code units **including** directory separators (`\` and `/`).
  - `*{N}` (`0` through `65535`, decimal integer; no `{N,M}` range syntax exists) matches `0` or more UTF-16 code units while crossing at most `N` path separators (`\` or `/`). `*{0}` matches strictly within a single path component without crossing `\` or `/`.
  - `?` matches exactly `1` UTF-16 code unit (including a path separator).
  - **`|` is the escape prefix, never boolean alternation**: `||` matches a literal `|`, `|*` matches a literal `*`, `|?` matches a literal `?`, and `*|` followed by `{` matches a wildcard `*` followed by a literal `{` instead of opening a `{N}` quantifier. Trailing lone `|` or malformed `*{...}` quantifiers fail pattern compilation with `E_INVALIDARG` (`0x80070057`).
- **Trie and NFA Compilation**: `StringPatternBuilder::compile` converts tokenized patterns into a combined Trie and Nondeterministic Finite Automaton (NFA).
- **Lookaside Scratch Buffers**: To eliminate heap allocations during in-kernel string matching, `StringPatternMatcher` allocates scratch buffers from pre-allocated lookaside lists partitioned into five 64-bit state arrays (`40 * state_count` minimum byte capacity, `8`-byte aligned).
- **Case Sensitivity Polarity**: In `ESP_STRING_VALUE_SOURCE` (`+12` of `ESP_STRING_COMPARISON`), `CaseSensitive = FALSE` (`0`) performs case-insensitive matching via `to_lowercase` in `evaluate_string_op` and passes `CaseInSensitive = TRUE` (`a3 ^ 1`) to `RtlCompareUnicodeString`, whereas `CaseSensitive = TRUE` (`1`) enforces exact code-unit case matching. By contrast, the standalone utility export `EspStringMatchesPattern(String, Pattern, &IsMatch)` (`espclient.dll` `ID=1073`) takes `3` arguments and executes strictly **case-sensitive** matching.

### Client-Side Rule Pipeline

Before rules are transmitted to the kernel:

1. `EspCreateRule` (`espclient.dll` `EspRsCreateRule`, `ID=202`) validates the `1,128`-byte `ESP_RULE_DESCRIPTOR` in user mode without sending a Filter Manager message: `Lifetime` (`1..4`), `RuleFlags` (`0x0..0x3`), `EventType`, `RuleConfig` (`+40..+1087`, copied as `0x41C` bytes starting at `+36`), `EventModify` (`+1088..+1103`), `Action` (`1..9`), and the action union `u` (`+1112..+1127`).
2. `EspUpdateRules(Client, Flags, EntriesCount, Entries)` (`espclient.dll` `ID=1146`) requires `EntriesCount >= 1` (`Flags` accepts `0x0 = ESP_RULE_UPDATE_FLAGS_NONE` or `0x1 = ESP_RULE_UPDATE_FLAGS_REMOVE_ALL_EXISTING`) and processes an array of `24`-byte `ESP_RULE_UPDATE_ENTRY` structures (`+0 ESP_RULE_UPDATE_TYPE UpdateType`, `+8 union u`):
   - `1 = ESP_RULE_UPDATE_TYPE_ADD`: `u.Rule` (`ESP_RULE` handle at `+8`); fails if `RuleId` already exists unless `Flags` sets `0x1`.
   - `2 = ESP_RULE_UPDATE_TYPE_ADD_OR_REPLACE`: `u.Rule` (`ESP_RULE` handle at `+8`); inserts or atomically replaces an existing rule with the same `RuleId`.
   - `3 = ESP_RULE_UPDATE_TYPE_REMOVE`: `u.RuleId` (`16`-byte `GUID` at `+8..+23`); removes the rule if present (no-op if absent).
   - `4 = ESP_RULE_UPDATE_TYPE_ENABLE`: `u.RuleId` (`16`-byte `GUID` at `+8..+23`); clears `ESP_RULE_FLAGS_DISABLED` on an installed top-level rule (fails if absent or if `RuleId` names a subrule, returning `0xC0040023`).
   - `5 = ESP_RULE_UPDATE_TYPE_DISABLE`: `u.RuleId` (`16`-byte `GUID` at `+8..+23`); sets `ESP_RULE_FLAGS_DISABLED` on an installed top-level rule (fails if absent or if `RuleId` names a subrule, returning `0xC0040023`).
3. During `EspRsSendUpdateRules` (`ID=237`), `RuleBddBuilder` interns predicates into `BddNode` buckets, `StableItems::stash` copies comparands into a serialization arena, and parent rules with `Action = 7` (`ESP_RULE_ACTION_MATCH_SUBRULES`) automatically serialize `EnsureSubrule` entries before the parent rule update. Subrules must **never** be submitted as separate top-level `ADD` entries in `EspUpdateRules`.
4. `EspRsSendUpdateRules` transmits the serialized `0xF8`-stride `Vec<RuleUpdate>` batch across `\EspFilterPort` via Wire Tag `0` (`UpdateRules`). Closing an `ESP_RULE` handle via `EspCloseRule` releases only the user-mode object and does not uninstall the rule from `wesp.sys`.

### Rule Value and Composite Configuration Structures

Within `ESP_RULE_DESCRIPTOR`, `RuleConfig.EventConfig.EventTypeConfig` (`+96`) points to an optional per-event `ESP_<EVENT>_CONFIG` structure (documented across all `46` active events in [Complete Event Configuration and Notification Parameter Schemas](#complete-event-configuration-and-notification-parameter-schemas)). Those event configurations compose **19** official `ESP_*_CONFIG` value and composite structures (`wesp-rule-value-configuration.md`, `espclient.dll` `ID=61..71, 156, 158, 160, 168, 292`), **14** domain object configuration structures (`ESP_<OBJECT>_CONFIG`), and `ESP_PROPERTY_BINDING` (`16`B: `+0 PropertyId`, `+8 UINT64 BindingKey`, max `256` bindings per rule). Every `BOOL` field in configuration structures is validated by `(val & 0xFFFFFFFE) == 0` (`0` or `1` only), and setting `IncludeInNotification = TRUE` on a nested child field requires setting `IncludeInNotification = TRUE` on its enclosing composite parent:

| # | Official `ESP_*_CONFIG` Struct | `sizeof` | Exact Field Layout (`offset` : `type` `name`) |
| :---: | :--- | :---: | :--- |
| `1` | `ESP_INTEGER_CONFIG` | `16`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `2` | `ESP_BOOL_CONFIG` | `16`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey` |
| `3` | `ESP_STRING_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` `4`B pad) |
| `4` | `ESP_BINARY_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` `4`B pad) |
| `5` | `ESP_PATH_CONFIG` | `24`B | `+0 ESP_FILTER Filter` (`ESP_COMPARISON_TYPE_PATH = 14`), `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification`, `+20 ESP_PATH_FORMAT NotificationFormat` (`1=DOS` or `2=NT` when included; `0` when excluded) |
| `6` | `ESP_BYTE_RANGE_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 OffsetBindingKey`, `+16 UINT64 LengthBindingKey` |
| `7` | `ESP_SID_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` `4`B pad) |
| `8` | `ESP_SECURITY_DESCRIPTOR_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` `4`B pad) |
| `9` | `ESP_MEMORY_ADDRESS_BASIC_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 BOOL IncludeInNotification` (`+20` `4`B pad) |
| `10` | `ESP_NETWORK_IP_ADDRESS_CONFIG` | `8`B | `+0 ESP_FILTER Filter` |
| `11` | `ESP_NETWORK_PORT_CONFIG` | `8`B | `+0 ESP_FILTER Filter` |
| `12` | `ESP_EA_LIST_CONFIG` | `16`B | `+0 ESP_FILTER Filter`, `+8 BOOL IncludeInNotification`, `+12 BOOL IncludeEaValueBuffers` (requires `+8 == TRUE`) |
| `13` | `ESP_ECP_DESCRIPTOR_CONFIG` | `24`B | `+0 GUID Ecp`, `+16 BOOL IncludeInNotification`, `+20 BOOL IncludeEcpContext` (`4`-byte aligned) |
| `14` | `ESP_ECP_LIST_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT32 DescriptorsCount`, `+16 const ESP_ECP_DESCRIPTOR_CONFIG* Descriptors` |
| `15` | `ESP_REG_DATA_CONFIG` | `24`B | `+0 ESP_FILTER Filter`, `+8 UINT64 BindingKey`, `+16 ESP_BINDING_KEY_DATA_TYPE BindingKeyDataType` (`0=NONE, 1=INTEGER, 2=STRING, 3=BINARY`), `+20 BOOL IncludeInNotification` |
| `16` | `ESP_REG_VALUE_QUERY_CONFIG` | `64`B | `+0 ESP_INTEGER_CONFIG DataTypeConfig` (`16`B), `+16 ESP_INTEGER_CONFIG DataSizeConfig` (`16`B), `+32 ESP_REG_DATA_CONFIG DataConfig` (`24`B), `+56 BOOL IncludeInNotification` (`+60` `4`B pad) |
| `17` | `ESP_REMOTE_CLIENT_CONFIG` | `88`B | `+0 IsPresentConfig` (`16`B), `+16 ShareNameConfig` (`24`B), `+40 UserSidConfig` (`24`B), `+64 IpAddressConfig` (`8`B), `+72 PortConfig` (`8`B), `+80 BOOL IncludeInNotification` (`+84` `4`B pad) |
| `18` | `ESP_ACCESS_STATE_CONFIG` | `152`B | `+0 FlagsConfig` (`16`B), `+16 RemainingDesiredAccessConfig` (`16`B), `+32 PreviouslyGrantedAccessConfig` (`16`B), `+48 OriginalGrantedAccessConfig` (`16`B), `+64 SecurityDescriptorConfig` (`24`B), `+88 SubjectTokenConfig` (`64`B `ESP_TOKEN_CONFIG`) |
| `19` | `ESP_IO_OPERATION_CONFIG` | `1,384`B | `+0 IoFlagsConfig` (`16`B), `+16 RequestorThreadConfig` (`520`B), `+536 RequestorProcessConfig` (`392`B), `+928 TargetFileObjectConfig` (`392`B), `+1320 IrpFlagsConfig` (`16`B), `+1336 OperationFlagsConfig` (`16`B), `+1352 RequestorModeIsKernelModeConfig` (`16`B), `+1368 IoPriorityHintConfig` (`16`B) |

A WESP rule is an event subscription and disposition descriptor constructed through `espclient.dll`. Kernel evaluation (ROBDD traversal, string matching, comparand resolution, and property-binding capture) runs entirely inside `wesp.sys` without parsing XML or product configuration files. The next subsections trace session setup, predicate construction, action semantics, and post-notification object inspection.

### How the Pieces Connect

The control plane and the telemetry plane share one client session. The data plane evaluates rules without waiting for user mode.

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
    decode --> refs[Object references]
    refs --> view[Non-owning view]
    view --> query[Typed property query]
    refs --> context[Context keys]
    query --> support[Support probes]
```

Install-time objects determine **whether** an event matches and **what** the driver does. Post-notification objects inspect **which** kernel resource participated. A query recipe attached to a harness document is not part of the kernel rule. It runs in the consumer after a notification arrives.

### Session Preconditions

Rule install requires an authenticated client session and, for queue-backed notify, a live event queue.

1. Register a client identity (name, altitude, optional GUID) or connect an already registered identity.
2. Connect a session. All later create and update calls use that session handle.
3. Create an event queue and bind a delivery mode (application callback or I/O completion port).
4. Optionally create named collections and populate entries. A string collection can become a membership comparand on a later leaf.
5. Create typed filter leaves, then combinators if the predicate is more than one leaf.
6. Create each rule in process from a descriptor. The create export does not take a client handle and does not send a port message.
7. Submit the rule handles in one update batch on the session. The driver inserts, replaces, or removes rules and, for persistent lifetime, writes the durable store.
8. Arm notification objects if the action is queue-backed notify.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Client as espclient.dll<br/>Session and Rule API
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Filter Manager)
    participant Driver as wesp.sys<br/>Client and Rule Manager

    rect rgb(240, 245, 255)
        Note over App,Driver: Steps 1-2: Identity and session (opcodes 1 and 3)
        opt Register new identity (skip if already registered)
            App->>Client: EspRegisterClient(name, altitude, GUID)
            activate Client
            Client->>Port: FilterConnectCommunicationPort(<br/>Context: Opcode 1 + descriptor<br/>)
            activate Port
            Port->>Driver: Persist client identity
            activate Driver
            Driver-->>Port: Registered (ephemeral port closes)
            deactivate Driver
            Port-->>Client: S_OK
            deactivate Port
            deactivate Client
        end
        App->>Client: EspConnectClient(ClientGuid)
        activate Client
        Client->>Port: FilterConnectCommunicationPort(<br/>Context: Opcode 3 + ClientGuid<br/>)
        activate Port
        Port->>Driver: Authenticate caller, open session
        activate Driver
        Driver-->>Port: Session port (cookie 1)
        deactivate Driver
        Port-->>Client: Session established
        deactivate Port
        Client-->>App: Session handle (all later calls use it)
        deactivate Client
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Step 3: Event queue and delivery binding
        App->>Client: EspCreateEventQueue() + bind callback or IOCP
        activate Client
        Client->>Port: FilterSendMessage(Kind 25: Create Event Queue)
        activate Port
        Port->>Driver: Allocate kernel queue
        activate Driver
        Driver-->>Port: Queue GUID
        deactivate Driver
        Port-->>Client: Queue created
        deactivate Port
        Client->>Port: FilterConnectCommunicationPort(<br/>Context: Opcode 4 + queue GUID<br/>)
        activate Port
        Port->>Driver: Attach delivery port
        activate Driver
        Driver-->>Port: Delivery port (cookie 2)
        deactivate Driver
        Port-->>Client: Delivery port ready
        deactivate Port
        Client-->>App: Queue handle
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Driver: Step 4: Collections (optional)
        opt String collection for membership comparand
            App->>Client: EspCreateCollection() + EspUpdateCollection(entries)
            activate Client
            Client->>Port: FilterSendMessage(Kinds 17, 20:<br/>Create + Update Collection<br/>)
            activate Port
            Port->>Driver: Store collection entries
            activate Driver
            Driver-->>Port: Collection ready
            deactivate Driver
            Port-->>Client: Success
            deactivate Port
            Client-->>App: Collection handle
            deactivate Client
        end
    end

    rect rgb(250, 245, 255)
        Note over App,Driver: Steps 5-6: Filters and rules (in process, no port messages)
        App->>Client: EspCreate*Filter() leaves + combinators
        activate Client
        Client->>Client: Build predicate tree (inherits left-operand kind)
        Client-->>App: Filter handles
        deactivate Client
        App->>Client: EspCreateRule(descriptor per rule)
        activate Client
        Client->>Client: Validate selector, lifetime, event type (fail-closed)
        Client-->>App: Rule handles (repeat per rule)
        deactivate Client
    end

    rect rgb(240, 245, 255)
        Note over App,Driver: Step 7: Single update batch on the session
        App->>Client: EspUpdateRules(session, rule handles)
        activate Client
        Client->>Client: Serialize batch (compile predicate to decision diagram)
        Client->>Port: FilterSendMessage(Kind 0: Rule update batch)
        activate Port
        Port->>Driver: Insert, replace, or remove rules,<br/>write durable store if persistent
        activate Driver
        Driver-->>Port: Rules active (0-byte reply)
        deactivate Driver
        Port-->>Client: Success
        deactivate Port
        Client-->>App: Rules installed
        deactivate Client
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Step 8: Arm notifications (queue-backed notify only)
        App->>Client: EspArmEventNotification(notification)
        activate Client
        Client->>Port: FilterGetMessage (armed overlapped read)
        activate Port
        Port-->>Client: Read armed (completes on event)
        deactivate Port
        Client-->>App: Armed
        deactivate Client
    end

    rect rgb(250, 240, 240)
        Note over App,Driver: Closing a handle does not uninstall the rule
        opt Remove installed rules
            App->>Client: EspRemoveAllRulesForClient() or delete batch
            activate Client
            Client->>Port: FilterSendMessage(Kind 12: Remove All Rules)
            activate Port
            Port->>Driver: Delete rules, decrement counters
            activate Driver
            Driver-->>Port: Removed (0-byte reply)
            deactivate Driver
            Port-->>Client: Success
            deactivate Port
            Client-->>App: Rules removed
            deactivate Client
        end
    end
```

Closing a filter or rule handle releases the consumer-side object. It does not uninstall the rule. Removal uses the remove-rules exports or an update batch that deletes by identifier.

`ESP_RULE_LIFETIME_CLIENT_SESSION` (`1`) lasts until client disconnect, `ESP_RULE_LIFETIME_BOOT_SESSION` (`2`) survives client disconnect until the next reboot, `ESP_RULE_LIFETIME_PERSISTED` (`3`) survives reboot in the `\Registry\Machine\SYSTEM\WESP\PersistedStore` hive, and `ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT` (`4`) extends persistence into ELAM early-boot evaluation (`7000..7014` without filesystem configs and `9000` with a persisted queue).

### Anatomy of One Rule

| Part | Official `ESP_RULE_DESCRIPTOR` Field | Role |
| :--- | :--- | :--- |
| Event type | `EventType` (`+32`) | Sparse identifier for the intercepted operation (`46` active IDs across thread, process, file-object, filesystem, KTM, volume, pipe, mailslot, registry, object-handle, and ELAM boot-driver families). |
| Predicate | `RuleConfig.*.Filter` | Optional homogeneous filter trees attached to `EventConfig`, `ClientConfig`, `CurrentThreadConfig`, `CurrentProcessConfig`, and per-event `EventTypeConfig` fields. |
| Event modification | `EventModify` (`+1088..+1103`) | Optional pre-notification mutation on `{8000, 8001, 2000, 3007}` (`Type = 0` for all non-modifying rules, including `Action = 5` `BLOCK` rules). |
| Action | `Action` (`+1104`) and `u` (`+1112..+1127`) | Disposition taken on match (`1..9`: `NOTIFY`, `NOTIFY_ON_COMPLETION`, `NO_NOTIFY`, `IGNORE`, `BLOCK`, `ALLOW`, `MATCH_SUBRULES`, `CONTINUE_MATCHING_NEXT_RULE`, `CONTINUE_MATCHING_NEXT_SUBRULE`). |
| Precedence and flags | `OrderGroup` (`+16`), `RuleFlags` (`+28`) | Connected clients evaluate in descending `Altitude` order; within one client, top-level rules evaluate in ascending `OrderGroup` order. `RuleFlags` carries `0x1` (`DISABLED`) and `0x2` (`NOTIFY_ON_COMPLETION`). |
| Rule configuration | `RuleConfig` (`+40..+1087`) and `EventTypeConfig` (`+96`) | Selects object views, property queries, context-key updates, property bindings, and per-event parameter fields materialized into `ESP_EVENT_NOTIFICATION_DATA_V1`. Note that on `4000` (`ESP_VOLUME_MOUNT_CONFIG`, `1,528`B), `IRP_MJ_VOLUME_MOUNT` has no `TargetFileObject` (`FltObjects->FileObject == NULL`), so `TargetFileObjectConfig.EventObjectConfig.IncludeInNotification` at `+960` must stay `0`. |

### Predicate Leaves

A typed object-property leaf tests one `ESP_<FAMILY>_PROPERTY_ID` (`143` official properties across `16` families, plus `16` `0x80000000` `CONTEXT_KEY` macros) through the matching `EspCreate<Object>Filter` export, while an untyped value leaf tests an event-parameter or rule-value field through `EspCreateFilter(ComparisonType, Comparison, &Filter)`:

| Object / Scope Family | Property Count | Public Filter Constructor | Representative Properties Tested |
| :--- | :---: | :--- | :--- |
| `Client` | `1` | `EspCreateClientFilter` | `IS_CONNECTED` (`1`, `BOOL`). |
| `Event` | `3` | `EspCreateEventFilter` | `PREVIOUS_MODE_IS_KERNEL_MODE` (`1`), `NTSTATUS` (`2`, completion-only), `EVENT_TIME` (`3`). |
| `Thread` | `11` | `EspCreateThreadFilter` | `TID` (`1`), `CREATE_TIME` (`2`), `IS_SYSTEM_THREAD` (`3`), `IS_ATTACHED_TO_HOST_SILO` (`4`), start-address MBI and mapped paths (`6..11`). |
| `Process` | `23` | `EspCreateProcessFilter` | `COMMAND_LINE` (`1`), `CREATE_TIME` (`2`), `PID` (`6`), `PROTECTION_LEVEL` (`7`), `SESSION_ID` (`13`), `IMAGE_FILE_NT_PATH` (`20`), `IMAGE_FILE_DOS_PATH` (`21`), Tier 0 `IS_WESP_CLIENT` (`22..23`). |
| `Token` | `12` | `EspCreateTokenFilter` | `IS_IMPERSONATING` (`2`), `GROUPS` (`4`), `PRIVILEGES` (`7`), `USER_SID` (`10`), `INTEGRITY_LEVEL` (`11`), `ELEVATION_TYPE` (`12`); `DEFAULT_DACL` (`1`) is query-only (`E_NOTIMPL` as a filter). |
| `File` | `18` | `EspCreateFileFilter` | `FILE_ID_128` (`1`), `ATTRIBUTES` (`2`), timestamps (`3..6`), `EA_LIST` (`7`), `SECURITY_DESCRIPTOR` (`12`), `CACHED_SIGNING_LEVEL` (`16`), `ADS_NAMES` (`17`), `USN` (`18`). |
| `FileObject` | `28` | `EspCreateFileObjectFilter` | Normalized/loopback/opened NT and DOS paths (`1..4, 9..10`), `EXTENSION` (`5`), `FINAL_COMPONENT` (`6`), access and sharing flags (`12..27`), `TARGET_OBJECT_TYPE` (`28`). |
| `FileStream` | `4` | `EspCreateFileStreamFilter` | `NAME` (`1`), `SIZE` (`2`), `ALLOCATION_SIZE` (`3`), `IS_ADS` (`4`). |
| `Volume` | `16` | `EspCreateVolumeFilter` | `NT_PATH` (`1`), `DOS_PATH` (`2`), `FILESYSTEM_TYPE` (`3`), `GUID` (`6`), `IS_SNAPSHOT_VOLUME` (`8`), `IS_DEV_VOLUME` (`11`), `FILESYSTEM_NAME` (`16`). |
| `Disk` | `13` | `EspCreateDiskFilter` | `NT_PATH` (`1`), `DOS_PATH` (`2`), `SERIAL_NUMBER` (`3`), `BUS_TYPE` (`4`), `VENDOR_ID` (`5`), `PRODUCT_ID` (`6`), `DISK_NUMBER` (`7`), `INSTANCE_ID` (`8`), hotplug/removable flags (`9..11`). |
| `RegistryKey` | `4` | `EspCreateRegistryKeyFilter` | `NT_PATH` (`1`), `DOS_PATH` (`2`), `IS_SYMLINK` (`3`), `SECURITY_DESCRIPTOR` (`4`). |
| `RegistryKeyObject` | `2` | `EspCreateRegistryKeyObjectFilter` | `IS_TRANSACTED` (`1`), `OBJECT_ID` (`2`). |
| `Desktop` | `1` | `EspCreateDesktopFilter` | `NAME` (`1`, relative desktop name without leading `\`). |
| `KtmTransaction` | `3` | `EspCreateKtmTransactionFilter` | `TRANSACTION_ID` (`1`), `STATE` (`2`), `OUTCOME` (`3`). |
| `Pipe` | `2` | `EspCreatePipeFilter` | `NT_PATH` (`1`), `DOS_PATH` (`2`). |
| `Mailslot` | `2` | `EspCreateMailslotFilter` | `NT_PATH` (`1`), `DOS_PATH` (`2`). |

A filter constructor rejects mismatched `(PropertyId, ComparisonType)` pairs with `E_INVALIDARG` before any kernel round trip. String comparisons (`ESP_COMPARISON_TYPE_STRING = 4`) select one of four `ESP_STRING_COMPARISON_TYPE` operators (`1 = EQUALS`, `2 = NOT_EQUALS`, `3 = PATTERN_MATCH`, `4 = IS_IN_COLLECTION` requiring an `ESP_COLLECTION_TYPE_STRING = 2` handle) and place `BOOL CaseSensitive` (`1` = case-sensitive, `0` = case-insensitive) at byte `+12` (`+4` of `ESP_STRING_VALUE_SOURCE`). Path comparisons (`ESP_COMPARISON_TYPE_PATH = 14`, `40`B) place `ESP_PATH_FORMAT Format` (`1 = ESP_PATH_FORMAT_DOS`, `2 = ESP_PATH_FORMAT_NT`) at `+0` followed by `ESP_STRING_COMPARISON` at `+8..+39` and attach strictly to `ESP_PATH_CONFIG.Filter` slots via `EspCreateFilter`. List comparisons (`STRING_LIST = 5`, `EA_LIST = 7`, `ECP_LIST = 8`, `TOKEN_GROUPS = 12`, `TOKEN_PRIVILEGES = 13`) use `1 = CONTAINS` and `2 = DOES_NOT_CONTAIN`.

### Combinators

Four homogeneous combinator exports compose leaves within a single filter domain:

- **`EspCreateAndFilter`**: both child filters must evaluate to `TRUE`.
- **`EspCreateOrFilter`**: at least one child filter must evaluate to `TRUE`.
- **`EspCreateXorFilter`**: one child filter must evaluate to `TRUE` and the other to `FALSE`.
- **`EspCreateNotFilter`**: unary negation of a single child filter.

Binary combinators accept two operands of matching filter domain (`Filter::new_composite` `ID=308`). `espclient.dll` compiles each filter root into a canonical ROBDD (`100,000`-node ceiling) during `EspUpdateRules` serialization.

### Collections

A collection (`ESP_COLLECTION`) is a client-owned typed set managed via `EspCreateCollection`, `EspOpenCollection`, `EspUpdateCollection`, `EspEnumerateCollectionIds`, and `EspCloseCollection`. `ESP_COLLECTION_DESCRIPTOR` (`28`B) specifies `+0 GUID CollectionId`, `+16 ESP_COLLECTION_TYPE CollectionType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+20 ESP_COLLECTION_LIFETIME Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), and `+24 ESP_STRING_COLLECTION_FLAGS StringFlags` (`0x1 = ESP_STRING_COLLECTION_FLAGS_CASE_SENSITIVE`, `0x2 = ESP_STRING_COLLECTION_FLAGS_SUPPORT_PATTERN_MATCH`; must be `0` when `CollectionType != 2`).

Collection membership predicates bind by collection type:
- `ESP_COLLECTION_TYPE_INTEGER` (`1`): `ESP_INTEGER_COMPARISON` (`11 = IS_IN_COLLECTION`) and `ESP_NETWORK_PORT_COMPARISON` (`4 = IS_IN_COLLECTION`, host-order `UINT64` port entries).
- `ESP_COLLECTION_TYPE_STRING` (`2`): `ESP_STRING_COMPARISON` (`4 = IS_IN_COLLECTION`, exact strings or wildcard patterns when `StringFlags & 0x2` is set; max `32,768` entries per string collection).
- `ESP_COLLECTION_TYPE_BINARY` (`3`): `ESP_BINARY_COMPARISON` (`3 = IS_IN_COLLECTION`) and `ESP_NETWORK_IP_ADDRESS_COMPARISON` (`3 = IS_IN_COLLECTION`, `4`-byte `IN_ADDR` or `16`-byte `IN6_ADDR` entries).

Total collection memory per client is capped at `100 MiB` (`0x6400000` bytes) in `wesp.sys` (`CollectionManager`).

### Actions, Completion Pairing, and Event Modification

| Official `ESP_RULE_ACTION` / Mechanism | Selector | Kernel Behavior on Match |
| :--- | :---: | :--- |
| `ESP_RULE_ACTION_NOTIFY` | `1` | Captures configured objects and parameters, enqueues an asynchronous notification to `u.Notify.AsyncEventQueue` (`+1112`), and ends evaluation for the current client without stalling I/O. |
| `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` | `2` | Enqueues a post-operation notification to `u.NotifyOnCompletion.AsyncEventQueue` (`+1112`) **only** when a pre-operation rule of the same client matched the operation with `RuleFlags` bit `0x2` (`ESP_RULE_FLAGS_NOTIFY_ON_COMPLETION`). |
| `ESP_RULE_ACTION_NO_NOTIFY` | `3` | Executes context-key updates, bindings, and `EventModify` without enqueuing a notification, then ends evaluation for the current client. |
| `ESP_RULE_ACTION_IGNORE` | `4` | Suppresses notifications, context updates, and completion arming for the current client; does not block the operation. |
| `ESP_RULE_ACTION_BLOCK` | `5` | Fails the operation in-kernel across all `33` block-capable events (`EventModify.Type` must be `0`; `u.Block.Reason` `1..3` on runtime events, `4..5` on `9000`; optional `u.Block.AsyncEventQueue` at `+1120`), stopping evaluation across all clients. |
| `ESP_RULE_ACTION_ALLOW` | `6` | Scoped to `9000` (`BOOT_LOAD_DRIVER`, capability bit `0x04`) in MSDN (`wesp.sys` `ID=2975` accepts `ALLOW` on all `46` events at Tier 0); exempts the operation from subsequent block rules of the **current client** (optional `u.Allow.AsyncEventQueue` at `+1112`), while lower-altitude clients still evaluate. |
| `ESP_RULE_ACTION_MATCH_SUBRULES` | `7` | Evaluates `u.MatchSubrules.Subrules` (`SubrulesCount >= 1` at `+1112`, `const ESP_RULE*` at `+1120`) in order. |
| `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_RULE` | `8` | Applies context updates, bindings, `EventModify`, and `0x2` completion arming (no queue handle in `u`), then continues to the next top-level rule. |
| `ESP_RULE_ACTION_CONTINUE_MATCHING_NEXT_SUBRULE` | `9` | Valid inside child subrules only; continues to the next sibling in the parent `Subrules` array. |
| `ESP_EVENT_MODIFY` (`+1088..+1103`) | `Type 1..4` | Orthogonal pre-notification mutation on non-`BLOCK` rules: `1` (`8000`), `2` (`8001`), and `3` (`2000`) apply `ESP_ACCESS_MASK_MODIFICATION` (`{AccessToSet, AccessToClear}`), and `4` (`3007`) applies `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`{BOOL ShouldVetoBinding}`). |

Connected clients evaluate in descending `Altitude` order, and top-level rules within one client evaluate in ascending `OrderGroup` order. On `9000` (`ESP_EVENT_TYPE_BOOT_LOAD_DRIVER`), `wesp.sys` requires `Lifetime = 4` (`ESP_RULE_LIFETIME_PERSISTED_EARLY_BOOT`) and a persisted `ESP_EVENT_QUEUE` (`Lifetime = 3`) whenever a queue is bound; session-scoped lifetimes (`1..2`) on `9000` fail validation with `E_INVALIDARG` (`0x80070057`).

### After a Match: Identity, Query, and Context

An `ESP_EVENT_NOTIFICATION` delivers relocated user-mode pointers and non-owning `ESP_EVENT_OBJECT` views valid until `EspFreeEventNotification`. To retain an object across notifications or open a live object out-of-band (Tier 0 `Full` clients only), the consumer creates an owning `ESP_EVENT_OBJECT_REF` (`EspCloseEventObjectReference` required), extracts a non-owning `ESP_EVENT_OBJECT` view via `EspGetEventObjectFromReference`, and queries properties or manages context keys:

| Object / Scope Kind | Out-of-Band `EspCreate*Reference*` Input | Live Property Query Export | Binary and SDK Contract Notes |
| :--- | :--- | :--- | :--- |
| `Process` (`2`) | `UINT32 ProcessId` (`!= 0`) | `EspQueryProcessProperties` | `Process:1..21` allowed at Tier 1; `Process:22..23` require Tier 0. |
| `Thread` (`1`) | `UINT32 ThreadId` (`!= 0`) | `EspQueryThreadProperties` | `Thread:3` (`IS_SYSTEM_THREAD`) and `Thread:4` (`IS_ATTACHED_TO_HOST_SILO`) are round-trip symmetric. |
| `Token` (`14`) | `UINT32 ProcessId` (`ProcessToken`) or `UINT32 ThreadId` (`ThreadToken`) | `EspQueryTokenProperties` | `EspCreateThreadTokenReference` requires an active impersonation token; `Token:1` (`DEFAULT_DACL`) is queryable here. |
| `File` (`3`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` (`ById`) | `EspQueryFileProperties` | `ById` requires `FileId->Type == ExtendedFileIdType` (`2`) and `dwSize >= 24`. |
| `FileObject` (`4`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryFileObjectProperties` | No standalone path constructor; obtained from I/O or process notifications. |
| `FileStream` (`5`) | `const ESP_PATH*` (`ByPath`) or `GUID*` + `FILE_ID_DESCRIPTOR*` + `PCWSTR` (`ById`) | `EspQueryFileStreamProperties` | In Build `29712.1013`, `EspCreateFileStreamReferenceById` (`ID=1089`) omits `return E_INVALIDARG` when `FileId->Type != 2` and substitutes `16` zero bytes. |
| `Volume` (`6`) | `const GUID* VolumeGuid` | `EspQueryVolumeProperties` | Mounted Filter Manager volume `GUID`. |
| `Disk` (`7`) | `const ESP_PATH* DiskPath` (`24`B `ESP_PATH`) | `EspQueryDiskProperties` | Build `29712.1013` `wesp.sys` (`ID=2118`) resolves mounted volume paths (`C:` or `\Device\HarddiskVolume3`) via `FltGetVolumeFromName` + `FltGetDiskDeviceObject`, failing raw `\Device\Harddisk0\DR0` or `\\.\PhysicalDrive0` paths with `0x80070015`. |
| `RegistryKey` (`8`) | `const ESP_PATH* KeyPath` (`1=DOS` `HKLM\...` or `2=NT` `\REGISTRY\...`) | `EspQueryRegistryKeyProperties` | Accepts both `ESP_PATH_FORMAT_DOS` (`1`) and `ESP_PATH_FORMAT_NT` (`2`). |
| `RegistryKeyObject` (`9`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryRegistryKeyObjectProperties` | Bound to an open registry key object in `7000..7014` notifications. |
| `Desktop` (`10`) | `PCWSTR DesktopName` | `EspQueryDesktopProperties` | `EspCreateDesktopReference` (`ID=1085`) calls `USER32!OpenDesktopW` in user mode, sends `HDESK` (`Key 15`) to `wesp.sys`, and calls `CloseDesktop`. |
| `KtmTransaction` (`11`) | *(Notification `ESP_EVENT_OBJECT` or `ById` only)* | `EspQueryKtmTransactionProperties` | Bound to transacted file/registry or `3010..3011` KTM notifications. |
| `Pipe` (`12`) | `const ESP_PATH* PipePath` (`1=DOS` or `2=NT`) | `EspQueryPipeProperties` | Named pipe server/client endpoint reference. |
| `Mailslot` (`13`) | `const ESP_PATH* MailslotPath` (`1=DOS` or `2=NT`) | `EspQueryMailslotProperties` | Mailslot endpoint reference. |
| `Client` *(scope)* | `ESP_CLIENT` session handle | `EspQueryClientProperties` | First argument is `ESP_CLIENT` directly rather than `ESP_EVENT_OBJECT`. |
| `Event` *(scope)* | *(No reference or live query export)* | *(Rule `EventConfig.Properties` only)* | `EspIsEventPropertySupported` probes `1..3`; no `EspQueryEventProperties` export exists. |

`EspIs*PropertySupported(Client, PropertyId, &IsSupported)` (`16` exports) validates property support in user mode without IPC (`EspRsIsPropertyTypeSupported`). Note that according to `wesp-event-object-references.md` and `espclient.dll` (`ID=1083..1101`, `ID=1122..1127`), `EspGetEventObjectId`, `EspGetEventObjectType`, `EspQuery*Properties`, `EspSetEventObjectContextKey`, `EspEnumerateAllEventObjectContextKeys`, and `EspCreateEventObjectReference` all take the non-owning **`ESP_EVENT_OBJECT`** view handle (extracted from `ESP_EVENT_OBJECT_REF` via `EspGetEventObjectFromReference` or read directly from `ESP_*_INFO.ObjectInfo.Object`), whereas `EspDuplicateEventObjectReference` and `EspCloseEventObjectReference` take the owning **`ESP_EVENT_OBJECT_REF`** handle. All `0x80000000` context-key queries and all context-key mutations require Tier 0 (`Full`).

## Policy Enforcement, Disposition Tables, and Deny Flow

`wesp.sys` operates both as an asynchronous telemetry producer and as an in-kernel policy enforcement filter. Kernel callbacks translate `ESP_RULE_ACTION_BLOCK` (`5`) verdicts into failing `NTSTATUS` completions, `FltCancelFileOpen` post-create rollbacks, or `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`) early-boot driver classifications, and translate `ESP_EVENT_MODIFY` (`Type 1..4`) rules on non-blocking actions into pre-operation access-mask or fast-I/O bind-link mutations.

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

        Bridge->>Engine: Evaluate Rules for Event FO_CREATE (2000) or FO_OPEN (2001)
        activate Engine

        Note over Engine: BDD decision graph & string trie<br/>evaluated against caller token,<br/>process chain, path, and flags.

        alt No Rule Match (Pre-Evaluation Skip)
            Note over PreCreate: EspFltPreCreate early-exit guard<br/>(no target file object, stack-range target,<br/>OperationFlags bits 2 or 4, or kernel ECP)
            Bridge-->>PreCreate: Verdict 5 (returns FLT_PREOP_SUCCESS_NO_CALLBACK)
            PreCreate-->>FltMgr: FLT_PREOP_SUCCESS_NO_CALLBACK
            FltMgr->>FS: Issue Create to Disk
            FS-->>App: File Handle
        else Pre-Create Match: ESP_RULE_ACTION_BLOCK (Action = 5, Reason = 3 NOT_FOUND)
            Engine-->>Bridge: Packed return, status half STATUS_NOT_FOUND, decision half 1
            Bridge-->>PreCreate: Verdict 1, status half written into IoStatus.Status
            PreCreate->>PreCreate: CallbackData->IoStatus.Status = 0xC0000225
            PreCreate-->>FltMgr: FLT_PREOP_COMPLETE
            FltMgr-->>App: Error 0xC0000225 (STATUS_NOT_FOUND, Win32 1168 ERROR_NOT_FOUND)
            Note over Engine: EventModify.Type == 0; optional u.Block.AsyncEventQueue (+1120) enqueues block telemetry.
        else Pre-Create Match: ESP_RULE_ACTION_IGNORE (Action = 4)
            Engine-->>Bridge: Decision half 0 (suppresses client telemetry and completion arming)
            Bridge-->>PreCreate: Verdict 6
            PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE
            FltMgr->>FS: Issue Create to Disk
            FS-->>App: File Handle
        else Post-Open Block: FO_OPEN (2001) ESP_RULE_ACTION_BLOCK (Action = 5)
            Engine-->>Bridge: Non-blocking pre-create, post-open evaluation armed
            Bridge-->>PreCreate: Verdict 6 (FLT_PREOP_SYNCHRONIZE)
            PreCreate-->>FltMgr: FLT_PREOP_SYNCHRONIZE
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
        deactivate Bridge
        deactivate PreCreate
    end
```

### Preconditions for In-Kernel Enforcement

An `ESP_RULE_ACTION_BLOCK` (`5`) rule produces an in-kernel refusal when all five conditions hold:

- **Tier 0 (`Full`) Client Authorization**: Only Tier 0 clients (`Permissions == 2`, or unattributed under `testsigning` on Build `10.0.29712.1013`) pass `Client::verify_capabilities` for `Action = 5` (`BLOCK`) and `Action = 6` (`ALLOW`).
- **Connected Client Armed (or Persisted Rule Active)**: Per-event rule counters for the target sparse `ESP_EVENT_TYPE` are nonzero so the callback enters rule evaluation rather than taking its fast pass-through exit.
- **Predicate Match Without Higher-Precedence `ALLOW` or `IGNORE`**: Within the evaluating client, no earlier `OrderGroup` rule terminated evaluation for that client via `ESP_RULE_ACTION_IGNORE` (`4`) or `ESP_RULE_ACTION_ALLOW` (`6`). Note that `ALLOW` (`6`) only exempts the current client; a lower-altitude connected client can still match an `ESP_RULE_ACTION_BLOCK` (`5`) rule and block the operation.
- **Capability Bit `0x02` (`SUPPORTS_BLOCK`) Set**: `RuleAction::from_incoming` (`wesp.sys` `ID=2823`, wire case `3`) verifies `(capabilities & 0x02) != 0` in `.rdata` (`0x1803B5CD8..0x1803B5EF4`), returning error tag `16` (`E_INVALIDARG`) on the `13` monitor/modify-only events (`1..3`, `1001..1002`, `2004`, `3007`, `3009..3011`, `4001`, `8000..8001`).
- **Valid `ESP_BLOCK_REASON` (`1..5`) and `EventModify.Type == 0`**: `EventModify.Type` at `+1088` must be `0` (`ESP_EVENT_MODIFY_TYPE_NONE`), and `u.Block.Reason` at `+1112` must be `1..3` (wire index `0..2`) for runtime events (`!= 9000`) or `4..5` (wire index `3..4`) for `9000` (`BOOT_LOAD_DRIVER`), otherwise `RuleAction::from_incoming` returns error tag `46`.

### Native `ESP_RULE_ACTION_BLOCK` (`5`) vs Orthogonal `ESP_EVENT_MODIFY` (`1..4`)

Reconciling `espclient.dll` disassembly (`EspRsCreateRule` `ID=202`, `EventModify::from_ffi` `ID=272` at `RVA 0x3AB10`) with `wesp-rule-management.md` and `wesp-rule-event-modification.md` establishes that **`ESP_RULE_ACTION_BLOCK` (`5`) and `ESP_EVENT_MODIFY` (`1..4`) are orthogonal features**:

1. **Zero-Type Fast Return in `EventModify::from_ffi` (`RVA 0x3AB2A`)**: When `EventModify.Type == 0` (`ESP_EVENT_MODIFY_TYPE_NONE`, `DataSize == 0`, `Data == NULL`), `EventModify::from_ffi` returns `Ok(None)` immediately at `RVA 0x3AB2A` **before** testing whether `EventType` is in `{2000, 3007, 8000, 8001}`. Unmodified `espclient.dll` therefore constructs and installs `Action = 5` (`ESP_RULE_ACTION_BLOCK`) descriptors natively across **all `33` block-capable events** (`32` runtime `0x02` events plus `9000` `BOOT_LOAD_DRIVER`), with optional block notifications delivered whenever `u.Block.AsyncEventQueue` (`+1120`) is non-null.
2. **Non-Zero `EventModify.Type` (`1..4`) Scope**: `EventModify::from_ffi` enters its four-event check (`8000` with `Type = 1`, `8001` with `Type = 2`, `2000` with `Type = 3`, `3007` with `Type = 4`) **only** when `EventModify.Type != 0`. Furthermore, `wesp.sys` skips `EventModify` mutations whenever the winning action is `ESP_RULE_ACTION_BLOCK` (`5`); `EventModify` executes prior to notification construction on non-blocking actions (`NOTIFY = 1`, `NO_NOTIFY = 3`, `CONTINUE_MATCHING_NEXT_RULE = 8`).
3. **Static `.rdata` Capability Bit `0x10` Skew on `7000` and `7001`**: In Build `10.0.29712.1013` `wesp.sys` (`.rdata 0x1803B5CD8..0x1803B5EF4`), `7000` (`REG_CREATE_KEY`) and `7001` (`REG_OPEN_KEY`) carry static capability mask `0x1B` (`0x01 | 0x02 | 0x08 | 0x10`), and two MSDN prose remarks (`wesp-rule-event-modification.md:76`, `wesp-registry-events.md:218`) mention registry access modification, whereas `ESP_EVENT_MODIFY_TYPE` (`1..4`), `espclient.dll` `EventModify::from_ffi` (`ID=272`), and `wesp.sys` (`ID=3158`) implement only `{8000, 8001, 2000, 3007}`.
4. **Retirement of Legacy `--enforce-compat` Patching**: Earlier reverse-engineering iterations before `esptypes.h` union `u.Block` (`+1112 Reason`, `+1120 AsyncEventQueue`) was identified passed non-zero `EventModify.Type = 3` on non-`2000` `Action = 5` descriptors, hitting error tag `108` in `EventModify::from_ffi` and motivating an in-memory 6-byte `espclient.dll` patch (`--enforce-compat`). Setting `EventModify = {0, 0, NULL}` and `u.Block.Reason = 1..5` at `+1112` makes in-memory DLL patching unnecessary; `esptool` retains `--enforce-compat` solely as a deprecated no-op compatibility flag.

| Layer | `ESP_RULE_ACTION_BLOCK` (`5`) | `ESP_RULE_ACTION_IGNORE` (`4`) | `ESP_RULE_ACTION_NOTIFY` (`1`) / `NOTIFY_ON_COMPLETION` (`2`) |
| :--- | :--- | :--- | :--- |
| `ESP_RULE_DESCRIPTOR.Action` (`+1104`) | `5` (`BLOCK`) | `4` (`IGNORE`) | `1` (`NOTIFY`) or `2` (`NOTIFY_ON_COMPLETION`) |
| Wire selector in `RuleAction::from_incoming` | `3` (requires bit `0x02`) | `5` (requires bit `0x01`) | `0` (requires bit `0x01`) or `1` (requires bit `0x08`) |
| Kernel `RuleAction` variant | `5` | `7` | `2` or `3` |
| Union `u` (`+1112..+1127`) | `+1112 Reason` (`1..5`), `+1120 AsyncEventQueue` (optional) | Unused | `+1112 AsyncEventQueue` (mandatory non-`NULL`) |
| Disposition index consumed | `Reason - 1` (`0..2` runtime; `3..4` on `9000`) | None (pass-through) | None (pass-through) |

### Disposition Determination and Disposition Tables

At match time, `ESP_RULE_ACTION_BLOCK` (`5`) supplies zero-based disposition index `Reason - 1` (`0` through `4`) to the subsystem disposition consumer.

#### Unified 5-Status Disposition Codes

Across the runtime disposition tables in `wesp.sys` (and `wesp_elam.sys` on `9000`), the five `ESP_BLOCK_REASON` values map as follows:

| `ESP_BLOCK_REASON` (`+1112`) | Wire Index | Runtime `NTSTATUS` (`!= 9000`) | Win32 / HRESULT Equivalence | Event `9000` (`BOOT_LOAD_DRIVER`) Effect |
| :---: | :---: | :---: | :--- | :--- |
| `1` (`VIRUS_INFECTED`) | `0` | `0xC0000906` (`STATUS_VIRUS_INFECTED`) | `ERROR_VIRUS_INFECTED` (`0x800700E1`) | Rejected at ingest (tag `46`) |
| `2` (`ACCESS_DENIED`) | `1` | `0xC0000022` (`STATUS_ACCESS_DENIED`) | `ERROR_ACCESS_DENIED` (`0x80070005`) | Rejected at ingest (tag `46`) |
| `3` (`NOT_FOUND`) | `2` | `0xC0000225` (`STATUS_NOT_FOUND`) | `ERROR_NOT_FOUND` (`0x80070490`) | Rejected at ingest (tag `46`) |
| `4` (`BAD_IMAGE`) | `3` | `0xC0000022` (slot present; rejected at ingest) | `ERROR_ACCESS_DENIED` (`0x80070005`) | `BDCB_CLASSIFICATION = 2` (`BdCbClassificationBadImage`; `ntoskrnl` `PnpDoPolicyCheck` enforces for non-boot-critical drivers) |
| `5` (`BAD_IMAGE_BOOT_CRITICAL`) | `4` | `0xC0000022` (slot present; rejected at ingest) | `ERROR_ACCESS_DENIED` (`0x80070005`) | `BDCB_CLASSIFICATION = 2` including boot-critical drivers |

#### Kernel Disposition Table Inventory

`wesp.sys` instantiates three runtime disposition tables in `.rdata`:

| Table Identifier | Data Type | Consumer Routine | Operational Effect |
| :--- | :--- | :--- | :--- |
| Filesystem and KTM Disposition Table | `64`-bit Packed (`status << 32 \| 1`) | Minifilter pre-op (`2000`, `2002..2003`, `3000..3006`, `3008`, `4000`, `4002`) and post-create (`2001`, `5000`, `6000`) callbacks | Low dword `1` selects complete-with-status (pre-op) or `FltCancelFileOpen` (post-create); high dword writes `CallbackData->IoStatus.Status`. |
| Process Creation Disposition Table | `32`-bit `NTSTATUS` | `PsSetCreateProcessNotifyRoutineEx2` callback (`1000`) | Writes selected status directly to `PS_CREATE_NOTIFY_INFO.CreationStatus`. |
| Shared Registry Disposition Table | `32`-bit `NTSTATUS` | `CmRegisterCallbackEx` pre-operation dispatcher (`7000..7014`) | Returns selected `NTSTATUS` from the registry callback to Configuration Manager. |

### Subsystem Refusal and Modification Mechanics

#### Master Per-Family Enforcement and Modification Inventory

| Family | Event Types | Capability Bits | Native `BLOCK` (`Action = 5`) and `EventModify` Behavior on Build `10.0.29712.1013` |
| :--- | :--- | :---: | :--- |
| Thread & Process Exit / Image Load | `1..3`, `1001..1002` | `0x01` | Monitor-only (`void` OS notification routines; `Action = 5` rejected with tag `16`). |
| Process Create | `1000` | `0x03` | Native `Action = 5` (`Reason 1..3`) writes `PS_CREATE_NOTIFY_INFO.CreationStatus`, aborting process creation in-kernel. |
| File Create | `2000` | `0x1B` | Native `Action = 5` (`Reason 1..3`) completes pre-create with `FLT_PREOP_COMPLETE`. Non-blocking rules also support `EventModify.Type = 3` (`ESP_FO_CREATE_MODIFY`, Tier 0 only). |
| File Open | `2001` | `0x03` | Native `Action = 5` (`Reason 1..3`) evaluates in `EspFsFilePostOpen` and cancels the open via `FltCancelFileOpen` in `EspFltPostCreate`. |
| File Read & Write | `2002`, `2003` | `0x0B` | Native `Action = 5` (`Reason 1..3`) completes pre-read / pre-write with `FLT_PREOP_COMPLETE`. |
| File Cleanup & Unlock | `2004`, `3009` | `0x09` | Monitor and completion only (`0x02` clear; OS cleanup/unlock cannot fail). |
| Filesystem Operations | `3000..3006`, `3008` | `0x0B` | Native `Action = 5` (`Reason 1..3`) fails section sync, query/set info, set security, directory query, FSCTL, set EA, and byte-range lock in pre-operation callbacks. |
| File Query-Open | `3007` | `0x19` | `0x02` clear (`Action = 5` rejected); supports `EventModify.Type = 4` (`ESP_FS_QUERY_OPEN_FILE_MODIFY { BOOL ShouldVetoBinding }`), vetoing `bindflt` bind-link resolution (`FLT_PREOP_DISALLOW_FASTIO` / bind veto). |
| KTM Commit & Rollback | `3010`, `3011` | `0x01` | Monitor-only in Build `10.0.29712.1013` `.rdata` (`0x02` clear; note `wesp-transaction-events.md` prose says `3010` supports block, whereas static `.rdata` is `0x01`). |
| Volume Mount & FSCTL | `4000`, `4002` | `0x0B` | Native `Action = 5` (`Reason 1..3`) fails volume mount (`EspFsVolumePreMount`) and volume FSCTL (`4002`). On `4000`, `+960` (`TargetFileObject` inclusion) must stay `0`. |
| Volume Dismount | `4001` | `0x01` | Monitor-only (`0x02` clear). |
| Named Pipe & Mailslot Create | `5000`, `6000` | `0x0B` | `wesp.sys` accepts `Action = 5` (`Reason 1..3`); `EspFltPipePostCreate` and `EspFltMailslotPostCreate` invoke `FltCancelFileOpen` when post-create returns packed `1` (note named-pipe and mailslot filesystem drivers do not always honor post-create `FltCancelFileOpen` identically to NTFS). |
| Registry Pre-Operations | `7000..7014` | `0x1B` (`7000..7001`), `0x0B` (`7002..7014`) | Native `Action = 5` (`Reason 1..3`) accepted on all `15` events (`7002..7014` fail immediately via Configuration Manager callback status; on `7000`/`7001`, verify kernel Configuration Manager pre-create/pre-open status handling per build). |
| Object Handle Create & Duplicate | `8000`, `8001` | `0x19` | `0x02` clear (`Action = 5` rejected with tag `16`, per MSDN by-design `ObRegisterCallbacks` contract); strip access bits via `EventModify.Type = 1` (`8000`) and `Type = 2` (`8001`) instead. |
| Boot Driver Load | `9000` | `0x07` | Supports `Action = 5` (`Reason 4..5` only) and `Action = 6` (`ALLOW`, `0x04`); requires `Lifetime = 4` (`PERSISTED_EARLY_BOOT`) to enforce through `wesp_elam.sys` during boot. |

#### File Create Pre-Complete Refusal (`2000`) and Access Mask Modification (`EventModify = 3`)

On `2000` (`ESP_EVENT_TYPE_FO_CREATE`, fired when `CreateDisposition != FILE_OPEN`), `Action = 5` (`ESP_RULE_ACTION_BLOCK`) maps `Reason - 1` (`0..2`) through the Filesystem Disposition Table to `(status << 32) | 1`, causing `EspFltPreCreate` to write `CallbackData->IoStatus.Status` and return `FLT_PREOP_COMPLETE` before the IRP reaches the filesystem.

When a non-blocking rule on `2000` specifies `EventModify.Type = 3` (`ESP_EVENT_MODIFY_TYPE_FO_CREATE`, `DataSize = 16`, `ESP_FO_CREATE_MODIFY` wrapping `ESP_ACCESS_MASK_MODIFICATION_LIST`), `wesp.sys` (`ID=1880`) iterates each `8`-byte `ESP_ACCESS_MASK_MODIFICATION { ACCESS_MASK AccessToSet (+0); ACCESS_MASK AccessToClear (+4); }` entry (`(AccessToSet & AccessToClear) == 0` enforced in `espclient.dll` `ID=273`), updates both `SecurityContext->DesiredAccess` and `AccessState->RemainingDesiredAccess` via `mask = (mask | AccessToSet) & ~AccessToClear`, calls `FltSetCallbackDataDirty(CallbackData)`, and proceeds with the modified access mask.

#### Process Creation Blocking (`1000`)

On `1000` (`ESP_EVENT_TYPE_PROCESS_CREATE`), `Action = 5` (`Reason 1..3`, `EventModify.Type = 0`) indexes the Process Creation Disposition Table (`0xC0000906`, `0xC0000022`, `0xC0000225`):

```c
if (action_index < 5)
{
    selected_status = disposition_table[action_index];
    CreateInfo->CreationStatus = selected_status;
    return;
}
```

Writing a failing `NTSTATUS` into `PS_CREATE_NOTIFY_INFO.CreationStatus` instructs `ntoskrnl` to abort process creation immediately without requiring any `espclient.dll` modification.

#### Object Manager Handle Access Modification (`8000` and `8001`) and Query-Open Bind Veto (`3007`)

Because Windows `ObRegisterCallbacks` cannot fail handle creation outright (`OB_PREOP_SUCCESS` is the sole return code), `8000` (`OB_CREATE_HANDLE`) and `8001` (`OB_DUPLICATE_HANDLE`) omit `0x02` (`BLOCK`) and enforce least-privilege access stripping through `EventModify.Type = 1` (`ESP_OB_CREATE_HANDLE_MODIFY`) and `Type = 2` (`ESP_OB_DUPLICATE_HANDLE_MODIFY`), rewriting `Parameters->CreateHandleInformation.DesiredAccess` or `DuplicateHandleInformation.DesiredAccess` via `mask = (mask | AccessToSet) & ~AccessToClear` (for example clearing `PROCESS_VM_WRITE` `0x0020` or `PROCESS_DUP_HANDLE` `0x0040`).

On `3007` (`ESP_EVENT_TYPE_FS_QUERY_OPEN_FILE`), `EventModify.Type = 4` (`ESP_FS_QUERY_OPEN_FILE_MODIFY { BOOL ShouldVetoBinding; }`, `DataSize = 4`) instructs `wesp.sys` (`ID=141`) to veto `bindflt.sys` bind-link resolution during `IRP_MJ_NETWORK_QUERY_OPEN` without failing the subsequent fallback `IRP_MJ_CREATE`.

#### Post-Operation Cancellation (`2001`, `5000`, `6000`)

On `2001` (`ESP_EVENT_TYPE_FO_OPEN`, fired when `CreateDisposition == FILE_OPEN`), `EspFltPreCreate` synchronizes the IRP (`FLT_PREOP_SYNCHRONIZE`) and evaluates `2001` rules in `EspFsFilePostOpen` after the filesystem opens the target. When an `Action = 5` rule matches, `EspFltPostCreate` invokes `FltCancelFileOpen(Instance, FileObject)`, zeroes `IoStatus.Information`, writes the disposition `NTSTATUS` (`0xC0000906`, `0xC0000022`, or `0xC0000225`) into `CallbackData->IoStatus.Status`, removes tracking state via `EspfsRemoveFileObject`, and returns `FLT_POSTOP_FINISHED_PROCESSING`.

### Architectural Invariants: What `BLOCK` Is Not

- **`BLOCK` (`Action = 5`) is not an `EventModify` access-mask rewrite**: `Action = 5` requires `EventModify.Type == 0` and fails the operation via disposition status or `FltCancelFileOpen`, whereas `EventModify` (`Type 1..4`) mutates access masks or bind-link flags on non-blocking rules.
- **Post-open cancellation (`2001`) is distinct from pre-create completion (`2000`)**: `2000` terminates in `EspFltPreCreate` before the filesystem sees the IRP (`FLT_PREOP_COMPLETE`), whereas `2001` opens at the filesystem and rolls back in `EspFltPostCreate` via `FltCancelFileOpen`.
- **`BLOCK` is not a synchronous user-mode callout**: `wesp.sys` evaluates ROBDD predicates in-kernel and never blocks kernel threads waiting for a user-mode `FilterReplyMessage` verdict. When `u.Block.AsyncEventQueue` (`+1120`) is supplied, block telemetry is delivered asynchronously after the kernel verdict is already determined.
- **`IGNORE` (`Action = 4`) is not `BLOCK` (`Action = 5`)**: `Action = 4` suppresses notifications and completion arming for the current client while letting the OS operation proceed, whereas `Action = 5` aborts the OS operation across all clients.
- **`ALLOW` (`Action = 6`) is client-scoped, not host-global**: `Action = 6` (supported on `9000`) prevents subsequent rules of the **same client** from blocking the driver load, while connected or persisted clients at lower altitudes still evaluate their own rules.

# Telemetry Plane and Client Runtime

## Asynchronous Notification Pipeline and Memory Accounting

The notification delivery pipeline mediates the transfer of event telemetry from the kernel driver to connected user-mode agents.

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
        Driver->>Driver: Populate Pointer Fixup Table (_ESP_POINTER_FIXUP_)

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
        Note over Client: Envelope contains:<br/>NotificationId, QueueGuid, Fixup Table,<br/>but NOT variable-length payload.

        Client->>Port: FilterSendMessage(Kind 28: Payload Fetch)
        activate Port
        Port->>Driver: Request Variable Payload
        activate Driver
        Driver-->>Port: Return Payload Bytes
        deactivate Driver
        Port-->>Client: Payload Received
        deactivate Port

        Client->>Client: EspRsInitNotification():<br/>Apply Dual-Base Pointer Relocations<br/>across Envelope & Payload Bases

        alt Mode 1: Callback Delivery
            Client->>Agent: Execute Application Callback(Notification)
        else Mode 2: IOCP Delivery
            Client->>Client: PostQueuedCompletionStatus(<br/>  CompletionPort, Bytes: 0x20, Key: 0, Overlapped: Notification<br/>)
            Agent->>Client: GetQueuedCompletionStatus()
        end
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Agent: Independent Lifecycle Completion
        Agent->>Agent: Inspect Properties & Perform Analysis
        Agent->>Client: EspCompleteEventNotification(NotificationId)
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

### Producer-Consumer Queue Architecture

The kernel-side `EventQueue` manages event buffering:

- **Queue States**: A queue operates in `Async` state (buffering events while a user-mode connection is pending or disconnected) or `Connected` state (actively signaling worker threads).
- **Memory Quota and Accounting**: Every notification incurs a base memory charge calculated as `(element_count << 16) | 0x1000` (a 4,096-byte baseline plus 65,536 bytes per counted sub-element).
- **Memory Pressure Monitoring**: The queue monitors memory usage percentage against configured low and high thresholds. Level 1 indicates limit saturation, Level 2 indicates elevated low-threshold pressure, and Level 3 indicates recovery. State transitions emit telemetry warnings, alerting security agents to potential backpressure conditions.
- **Notification Entry States**: Individual entries transition across five states: Buffered (0), Pending (1), In-Flight Send (2), Delivered (3), and Removed/Failed (4). Clearing a queue via `EspClearEventQueue` removes only entries in state 1.
- **Producer and Consumer Stages**: Quota applies at enqueue time, not at delivery. The consumer stage blocks in `FltSendMessage` until the client drains the port: the event worker passes Timeout NULL for variable-length delivery with a length assert, while the state worker passes a 30-second relative timeout for 4-byte notifications.

### Notification Formatting, Pointer Relocation, and Official Envelope ABI

`wesp.sys` maintains two nonpaged lookaside slabs for notifications: a `4 KiB` envelope slab and a `64 KiB` overflow payload slab:

- **Kernel-Internal Framing (`_ESP_EVENT_NOTIFICATION_HEADER_` and `_ESP_POINTER_FIXUP_`)**: Inside the Stage 1 `0x1010`-byte (`4,112`-byte) receive buffer, a `120`-byte (`0x78`-byte) internal header tracks total payload length, the kernel notification correlation cookie, and `24`-byte `_ESP_POINTER_FIXUP_` relocation entries (`TargetOffset`, `SourceOffset`, `Alignment`). On receipt in user mode, `EspRsInitNotification` resolves every relative pointer across the fixed envelope and optional Stage 2 heap buffer into absolute user-mode pointers before invoking the callback or posting to IOCP.
- **Official User-Mode `ESP_EVENT_NOTIFICATION` (`32` Bytes, `esptypes.h`)**:
  - `+0`: `GUID EventQueueId` (`16`B queue `GUID`, not an `8`-byte numeric cookie).
  - `+16`: `ESP_EVENT_NOTIFICATION_VERSION Version` (`4`B: `1 = ESP_EVENT_NOTIFICATION_VERSION_1`, followed by `4` bytes of alignment padding at `+20..+23`).
  - `+24`: `void* NotificationData` (`8`B relocated user-mode pointer to `ESP_EVENT_NOTIFICATION_DATA_V1`).
- **Official `ESP_EVENT_NOTIFICATION_DATA_V1` (`168` Bytes / `0xA8` Bytes, `esptypes.h`)**:
  - `+0`: `UINT64 EventId` (`8`B monotonic kernel event identifier).
  - `+8`: `GUID RuleId` (`16`B `GUID` of the matched rule).
  - `+24`: `ESP_RULE_ACTION RuleAction` (`4`B matched `ESP_RULE_ACTION` in `1..9`).
  - `+28`: `ESP_EVENT_NOTIFICATION_FLAGS NotificationFlags` (`4`B: `0x1 = ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED` when buffered while the queue had no active listener, such as early boot).
  - `+32`: `ESP_THREAD_INFO CurrentThread` (`40`B `PsGetCurrentThread` snapshot).
  - `+72`: `ESP_PROCESS_INFO CurrentProcess` (`48`B `PsGetCurrentProcess` snapshot, walking `ParentProcessInfo` with PID-reuse guard `ChildStartKey > ParentStartKey` in `wesp.sys` `ID=2564`).
  - `+120`: `ESP_EVENT_TYPE EventType` (`4`B sparse `ESP_EVENT_TYPE`, followed by `4` bytes of padding at `+124..+127`).
  - `+128`: `ESP_PROPERTY_QUERY ClientQuery` (`16`B results for `RuleConfig.ClientConfig.Properties`).
  - `+144`: `ESP_PROPERTY_QUERY EventQuery` (`16`B results for `RuleConfig.EventConfig.Properties`).
  - `+160`: `const void* EventParameters` (`8`B relocated pointer to the per-event `ESP_<EVENT>_PARAMETERS` struct documented across all `46` active events in [Complete Event Configuration and Notification Parameter Schemas](#complete-event-configuration-and-notification-parameter-schemas)).

Related-object collection in `wesp.sys` recurses before formatting: `ESP_FILE_OBJECT_INFO` chains into `FileStream`/`Volume`/`Pipe`/`Mailslot` and `KtmTransaction` collectors; `ESP_THREAD_INFO` chains into `Token` and `OwningProcess` collectors; `ESP_PROCESS_INFO` chains into `Token`, `ImageFile` (`FileStream`, `File`, `Volume`, and `Disk`), and `ParentProcessInfo`; and `ESP_REGISTRY_KEY_OBJECT_INFO` chains into `RegistryKey` and `KtmTransaction` collectors.

### Two-Stage Retrieval Protocol

To balance fixed-buffer efficiency with variable-length event data, delivery uses a two-stage protocol:

1. **Stage 1 (Envelope Delivery)**: `EspAllocateEventNotification(void)` returns an `ESP_EVENT_NOTIFICATION*` (`NULL` on allocation failure) backed by a `4,112`-byte (`0x1010`-byte) allocation (`16`-byte `FILTER_MESSAGE_HEADER` + `8`-byte header prefix + `4,088`-byte data region). `EspArmEventNotification(Queue, Notification)` (`Queue` may be `NULL` when re-arming a previously armed notification on the same queue) posts an overlapped `FilterGetMessage` read (`ERROR_IO_PENDING` `0x800703E5` treated as success).
2. **Stage 2 (Overflow Payload Retrieval)**: When variable-length data exceeds the `4,088`-byte inline region, `espclient.dll` allocates a heap buffer and sends `FilterSendMessage` Wire Tag `28` (`GetNotificationPayload`) before running `EspRsInitNotification`.

### Dedicated State-Change Channel

`EspSetEventQueueStateChangeCallback(Queue, Callback, CallbackContext, MemoryThresholdPercent, RecoveryThresholdPercent)` (`5` parameters; `RecoveryThresholdPercent < MemoryThresholdPercent` or `0`) opens Connect Opcode `6` (`Cookie = 3`) and delivers `4`-byte `ESP_EVENT_QUEUE_STATE` values (`1 = ESP_EVENT_QUEUE_STATE_FULL`, `2 = ESP_EVENT_QUEUE_STATE_MEMORY_THRESHOLD_EXCEEDED`, `3 = ESP_EVENT_QUEUE_STATE_RECOVERED`) with a `30`-second relative kernel send timeout.

### Lifecycle Completion Acknowledgment

When the user-mode consumer finishes inspecting an event, it calls `EspCompleteEventNotification(Notification)` (Wire Tag `2`), removing the entry from the kernel in-flight hash table and refunding its `(element_count << 16) | 0x1000` memory charge. `EspCompleteEventNotification` imposes no kernel deadline and may execute out of order, though uncompleted notifications retain `MaxCapacityBytes` quota and keep referenced `ESP_EVENT_OBJECT` IDs alive. `EspFreeEventNotification(Notification)` (`VOID` return) frees the user-mode buffers and must **never** be called while `Notification` remains armed on a connected queue.

# Client Library Architecture: espclient.dll

## Client Runtime Overview

`espclient.dll` (`1,115,280` bytes on Build `10.0.29712.1013`) implements the user-mode WESP SDK (`espclient.h` and `esptypes.h`). The official SDK surface comprises **`155` callable items**: **`120` PE function exports** (`ordinals 1..120`, plus the non-API PE entry point `_DllMainCRTStartup`), **`33` header-only `inline` property accessors** (`EspGetPropertyError` plus `32` typed `EspGetProperty*` helpers), and **`2` callback function-pointer typedefs** (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`).

Internally, `espclient.dll` partitions into three layers: the exported C API (`client\dll\api.cpp`), an internal C++ runtime (`Esp::` namespace owning port handles, `PortListener` thread-pool I/O, and `utl::_RefCountBase` reference-counted bodies), and a statically linked Rust crate (`espclient_rs`) that validates descriptors, compiles ROBDDs, and relocates notifications across `38` `EspRs*` shims and `6` `EspCpp*` reverse callbacks.

Every opaque handle (`ESP_CLIENT`, `ESP_EVENT_QUEUE`, `ESP_FILTER`, `ESP_RULE`, `ESP_COLLECTION`, `ESP_EVENT_OBJECT_REF`) is a `16`-byte `{ Body*, utl::_RefCountBase* }` heap pair, whereas `ESP_EVENT_OBJECT` is a direct non-owning view pointer that carries no close function.

### Client Identity Versus Session Connection

- **Identity Registration (`EspRegisterClient`)**: Ephemeral Connect Opcode `1` transmitting `32`-byte `ESP_CLIENT_DESCRIPTOR { GUID ClientId (+0); PCWSTR ClientName (+16, 1..256 chars); PCWSTR Altitude (+24, 1..256 chars arbitrary-precision decimal string); }`. `wesp.sys` (`ClientManager::register`, `ID=3013`) enforces uniqueness (`0x800700B7` `ERROR_ALREADY_EXISTS`) strictly on **`ClientId` and `Altitude`** (`ClientName` is non-unique), enforces a `64`-client table cap (`ID=2980`), restricts Tier 1 (`Restricted`) altitudes to `320000..329998` (`ID=3005`), persists the entry to `\Registry\Machine\SYSTEM\WESP\PersistedStore\Clients`, and closes the port handle immediately.
- **Session Connection (`EspConnectClient`)**: Persistent Connect Opcode `3` (`Cookie = 1`) returning an `ESP_CLIENT` handle. In `wesp.sys` (`ID=3012`), retail (`!testsigning`) enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` plus `(PsProtection & 0xF7) == 0x31` (`AM-PPL`) when `Permissions == 2`; under `testsigning` on Build `10.0.29712.1013`, both the `0x4D564900` prefix check and `AM-PPL` check are bypassed.
- **Identity Unregistration (`EspUnregisterClient`)**: Ephemeral Connect Opcode `2` removing persisted metadata, queues, collections, and rules for a disconnected client (`0x8007139F` `ERROR_INVALID_STATE` if an active session remains connected). `EspQueryClientDescriptor(ClientId, &Descriptor)` allocates a single contiguous block containing `ESP_CLIENT_DESCRIPTOR` plus embedded `ClientName` and `Altitude` strings, freed with one `EspFreeMemory(Descriptor)` call.

Session establishment completes with queue creation (`EspCreateEventQueue`); queue close, session disconnect, and client unregistration are teardown.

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
        App->>Client: EspRegisterClient(Descriptor: GUID, Name, Altitude)
        activate Client
        Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 1 + GUID + Name + Altitude<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        activate Driver
        Driver->>Driver: Validate Descriptor Bounds (<= 256 chars)
        Driver->>Driver: Verify Altitude Uniqueness via RtlCompareAltitudes
        Driver->>Store: Persist Client Identity (ZwCreateRegistryTransaction)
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
        Port->>Driver: Query code integrity, then token attributes<br/>Apply the discriminator and protection check when test signing is off
        activate Driver
        Driver-->>Port: Accept Session (cookie 1, Role 1 port handle)
        deactivate Driver
        Port-->>Client: Session Established
        Client->>Client: Store Port Handle in Esp::ClientObject<br/>Initialize Refcount (Strong=1, Weak=1)
        Client->>Client: Allocate 16-byte Public Handle Pair<br/>{ Esp::ClientObject*, utl::_RefCountBase* }
        Client-->>App: Return S_OK with ClientHandle
        deactivate Client
        deactivate Port
    end
```

### Handle Encapsulation and Reference Counting

Public handles are returned as opaque pointer-sized handles representing an internal 16-byte structure:

- Pointer 1: Address of the underlying object body (`Esp::ClientObject`, `Esp::EventQueue`, `Esp::Filter`, `Esp::Rule`, `Esp::Collection`, or `Esp::EventObjectReference`).
- Pointer 2: Address of the intrusive reference-count control block (`utl::_RefCountBase`).

Notable object-internal fields: `Esp::ClientObject` stores its session port handle and client GUID; `Esp::PortListener` stores its port handle; `Esp::Rule` and `Esp::Filter` hold no port handle until `EspUpdateRules` serializes them. The port handle is stored in the internal body structure past the 16-byte refcount header.

The control block maintains separate strong and weak 32-bit reference counters. Handle duplication increments the strong counter using atomic interlocked operations. Closing a handle (`EspCloseFilter`, `EspCloseRule`, `EspCloseCollection`, `EspCloseEventQueue`, `EspCloseEventObjectReference`) decrements the strong counter; when the counter reaches zero, the object deleter executes, closing driver handles and releasing heap buffers. The `utl::_RefCountBase` implementation provides an optimized fast-path check: if strong and weak counts both equal 1, destruction executes immediately without secondary atomic synchronization.

### Delivery Modes and Thread-Pool I/O

`EspCreateEventQueue(Client, Descriptor, &Queue)` creates an event queue from a `32`-byte `ESP_EVENT_QUEUE_DESCRIPTOR`: `+0 GUID QueueId` (`GUID_NULL` auto-generates a `GUID`), `+16 ESP_EVENT_QUEUE_TYPE QueueType` (`1 = ESP_EVENT_QUEUE_TYPE_ASYNC`), `+20 ESP_EVENT_QUEUE_LIFETIME Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), `+24 UINT32 MaxCapacityBytes` (`0` = kernel default), and `+28 ESP_EVENT_NOTIFICATION_VERSION NotificationVersion` (`1 = ESP_EVENT_NOTIFICATION_VERSION_1`).

Event queues transition from Mode `0` (`Disconnected`) to exactly one delivery binding:

- **Mode 1 (`EspConnectEventQueueWithCallback`)**: `EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, CallbackContext)` (`4` arguments; `MaxWorkerThreadCount == 0` defaults to logical processor count, `1` enforces serial callback dispatch) invokes `ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK(Notification, CallbackContext)` on internal `Esp::PortListener` thread-pool threads.
- **Mode 2 (`EspConnectEventQueueWithIocp`)**: `EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)` (`3` arguments, `espclient.dll` `ID=1179`) takes `MaxWorkerThreadCount` in argument `2` (never a caller-supplied `HANDLE`) and writes a newly created and duplicated completion-port `HANDLE` into `*IocpHandle` that the caller **must** close via `CloseHandle(*IocpHandle)`. Ready notifications post with `CompletionKey = 0` (`ESP_IOCP_COMPLETION_KEY_NOTIFICATION`) and `lpOverlapped = (LPOVERLAPPED)Notification`; queue teardown posts `CompletionKey = 1` (`ESP_IOCP_COMPLETION_KEY_TEARDOWN`).

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Listener as espclient.dll<br/>Esp::PortListener
    participant TP as ntdll.dll<br/>Thread Pool IO<br/>(CreateThreadpoolIo)
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Queue Port)
    participant Driver as wesp.sys<br/>EventQueue

    rect rgb(240, 245, 255)
        Note over App,Driver: Delivery Mode 1: Thread-Pool Worker Callback (4 Arguments)
        App->>Listener: EspConnectEventQueueWithCallback(Queue, MaxWorkerThreadCount, Callback, Context)
        activate Listener
        Listener->>Listener: CreateThreadpool() (0 defaults to CPU count)<br/>CreateThreadpoolIo(Port, ThreadPoolCallback)
        Listener->>Port: StartThreadpoolIo() + FilterGetMessage(0x1010 Envelope)
        activate Port
        Port-->>TP: Overlapped Read Pending
        deactivate Port
        Listener-->>App: S_OK (Queue Listening in Mode 1)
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
        Note over App,Listener: No listener re-arm on the event path.<br/>The application re-arms with EspArmEventNotification<br/>after EspCompleteEventNotification. Only the state channel auto-re-arms.
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Delivery Mode 2: I/O Completion Port Binding (3 Arguments)
        App->>Listener: EspConnectEventQueueWithIocp(Queue, MaxWorkerThreadCount, &IocpHandle)
        activate Listener
        Listener->>Listener: CreateIoCompletionPort(INVALID_HANDLE_VALUE)<br/>DuplicateHandle into Caller Process
        Listener-->>App: S_OK with *IocpHandle (Caller owns CloseHandle)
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
        Note over App,Driver: Dedicated State-Change Channel (5 Arguments, Auto-Rearming)
        App->>Listener: EspSetEventQueueStateChangeCallback(Queue, StateCallback, Context, MemPct, RecPct)
        activate Listener
        Listener->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 6 + ClientRef + QueueGuid + Thresholds<br/>)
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
        Listener->>App: Execute StateCallback(Queue, State, Context)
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

The event path does not auto-re-arm: `Esp::PortListener::ThreadPoolCallback` dispatches `Notification` and decrements the pending counter without re-arming, so the consumer calls `EspArmEventNotification(Queue, Notification)` (`Queue` may be `NULL` on re-arm) after `EspCompleteEventNotification`. During `EspDisconnectEventQueue` / `EspCloseEventQueue`, `PortListener::CompleteDisconnect` enforces a `300,000 ms` (`5`-minute) unbiased-time drain budget for in-flight callbacks and triggers `_FailFast_Unexpected` if user callbacks fail to drain within that window.

### Object Reference Subsystem

Tier 0 (`Full`) clients create owning `ESP_EVENT_OBJECT_REF` handles (`Wire Tag 3` create, `Wire Tag 4` `CloseKey` release) across `15` internal `ReferenceEventObject` key kinds (`1..15`, mapped to `0..14` on the wire) through `21` reference and view exports:

- **Event Object By View or ID (`Key 1`, `8`B `EventObjectId`)**: `EspCreateEventObjectReference(Object, &Ref)`, `EspCreateEventObjectReferenceById(Client, ObjectId, &Ref)`, and `EspDuplicateEventObjectReference(Ref, &Dup)` (`ObjectId != 0`; works for all `14` object types including notification-only `FILE_OBJECT`, `REGISTRY_KEY_OBJECT`, and `KTM_TRANSACTION`).
- **Process and Thread (`Key 2` and `Key 3`, `4`B `PID`/`TID`)**: `EspCreateProcessReference` and `EspCreateThreadReference` (`!= 0`).
- **File and FileStream By Path or ID (`Key 4..7`)**: `EspCreateFileReferenceByPath` (`Key 4`) and `EspCreateFileStreamReferenceByPath` (`Key 6`) accept a `24`-byte `ESP_PATH` (`1=DOS` or `2=NT`), normalized by `Esp::EnsureNtPath` into a `16`-byte wire `UNICODE_STRING`. `EspCreateFileReferenceById` (`Key 5`, `32`B `GUID + FILE_ID_128`) validates `FileId->Type == ExtendedFileIdType` (`2`) and `dwSize >= 24`, whereas `EspCreateFileStreamReferenceById` (`Key 7`, `48`B `GUID + FILE_ID_128 + UNICODE_STRING`) in Build `10.0.29712.1013` (`ID=1089`) omits the `return E_INVALIDARG` branch when `FileId->Type != 2` and substitutes `16` zero bytes.
- **Volume and Disk (`Key 8` `16`B `GUID`, `Key 9` `16`B wire `UNICODE_STRING` from `24`B `ESP_PATH`)**: `EspCreateVolumeReference` and `EspCreateDiskReference`. Note that on Build `10.0.29712.1013`, `wesp.sys` (`ID=2118`) resolves `Key 9` via `FltGetVolumeFromName` + `FltGetDiskDeviceObject`, succeeding for volume paths (`C:` or `\Device\HarddiskVolume3`) and returning `0x80070015` on raw `\Device\Harddisk0\DR0` or `\\.\PhysicalDrive0` paths.
- **Pipe, Mailslot, and RegistryKey (`Key 10..12`, `16`B wire `UNICODE_STRING` from `24`B `ESP_PATH`)**: `EspCreatePipeReference`, `EspCreateMailslotReference`, and `EspCreateRegistryKeyReference` (accepts both `1=DOS` `HKLM\...` and `2=NT` `\REGISTRY\...` paths without opening the key handle in `wesp.sys`).
- **Process and Thread Tokens (`Key 13` and `Key 14`, `4`B `PID`/`TID`)**: `EspCreateProcessTokenReference` (primary token) and `EspCreateThreadTokenReference` (impersonation token; returns `0xC000005C` `STATUS_NO_TOKEN` when not impersonating).
- **Desktop (`Key 15`, `8`B `HDESK`)**: `EspCreateDesktopReference(Client, PCWSTR DesktopName, &Ref)` (`ID=1085`) calls `USER32!OpenDesktopW(DesktopName, 0, FALSE, MAXIMUM_ALLOWED)` in user mode, transmits the `HDESK` handle value on `Key 15`, and calls `CloseDesktop`.

### Driver Dispatch and Object Lookup

The driver resolves each key through `EventObjectManager::get_event_object_by_key` (`Wire Tag 3`, Tier 0 only; Tier 1 fails with `STATUS_ACCESS_DENIED`), mints or increments the `EventObject` entry, and records a monotonic `CloseKey` in the per-client reference table (see [Event Object Identity and Argument Resolution](#event-object-identity-and-argument-resolution)).

### Reply Blob, All 14 `ESP_EVENT_OBJECT_TYPE` Schemas, and Views

A successful `Wire Tag 3` call returns `32` bytes (`+0 UINT64 CloseKey`, `+8 ClientPtr slot`, `+16 UINT64 EventObjectId`, `+24 ESP_EVENT_OBJECT_TYPE Type`, `+28 pad`). Every `ESP_<OBJECT>_CONFIG` (`64`B..`520`B) begins with a `64`-byte base header (`+0 Flags`, `+8 ESP_EVENT_OBJECT_CONFIG EventObjectConfig [40B]`, `+48 PropertiesCount`, `+56 Properties*`), and every `ESP_<OBJECT>_INFO` (`24`B..`48`B) begins with `24`-byte `ESP_EVENT_OBJECT_INFO { +0 ESP_EVENT_OBJECT Object, +8 ESP_PROPERTY_QUERY PropertyQuery }`:

| `ESP_EVENT_OBJECT_TYPE` | Official `ESP_*_CONFIG` (`sizeof`) | Official `ESP_*_INFO` (`sizeof`) | Reachability (`Wire Tag 3` Keys & Notifications) |
| :--- | :--- | :--- | :--- |
| `1 = THREAD` | `ESP_THREAD_CONFIG` (`520`B: `+64 Token`, `+128 OwningProcess`) | `ESP_THREAD_INFO` (`40`B: `+24 Token*`, `+32 OwningProcess*`) | `Key 3` (`TID`), `Key 1` (`ById`), notifications |
| `2 = PROCESS` | `ESP_PROCESS_CONFIG` (`392`B: `+64 Token`, `+128 ImageFile`, `+384 Parent*`) | `ESP_PROCESS_INFO` (`48`B: `+24 Token*`, `+32 ImageFile*`, `+40 Parent*`) | `Key 2` (`PID`), `Key 1` (`ById`), notifications |
| `3 = FILE` | `ESP_FILE_CONFIG` (`192`B: `+64 Volume`) | `ESP_FILE_INFO` (`32`B: `+24 Volume*`) | `Key 4` (`ByPath`), `Key 5` (`ById`), `Key 1` |
| `4 = FILE_OBJECT` | `ESP_FILE_OBJECT_CONFIG` (`392`B: `+64 Tx`, `+128 TargetType`, `+136 TargetUnion`) | `ESP_FILE_OBJECT_INFO` (`48`B: `+24 Tx*`, `+32 TargetType`, `+40 TargetUnion*`) | Notification view + `Key 1` (`ById`) while live |
| `5 = FILE_STREAM` | `ESP_FILE_STREAM_CONFIG` (`256`B: `+64 File`) | `ESP_FILE_STREAM_INFO` (`32`B: `+24 File*`) | `Key 6` (`ByPath`), `Key 7` (`ById`), `Key 1` |
| `6 = VOLUME` | `ESP_VOLUME_CONFIG` (`128`B: `+64 Disk`) | `ESP_VOLUME_INFO` (`32`B: `+24 Disk*`) | `Key 8` (`GUID`), `Key 1` (`ById`), notifications |
| `7 = DISK` | `ESP_DISK_CONFIG` (`64`B) | `ESP_DISK_INFO` (`24`B) | `Key 9` (`DiskPath`), `Key 1` (`ById`), notifications |
| `8 = REGISTRY_KEY` | `ESP_REGISTRY_KEY_CONFIG` (`64`B) | `ESP_REGISTRY_KEY_INFO` (`24`B) | `Key 12` (`KeyPath`), `Key 1` (`ById`), notifications |
| `9 = REGISTRY_KEY_OBJECT` | `ESP_REGISTRY_KEY_OBJECT_CONFIG` (`192`B: `+64 Key`, `+128 Tx`) | `ESP_REGISTRY_KEY_OBJECT_INFO` (`40`B: `+24 Key*`, `+32 Tx*`) | Notification view + `Key 1` (`ById`) while live |
| `10 = DESKTOP` | `ESP_DESKTOP_CONFIG` (`64`B) | `ESP_DESKTOP_INFO` (`24`B) | `Key 15` (`OpenDesktopW` `HDESK`), `Key 1`, `8000..8001` |
| `11 = KTM_TRANSACTION` | `ESP_KTM_TRANSACTION_CONFIG` (`64`B) | `ESP_KTM_TRANSACTION_INFO` (`24`B) | Notification view + `Key 1` (`ById`) while live |
| `12 = PIPE` | `ESP_PIPE_CONFIG` (`64`B) | `ESP_PIPE_INFO` (`24`B) | `Key 10` (`PipePath`), `Key 1`, `5000` notifications |
| `13 = MAILSLOT` | `ESP_MAILSLOT_CONFIG` (`64`B) | `ESP_MAILSLOT_INFO` (`24`B) | `Key 11` (`MailslotPath`), `Key 1`, `6000` notifications |
| `14 = TOKEN` | `ESP_TOKEN_CONFIG` (`64`B) | `ESP_TOKEN_INFO` (`24`B) | `Key 13` (`ProcessToken`), `Key 14` (`ThreadToken`), `Key 1` |

### Close Keys and Release

Each close key comes from a per-client ascending counter and is inserted into the client reference table alongside the type code and a strong pointer. Closing unlinks the table entry and releases one strong reference and one weak reference. Unknown, replayed, duplicate, and zero keys all fail identically with `STATUS_NOT_FOUND` and no side effects. The removal routine additionally requires a connected tier, so closes past disconnect fail the same way. Client disconnect drops the whole per-client reference table, and later reference creation on the dead client fails with `STATUS_PORT_DISCONNECTED`.

### Reference Errors

| Condition                                            | Status                                      |
| ---------------------------------------------------- | ------------------------------------------- |
| Unknown process or thread id                         | `STATUS_INVALID_CID`                        |
| Unknown event-object id or close key                 | `STATUS_NOT_FOUND`                          |
| Object type mismatch on open                         | `STATUS_OBJECT_TYPE_MISMATCH`               |
| Short reply buffer (driver requires 32 bytes)        | `STATUS_BUFFER_TOO_SMALL`                   |
| Thread with no impersonation token                   | `0xC000005C`                                |
| Null process primary token                           | `STATUS_INVALID_HANDLE`                     |
| Pipe path with neither accepted prefix               | `STATUS_OBJECT_NAME_INVALID`                |
| Kind 3 at restricted tier                            | `STATUS_ACCESS_DENIED`                      |
| Kind 3 on a non-session connection                   | `STATUS_INVALID_PORT_HANDLE`                |
| Kind 0, size mismatch, odd path length, or zero GUID | `E_INVALIDARG` client side, no port traffic |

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
        Client->>Port: FilterSendMessage(<br/>  Kind 3: Reference Object<br/>  KeyKind: 4 (File by Path), Size: 16 bytes<br/>)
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
        Client->>Client: Acquire Control Block (InterlockedIncrement)<br/>Extract Non-Owning View Pointer: the view pointer stored in the handle body, adjusted to its fields<br/>Release Control Block (DecStrong)
        Client-->>App: Return S_OK with EventObjectView<br/>(View holds ClientPtr, EventObjectId, TypeCode)
        deactivate Client
        Note over App: Caller accesses properties via View,<br/>Ownership remains with RefHandle.
    end

    rect rgb(250, 245, 255)
        Note over App,Driver: Stage 3: Independent Reference Duplication
        App->>Client: EspDuplicateEventObjectReference(RefHandle, &NewRefHandle)
        activate Client
        Client->>Client: Read EventObjectId from Existing Handle Body
        Client->>Port: FilterSendMessage(<br/>  Kind 3: Reference Object<br/>  KeyKind: 1 (EventObjectId), Size: 8 bytes<br/>)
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
        Client->>Client: utl::_RefCountBase::_DecStrong(ControlBlock)<br/>operator delete(RefHandle, 0x10)
        Client-->>App: S_OK (Handle Freed)
        deactivate Client
    end
```

The event-object view is a purely client-side derivation from the stored reply blob and costs no port round trip; the id and type accessors read the stored fields. Property queries against views follow the protocol below, and identifier allocation and table lifecycle are documented in [Event Object Identity and Argument Resolution](#event-object-identity-and-argument-resolution).

### Property Query and Resizing Protocol

Properties of live kernel objects are queried on-demand using `EspQuery*Properties`. The required response size is not known to the caller in advance.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
    participant App as Consumer Process<br/>Security Application
    participant Client as espclient.dll<br/>EspQuery*Properties
    participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(FilterSendMessage)
    participant Driver as wesp.sys<br/>Property Query Engine

    rect rgb(240, 245, 255)
        App->>Client: EspQueryFileProperties(FileRef, Count, PropertyIds, &OutBuffer)
        activate Client
        Client->>Client: Allocate Initial Buffer (256 bytes)

        loop Retry Budget: Up to 10 Attempts
            Client->>Port: FilterSendMessage(<br/>  Kind 6: Query Object Properties<br/>  Buffer: 256 bytes<br/>)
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

The query loop initializes with a `256`-byte allocation and retries up to `10` times on `ERROR_INSUFFICIENT_BUFFER` (`0x8007007A`) before returning `HRESULT_FROM_WIN32(ERROR_TIMEOUT)` (`0x800705B4`). Each successful `EspQuery*Properties` call (`15` exports across `Client` plus `14` object families; `Event` has no live query export) allocates a single contiguous heap block whose prefix is `ESP_PROPERTY[PropertyIdsCount]` (`16` bytes per item: `+0 UINT32 PropertyId`, `+4 ESP_VARIANT_TYPE Type [0..32]`, `+8 ESP_VARIANT_VALUE Value [8B]`) and whose tail holds variable-length pointees with relocated user-mode pointers, freed with one `EspFreeMemory(Properties)` call. Note that `ESP_VARIANT_TYPE_BOOL` (`2`) stores a `4`-byte `BOOL` (`0` or `1`) at `+8`, whereas `ESP_VARIANT_TYPE_UINT8` (`3`) and `ESP_VARIANT_TYPE_SIGNING_LEVEL` (`14`) store `1` byte (`wesp.sys` `write_property_data` `ID=162..163`). Official headers provide `33` inline `EspGetProperty*` accessors (`28` `T*` value/header-copy accessors and `5` `T**` variable-length security pointer accessors for `SECURITY_DESCRIPTOR**`, `ACL**`, `SID**`, `TOKEN_PRIVILEGES**`, and `TOKEN_GROUPS**`; see [Complete 33 Variant Types and Inline Property Accessors](#complete-33-variant-types-and-inline-property-accessors)).

### Static Capability Probing (`EspIs*PropertySupported`)

`espclient.dll` exports `16` `EspIs*PropertySupported(Client, PropertyId, &IsSupported)` functions (`EspRsIsPropertyTypeSupported`) covering `Client`, `Event`, and all `14` object families without port IPC:

- Valid standard property IDs (`1..max` for that family, totaling `143` across the `16` families) write `*IsSupported = TRUE` (`1`) and return `S_OK` (note `EspIsTokenPropertySupported` reports `TRUE` for `Token:1` `DEFAULT_DACL` because `Token:1` is queryable even though `EspCreateTokenFilter` returns `E_NOTIMPL`).
- `PropertyId == 0` or out-of-range standard IDs return `E_INVALIDARG` (`0x80070057`) without modifying `*IsSupported`.

### Client-Side Collections and Context Keys

- **Collections (`Wire Tags 17..22`)**: `ESP_COLLECTION_DESCRIPTOR` (`28`B) defines `+0 GUID CollectionId`, `+16 ESP_COLLECTION_TYPE CollectionType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`), `+20 ESP_COLLECTION_LIFETIME Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`, `3 = PERSISTED`), and `+24 ESP_STRING_COLLECTION_FLAGS StringFlags` (`0x1 = CASE_SENSITIVE`, `0x2 = SUPPORT_PATTERN_MATCH`, valid only for `STRING = 2`). `EspUpdateCollection(Collection, Flags, EntriesCount, Entries)` supports `Flags = 0x1` (`ESP_COLLECTION_UPDATE_FLAGS_REMOVE_ALL_EXISTING`) and `24`-byte `ESP_COLLECTION_UPDATE_ENTRY` records (`1 = ADD`, `2 = REMOVE`), subject to a `100 MiB` per-client quota and `32,768` string-entry ceiling.
- **Context Keys (`Wire Tags 1, 14..16`, Tier 0 Only)**: `ESP_CONTEXT_KEY_UPDATE` (`40`B, `alignas(8)`) carries `+0 UINT32 ContextKey` (`< 0x80000000`), `+4 ESP_CONTEXT_KEY_LIFETIME Lifetime` (`1 = CLIENT_SESSION`, `2 = BOOT_SESSION`; no persisted lifetime exists in binary `ID=392`/`ID=441`), `+8 ESP_CONTEXT_KEY_UPDATE_TYPE UpdateType` (`1 = CREATE`, `2 = CREATE_OR_REPLACE`, `3 = CREATE_IF_NOT_EXISTS`, `4 = REMOVE`, `5 = MODIFY`), `+12 Flags` (`0`), `+16 ESP_NUMERICAL_TRANSFORM_TYPE TransformType` (`1..9` when `UpdateType == 5`, else `0`), `+20 ESP_CONTEXT_KEY_VALUE_TYPE ValueType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`, `4 = BINDING_KEY` [rule `ESP_CONTEXT_KEY_CONFIG` only]), and `+24..+39 Value`. Enumerations (`EspEnumerateAllClientContextKeys`, `EspEnumerateAllEventObjectContextKeys`) and `0x80000000` property queries return `32`-byte `ESP_CONTEXT_KEY_INFO { +0 ContextKey, +4 Lifetime, +8 ValueType, +16..+31 Value }`. Each object supports up to `64` context keys, and attaching a context key to an `ESP_EVENT_OBJECT` implicitly retains that object's boot-unique `EventObjectId` until the underlying kernel entity exits.

### Client Telemetry and Activity Tracing

The client library reports telemetry through `WespClientProvider`, an ETW TraceLogging provider integrated with the Windows Implementation Library (`wil`):

- Activity Architecture: Every exported `Esp*` function instantiates a corresponding `WespClientProvider` activity class, opening with `StartActivity` and closing with `Stop`.
- Level Gating: Activities are emitted at two TraceLogging levels. Level 4 carries connection lifecycle and object creation activities (connect, disconnect, create queue, create rule); level 5 carries high-frequency data-plane operations (filter creation, client property queries, notification completion). A listener that enables the provider only at level 4 observes the control plane without the data plane.
- Failure Bridging: In `DllMain`, the library registers a global WIL failure callback that catches all internal errors and routes them directly into `WespClientProvider::wil_error` ETW events.

### Utility Interface Specifications

The client library exports three general-purpose utility routines:

- `EspInitUnicodeString(PCWSTR SourceString, ESP_UNICODE_STRING* DestinationString)` (`ID=1072`): Initializes `16`-byte `ESP_UNICODE_STRING { +0 UINT16 Length, +2..+7 pad[6], +8 PCWCH Buffer }`, validating even byte length `<= 0xFFFE` (`0x7FFF` wide characters). **Empty-String Trap**: Both `EspInitUnicodeString(L"", &u)` and `ESP_CONSTANT_UNICODE_STRING(L"")` produce `{ Length = 0, Buffer = non-NULL }`, and `EspInitUnicodeString` leaves padding bytes `+2..+7` uninitialized; `EspRsStringMatchesPattern` (`ID=238`) and `ContextKeyUpdate::parse_context_key_value_data` (`ID=393`) reject `{ Length == 0, Buffer != NULL }` with `E_INVALIDARG` (`0x80070057`), so callers must zero-initialize `ESP_UNICODE_STRING` and normalize empty strings to `{ 0, NULL }`.
- `EspStringMatchesPattern(const ESP_UNICODE_STRING* String, const ESP_UNICODE_STRING* Pattern, BOOL* IsMatch)` (`ID=1073` / `ID=238`): Takes `3` arguments (no `CaseSensitive` parameter) and executes **case-sensitive** wildcard matching (`*`, `*{N}`, `?`, and `|` escape prefix; never alternation).
- `EspFreeMemory(PVOID Memory)`: Releases heap allocations returned by `EspQueryClientDescriptor`, `EspEnumerate*`, and `EspQuery*Properties` (`VOID` return).

### External Operating System Dependencies

The client library maintains a minimal external dependency footprint:

- `RPCRT4.dll`: Imported exclusively for `UuidCreate` to generate unique GUIDs when callers supply all-zero identifiers during client, queue, collection, or rule creation. No RPC runtime interfaces, network bindings, or server stubs are used.
- `USER32.dll`: Imported exclusively for `OpenDesktopW` and `CloseDesktop`. When an application creates a desktop object reference (`EspCreateDesktopReference`), the client library temporarily acquires an `HDESK` handle from the operating system to marshal the kernel object reference, closing the handle immediately thereafter.
- `ADVAPI32.dll`: Imported for SID marshalling during filter construction (`ConvertStringSidToSidW`, `IsValidSid`, `GetLengthSid`, `CopySid`) and ETW provider routines. No token acquisition, token query, or privilege adjustment routines are used.

### Support Runtimes and FFI Inventory

The client library integrates several support frameworks:

- **Windows Implementation Library (`wil`)**: Supplies result macros (`Return_Hr`, `Return_Win32`, `Return_NtStatus`), thread-local failure caches, and ETW activity scopes (`wil::ActivityBase`).
- **`utl` Utility Library**: Implements intrusive reference-counted pointers (`utl::_RefCountBase`, `utl::shared_ptr`, `utl::unique_ptr`), safe strings, vectors, and empty-safe functors (`utl::_FuncSmall`). It provides a fast-path optimization where reading strong and weak counts simultaneously as `0x100000001` triggers immediate destruction without atomic decrements.
- **C++ Runtime Initialization**: `_DllMainCRTStartup` dispatches process and thread attachment. `DllMain` disables thread library calls, constructs the `WespClientProvider` singleton via an `InitOnce` primitive, and registers a global WIL logging callback.
- **Foreign Function Interface (FFI)**: The boundary between C++ and Rust comprises 38 `EspRs*` shims (C++ calling into Rust) and 6 `EspCpp*` support routines (Rust calling into C++), executing under the x64 `__fastcall` calling convention. The 38 shims decompose into 10 local helpers (including `EspRsGetNotificationPayload`, `EspRsInitNotification`, and `EspRsIsPropertyTypeSupported`), 27 `EspRsSend*` message shims, `EspRsSendUpdateRules`, and `EspRsStringMatchesPattern`. Success tags are strictly typed: tag `59` marks filter creation success, and tag `115` marks rule creation success.

# Integration Workflows and Operational Verification

## End-to-End Operational Workflows

The platform coordinates communication across multiple operational phases: client registration, session authentication, event queue binding, rule deployment, live kernel interception, and decoupled telemetry delivery. The following sequence traces the complete lifecycle of a client integration:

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
        Client->>DLL: EspRegisterClient(GUID, "Defender", "328000")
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
        DLL->>Port: FilterSendMessage(<br/>  session cookie 1<br/>  Kind 0: Rule Update Records<br/>)
        activate Port
        Port->>Driver: Ingest & Compile Rules (BDD Nodes)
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
        DLL->>Port: FilterSendMessage(Kind 28: Payload Fetch)
        activate Port
        Port->>Driver: Request Variable Payload
        activate Driver
        Driver-->>Port: Return Payload Bytes
        deactivate Driver
        Port-->>DLL: Payload Received
        deactivate Port
        DLL->>Client: Application Callback / IOCP Event
        deactivate DLL
        Client->>DLL: EspCompleteEventNotification(NotificationId)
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

### Client Registration, Authentication, and Session Setup

A client identity must be registered before a session connects. Opcode 3 is a `find_by_id` lookup; a connect naming an unregistered GUID fails with `STATUS_NOT_FOUND` (`0xC0000225`, surfacing in user mode as HRESULT `0x80070490`) rather than `STATUS_ACCESS_DENIED` (`0xC0000022`). The production order is register (opcode 1), connect (opcode 3), create and connect the event queue (kind 25, opcode 4), arm notifications, then install rules (kind 0); esptool arms inside the pump and arm-before-rules is functionally equivalent; no examined harness row demonstrates arm-before-rules.

This workflow establishes an authenticated client connection:

1. Application registers the identity with `EspRegisterClient` (opcode 1; the port closes immediately), then calls `EspConnectClient(ClientGuid, &ClientHandle)`.
2. `espclient.dll` allocates `Esp::ClientObject` and formats a 20-byte connect context (Opcode 3 + GUID).
3. `FilterConnectCommunicationPort` transmits context to `\\EspFilterPort`.
4. `wesp.sys` queries code integrity, then reads `WESP://Permission`, applies the discriminator and the one-byte protection check, and checks capability tiers.
5. `wesp.sys` registers client into altitude-sorted collection and returns port handle.
6. `espclient.dll` stores port handle in `Esp::ClientObject` and returns 16-byte handle pair to caller.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as Consumer Process<br/>Security Application
participant Client as espclient.dll<br/>Esp::ClientObject
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Communication Port)
participant Driver as wesp.sys<br/>Driver Manager
participant Policy as ntoskrnl.exe<br/>Token & Policy

    rect rgb(240, 245, 255)
        Note over App,Driver: Precondition: EspRegisterClient (opcode 1) persisted the identity
        App->>Client: EspConnectClient(ClientGuid, &ClientHandle)
        activate Client
        Client->>Client: Allocate 48-byte block (16-byte refcount header + 32-byte Esp::ClientObject body)
        Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 3 + ClientGuid (20 bytes)<br/>)
        activate Port
        Port->>Driver: fltmgr::connect_callback_wesp()
        activate Driver
        Driver->>Policy: Query code integrity (8-byte buffer, test-sign bit 0x2)
        Driver->>Policy: Query TokenSecurityAttributes (class 39)<br/>Validate WESP://Permission (Tag 1, Octet Length >= 16)
        Driver->>Policy: If test signing is off and permission is 2, require discriminator 0x4D564900 and (byte and 0xF7) == 0x31
        Driver->>Driver: Verify Client State Tier (Tier 0 Full / Tier 1 Restricted)
        Driver->>Driver: Insert into Altitude-Sorted Collection (RtlCompareAltitudes)
        Driver-->>Port: Accept (Role 1 Port Handle)
        deactivate Driver
        Port-->>Client: Connection Established
        deactivate Port
        Client->>Client: Store Port Handle in the client object port-handle field<br/>Initialize Refcount (Strong=1, Weak=1)
        Client->>Client: Allocate 16-byte Public Handle Pair<br/>{ Esp::ClientObject*, utl::_RefCountBase* }
        Client-->>App: S_OK with ClientHandle
        deactivate Client
    end
```

### Rule Deployment, Predicate Assembly, and BDD Compilation

This workflow deploys policy filters to the driver:

1. Application builds predicate trees using `EspCreateFilter` and composite constructors (`EspCreateAndFilter`, `EspCreateOrFilter`).
2. Application calls `EspCreateRule(Descriptor, &RuleHandle)`. The first argument is the rule descriptor, not a client handle.
3. During `EspUpdateRules`, client Rust core interns predicates into 32-byte `BddNode` decision nodes using the FNV-1a unique table.
4. Application calls `EspUpdateRules(ClientHandle, Flags, Count, Entries)`.
5. Client library serializes BDD buckets and sends message kind 0 (`RuleUpdate` records) over communication port.
6. Driver ingests updates, rebuilds subrule graphs via `finalize_subrules`, updates event counters, and, for persisted lifetimes only, commits rule definitions to the system registry (transient lifetime-1 rules skip the commit).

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

        App->>Client: EspCreateProcessFilter(Subtype, Comparison, Comparand, &Filter2)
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
        Client->>Client: Store filter via EspRsCreateRule (no BDD calls)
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
        Client->>Port: FilterSendMessage(<br/>  session cookie 1<br/>  Kind 0: RuleUpdate Batch<br/>  Array of _ESP_RS_RULE_UPDATE_ENTRY wire records<br/>)
        activate Port

        Port->>Driver: ClientManager::update_rules_for()
        activate Driver
        Driver->>Driver: RuleTable::insert(RuleGuid, ReplaceEqualUnresolved)<br/>(replace-equal unresolved mode)
        Driver->>Driver: finalize_subrules() (Validate Subrule Hierarchy)
        Driver->>Driver: OrderGroupedRules::insert_or_replace(OrderKey)
        Driver->>Driver: Increment Per-Event Active Counters (0-46)
        Driver->>Store: Persist StoredFilter to Registry (ZwCreateRegistryTransaction)<br/>(persisted lifetimes only, transient rules skip)
        Driver-->>Port: Success (0-byte reply)
        deactivate Driver

        Port-->>Client: Success
        deactivate Port
        Client-->>App: S_OK (Rules Enforced in Kernel)
        deactivate Client
    end
```

### Filesystem Interception, Policy Enforcement, and Access Modification

This workflow intercepts active filesystem I/O across two primary enforcement paths:

- **Enforcing Block (`Action = 5`, `ESP_RULE_ACTION_BLOCK`)**: When a matching rule specifies `Action = 5` (`EventModify.Type == 0`, `u.Block.Reason = 3` `NOT_FOUND`), `wesp.sys` executes complete-with-status refusal (`EspFltPreCreate` Verdict 1), setting `CallbackData->IoStatus.Status = 0xC0000225` (`STATUS_NOT_FOUND`) and returning `FLT_PREOP_COMPLETE`. Filter Manager terminates the request immediately before it reaches the filesystem driver.
- **Access Mask Modification (`EventModify.Type = 3`, `ESP_FO_CREATE_MODIFY`)**: When a non-blocking rule specifies `{ AccessToSet, AccessToClear }`, `wesp.sys` rewrites `SecurityContext->DesiredAccess` and `AccessState->RemainingDesiredAccess` (such as converting write requests to read-only access), calls `FltSetCallbackDataDirty`, and returns `FLT_PREOP_SYNCHRONIZE` (Verdict 6). The filesystem driver completes the open under the modified access mask.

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
        PreCreate->>PreCreate: EventDispatcher::enter()<br/>Register Thread in ThreadTracker (256 buckets)
        PreCreate->>Engine: process_rules_with_current_thread_process_FileCreate()
        activate Engine
        Engine->>Engine: Evaluate BDD Graph & Path String Trie

        alt Path A: Enforcing Deny Match (Selector 5)
            Engine-->>PreCreate: Rule Match: Enforcing Deny (Selector 5)
            PreCreate->>PreCreate: CallbackData->IoStatus.Status = 0xC0000225 (STATUS_NOT_FOUND)
            PreCreate-->>Bridge: Return Disposition LowHalf == 1, Status = 0xC0000225
            deactivate Bridge
            PreCreate-->>FltMgr: Verdict 1 (FLT_PREOP_COMPLETE)
            FltMgr-->>App: Error 0xC0000225 (STATUS_NOT_FOUND / 0x80070490)
        else Path B: Access Mask Modification
            Engine-->>PreCreate: Rule Match: Modify Access Mask
            deactivate Engine
            activate Bridge
            PreCreate->>PreCreate: SecurityContext->DesiredAccess = rule-supplied EventModify mask<br/>AccessState->RemainingDesiredAccess = rule-supplied EventModify mask
            PreCreate->>FltMgr: FltSetCallbackDataDirty(CallbackData)
            PreCreate->>PreCreate: Insert Generational Correlation (CorrelationTable)
            PreCreate-->>Bridge: Return Disposition LowHalf != 1, Status = STATUS_SUCCESS
            deactivate Bridge
            PreCreate-->>FltMgr: Verdict 6 (FLT_PREOP_SYNCHRONIZE)
            deactivate PreCreate
            FltMgr->>FS: Issue Create with Modified DesiredAccess (Read-Only)
            FS-->>FltMgr: Success (File Opened with Read-Only Rights)
            FltMgr->>PreCreate: fltmgr::callback::post_create_callback_wesp()
            activate PreCreate
            PreCreate->>PreCreate: get_post_correlation() (Consume-Once)
            PreCreate->>PreCreate: Remove Thread Context from ThreadTracker
            PreCreate-->>FltMgr: Status 0 (FLT_POSTOP_FINISHED_PROCESSING)
            deactivate PreCreate
            FltMgr-->>App: File Handle (Restricted Access)
        end
    end
```

### Notification Delivery, Variable Payload Retrieval, and Target Property Query

This workflow delivers telemetry to user mode:

1. Rule match generates notification; driver enqueues event into `EventQueue` and charges memory quota.
2. User-mode `PortListener` receives notification envelope via armed `FilterGetMessage` read.
3. Client library extracts notification ID and calls `FilterSendMessage` with message kind 28 to retrieve variable payload.
4. Client executes `EspRsInitNotification`, applying pointer fixups (`_ESP_POINTER_FIXUP_`) to convert relative offsets into absolute addresses.
5. Client dispatches notification to application callback or posts to I/O Completion Port.
6. Application receives event, creates object reference via `EspGetEventObjectFromReference`, and queries live properties using `EspQueryFileProperties`.
7. Client executes resize-negotiation loop (starting at 256 bytes) with message kind 6 to fetch requested properties.
8. Application acknowledges event via `EspCompleteEventNotification`, issuing message kind 2 to release kernel tracking records.
9. Application frees local buffers via `EspFreeEventNotification` and `EspFreeMemory`.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'darkMode': false, 'background': '#ffffff', 'primaryColor': '#ffffff', 'primaryTextColor': '#0f172a', 'primaryBorderColor': '#64748b', 'lineColor': '#475569', 'textColor': '#1e293b', 'actorBkg': '#eef2ff', 'actorBorder': '#4f46e5', 'actorTextColor': '#1e1b4b', 'actorLineColor': '#a5b4fc', 'signalColor': '#475569', 'signalTextColor': '#1e293b', 'labelBoxBkgColor': '#fef3c7', 'labelBoxBorderColor': '#b45309', 'labelTextColor': '#451a03', 'loopTextColor': '#1e293b', 'noteBkgColor': '#fef3c7', 'noteBorderColor': '#b45309', 'noteTextColor': '#451a03', 'activationBkgColor': '#c7d2fe', 'activationBorderColor': '#4f46e5', 'sequenceNumberColor': '#0f172a'}, 'themeCSS': '.messageText { fill: #1e293b !important; stroke: none; } .actor text { fill: #1e1b4b; } .loopText { fill: #1e293b !important; } .labelText { fill: #451a03 !important; } .noteText { fill: #451a03 !important; } svg { background-color: #ffffff !important; }'}}%%
sequenceDiagram
participant App as User Process<br/>User Application
participant Driver as wesp.sys<br/>Event Producer
participant Queue as wesp.sys<br/>Kernel EventQueue
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Communication Port)
participant Client as espclient.dll<br/>PortListener
participant Agent as Consumer Process<br/>Security Agent

    rect rgb(240, 245, 255)
        App->>Driver: Intercepted File Write Operation
        activate Driver
        Driver->>Driver: Rule Engine Match: Enqueue Telemetry
        Driver->>Driver: Allocate from 4 KiB and 64 KiB nonpaged lookasides<br/>Format Header (0x78) and Event Data (0xA8)
        Driver->>Queue: Enqueue Async Notification<br/>Charge Quota: (element_count << 16) | 0x1000
        activate Queue
        deactivate Driver
        Note over App,Agent: Stage 1: Envelope Retrieval via Armed Read
        Client->>Queue: FilterGetMessage (Armed Overlapped Read)
        Queue-->>Client: Return 4112-byte Envelope (0x1010 Buffer)
        deactivate Queue
        activate Client
        Note over Client: Envelope holds Header, QueueGuid,<br/>NotificationId, and Fixup Table.
    end

    rect rgb(255, 250, 240)
        Note over App,Agent: Stage 2: Variable Payload Retrieval
        Client->>Port: FilterSendMessage(<br/>  Kind 28: Retrieve Payload for NotificationId<br/>)
        activate Port
        Port->>Driver: Request Payload Bytes
        activate Driver
        Driver-->>Port: Return Variable Payload Bytes
        deactivate Driver
        Port-->>Client: Payload Bytes Received
        deactivate Port
        Client->>Client: EspRsInitNotification():<br/>Resolve Fixup Pointers across Envelope & Payload Bases
        Client->>Agent: Dispatch to Application Callback / IOCP Post
        deactivate Client
        activate Agent
    end

    rect rgb(250, 245, 255)
        Note over App,Agent: Stage 3: Live Target Property Query
        Agent->>Client: EspGetEventObjectFromReference(Ref, &EventObjectView)
        activate Client
        Client-->>Agent: Return Non-Owning View (EventObjectId, TypeCode)
        deactivate Client
        Agent->>Client: EspQueryFileProperties(View, Count, PropertyIds, &OutBuffer)
        activate Client
        Client->>Port: FilterSendMessage(Kind 6: Query Properties, 256 bytes initial)
        activate Port
        Port->>Driver: Evaluate Target Object Properties
        activate Driver
        Driver-->>Port: Status & Data Bytes (Resize Loop if 0x8007007A)
        deactivate Driver
        Port-->>Client: Property Data Buffer
        deactivate Port
        Client-->>Agent: S_OK with Property Data Buffer
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Agent: Stage 4: Lifecycle Acknowledgment
        Agent->>Client: EspCompleteEventNotification(NotificationId)
        activate Client
        Client->>Port: FilterSendMessage(Kind 2: Complete Notification)
        activate Port
        Port->>Driver: Forward Completion Acknowledgment
        activate Driver
        Driver->>Queue: Remove Entry & Refund Memory Quota
        Driver-->>Port: Success (0 bytes)
        deactivate Driver
        Port-->>Client: Success
        deactivate Port
        Client-->>Agent: Released
        deactivate Client
        Agent->>Client: EspFreeMemory(OutBuffer) & EspFreeEventNotification(Envelope)
        activate Client
        Client->>Client: Free Heap Buffers
        Client-->>Agent: Buffers Cleared
        deactivate Client
        deactivate Agent
    end
```

### Client Disconnect, Queue Drain, and Subsystem Teardown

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
        Driver->>Driver: Rebuild BDD Trees & Decrement Counters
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
        Client->>Client: PortListener::CompleteDisconnect()<br/>(CancelIoEx + WaitForThreadpoolIoCallbacks<br/>+ Close TP_IO, Threadpool, PortHandle,<br/>sends no port message)
        Note over Client,Port: EspDisconnectEventQueue sends no port message (local teardown only, kind 27 fires at EspCloseEventQueue)
        Client-->>App: Queue Disconnected
        deactivate Client
        App->>Client: EspCloseEventQueue(QueueHandle)
        activate Client
        Client->>Port: FilterSendMessage(Kind 27: Close Event Queue)<br/>(from queue destructor)
        activate Port
        Port->>Driver: Unlink EventQueue
        Driver->>Driver: Flush Pending Notifications<br/>& Refund Quota
        Driver-->>Port: Acknowledged (0 bytes)
        Port-->>Client: Success
        deactivate Port
        Client->>Client: Release Handle & Control Block
        Client-->>App: Queue Closed
        deactivate Client
    end

    rect rgb(250, 245, 255)
        Note over App,Store: Stage 3: Client Identity Unregistration
        opt If Permanent Deregistration Requested
            App->>Client: EspUnregisterClient(ClientGuid)
            activate Client
            Client->>Port: FilterConnectCommunicationPort(<br/>  Context: Opcode 2 + ClientGuid<br/>)
            activate Port
            Port->>Driver: Delete Client & Subtrees
            Driver->>Store: Delete Client, Rules, Queues, Collections
            Driver->>Driver: Mark Client State = 6 (Terminated)
            Driver-->>Port: Success (Handle closed immediately)
            Port-->>Client: Success
            deactivate Port
            Client-->>App: Unregistered
            deactivate Client
        end
    end

    rect rgb(240, 255, 245)
        Note over App,Store: Stage 4: Session Disconnect & Handle Release
        App->>Client: EspDisconnectClient(ClientHandle)
        activate Client
        Client->>Client: Close Communication Port Handle (no wire message)
        activate Port
        Port->>Driver: Port-Disconnect Cleanup
        Driver->>Driver: Reset State to Registered (State 2)<br/>Remove from ConnectedClientProcesses
        Driver-->>Port: Cleanup Complete
        Port-->>Client: Handle Closed
        deactivate Port
        Client->>Client: Release Client Control Block
        Client->>Client: Close Communication Port Handle
        Client->>Client: Free 16-byte Handle Pair
        Client-->>App: Disconnected & Handles Destroyed
        deactivate Client
    end
```

## Worked End-to-End Scenarios

Two scenarios trace complete paths through the platform using the protocol constants defined in the body.
Placeholders in angle brackets stand for instance-specific values only; every opcode, kind, event type, selector, and status below is the documented value.

### File-Create Deny (`ESP_RULE_ACTION_BLOCK`)

A Tier 0 consumer installs an `ESP_RULE_ACTION_BLOCK` (`5`) rule on `2000` (`ESP_EVENT_TYPE_FO_CREATE`). When a file creation matches, `wesp.sys` terminates the create in-kernel before the IRP reaches the filesystem, optionally delivering block telemetry if `u.Block.AsyncEventQueue` (`+1120`) is bound:

1. The consumer registers its identity with `EspRegisterClient`, connecting via Opcode `1` with a `32`-byte `ESP_CLIENT_DESCRIPTOR` (`ClientId`, `ClientName`, `Altitude`); the ephemeral port closes immediately after persistence (see [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports)).
2. The consumer connects a session with `EspConnectClient(<client-guid>)` via Opcode `3` (`find_by_id` lookup; an unregistered `GUID` returns `0xC0000225` / `0x80070490`).
3. The consumer builds a file-path filter with `EspCreateFileObjectFilter` (`ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH = 1` or `NORMALIZED_DOS_PATH = 2`) and constructs an `ESP_RULE_DESCRIPTOR` (`1,128`B) via `EspCreateRule`: `EventType = 2000`, `Lifetime = 1` (`CLIENT_SESSION`), `EventModify = { Type = 0, DataSize = 0, Data = NULL }` (`+1088`), `Action = 5` (`ESP_RULE_ACTION_BLOCK` at `+1104`), `u.Block.Reason = 3` (`ESP_BLOCK_REASON_NOT_FOUND` at `+1112`; `1 = VIRUS_INFECTED` or `2 = ACCESS_DENIED` are equally valid), and `u.Block.AsyncEventQueue = NULL` (or an optional `ESP_EVENT_QUEUE` handle at `+1120`). Because `EventModify.Type == 0`, `EventModify::from_ffi` (`ID=272`, `RVA 0x3AB2A`) returns `Ok(None)` immediately without requiring any DLL modification (see [Rule, Filter, and ROBDD Decision Engine](#rule-filter-and-robdd-decision-engine), [Policy Enforcement, Disposition Tables, and Deny Flow](#policy-enforcement-disposition-tables-and-deny-flow)).
4. The consumer submits `{ ESP_RULE_UPDATE_TYPE_ADD (1), RuleHandle }` via `EspUpdateRules`. `espclient.dll` compiles the ROBDD, serializes `Action = 5` into wire action tag `3` with zero-based disposition index `Reason - 1` (`2` for `NOT_FOUND`) plus the optional queue `GUID`, and sends Wire Tag `0` over `\EspFilterPort`. `wesp.sys` (`RuleAction::from_incoming`, `ID=2823`) verifies capability bit `0x02`, stores internal variant `5`, increments the `2000` active rule counter, and returns `S_OK`.
5. A process issues `NtCreateFile` for `<path>`. `EspFltPreCreate` invokes `EspFsFilePreCreate` and `RuleEngine::process_event_internal_...FileCreate_` to evaluate the ROBDD.
6. On match, the rule engine indexes the Filesystem Disposition Table at `Reason - 1` (`2` yields `0xC0000225_00000001`), optionally enqueues a block notification if `u.Block.AsyncEventQueue` (`+1120`) was supplied, and returns the packed verdict to `EspFltPreCreate`.
7. `EspFltPreCreate` writes `0xC0000225` (`STATUS_NOT_FOUND`, or `0xC0000022` `STATUS_ACCESS_DENIED` when `Reason = 2`) into `CallbackData->IoStatus.Status` and returns `FLT_PREOP_COMPLETE` (`4`) to Filter Manager, failing the create before it reaches NTFS.
8. When the consumer session ends, `EspDisconnectClient` closes the session port (auto-removing `CLIENT_SESSION` rules) and `EspUnregisterClient` removes the client entry.

### Defender-Style Telemetry Watch

A consumer installs a notify-only rule, observes a matching operation, inspects the live object, and completes the notification.
The registration descriptor mirrors the Defender plugin; the reference and query steps describe the general consumer path.

1. The consumer registers with the descriptor `{<client-guid>, L"Defender", L"328000"}` through opcode `1`; the Defender plugin is the only operating-system-supplied consumer on the examined image (see [Overview](#overview), [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports)).
2. The consumer connects a session with `EspConnectClient(<client-guid>)` through opcode `3` on the same `find_by_id` path as the deny scenario (see [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports)).
3. The consumer creates an event queue (kind `25`), binds a callback (opcode `4`), and arms notification with `EspArmEventNotification` over the fixed 4,112-byte buffer; arming before the queue is bound to a delivery port fails with `0x8007139F` (`ERROR_INVALID_STATE`); the event path does not auto-re-arm, so the consumer re-arms after each completion (see [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting), [Client Library Architecture: espclient.dll](#client-library-architecture-espclientdll)).
4. The consumer installs a notify-only rule with selector `1` (`ESP_RULE_ACTION_NOTIFY`) and lifetime `1` (`ESP_RULE_LIFETIME_CLIENT_SESSION`) through a kind `0` batch; selector `1` enqueues telemetry while selector `5` blocks the operation, and the installed rule arms the per-event-type counter (see [Rule, Filter, and ROBDD Decision Engine](#rule-filter-and-robdd-decision-engine), [Driver Lifecycle, Global State, and Publication Barriers](#driver-lifecycle-global-state-and-publication-barriers)).
5. A matching operation occurs; the I/O proceeds normally while the driver enqueues a notification and charges the queue quota (see [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting)).
6. The client retrieves the envelope through `FilterGetMessage`, fetches the variable payload with kind `28`, applies dual-base pointer relocations in `EspRsInitNotification`, and dispatches the `32`-byte `ESP_EVENT_NOTIFICATION` (`NotificationData` pointing to `168`-byte `ESP_EVENT_NOTIFICATION_DATA_V1`) to the application callback (see [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting)).
7. The consumer creates an object reference from a natural key such as `<pid>` or `<path>` (kind `3`, full trust only), derives a non-owning `ESP_EVENT_OBJECT` view without port traffic, and queries live `ESP_PROPERTY` records with kind `6` starting from a 256-byte buffer; an `0x8007007A` response resizes to the returned size for up to 10 attempts before `0x800705B4`, and the returned buffer is released with `EspFreeMemory` (see [Client Library Architecture: espclient.dll](#client-library-architecture-espclientdll)).
8. The consumer acknowledges with `EspCompleteEventNotification` (kind `2`, quota refunded), closes the reference with `EspCloseEventObjectReference`, and frees the envelope with `EspFreeEventNotification` (see [Asynchronous Notification Pipeline and Memory Accounting](#asynchronous-notification-pipeline-and-memory-accounting), [Client Library Architecture: espclient.dll](#client-library-architecture-espclientdll)).

The examined `MpRtp.dll` build (`4.18.26110.4`, `15` delay-loaded imports) does not create object references, query typed properties, manage collections, or attach context keys; step 7 exercises exports on `espclient.dll` unused by the Defender plugin (see [Overview](#overview)).

## Operational Verification and Target Host Findings

Empirical validation on Windows 11 Insider Preview Build `10.0.29712.1013` (`29712.1000.amd64fre.rs_prerelease.261112-1710`, matching `wesp.sys` SHA-256 `38aa27e1...`, `wesp_elam.sys` SHA-256 `753b5d76...`, `espclient.dll` SHA-256 `ff6c1d1b...`, and `ntoskrnl.exe` SHA-256 `6b5682ad...`) verified every subsystem surface end-to-end against unmodified OS binaries:

### End-to-End Verification Matrix on Build `10.0.29712.1013`

| Verified Surface | Scope Exercised | Empirical Outcome on Build `10.0.29712.1013` |
| :--- | :--- | :--- |
| Native `ESP_RULE_ACTION_BLOCK` (`Action = 5`) | All `33` block-capable events (`32` runtime `0x02` events + `9000` `BOOT_LOAD_DRIVER`) with `EventModify.Type = 0` and unpatched `espclient.dll` | `EspCreateRule` and `EspUpdateRules` succeed natively across all `33` events (`Reason 1..3` on runtime events; `Reason 4..5` with `Lifetime = 4` on `9000`), blocking target process, file, section, metadata, FSCTL, lock, volume, and registry mutations while negative controls succeed; `+1120 u.Block.AsyncEventQueue` delivers asynchronous block notifications; `8000` with `Action = 5` is deterministically rejected (`0x80070057`, tag `16`). |
| `ESP_EVENT_MODIFY` (`Type 1..4`) | `8000` (`Type = 1`), `8001` (`Type = 2`), `2000` (`Type = 3`), `3007` (`Type = 4`) | `8000` and `8001` clear requested handle access bits in `ObRegisterCallbacks`; `2000` sets and clears `DesiredAccess` bits via `{AccessToSet, AccessToClear}` (`FltSetCallbackDataDirty`); `3007` installs `ESP_FS_QUERY_OPEN_FILE_MODIFY` (`ShouldVetoBinding = TRUE`). |
| Active Event Telemetry (`46 / 46` Events) | All `46` active `ESP_EVENT_TYPE` IDs (`1..3`, `1000..1002`, `2000..2004`, `3000..3011`, `4000..4002`, `5000`, `6000`, `7000..7014`, `8000..8001`, `9000`) | Deterministic `32`B `ESP_EVENT_NOTIFICATION` + `168`B `ESP_EVENT_NOTIFICATION_DATA_V1` + `46` typed `ESP_<EVENT>_PARAMETERS` decoders verified. On `4000` (`VOLUME_MOUNT`), keeping `TargetFileObjectConfig` inclusion (`+960`) at `0` avoids `RelatedObjectCollection` abort when `FltObjects->FileObject == NULL`. Completion rules (`Action = 2`) fire when paired with a same-client pre-op rule setting `RuleFlags |= 0x2`. |
| Filters, Collections, Context Keys, & References | `17` filter constructors, `18` `ESP_COMPARISON_TYPE` comparands, `16` families (`143` properties + `16` `CONTEXT_KEY` macros), `21` reference/view exports, `120` PE exports | All `120` PE exports resolved and exercised with `0` SEH faults; `STRING`/`INTEGER`/`BINARY` collections (`StringFlags 0x1 \| 0x2`), `ESP_CONTEXT_KEY_UPDATE` ops `1..5`, callback/IOCP/state-change queue modes, and Tier 1 (`Restricted` `141`-property allowlist vs Tier 0 `Process:22..23` and `0x80000000` context-key gates) confirmed. |

### Kernel Debugging Diagnostics and Non-Invasive Tracing

Dynamic verification under kernel debugging (`kd.exe`) established three operational guidelines:

- **Callback Entry Breakpoints**: Unconditional software breakpoints at `cm::callback::registry_callback` or `EspFltPreCreate` fire continuously on ambient OS activity and stall remote debug transports; scope breakpoints by process context or target Canary paths.
- **Disposition Table Hardware Breakpoints**: Read breakpoints (`ba r4`) on subsystem disposition tables remain cold on non-matching I/O, confirming that ROBDD predicates evaluate before disposition table indexing.
- **ROBDD Loop Breakpoints**: Software breakpoints inside `Filter::evaluate` freeze executive operations system-wide; non-invasive `WespClientProvider` TraceLogging and Canary stimuli are preferred for live validation.

# Reliability, Diagnostics, and Failure Modes

## Observability, Diagnostics, and Failure Recovery

### Observability and Diagnostic Signals

WESP exposes three diagnostic signals: ETW activity events from both binaries, HRESULT and NTSTATUS codes at every API boundary, and queue state through the state-change channel. This section consolidates those signals into one debugging reference for driver developers and integrators. Full converter tables and the error-flow diagram remain in the Annex under Error Model and Status Conversion.

### Event Tracing

The driver registers an ETW provider during initialization with `EtwRegister`, publishes provider traits through `EtwSetInformation`, and initializes activity tracking through `EtwActivityIdControl(3)`. Registration is guarded by a single-registration guard; a register failure skips trait publication without aborting initialization. Write paths use level guards rather than waits, and teardown unregisters the provider through `EtwUnregister`. The registration sequence is in Driver Initialization Sequence; the rundown pairing is in Publication Barriers and Rundown Domains.

The client reports through `WespClientProvider`, an ETW TraceLogging provider. Every exported `Esp*` function opens a provider activity on entry with `StartActivity` and closes it with `Stop`. Level 4 carries connection lifecycle and object creation (connect, disconnect, create queue, create rule). Level 5 carries high-frequency data-plane operations (filter creation, client property queries, notification completion). A listener enabled only at level 4 observes the control plane without the data plane. The activity catalog is in Client Telemetry and Activity Tracing.

Failure bridging connects the two layers. `DllMain` registers a global WIL failure callback that routes internal errors into `WespClientProvider::wil_error` events. A WIL failure therefore appears both as a caller-visible HRESULT and as a traced event with the same failure context.

### Status Conversion at the Boundaries

Three converters sit between kernel NTSTATUS, Rust internals, and caller HRESULTs. `wil::details::NtStatusToHr` maps driver statuses through `RtlNtStatusToDosErrorNoTeb` plus `HRESULT_FROM_WIN32`, preserving unmapped codes with the `FACILITY_NT` bit. `wil::details::HrToNtStatus` performs the reverse mapping. The Rust core maps internal discriminants 0 through 7 to HRESULTs before crossing the FFI boundary.

| Code seen by the caller                    | Origin                                                                                                      | Converter                           |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| `S_OK` (`0x00000000`)                      | `STATUS_SUCCESS`                                                                                            | `NtStatusToHr`                      |
| `E_INVALIDARG` (`0x80070057`)              | `STATUS_INVALID_PARAMETER`, Rust discriminant 1, or descriptor rejection 109/110                            | `NtStatusToHr`, Rust map            |
| `0x8007007A` (`ERROR_INSUFFICIENT_BUFFER`) | `STATUS_BUFFER_TOO_SMALL`, Rust discriminant 4                                                              | `NtStatusToHr`, Rust map            |
| `0x80070005` (`ERROR_ACCESS_DENIED`)       | `STATUS_ACCESS_DENIED`                                                                                      | `NtStatusToHr`                      |
| `0x80070006` (`ERROR_INVALID_HANDLE`)      | `STATUS_INVALID_PORT_HANDLE` on cookie mismatch, or `STATUS_PORT_DISCONNECTED`                              | `NtStatusToHr`                      |
| `E_OUTOFMEMORY` (`0x8007000E`)             | `STATUS_NO_MEMORY`                                                                                          | `NtStatusToHr`                      |
| `0x800705B4` (`ERROR_TIMEOUT`)             | Client retry budget exhausted after 10 resizes                                                              | Client query loop, no kernel origin |
| `0x800700B7` (`ERROR_ALREADY_EXISTS`)      | `STATUS_OBJECT_NAME_COLLISION` (`0xC0000035`) on duplicate `ClientId` or duplicate `Altitude` in `ID=3013`  | `NtStatusToHr`                      |
| `0x8007139F` (`ERROR_INVALID_STATE`)       | Driver `0xC000A003` on unregister with a live session                                                       | Port layer render                   |
| `0xD000A003`-style codes                   | Unmapped NTSTATUS with `FACILITY_NT` preserved                                                              | `NtStatusToHr`                      |

### Debugging by Symptom

| Failure                                        | Status                                                    | Likely cause                                                                                                                | Defining section                                                                                                   |
| ---------------------------------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Port connect refused before driver logic       | `0x80070005`                                              | Port DACL (Administrators and SYSTEM only) and caller integrity level (denial cutoff between Low and Medium)                | Layered Caller Authentication and Authorization (Gate A)                                                           |
| Driver unarmed, or claim or PPL check failed   | `0xC0000022`                                              | Arming flag (2 required); `WESP_CLAIMS_V1` tier; retail `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)` or `AM-PPL`  | Boot-State Arming Gate; Layered Caller Authentication and Authorization                                            |
| Session connect for an unknown identity        | `0x80070490`                                              | Registration state (opcode 1 must precede opcode 3) and GUID spelling                                                       | Client Identity Versus Session Connection                                                                          |
| Valid handle used on the wrong channel         | `0xC0000042` or `0x80070006`                              | Cookie type against kind (completion and payload only on the queue port; enumeration only on the admin port)                | Connection Roles and Message Partitioning                                                                          |
| Rule install rejected                          | `0x80070057`                                              | Descriptor validation (`Action 1..9`, `Lifetime 1..4`, `EventModify`, `ESP_*_CONFIG` layout, or driver capability bits)     | Rule, Filter, and ROBDD Decision Engine; Policy Enforcement, Disposition Tables, and Deny Flow                     |
| Subrule enable/disable or top-level `Action=9` | `0xC0040023`                                              | `ENABLE`/`DISABLE` targeted a subrule `RuleId`, or `Action = 9` (`CONTINUE_MATCHING_NEXT_SUBRULE`) used on a top-level rule | Rule Definition and Action Model; Client-Side Rule Pipeline                                                        |
| Notification arm rejected                      | `0x8007139F` (`ERROR_INVALID_STATE`)                      | Arm issued before delivery binding; bind via `EspConnectEventQueueWithCallback` or `EspConnectEventQueueWithIocp` first     | Asynchronous Notification Pipeline and Memory Accounting; Client Library Architecture: espclient.dll                |
| Reference or property target missing           | `STATUS_NOT_FOUND`, `STATUS_INVALID_CID`, or `0x80070057` | Identifier validity and liveness (process exit, drained reference, disconnected client)                                     | Reference Errors; Property Query and Resizing Protocol                                                             |
| No telemetry and no error                      | (none)                                                    | Per-event counter zero; `Action = 4` (`IGNORE`); `Action = 2` missing pre-op `RuleFlags \|= 0x2`; or `4000` `+960 != 0`     | Counter Gate and Rule Arming; Rule Definition and Action Model; Queue Quota Exhaustion and Memory Backpressure     |
| Registration collision                         | `0x800700B7`                                              | `ClientId` or `Altitude` already registered in a non-terminated state (`ID=3013`; `ClientName` is non-unique)               | Client Identity Versus Session Connection                                                                          |
| Unregister with a live session                 | `0x8007139F`                                              | Disconnect the session before unregistering                                                                                 | Client Identity Versus Session Connection                                                                          |

### Queue and Backpressure Signals

Each queued notification charges `(element_count << 16) | 0x1000` against the queue quota: a 4,096-byte baseline plus 65,536 bytes per counted sub-element. When the charge reaches the limit, the driver rejects further notifications with `STATUS_QUOTA_EXCEEDED` (`0xC0000044`) and interception continues without telemetry. Recovery is client driven: complete in-flight notifications or flush buffered entries with `EspClearEventQueue`, which removes only entries in the buffered state.

Queue state arrives through the dedicated state-change channel as 4-byte values with a 30-second send timeout. A listener that does not service the channel within the timeout loses that value silently; no cancel routine and no timeout diagnostic exists on this path. Memory pressure transitions also emit telemetry warnings at three levels (saturation, elevated pressure, recovery). The channel contract is in Dedicated State-Change Channel; the quota mechanics are in Producer-Consumer Queue Architecture.

### Operational Failure Modes and Recovery

The platform implements deterministic recovery mechanisms across seven primary operational failure domains: memory queue exhaustion, port connection leaks, multi-client rule conflicts, client abnormal termination, allowlist resynchronization, state-change channel timeouts, and unprivileged capability violations.

#### Queue Quota Exhaustion and Memory Backpressure

Each `EventQueue` maintains an active memory accounting counter. If a security agent delays completing notifications or stalls in payload retrieval, the queue accumulates buffered events.

When the memory charge reaches the configured limit:

- The driver rejects subsequent notifications with `STATUS_QUOTA_EXCEEDED` (`0xC0000044`).
- Under backpressure, interception callbacks drop telemetry rather than stalling system I/O.
- Recovery: The client must process in-flight events and call `EspCompleteEventNotification`, or explicitly flush buffered events using `EspClearEventQueue`.

#### Connection Saturation

`\EspFilterPort` supports up to 512 concurrent connections, counted as simultaneously open client port handles. If client applications repeatedly connect without closing handles:

- Subsequent `FilterConnectCommunicationPort` calls are rejected with `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`, documented Filter Manager behavior for `MaxConnections` enforcement; no corresponding path appears in the analyzed `fltMgr.sys` image).
- Existing established connections continue operating normally without global degradation.
- Recovery: Applications must pair every `EspConnectClient` with `EspDisconnectClient`, and every queue connection with `EspCloseEventQueue`.

#### Multi-Client Rule Conflict and Override Precedence

When multiple clients attach to WESP and register overlapping rules on the same event type:

- Connected clients evaluate in descending `Altitude` order (`RtlCompareAltitudes`), and top-level rules within one client evaluate in ascending `OrderGroup` order.
- If a higher-altitude client matches `ESP_RULE_ACTION_BLOCK` (`5`), the operation terminates immediately across all clients and lower-altitude clients do not evaluate.
- If a client matches `ESP_RULE_ACTION_ALLOW` (`6`, supported on `9000`), evaluation terminates for **that client only**; lower-altitude clients still evaluate and may block. (Kernel-internal wire selector `9` `ForceAllow`, discriminant `11`, is unexposed by `espclient.dll` and panics in `Rule::to_persisted`.)

#### Client Disconnection During In-Flight Payload Retrieval

If a client terminates or disconnects while a notification envelope is held, or during a Stage 2 payload retrieval (message kind 28):

- The Filter Manager signals port disconnection.
- The driver intercepts the disconnect, marks the event queue for teardown, and unlinks pending notifications.
- Outstanding in-flight entries are dropped with the torn-down queue (quota-refund arithmetic on this path is untraced).
- Calls to `FilterSendMessage` from orphaned handles return `STATUS_PORT_DISCONNECTED` (`0xC0000037`).

#### Reconnect and Allowlist Synchronization

When an endpoint security service restarts:

- Existing kernel-side port handles are invalidated.
- The client library connects via `EspConnectClient`, and re-authenticates using its token security attributes.
- Client rules persisted in the system registry store are reloaded automatically by the driver during startup. The client library synchronizes active rule IDs via `EspEnumerateRuleIds`.

#### State-Change Channel Timeout Expiration

The dedicated state-change channel enforces a 30-second relative timeout (`-300,000,000` units):

- If the user-mode listener fails to service the state-change channel within 30 seconds, the 4-byte send times out and the dequeued value is discarded; the worker frees the record before sending and ignores the `FltSendMessage` return.
- No driver cancel routine exists on this path and no timeout diagnostic is emitted.

#### Capability Boundary Violations

If a Tier 1 (`Restricted`, `Permissions == 1`) client attempts an operation reserved to Tier 0 (`Full`, `Permissions == 2`):

- **Tier 0-Only Properties and Context-Key Queries**: `Process:1..21` and all other `120` standard properties across the remaining `15` families (`141` standard properties total) are permitted at Tier 1; **only** `Process:22` (`IS_WESP_CLIENT`), `Process:23` (`IS_WESP_CLIENT_SELF`), and all `0x80000000` `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` predicates/queries fail capability verification (`wesp.sys` `ID=2754` returning `STATUS_ACCESS_DENIED` on rule install; `ID=2755` recording `STATUS_PRIVILEGE_NOT_HELD` `0xC0000061` in `ESP_PROPERTY.Value.Error` on query).
- **Enforcement Actions and `FO_CREATE` Access Modification**: `ESP_RULE_ACTION_BLOCK` (`5`), `ESP_RULE_ACTION_ALLOW` (`6`), and `ESP_EVENT_MODIFY_TYPE_FO_CREATE` (`3`) fail at Tier 1 with `STATUS_ACCESS_DENIED` (`0x80070005`).
- **Context-Key Mutation**: `EspSetEventObjectContextKey` (`Wire Tag 1`) and `EspSetClientContextKey` (`Wire Tag 14`) fail unconditionally at Tier 1 with `STATUS_ACCESS_DENIED` (`0x80070005`).
- **Out-of-Band Object Reference Creation**: `EspCreate*Reference*` (`Wire Tag 3`) fails unconditionally at Tier 1 with `STATUS_ACCESS_DENIED` (`0x80070005`); Tier 1 clients inspect `ESP_EVENT_OBJECT` views embedded inside notifications.
- **Altitude Band and Persisted Lifetimes**: `EspRegisterClient` outside decimal `320000..329998` (`ID=3005`) or persisted collection/queue/rule lifetimes (`3..4`) at Tier 1 fail immediately without mutating kernel state.

# Annexes and Reference Tables

## Complete Functional Event Surface

The driver standardizes intercepted activity into 47 distinct event types. Those types have two integer spaces for the same closed set.

**Sparse** `_ESP_EVENT_TYPE` is the public ABI integer. `EspCreateRule`, rule-update decode, and the client notification payload carry this value. Families occupy disjoint thousands so a later sibling can be added inside a family without colliding with the next family.

**Dense** is the packed ordinal `0` through `46`. Rule-update decode first accepts the sparse integer through `is_bit_valid`. The driver then calls `_ESP_EVENT_TYPE::to_index` and uses the result as an array index, bitmap slot, and counter key. Clients do not send dense ordinals. A descriptor `eventType` of `12` is sparse `12`, which `is_bit_valid` rejects; it is not filesystem create (dense `12`, sparse `3000`).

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

Event type `9000` (`BOOT_LOAD_DRIVER`) has no producer inside `wesp.sys`. No `process_event_*Boot*` routine exists. Image-load notifications are emitted as `1002`, not `9000`. The only path that carries a `9000` record is the serialized ELAM queue section, which the boot drain thread forwards without constructing the record. No forward-routine implementation appears in the extracted code, so the forward half of this claim is partial (the `ElamQueue` type appears with drop glue only). Incrementing the `9000` counter slot registers no callback and produces no event on its own.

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

### Event Capability Bitmask

Each active `ESP_EVENT_TYPE` carries a `12`-byte `{ type, caps, extra }` capability record in `wesp.sys` `.rdata` (`0x1803B5CD8..0x1803B5EF4`). `EspGetEventCapabilities(Client, EventType, &Capabilities)` (`Wire Tag 10`) returns the `4`-byte `ESP_EVENT_CAPABILITIES` mask filtered by both the static `.rdata` table and the connected client's authorization tier (`Full` vs `Restricted`):

| Official `ESP_EVENT_CAPABILITIES` Bit | Value | Gated Action / Feature | Verified Binary Consumer |
| :--- | :---: | :--- | :--- |
| `ESP_EVENT_CAPABILITIES_MONITOR` | `0x01` | `NOTIFY` (`1`), `NO_NOTIFY` (`3`), `IGNORE` (`4`), `MATCH_SUBRULES` (`7`), `CONTINUE_*` (`8..9`) | Present on all `46` active events (Tier 0 and Tier 1). |
| `ESP_EVENT_CAPABILITIES_BLOCK` | `0x02` | `ESP_RULE_ACTION_BLOCK` (`5`, wire action `3`) | Tested in `RuleAction::from_incoming` (`wesp.sys` `ID=2823`, `33` events; Tier 0 only). |
| `ESP_EVENT_CAPABILITIES_ALLOW` | `0x04` | `ESP_RULE_ACTION_ALLOW` (`6`, wire action `4`) | Set on `9000` (`BOOT_LOAD_DRIVER`) in `.rdata` (note Build `29712.1013` `ID=2975` omits the `0x04` check at Tier 0). |
| `ESP_EVENT_CAPABILITIES_NOTIFY_ON_COMPLETION` | `0x08` | `ESP_RULE_ACTION_NOTIFY_ON_COMPLETION` (`2`, wire action `1`) | Tested in `RuleAction::from_incoming` (`35` events; Tier 0 and Tier 1). |
| `ESP_EVENT_CAPABILITIES_MODIFY` | `0x10` | `ESP_EVENT_MODIFY` (`Type 1..4`) | Set on `2000, 3007, 7000, 7001, 8000, 8001` in `.rdata`, while `EventModify::from_ffi` (`ID=272`) and `wesp.sys` (`ID=3158`) accept `{8000, 8001, 2000, 3007}`. |

Static `.rdata` capability masks partition the `46` active event types into seven groups (`extra` is `2` for `7000..7014`, `0` for `9000`, and `1` for all other events):

| Static `caps` | Sparse `ESP_EVENT_TYPE` Set |
| :---: | :--- |
| `0x01` | `1`, `2`, `3`, `1001`, `1002`, `3010`, `3011`, `4001` (`8` events) |
| `0x03` | `1000`, `2001` (`2` events) |
| `0x07` | `9000` (`1` event) |
| `0x09` | `2004`, `3009` (`2` events) |
| `0x0B` | `2002`, `2003`, `3000..3006`, `3008`, `4000`, `4002`, `5000`, `6000`, `7002..7014` (`27` events) |
| `0x19` | `3007`, `8000`, `8001` (`3` events) |
| `0x1B` | `2000`, `7000`, `7001` (`3` events) |

## Complete Event Configuration and Notification Parameter Schemas

`ESP_EVENT_TYPE_NONE = 0` (dense index `0`) is the sentinel value. All `46` active `ESP_EVENT_TYPE` schemas (`espclient.dll` `EventConfig::new` `ID=409`, `EspEventConfigAbi.h`, and `EspNotifyAbi.h`) are specified below. Minifilter I/O events (`2000..3009`, `4000`, `4002`, `5000`, `6000`) embed `ESP_IO_OPERATION_CONFIG OperationConfig` (`1,384`B: `+0 IoFlagsConfig [16B]`, `+16 RequestorThreadConfig [520B]`, `+536 RequestorProcessConfig [392B]`, `+928 TargetFileObjectConfig [392B]`, `+1320 IrpFlagsConfig [16B]`, `+1336 OperationFlagsConfig [16B]`, `+1352 RequestorModeIsKernelModeConfig [16B]`, `+1368 IoPriorityHintConfig [16B]`) at `+0` of `CONFIG`, and `ESP_IO_OPERATION Operation` (`48`B: `+0 IoFlags [4B+4B pad: 0x1=IRP, 0x2=FAST_IO]`, `+8 RequestorThread*`, `+16 RequestorProcess*`, `+24 TargetFileObject*`, `+32 IrpFlags`, `+36 OperationFlags [UINT8+3B pad]`, `+40 RequestorModeIsKernelMode`, `+44 IoPriorityHint`) at `+0` of `PARAMETERS`:

| Sparse ID | Official `ESP_EVENT_TYPE` | Static `caps` | `Modify` | Official `ESP_<EVENT>_CONFIG` (`sizeof` & Field Offsets) | Official `ESP_<EVENT>_PARAMETERS` (`sizeof` & Field Offsets) |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `1` | `THREAD_CREATE` | `0x01` | `0` | `536`B: `+0 ThreadConfig` (`520`B), `+520 FlagsConfig` (`16`B) | `48`B: `+0 Thread` (`40`B), `+40 Flags` (`4`B `0x1=REMOTE` + `4`B pad) |
| `2` | `THREAD_START` | `0x01` | `0` | `520`B: `+0 ThreadConfig` (`520`B) | `40`B: `+0 Thread` (`40`B) |
| `3` | `THREAD_TERMINATE` | `0x01` | `0` | `520`B: `+0 ThreadConfig` (`520`B) | `40`B: `+0 Thread` (`40`B) |
| `1000` | `PROCESS_CREATE` | `0x03` | `0` | `1,328`B: `+0 ProcessConfig` (`392`B), `+392 FileObjectConfig` (`392`B), `+784 OriginalCommandLineConfig` (`24`B), `+808 CreatingThreadConfig` (`520`B) | `152`B: `+0 Process` (`48`B), `+48 FileObject` (`48`B), `+96 OriginalCommandLine` (`16`B), `+112 CreatingThread` (`40`B) |
| `1001` | `PROCESS_TERMINATE` | `0x01` | `0` | `392`B: `+0 ProcessConfig` (`392`B) | `48`B: `+0 Process` (`48`B) |
| `1002` | `PROCESS_LOAD_IMAGE` | `0x01` | `0` | `880`B: `+0 Process` (`392`B), `+392 ImageFile` (`392`B), `+784 ImageBase` (`16`B), `+800 ImageBaseBasic` (`24`B), `+824 ImageBaseMappedFilePath` (`24`B `ESP_PATH_CONFIG`), `+848 ImageSize` (`16`B), `+864 Properties` (`16`B) | `152`B: `+0 Process` (`48`B), `+48 ImageFile` (`48`B), `+96 ImageBase` (`UINT64`), `+104 ImageBaseBasic*` (`8`B), `+112 ImageBaseMappedFilePath` (`24`B `ESP_PATH`), `+136 ImageSize` (`UINT64`), `+144 Properties` (`4`B + `4`B pad) |
| `2000` | `FO_CREATE` | `0x1B` | `3` | `1,760`B: `+0 OperationConfig` (`1,384`B), `+1384 DesiredAccess` (`16`B), `+1400 CreateOptions` (`16`B), `+1416 CreateDisposition` (`16`B), `+1432 FileAttributes` (`16`B), `+1448 ShareAccess` (`16`B), `+1464 AllocationSize` (`16`B), `+1480 EcpList` (`24`B), `+1504 RemoteClient` (`88`B), `+1592 AccessState` (`152`B), `+1744 CreateOutcome` (`16`B, completion-only) | `184`B: `+0 Operation` (`48`B), `+48 DesiredAccess` (`4`B), `+52 CreateOptions` (`4`B), `+56 CreateDisposition` (`4`B), `+60 FileAttributes` (`2`B), `+62 ShareAccess` (`2`B), `+64 AllocationSize` (`8`B), `+72 EcpList` (`16`B), `+88 RemoteClient` (`56`B), `+144 AccessState` (`32`B), `+176 CreateOutcomeIsPresent` (`4`B), `+180 CreateOutcome` (`4`B) |
| `2001` | `FO_OPEN` | `0x03` | `0` | `1,728`B: `+0 OperationConfig` (`1,384`B), `+1384 DesiredAccess` (`16`B), `+1400 CreateOptions` (`16`B), `+1416 CreateDisposition` (`16`B), `+1432 FileAttributes` (`16`B), `+1448 ShareAccess` (`16`B), `+1464 EcpList` (`24`B), `+1488 RemoteClient` (`88`B), `+1576 AccessState` (`152`B) | `168`B: `+0 Operation` (`48`B), `+48 DesiredAccess` (`4`B), `+52 CreateOptions` (`4`B), `+56 CreateDisposition` (`4`B), `+60 FileAttributes` (`2`B), `+62 ShareAccess` (`2`B), `+64 EcpList` (`16`B), `+80 RemoteClient` (`56`B), `+136 AccessState` (`32`B) |
| `2002` | `FO_READ` | `0x0B` | `0` | `1,408`B: `+0 OperationConfig` (`1,384`B), `+1384 ReadRangeConfig` (`24`B) | `64`B: `+0 Operation` (`48`B), `+48 ReadRange` (`16`B `ESP_BYTE_RANGE`) |
| `2003` | `FO_WRITE` | `0x0B` | `0` | `1,448`B: `+0 OperationConfig` (`1,384`B), `+1384 WriteRange` (`24`B), `+1408 WriteBufferSize` (`16`B), `+1424 WriteBuffer` (`24`B) | `80`B: `+0 Operation` (`48`B), `+48 WriteRange` (`16`B), `+64 WriteBufferSize` (`4`B + `4`B pad), `+72 WriteBuffer*` (`8`B, up to `64 KiB`) |
| `2004` | `FO_CLEANUP` | `0x09` | `0` | `1,384`B: `+0 OperationConfig` (`1,384`B) | `48`B: `+0 Operation` (`48`B) |
| `3000` | `FS_CREATE_FILE_SECTION` | `0x0B` | `0` | `1,432`B: `+0 OperationConfig` (`1,384`B), `+1384 PageProtection` (`16`B), `+1400 Flags` (`16`B), `+1416 DesiredReadAlignment` (`16`B) | `64`B: `+0 Operation` (`48`B), `+48 PageProtection` (`4`B), `+52 Flags` (`4`B), `+56 DesiredReadAlignment` (`4`B + `4`B pad) |
| `3001` | `FS_QUERY_FILE_INFORMATION` | `0x0B` | `0` | `1,400`B: `+0 OperationConfig` (`1,384`B), `+1384 InformationClass` (`16`B) | `56`B: `+0 Operation` (`48`B), `+48 InformationClass` (`4`B + `4`B pad) |
| `3002` | `FS_SET_FILE_INFORMATION` | `0x0B` | `0` | `1,864`B: `+0 OperationConfig` (`1,384`B), `+1384 InformationClass` (`16`B), `+1400 ParentOfTarget` (`392`B `ESP_FILE_OBJECT_CONFIG`), `+1792 ReplaceIfExists` (`16`B), `+1808 AdvanceOnly` (`16`B), `+1824 InformationBufferSize` (`16`B), `+1840 InformationBuffer` (`24`B) | `128`B: `+0 Operation` (`48`B), `+48 InformationClass` (`4`B + `4`B pad), `+56 ParentOfTarget` (`48`B), `+104 ReplaceIfExists` (`4`B), `+108 AdvanceOnly` (`4`B), `+112 InformationBufferSize` (`4`B + `4`B pad), `+120 InformationBuffer*` (`8`B) |
| `3003` | `FS_SET_FILE_SECURITY` | `0x0B` | `0` | `1,424`B: `+0 OperationConfig` (`1,384`B), `+1384 SecurityInformation` (`16`B), `+1400 SecurityDescriptor` (`24`B) | `64`B: `+0 Operation` (`48`B), `+48 SecurityInformation` (`4`B + `4`B pad), `+56 SecurityDescriptor*` (`8`B) |
| `3004` | `FS_QUERY_DIRECTORY_INFORMATION` | `0x0B` | `0` | `1,424`B: `+0 OperationConfig` (`1,384`B), `+1384 FileNameMatch` (`24`B), `+1408 InformationClass` (`16`B) | `72`B: `+0 Operation` (`48`B), `+48 FileNameMatch` (`16`B), `+64 InformationClass` (`4`B + `4`B pad) |
| `3005` | `FS_FSCTL_FILE` | `0x0B` | `0` | `1,440`B: `+0 OperationConfig` (`1,384`B), `+1384 ControlCode` (`16`B), `+1400 InputBufferSize` (`16`B), `+1416 InputBuffer` (`24`B) | `64`B: `+0 Operation` (`48`B), `+48 ControlCode` (`4`B), `+52 InputBufferSize` (`4`B), `+56 InputBuffer*` (`8`B) |
| `3006` | `FS_SET_EA` | `0x0B` | `0` | `1,400`B: `+0 OperationConfig` (`1,384`B), `+1384 ExtendedAttributes` (`16`B `ESP_EA_LIST_CONFIG`) | `64`B: `+0 Operation` (`48`B), `+48 ExtendedAttributes` (`16`B `ESP_EA_LIST`) |
| `3007` | `FS_QUERY_OPEN_FILE` | `0x19` | `4` | `1,416`B: `+0 OperationConfig` (`1,384`B), `+1384 InformationClass` (`16`B), `+1400 IsBindLink` (`16`B) | `56`B: `+0 Operation` (`48`B), `+48 InformationClass` (`4`B), `+52 IsBindLink` (`4`B `BOOL`) |
| `3008` | `FS_LOCK_FILE` | `0x0B` | `0` | `1,848`B: `+0 OperationConfig` (`1,384`B), `+1384 LockRange` (`24`B), `+1408 Key` (`16`B), `+1424 ProcessConfig` (`392`B), `+1816 FailImmediately` (`16`B), `+1832 ExclusiveLock` (`16`B) | `128`B: `+0 Operation` (`48`B), `+48 LockRange` (`16`B), `+64 Key` (`4`B + `4`B pad), `+72 Process` (`48`B), `+120 FailImmediately` (`4`B), `+124 ExclusiveLock` (`4`B) |
| `3009` | `FS_UNLOCK_FILE` | `0x09` | `0` | `1,832`B: `+0 OperationConfig` (`1,384`B), `+1384 UnlockType` (`16`B), `+1400 LockRange` (`24`B), `+1424 Key` (`16`B), `+1440 ProcessConfig` (`392`B) | `128`B: `+0 Operation` (`48`B), `+48 UnlockType` (`4`B `1=BY_RANGE, 2=BY_KEY, 3=ALL` + `4`B pad), `+56 LockRange` (`16`B), `+72 Key` (`4`B + `4`B pad), `+80 Process` (`48`B) |
| `3010` | `KTM_TRANSACTION_COMMIT` | `0x01` | `0` | `64`B: `+0 TransactionConfig` (`64`B `ESP_KTM_TRANSACTION_CONFIG`, no `OperationConfig`) | `24`B: `+0 Transaction` (`24`B `ESP_KTM_TRANSACTION_INFO`, no `Operation`) |
| `3011` | `KTM_TRANSACTION_ROLLBACK` | `0x01` | `0` | `64`B: `+0 TransactionConfig` (`64`B, no `OperationConfig`) | `24`B: `+0 Transaction` (`24`B, no `Operation`) |
| `4000` | `VOLUME_MOUNT` | `0x0B` | `0` | `1,528`B: `+0 OperationConfig` (`1,384`B; **must keep `+960` `TargetFileObject` inclusion at `0`** because `FltObjects->FileObject == NULL` on mount), `+1384 VolumeConfig` (`128`B), `+1512 DeviceType` (`16`B) | `88`B: `+0 Operation` (`48`B), `+48 Volume` (`32`B `ESP_VOLUME_INFO`), `+80 DeviceType` (`4`B + `4`B pad) |
| `4001` | `VOLUME_DISMOUNT` | `0x01` | `0` | `128`B: `+0 VolumeConfig` (`128`B, no `OperationConfig`) | `32`B: `+0 Volume` (`32`B, no `Operation`) |
| `4002` | `VOLUME_FSCTL` | `0x0B` | `0` | `1,568`B: `+0 OperationConfig` (`1,384`B), `+1384 Volume` (`128`B), `+1512 ControlCode` (`16`B), `+1528 InputBufferSize` (`16`B), `+1544 InputBuffer` (`24`B) | `96`B: `+0 Operation` (`48`B), `+48 Volume` (`32`B), `+80 ControlCode` (`4`B), `+84 InputBufferSize` (`4`B), `+88 InputBuffer*` (`8`B) |
| `5000` | `PIPE_CREATE` | `0x0B` | `0` | `1,680`B: `+0 OperationConfig` (`1,384`B), `+1384 Pipe` (`64`B), `+1448 DesiredAccess` (`16`B), `+1464 CreateOptions` (`16`B), `+1480 ShareAccess` (`16`B), `+1496 NamedPipeType` (`16`B), `+1512 ReadMode` (`16`B), `+1528 AccessState` (`152`B) | `128`B: `+0 Operation` (`48`B), `+48 Pipe` (`24`B), `+72 DesiredAccess` (`4`B), `+76 CreateOptions` (`4`B), `+80 ShareAccess` (`2`B + `2`B pad), `+84 NamedPipeType` (`4`B), `+88 ReadMode` (`4`B + `4`B pad), `+96 AccessState` (`32`B) |
| `6000` | `MAILSLOT_CREATE` | `0x0B` | `0` | `1,648`B: `+0 OperationConfig` (`1,384`B), `+1384 Mailslot` (`64`B), `+1448 DesiredAccess` (`16`B), `+1464 CreateOptions` (`16`B), `+1480 ShareAccess` (`16`B), `+1496 AccessState` (`152`B) | `120`B: `+0 Operation` (`48`B), `+48 Mailslot` (`24`B), `+72 DesiredAccess` (`4`B), `+76 CreateOptions` (`4`B), `+80 ShareAccess` (`2`B + `6`B pad), `+88 AccessState` (`32`B) |
| `7000` | `REG_CREATE_KEY` | `0x1B` | `0` | `384`B (`Life=4` OK): `+0 RegistryKey` (`64`B), `+64 CreateOptions` (`16`B), `+80 Class` (`24`B), `+104 SecurityDescriptor` (`24`B), `+128 DesiredAccess` (`16`B), `+144 GrantedAccess` (`16`B, completion-only), `+160 Wow64Flags` (`16`B), `+176 Attributes` (`16`B), `+192 ResultObject` (`192`B, completion-only) | `112`B: `+0 RegistryKey` (`24`B), `+24 CreateOptions` (`4`B + `4`B pad), `+32 Class` (`16`B), `+48 SecurityDescriptor*` (`8`B), `+56 DesiredAccess` (`4`B), `+60 GrantedAccess` (`4`B), `+64 Wow64Flags` (`4`B), `+68 Attributes` (`4`B), `+72 ResultObject` (`40`B) |
| `7001` | `REG_OPEN_KEY` | `0x1B` | `0` | `336`B (`Life=4` OK): `+0 RegistryKey` (`64`B), `+64 Options` (`16`B), `+80 DesiredAccess` (`16`B), `+96 GrantedAccess` (`16`B, completion-only), `+112 Wow64Flags` (`16`B), `+128 Attributes` (`16`B), `+144 ResultObject` (`192`B, completion-only) | `88`B: `+0 RegistryKey` (`24`B), `+24 Options` (`4`B), `+28 DesiredAccess` (`4`B), `+32 GrantedAccess` (`4`B), `+36 Wow64Flags` (`4`B), `+40 Attributes` (`4`B + `4`B pad), `+48 ResultObject` (`40`B) |
| `7002` | `REG_DELETE_KEY` | `0x0B` | `0` | `192`B (`Life=4` OK): `+0 RegistryKeyObjectConfig` (`192`B) | `40`B: `+0 RegistryKeyObject` (`40`B) |
| `7003` | `REG_SET_VALUE_KEY` | `0x0B` | `0` | `344`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 ValueName` (`24`B), `+216 OldData` (`64`B `ESP_REG_VALUE_QUERY_CONFIG`), `+280 NewData` (`64`B) | `88`B: `+0 RegistryKeyObject` (`40`B), `+40 ValueName` (`16`B), `+56 OldData` (`16`B `ESP_REG_VALUE_QUERY`), `+72 NewData` (`16`B) |
| `7004` | `REG_DELETE_VALUE_KEY` | `0x0B` | `0` | `280`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 ValueName` (`24`B), `+216 Data` (`64`B) | `72`B: `+0 RegistryKeyObject` (`40`B), `+40 ValueName` (`16`B), `+56 Data` (`16`B) |
| `7005` | `REG_RENAME_KEY` | `0x0B` | `0` | `216`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 NewName` (`24`B) | `56`B: `+0 RegistryKeyObject` (`40`B), `+40 NewName` (`16`B) |
| `7006` | `REG_REPLACE_KEY` | `0x0B` | `0` | `240`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 OldFilePath` (`24`B `ESP_PATH_CONFIG`), `+216 NewFilePath` (`24`B) | `88`B: `+0 RegistryKeyObject` (`40`B), `+40 OldFilePath` (`24`B `ESP_PATH`), `+64 NewFilePath` (`24`B) |
| `7007` | `REG_RESTORE_KEY` | `0x0B` | `0` | `600`B (`Life=4` without `FileConfig`): `+0 RegistryKeyObject` (`192`B), `+192 FileConfig` (`392`B), `+584 Flags` (`16`B) | `96`B: `+0 RegistryKeyObject` (`40`B), `+40 File` (`48`B), `+88 Flags` (`4`B + `4`B pad) |
| `7008` | `REG_SET_KEY_SECURITY` | `0x0B` | `0` | `232`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 SecurityInformation` (`16`B), `+208 SecurityDescriptor` (`24`B) | `56`B: `+0 RegistryKeyObject` (`40`B), `+40 SecurityInformation` (`4`B + `4`B pad), `+48 SecurityDescriptor*` (`8`B) |
| `7009` | `REG_QUERY_KEY` | `0x0B` | `0` | `208`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 InformationClass` (`16`B) | `48`B: `+0 RegistryKeyObject` (`40`B), `+40 InformationClass` (`4`B + `4`B pad) |
| `7010` | `REG_QUERY_VALUE_KEY` | `0x0B` | `0` | `232`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 ValueName` (`24`B), `+216 InformationClass` (`16`B) | `64`B: `+0 RegistryKeyObject` (`40`B), `+40 ValueName` (`16`B), `+56 InformationClass` (`4`B + `4`B pad) |
| `7011` | `REG_SAVE_KEY` | `0x0B` | `0` | `600`B (`Life=4` without `FileConfig`): `+0 RegistryKeyObject` (`192`B), `+192 FileConfig` (`392`B), `+584 Format` (`16`B) | `96`B: `+0 RegistryKeyObject` (`40`B), `+40 File` (`48`B), `+88 Format` (`4`B + `4`B pad) |
| `7012` | `REG_LOAD_KEY` | `0x0B` | `0` | `320`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 RootKeyName` (`24`B), `+216 SourceFilePath` (`24`B `ESP_PATH_CONFIG`), `+240 DesiredAccess` (`16`B), `+256 FileAccessToken` (`64`B `ESP_TOKEN_CONFIG`) | `112`B: `+0 RegistryKeyObject` (`40`B), `+40 RootKeyName` (`16`B), `+56 SourceFilePath` (`24`B `ESP_PATH`), `+80 DesiredAccess` (`4`B + `4`B pad), `+88 FileAccessToken` (`24`B) |
| `7013` | `REG_ENUM_KEY` | `0x0B` | `0` | `224`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 Index` (`16`B), `+208 InformationClass` (`16`B) | `48`B: `+0 RegistryKeyObject` (`40`B), `+40 Index` (`4`B), `+44 InformationClass` (`4`B) |
| `7014` | `REG_ENUM_VALUE_KEY` | `0x0B` | `0` | `224`B (`Life=4` OK): `+0 RegistryKeyObject` (`192`B), `+192 Index` (`16`B), `+208 InformationClass` (`16`B) | `48`B: `+0 RegistryKeyObject` (`40`B), `+40 Index` (`4`B), `+44 InformationClass` (`4`B) |
| `8000` | `OB_CREATE_HANDLE` | `0x19` | `1` | `576`B: `+0 TargetObjectType` (`4`B + `4`B pad: `1=THREAD, 2=PROCESS, 10=DESKTOP`), `+8 TargetObject` (`520`B union), `+528 KernelHandle` (`16`B), `+544 DesiredAccess` (`16`B), `+560 OriginalDesiredAccess` (`16`B) | `72`B: `+0 TargetObjectType` (`4`B + `4`B pad), `+8 TargetObject` (`48`B union), `+56 KernelHandle` (`4`B), `+60 DesiredAccess` (`4`B), `+64 OriginalDesiredAccess` (`4`B + `4`B pad) |
| `8001` | `OB_DUPLICATE_HANDLE` | `0x19` | `2` | `1,360`B: `+0 TargetObjectType` (`4`B + `4`B pad), `+8 TargetObject` (`520`B union), `+528 SourceProcess` (`392`B), `+920 TargetProcess` (`392`B), `+1312 KernelHandle` (`16`B), `+1328 DesiredAccess` (`16`B), `+1344 OriginalDesiredAccess` (`16`B) | `168`B: `+0 TargetObjectType` (`4`B + `4`B pad), `+8 TargetObject` (`48`B union), `+56 SourceProcess` (`48`B), `+104 TargetProcess` (`48`B), `+152 KernelHandle` (`4`B), `+156 DesiredAccess` (`4`B), `+160 OriginalDesiredAccess` (`4`B + `4`B pad) |
| `9000` | `BOOT_LOAD_DRIVER` | `0x07` | `0` | `224`B (`Life=4` mandatory for boot): `+0 ImageFlags` (`16`B), `+16 ImagePath` (`24`B), `+40 RegistryPath` (`24`B), `+64 CertificatePublisher` (`24`B), `+88 CertificateIssuer` (`24`B), `+112 ImageHashSize` (`16`B), `+128 ImageHash` (`24`B), `+152 CertificateThumbprintSize` (`16`B), `+168 CertificateThumbprint` (`24`B), `+192 ImageHashAlgorithm` (`16`B), `+208 ThumbprintHashAlgorithm` (`16`B) | `128`B: `+0 ImageFlags` (`4`B + `4`B pad), `+8 ImagePath` (`24`B), `+32 RegistryPath` (`24`B), `+56 CertificatePublisher` (`16`B), `+72 CertificateIssuer` (`16`B), `+88 ImageHashSize` (`4`B + `4`B pad), `+96 ImageHash*` (`8`B), `+104 CertificateThumbprintSize` (`4`B + `4`B pad), `+112 CertificateThumbprint*` (`8`B), `+120 ImageHashAlgorithm` (`4`B), `+124 ThumbprintHashAlgorithm` (`4`B) |

## Complete 16-Family, 143-Property, and Context-Key Catalog

Official WESP headers (`wesp-execution-property-ids.md`, `wesp-file-property-ids.md`, `wesp-other-property-ids.md`, and `wesp-context-key-property-macros.md`) define **`143` standard properties** across **`16` property-ID namespaces**, plus **`16` context-key property macros** (`3 + 1 + 11 + 23 + 18 + 28 + 4 + 16 + 13 + 4 + 2 + 1 + 3 + 2 + 2 + 12 = 143`):

| Family | Official Property Enum (`esptypes.h`) | Property Count | `ESP_EVENT_OBJECT_TYPE` | `EspCreate*Filter` / `EspIs*PropertySupported` Code | `wesp.sys` Wire Tag `6` Query Tag |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `Event` | `ESP_EVENT_PROPERTY_ID` | `3` | *(Event scope)* | `3` | *(Rule `EventConfig.Properties` only)* |
| `Client` | `ESP_CLIENT_PROPERTY_ID` | `1` | *(`ESP_CLIENT`)* | `2` | `12` (`execute_client`) |
| `Thread` | `ESP_THREAD_PROPERTY_ID` | `11` | `1` (`THREAD`) | `4` | `2` |
| `Process` | `ESP_PROCESS_PROPERTY_ID` | `23` | `2` (`PROCESS`) | `5` | `1` |
| `File` | `ESP_FILE_PROPERTY_ID` | `18` | `3` (`FILE`) | `6` | `6` |
| `FileObject` | `ESP_FILE_OBJECT_PROPERTY_ID` | `28` | `4` (`FILE_OBJECT`) | `7` | `4` |
| `FileStream` | `ESP_FILE_STREAM_PROPERTY_ID` | `4` | `5` (`FILE_STREAM`) | `8` | `5` |
| `Volume` | `ESP_VOLUME_PROPERTY_ID` | `16` | `6` (`VOLUME`) | `9` | `9` |
| `Disk` | `ESP_DISK_PROPERTY_ID` | `13` | `7` (`DISK`) | `10` | `11` |
| `RegistryKey` | `ESP_REGISTRY_KEY_PROPERTY_ID` | `4` | `8` (`REGISTRY_KEY`) | `11` | `10` |
| `RegistryKeyObject` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID` | `2` | `9` (`REGISTRY_KEY_OBJECT`) | `12` | `15` |
| `Desktop` | `ESP_DESKTOP_PROPERTY_ID` | `1` | `10` (`DESKTOP`) | `14` | `13` |
| `KtmTransaction` | `ESP_KTM_TRANSACTION_PROPERTY_ID` | `3` | `11` (`KTM_TRANSACTION`) | `15` | `14` |
| `Pipe` | `ESP_PIPE_PROPERTY_ID` | `2` | `12` (`PIPE`) | `16` | `7` |
| `Mailslot` | `ESP_MAILSLOT_PROPERTY_ID` | `2` | `13` (`MAILSLOT`) | `17` | `8` |
| `Token` | `ESP_TOKEN_PROPERTY_ID` | `12` | `14` (`TOKEN`) | `18` | `3` |

### Execution and Security Families (`Event`, `Client`, `Thread`, `Process`, `Token`)

| Family | ID | Official `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Tier, Stage, and Binary Notes |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `Event` | `1` | `ESP_EVENT_PROPERTY_ID_PREVIOUS_MODE_IS_KERNEL_MODE` | `BOOL` (`2`) | `BOOL` (`2`) | `ExGetPreviousMode() == KernelMode`. |
| `Event` | `2` | `ESP_EVENT_PROPERTY_ID_NTSTATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | Filterable **only** on completion rules (`Action = 2` or completion flag); returns `STATUS_NOT_SUPPORTED` on pre-only events (`1, 2, 8000, 8001`). |
| `Event` | `3` | `ESP_EVENT_PROPERTY_ID_EVENT_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | `KeQuerySystemTimePrecise` interception timestamp. |
| `Client` | `1` | `ESP_CLIENT_PROPERTY_ID_IS_CONNECTED` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` while owning client holds an active `EspConnectClient` session. |
| `Thread` | `1` | `ESP_THREAD_PROPERTY_ID_TID` | `UINT32` (`5`) | `INTEGER` (`3`) | `PsGetThreadId`. |
| `Thread` | `2` | `ESP_THREAD_PROPERTY_ID_CREATE_TIME` | `FILETIME` (`10`) | `INTEGER` (`3`) | `PsGetThreadCreateTime`. |
| `Thread` | `3` | `ESP_THREAD_PROPERTY_ID_IS_SYSTEM_THREAD` | `BOOL` (`2`) | `BOOL` (`2`) | `PsIsSystemThread` (round-trip symmetric across `espclient.dll` `ID=363` and `wesp.sys` `ID=2207, 1826, 2206`). |
| `Thread` | `4` | `ESP_THREAD_PROPERTY_ID_IS_ATTACHED_TO_HOST_SILO` | `BOOL` (`2`) | `BOOL` (`2`) | `PsGetThreadServerSilo` + `PsIsHostSilo` (round-trip symmetric). |
| `Thread` | `5` | `ESP_THREAD_PROPERTY_ID_BASE_PRIORITY` | `INT32` (`7`) | `INTEGER` (`3`) | Signed `KPRIORITY` (`ThreadBasicInformation`). |
| `Thread` | `6` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | `MemoryBasicInformation` on `ETHREAD` start address. |
| `Thread` | `7` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for thread start address (`ERROR_NOT_FOUND` on private memory). |
| `Thread` | `8` | `ESP_THREAD_PROPERTY_ID_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file volume-GUID DOS path for thread start address. |
| `Thread` | `9` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_BASIC` | `MEMORY_ADDRESS_BASIC` (`11`) | `MEMORY_ADDRESS_BASIC` (`17`) | `MemoryBasicInformation` on `ThreadQuerySetWin32StartAddress`. |
| `Thread` | `10` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file NT path for Win32 start address. |
| `Thread` | `11` | `ESP_THREAD_PROPERTY_ID_WIN32_START_ADDRESS_MAPPED_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mapped file DOS path for Win32 start address. |
| `Process` | `1` | `ESP_PROCESS_PROPERTY_ID_COMMAND_LINE` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Process command line (`ProcessCommandLineInformation`, not image path). |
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
| `Process` | `14` | `ESP_PROCESS_PROPERTY_ID_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `PsGetProcessSignatureLevel` primary byte (`1`B inline). |
| `Process` | `15` | `ESP_PROCESS_PROPERTY_ID_SECTION_SIGNATURE_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `PsGetProcessSignatureLevel` section byte (`1`B inline). |
| `Process` | `16` | `ESP_PROCESS_PROPERTY_ID_EXTENDED_INFO_FLAGS` | `UINT32` (`5`) | `INTEGER` (`3`) | `PROCESS_EXTENDED_BASIC_INFORMATION.Flags`. |
| `Process` | `17` | `ESP_PROCESS_PROPERTY_ID_START_KEY` | `UINT64` (`6`) | `INTEGER` (`3`) | `PsGetProcessStartKey` monotonic 64-bit key. |
| `Process` | `18` | `ESP_PROCESS_PROPERTY_ID_PACKAGE_FAMILY_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Packaged app family name (`ERROR_NOT_FOUND` on unpackaged Win32 processes). |
| `Process` | `19` | `ESP_PROCESS_PROPERTY_ID_EXIT_STATUS` | `NTSTATUS` (`9`) | `INTEGER` (`3`) | `PsGetProcessExitStatus` (`STATUS_PENDING` `0x00000103` while running). |
| `Process` | `20` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT image path (`\Device\HarddiskVolume3\...`; Tier 1 allowed). |
| `Process` | `21` | `ESP_PROCESS_PROPERTY_ID_IMAGE_FILE_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Volume-GUID DOS image path (`\\?\Volume{...}\...`; Tier 1 allowed). |
| `Process` | `22` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT` | `BOOL` (`2`) | `BOOL` (`2`) | **Tier 0 (`Full`) only** (`wesp.sys` `ID=2754, 2755`); `TRUE` if connected as any WESP client. |
| `Process` | `23` | `ESP_PROCESS_PROPERTY_ID_IS_WESP_CLIENT_SELF` | `BOOL` (`2`) | `BOOL` (`2`) | **Tier 0 (`Full`) only** (`wesp.sys` `ID=2754, 2755`); `TRUE` if connected as the evaluating `ClientId`. |
| `Token` | `1` | `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` | `ACL` (`20`) | **None (`E_NOTIMPL`)** | Queryable (`ACL*`, may be `NULL`), **but `EspCreateTokenFilter` (`ID=417`) returns `0x80004001` (`E_NOTIMPL`)**. |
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

### File, Stream, FileObject, Volume, and Disk Families (`FileStream`, `File`, `FileObject`, `Volume`, `Disk`)

| Family | ID | Official `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Semantics |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `FileStream` | `1` | `ESP_FILE_STREAM_PROPERTY_ID_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Stream name (`::$DATA` or `:<AdsName>:$DATA`). |
| `FileStream` | `2` | `ESP_FILE_STREAM_PROPERTY_ID_SIZE` | `UINT64` (`6`) | `INTEGER` (`3`) | Logical `EndOfFile` byte size. |
| `FileStream` | `3` | `ESP_FILE_STREAM_PROPERTY_ID_ALLOCATION_SIZE` | `UINT64` (`6`) | `INTEGER` (`3`) | On-disk `AllocationSize` in bytes. |
| `FileStream` | `4` | `ESP_FILE_STREAM_PROPERTY_ID_IS_ADS` | `BOOL` (`2`) | `BOOL` (`2`) | `TRUE` for named alternate data streams. |
| `File` | `1` | `ESP_FILE_PROPERTY_ID_FILE_ID_128` | `FILE_ID_128` (`12`) | `BINARY` (`6`) | `16`-byte `FILE_ID_128`. |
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
| `File` | `16` | `ESP_FILE_PROPERTY_ID_CACHED_SIGNING_LEVEL` | `SIGNING_LEVEL` (`14`) | `INTEGER` (`3`) | `SeGetCachedSigningLevel` (`1`B inline). |
| `File` | `17` | `ESP_FILE_PROPERTY_ID_ADS_NAMES` | `STRING_LIST` (`18`) | `STRING_LIST` (`5`) | Alternate data stream names (`ESP_STRING_LIST`). |
| `File` | `18` | `ESP_FILE_PROPERTY_ID_USN` | `USN` (`13`) | `INTEGER` (`3`) | Update Sequence Number (`INT64`). |
| `FileObject` | `1` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized NT path (`FLT_FILE_NAME_NORMALIZED`). |
| `FileObject` | `2` | `ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Normalized volume-GUID DOS path. |
| `FileObject` | `3` | `ESP_FILE_OBJECT_PROPERTY_ID_LOCAL_LOOPBACK_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | SMB loopback resolved to local backing NT path (`wesp.sys` `ID=2680`). |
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
| `Volume` | `6` | `ESP_VOLUME_PROPERTY_ID_GUID` | `GUID` (`19`) | `BINARY` (`6`) | `16`-byte volume `GUID`. |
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

### Registry, Desktop, Transaction, Pipe, and Mailslot Families (`RegistryKey`, `RegistryKeyObject`, `Desktop`, `KtmTransaction`, `Pipe`, `Mailslot`)

| Family | ID | Official `ESP_<FAMILY>_PROPERTY_ID_*` Symbol | `ESP_VARIANT_TYPE` | Filter `ESP_*_COMPARISON` | Semantics |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `RegistryKey` | `1` | `ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Registry NT path (`\REGISTRY\MACHINE\...`, `\REGISTRY\USER\...`). |
| `RegistryKey` | `2` | `ESP_REGISTRY_KEY_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | User-mode registry path (`HKLM\...`, `HKU\...`). |
| `RegistryKey` | `3` | `ESP_REGISTRY_KEY_PROPERTY_ID_IS_SYMLINK` | `BOOL` (`2`) | `BOOL` (`2`) | `KEY_FLAGS_INFORMATION` `REG_FLAG_LINK` (`0x2`, `wesp.sys` `ID=2974`). |
| `RegistryKey` | `4` | `ESP_REGISTRY_KEY_PROPERTY_ID_SECURITY_DESCRIPTOR` | `SECURITY_DESCRIPTOR` (`16`) | `SECURITY_DESCRIPTOR` (`18`) | Registry key `SECURITY_DESCRIPTOR*`. |
| `RegistryKeyObject` | `1` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_IS_TRANSACTED` | `BOOL` (`2`) | `BOOL` (`2`) | `CmGetBoundTransaction != NULL`. |
| `RegistryKeyObject` | `2` | `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_OBJECT_ID` | `UINT64` (`6`) | `INTEGER` (`3`) | `CmCallbackGetKeyObjectIDEx` 64-bit key object ID. |
| `Desktop` | `1` | `ESP_DESKTOP_PROPERTY_ID_NAME` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Relative desktop name (`ObQueryNameString` with leading `\` stripped). |
| `KtmTransaction` | `1` | `ESP_KTM_TRANSACTION_PROPERTY_ID_TRANSACTION_ID` | `GUID` (`19`) | `BINARY` (`6`) | `TmGetTransactionId` `16`-byte UOW `GUID`. |
| `KtmTransaction` | `2` | `ESP_KTM_TRANSACTION_PROPERTY_ID_STATE` | `TRANSACTION_STATE` (`28`) | `INTEGER` (`3`) | `1 = Normal`, `2 = Indoubt`, `3 = CommittedNotify`. |
| `KtmTransaction` | `3` | `ESP_KTM_TRANSACTION_PROPERTY_ID_OUTCOME` | `TRANSACTION_OUTCOME` (`27`) | `INTEGER` (`3`) | `1 = Undetermined`, `2 = Committed`, `3 = Aborted`. |
| `Pipe` | `1` | `ESP_PIPE_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe NT path (`\Device\NamedPipe\<name>`). |
| `Pipe` | `2` | `ESP_PIPE_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Named pipe DOS path (`\\?\pipe\<name>`). |
| `Mailslot` | `1` | `ESP_MAILSLOT_PROPERTY_ID_NT_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot NT path (`\Device\Mailslot\<name>`). |
| `Mailslot` | `2` | `ESP_MAILSLOT_PROPERTY_ID_DOS_PATH` | `UNICODE_STRING` (`8`) | `STRING` (`4`) | Mailslot DOS path (`\\?\mailslot\<name>`). |

### Official Context-Key Property Macros (`16` Families)

All `16` families define `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` expanding to `((UINT32)(key) | 0x80000000U)` (`key < 0x80000000U`): `ESP_EVENT_PROPERTY_ID_CONTEXT_KEY`, `ESP_CLIENT_PROPERTY_ID_CONTEXT_KEY`, `ESP_THREAD_PROPERTY_ID_CONTEXT_KEY`, `ESP_PROCESS_PROPERTY_ID_CONTEXT_KEY`, `ESP_FILE_STREAM_PROPERTY_ID_CONTEXT_KEY`, `ESP_FILE_PROPERTY_ID_CONTEXT_KEY`, `ESP_FILE_OBJECT_PROPERTY_ID_CONTEXT_KEY`, `ESP_VOLUME_PROPERTY_ID_CONTEXT_KEY`, `ESP_DISK_PROPERTY_ID_CONTEXT_KEY`, `ESP_REGISTRY_KEY_PROPERTY_ID_CONTEXT_KEY`, `ESP_REGISTRY_KEY_OBJECT_PROPERTY_ID_CONTEXT_KEY`, `ESP_DESKTOP_PROPERTY_ID_CONTEXT_KEY`, `ESP_KTM_TRANSACTION_PROPERTY_ID_CONTEXT_KEY`, `ESP_PIPE_PROPERTY_ID_CONTEXT_KEY`, `ESP_MAILSLOT_PROPERTY_ID_CONTEXT_KEY`, and `ESP_TOKEN_PROPERTY_ID_CONTEXT_KEY`. In filters, these IDs pair with `ESP_COMPARISON_TYPE_CONTEXT_KEY` (`1`); in queries, they return `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO` (`1`) or `0x80070490` (`ERROR_NOT_FOUND`) when unset. All `16` macros require Tier 0 (`Full`) in both filters (`wesp.sys` `ID=2754`) and queries (`wesp.sys` `ID=2755`).

## Complete 33 Variant Types and Inline Property Accessors

Every `ESP_PROPERTY` (`16`B: `+0 UINT32 PropertyId`, `+4 ESP_VARIANT_TYPE Type`, `+8 ESP_VARIANT_VALUE Value`) is decoded by one of the **`33` header-only `inline` `EspGetProperty*` accessors** in `esptypes.h` / `espclient.h` (`20` inline scalars, `8` shallow-copied fixed-size `T*` headers, and `5` variable-length OS security `T**` out-pointers):

| `Type` | Official `ESP_VARIANT_TYPE` | Storage at `ESP_PROPERTY + 8` (`Value`) | Official Inline Accessor Signature | Binding Key Type |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `ESP_VARIANT_TYPE_ERROR` | Inline `4`B `HRESULT` | `EspGetPropertyError(const ESP_PROPERTY*, HRESULT*)` | None |
| `1` | `ESP_VARIANT_TYPE_CONTEXT_KEY_INFO` | `8`B ptr to `32`B `ESP_CONTEXT_KEY_INFO` | `EspGetPropertyContextKeyInfo(const ESP_PROPERTY*, ESP_CONTEXT_KEY_INFO*)` | None |
| `2` | `ESP_VARIANT_TYPE_BOOL` | **Inline `4`B `BOOL` (`0` or `1`)** | `EspGetPropertyBool(const ESP_PROPERTY*, BOOL*)` | `BOOL` (`4`) |
| `3` | `ESP_VARIANT_TYPE_UINT8` | **Inline `1`B `UINT8`** | `EspGetPropertyUint8(const ESP_PROPERTY*, UINT8*)` | `INTEGER` (`1`) |
| `4` | `ESP_VARIANT_TYPE_UINT16` | Inline `2`B `UINT16` | `EspGetPropertyUint16(const ESP_PROPERTY*, UINT16*)` | `INTEGER` (`1`) |
| `5` | `ESP_VARIANT_TYPE_UINT32` | Inline `4`B `UINT32` | `EspGetPropertyUint32(const ESP_PROPERTY*, UINT32*)` | `INTEGER` (`1`) |
| `6` | `ESP_VARIANT_TYPE_UINT64` | Inline `8`B `UINT64` | `EspGetPropertyUint64(const ESP_PROPERTY*, UINT64*)` | `INTEGER` (`1`) |
| `7` | `ESP_VARIANT_TYPE_INT32` | Inline `4`B `INT32` | `EspGetPropertyInt32(const ESP_PROPERTY*, INT32*)` | `INTEGER` (`1`) |
| `8` | `ESP_VARIANT_TYPE_UNICODE_STRING` | `8`B ptr to `16`B `ESP_UNICODE_STRING` | `EspGetPropertyUnicodeString(const ESP_PROPERTY*, ESP_UNICODE_STRING*)` | `STRING` (`2`) |
| `9` | `ESP_VARIANT_TYPE_NTSTATUS` | Inline `4`B `NTSTATUS` | `EspGetPropertyNtStatus(const ESP_PROPERTY*, NTSTATUS*)` | `INTEGER` (`1`) |
| `10` | `ESP_VARIANT_TYPE_FILETIME` | Inline `8`B `FILETIME` | `EspGetPropertyFileTime(const ESP_PROPERTY*, FILETIME*)` | `INTEGER` (`1`) |
| `11` | `ESP_VARIANT_TYPE_MEMORY_ADDRESS_BASIC` | `8`B ptr to `48`B `ESP_MEMORY_ADDRESS_BASIC` | `EspGetPropertyMemoryAddressBasic(const ESP_PROPERTY*, ESP_MEMORY_ADDRESS_BASIC*)` | `MEMORY_ADDRESS_BASIC` (`5`) |
| `12` | `ESP_VARIANT_TYPE_FILE_ID_128` | `8`B ptr to `16`B `FILE_ID_128` | `EspGetPropertyFileId128(const ESP_PROPERTY*, FILE_ID_128*)` | `BINARY` (`3`) |
| `13` | `ESP_VARIANT_TYPE_USN` | Inline `8`B `USN` (`INT64`) | `EspGetPropertyUsn(const ESP_PROPERTY*, USN*)` | `INTEGER` (`1`) |
| `14` | `ESP_VARIANT_TYPE_SIGNING_LEVEL` | **Inline `1`B `SE_SIGNING_LEVEL`** | `EspGetPropertySigningLevel(const ESP_PROPERTY*, SE_SIGNING_LEVEL*)` | `INTEGER` (`1`) |
| `15` | `ESP_VARIANT_TYPE_EA_LIST` | `8`B ptr to `16`B `ESP_EA_LIST` (`32`B entries) | `EspGetPropertyEaList(const ESP_PROPERTY*, ESP_EA_LIST*)` | None |
| `16` | `ESP_VARIANT_TYPE_SECURITY_DESCRIPTOR` | `8`B ptr to self-relative `SECURITY_DESCRIPTOR` | `EspGetPropertySecurityDescriptor(const ESP_PROPERTY*, SECURITY_DESCRIPTOR**)` | `SECURITY_DESCRIPTOR` (`7`) |
| `17` | `ESP_VARIANT_TYPE_BUFFER` | `8`B ptr to `16`B `ESP_BUFFER` | `EspGetPropertyBuffer(const ESP_PROPERTY*, ESP_BUFFER*)` | `BINARY` (`3`) |
| `18` | `ESP_VARIANT_TYPE_STRING_LIST` | `8`B ptr to `16`B `ESP_STRING_LIST` | `EspGetPropertyStringList(const ESP_PROPERTY*, ESP_STRING_LIST*)` | None |
| `19` | `ESP_VARIANT_TYPE_GUID` | `8`B ptr to `16`B `GUID` | `EspGetPropertyGuid(const ESP_PROPERTY*, GUID*)` | `BINARY` (`3`) |
| `20` | `ESP_VARIANT_TYPE_ACL` | `8`B ptr to `ACL` (may be `NULL` on null DACL) | `EspGetPropertyAcl(const ESP_PROPERTY*, ACL**)` | `ACL` (`8`) |
| `21` | `ESP_VARIANT_TYPE_SID` | `8`B ptr to `SID` | `EspGetPropertySid(const ESP_PROPERTY*, SID**)` | `SID` (`6`) |
| `22` | `ESP_VARIANT_TYPE_IMPERSONATION_LEVEL` | Inline `4`B `SECURITY_IMPERSONATION_LEVEL` | `EspGetPropertyImpersonationLevel(const ESP_PROPERTY*, SECURITY_IMPERSONATION_LEVEL*)` | `INTEGER` (`1`) |
| `23` | `ESP_VARIANT_TYPE_TOKEN_PRIVILEGES` | `8`B ptr to `TOKEN_PRIVILEGES` | `EspGetPropertyTokenPrivileges(const ESP_PROPERTY*, TOKEN_PRIVILEGES**)` | `TOKEN_PRIVILEGES` (`10`) |
| `24` | `ESP_VARIANT_TYPE_TOKEN_GROUPS` | `8`B ptr to `TOKEN_GROUPS` | `EspGetPropertyTokenGroups(const ESP_PROPERTY*, TOKEN_GROUPS**)` | `TOKEN_GROUPS` (`9`) |
| `25` | `ESP_VARIANT_TYPE_TOKEN_TYPE` | Inline `4`B `TOKEN_TYPE` | `EspGetPropertyTokenType(const ESP_PROPERTY*, TOKEN_TYPE*)` | `INTEGER` (`1`) |
| `26` | `ESP_VARIANT_TYPE_TOKEN_ELEVATION_TYPE` | Inline `4`B `TOKEN_ELEVATION_TYPE` | `EspGetPropertyTokenElevationType(const ESP_PROPERTY*, TOKEN_ELEVATION_TYPE*)` | `INTEGER` (`1`) |
| `27` | `ESP_VARIANT_TYPE_TRANSACTION_OUTCOME` | Inline `4`B `TRANSACTION_OUTCOME` | `EspGetPropertyTransactionOutcome(const ESP_PROPERTY*, TRANSACTION_OUTCOME*)` | `INTEGER` (`1`) |
| `28` | `ESP_VARIANT_TYPE_TRANSACTION_STATE` | Inline `4`B `TRANSACTION_STATE` | `EspGetPropertyTransactionState(const ESP_PROPERTY*, TRANSACTION_STATE*)` | `INTEGER` (`1`) |
| `29` | `ESP_VARIANT_TYPE_STORAGE_BUS_TYPE` | Inline `4`B `STORAGE_BUS_TYPE` | `EspGetPropertyStorageBusType(const ESP_PROPERTY*, STORAGE_BUS_TYPE*)` | `INTEGER` (`1`) |
| `30` | `ESP_VARIANT_TYPE_DEVICE_TYPE` | Inline `4`B `DEVICE_TYPE` | `EspGetPropertyDeviceType(const ESP_PROPERTY*, DEVICE_TYPE*)` | `INTEGER` (`1`) |
| `31` | `ESP_VARIANT_TYPE_SUBSYSTEM_INFORMATION_TYPE` | Inline `4`B `ESP_SUBSYSTEM_INFORMATION_TYPE` | `EspGetPropertySubsystemInformationType(const ESP_PROPERTY*, ESP_SUBSYSTEM_INFORMATION_TYPE*)` | `INTEGER` (`1`) |
| `32` | `ESP_VARIANT_TYPE_FO_TARGET_OBJECT_TYPE` | Inline `4`B `ESP_FO_TARGET_OBJECT_TYPE` | `EspGetPropertyFoTargetObjectType(const ESP_PROPERTY*, ESP_FO_TARGET_OBJECT_TYPE*)` | `INTEGER` (`1`) |

All `33` inline accessors return `E_POINTER` (`0x80004003`) if `Property == NULL` or `Value == NULL`. When `Property->Type == ESP_VARIANT_TYPE_ERROR` (`0`), `EspGetPropertyError` writes `*Value = Property->Value.Error` and returns `S_OK`, while the other `32` accessors return `Property->Value.Error` directly (`E_UNEXPECTED` if `SUCCEEDED(Error)`). When `Property->Type` mismatches the accessor, `E_INVALIDARG` (`0x80070057`) is returned. Pointee buffers borrow lifetime from the owning `ESP_PROPERTY` array (`EspFreeMemory`) or `ESP_EVENT_NOTIFICATION` (`EspFreeEventNotification`).

## Official MSDN Documentation vs Build 10.0.29712.1013 Comparison Matrix

Cross-examining the official Microsoft WESP SDK documentation (`espclient.h` and `esptypes.h` specifications) against the extracted and live binaries of Windows 11 Insider Preview Build `10.0.29712.1013` identifies **`12` substantive binary-vs-documentation divergences (`CMP-01..CMP-12`)**:

| ID | Domain | Official MSDN Specification | Build `10.0.29712.1013` Binary Reality | Engineering & Integration Requirement |
| :---: | :--- | :--- | :--- | :--- |
| `CMP-01` | IFEO `WespPermissions` Debug Tagging | `wesp-debug-process-tagging.md`: `IFEO\<Exe>\WespPermissions` (`REG_DWORD` `1` or `2`) stamps `WESP_CLAIMS_V1` (`DebugAttributes = 1`) on `.9818+` (`25H2 26200.9818` / `26H2 26300.9818`) when Secure Boot is off, `testsigning` is on, `/INTEGRITYCHECK` is set, and HVCI is off. | Absent in Build `29712.1013` `ntoskrnl.exe` and `ci.dll`; instead, `29712.1013` `wesp.sys` (`ID=3012`) grants Tier 0 (`Full`) to unattributed tokens whenever `testsigning` (`0x02`) is active, even with HVCI (`0x400`) enabled. | Support `NtSetInformationToken` `WESP_CLAIMS_V1` (`Flags 0x41`) and unattributed `testsigning` (`--no-provision`) on `29712`, plus IFEO `WespPermissions` configuration for `.9818+` hosts. |
| `CMP-02` | Retail MVI `ClientId.Data1` Gate | `wesp-clients.md` documents `ESP_CLIENT_DESCRIPTOR.ClientId` as a caller-selected `GUID` without prefix constraints. | Under retail (`!testsigning`), `wesp.sys` `ID=3012` (`0x180303B26..0x180303B38`) enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`, returning `STATUS_ACCESS_DENIED` otherwise. | Require `Data1 = 0x4D564900` (`--mvi-guid`) for retail Tier 0 (`Permissions = 2` + `AM-PPL`) and forbid `0x4D564900` on retail Tier 1 (`Permissions = 1`). |
| `CMP-03` | `EspCreateFileStreamReferenceById` Bug (`ID=1089`) | `wesp-file-objects.md` requires `FILE_ID_DESCRIPTOR` with `Type == ExtendedFileIdType` (`2`). | Unlike `EspCreateFileReferenceById` (`ID=1091`), `EspCreateFileStreamReferenceById` (`espclient.dll` `ID=1089`) omits `return E_INVALIDARG` when `FileId->Type != 2` and silently substitutes `16` zero bytes. | Validate `FileId->Type == 2` and `dwSize >= 24` in caller code before invoking `EspCreateFileStreamReferenceById`. |
| `CMP-04` | `EspInitUnicodeString` & `ESP_CONSTANT_UNICODE_STRING(L"")` | `wesp-common-utilities.md` provides both helpers for constructing `16`-byte `ESP_UNICODE_STRING`. | On `L""`, both produce `{ Length = 0, Buffer != NULL }`, and `EspInitUnicodeString` (`ID=1072`) leaves padding `+2..+7` uninitialized; `ID=238` and `ID=393` reject `{ 0, non-NULL }` with `0x80070057`. | Zero-initialize `ESP_UNICODE_STRING` structs and normalize `Length == 0` to `Buffer = NULL`. |
| `CMP-05` | `EspCreateDiskReference` Volume-Path Resolution (`ID=2118`) | `wesp-storage-objects.md` specifies disk device paths (`\Device\Harddisk0\DR0` or `\\?\PhysicalDrive0`). | Build `29712.1013` `wesp.sys` (`ID=2118`, `case 8`) passes `DiskPath` to `FltGetVolumeFromName` + `FltGetDiskDeviceObject`, failing physical-drive paths (`STATUS_FLT_VOLUME_NOT_FOUND` / `0x80070015`) while succeeding on mounted volume paths (`C:` or `\Device\HarddiskVolume3`). | Supply mounted volume paths on Build `29712.1013` when resolving disk references, and diagnose `0x80070015` on raw `PhysicalDrive` paths. |
| `CMP-06` | `Token:1` (`DEFAULT_DACL`) Filter Rejection | `wesp-execution-property-ids.md` lists `ESP_TOKEN_PROPERTY_ID_DEFAULT_DACL` without prose warning (only C enum comment notes `// [no filter support]`). | `EspQueryTokenProperties` and `EspIsTokenPropertySupported` accept `Token:1`, whereas `EspCreateTokenFilter` (`ID=417`) fails with `0x80004001` (`E_NOTIMPL`). | Restrict `Token:1` to property queries and reject `Token:1` in filter compilers with a query-only diagnostic. |
| `CMP-07` | `Process:22, 23` & Context-Key Tier 0 Gate | `Process:22, 23` appear in the C enum but are omitted from the MSDN prose table; context-key queries omit tier restrictions. | `wesp.sys` (`ID=2754` filters, `ID=2755` queries) permits `Process:1..21` at Tier 1 (`141` standard properties total) and gates **only** `Process:22`, `Process:23`, and all `0x80000000` `CONTEXT_KEY` IDs to Tier 0. | Document `Process:1..21` Tier 1 parity and enforce Tier 0 checks on `Process:22, 23` and `0x80000000` context-key IDs. |
| `CMP-08` | `ESP_RULE_ACTION_ALLOW` (`6`) Event Scope | `wesp-rule-management.md` restricts `ALLOW` (`6`) to `9000` (`BOOT_LOAD_DRIVER`, static `caps = 0x07`). | Build `29712.1013` `wesp.sys` (`ID=2975`, `case 4`) omits the `(caps & 0x04)` check, accepting `Action = 6` across all `46` active events at Tier 0. | Treat `9000` as the documented `ALLOW` target while noting `29712.1013` kernel acceptance. |
| `CMP-09` | Rule Action `AsyncEventQueue` Optionality | `wesp-rule-management.md` prose describes `AsyncEventQueue` as optional on `Notify` (`1`) and `NotifyOnCompletion` (`2`) and mentions async notify on `ContinueMatchingNextRule` (`8`). | `EspRsCreateRule` (`ID=202`) and `wesp.sys` (`ID=2975`) **require** non-`NULL` `AsyncEventQueue` on `1` and `2`, permit optional `AsyncEventQueue` on `5` (`BLOCK`) and `6` (`ALLOW`), and read **no** queue on `8`. Also, `Action = 2` fires **only** when paired with a same-client pre-op rule setting `RuleFlags \|= 0x2`. | Supply non-`NULL` queues on `1` and `2`, optional queues on `5` and `6`, no queue on `8`, and pair `Action = 2` with pre-op `RuleFlags \|= 0x2`. |
| `CMP-10` | Wildcard Pattern Grammar & Case Polarity | `wesp-common-utilities.md` omits pattern syntax and `EspStringMatchesPattern` case-sensitivity; `wesp-filter-scalar-comparisons.md` misstates `8`/`10` flag prose as `"clear bits in RHS"`. | `ID=238` and `wesp.sys` `ID=112` implement `*` (crosses `\`/`/`), `*{N}` (`0..65535` separator crossings), `?`, and `\|` escape (never alternation); `EspStringMatchesPattern` (`3` args) is case-sensitive; `INTEGER` ops `8` and `10` evaluate `(lhs & rhs) == 0` and `(lhs & rhs) != rhs`. | Use `\|` strictly as escape, lowercase inputs in user mode when emulating `--ignore-case` on `EspStringMatchesPattern`, and use exact bitmask formulas. |
| `CMP-11` | `4000` `VolumeMount` `+960` Invariant, `3010`, `7000`/`7001`, & Stale Modify/Context Prose | MSDN mentions `3010` `Block`, registry access-mask modify, and persisted context keys; embeds `OperationConfig` (`1,384`B) in `4000` `VOLUME_MOUNT`. | On `4000`, `FltObjects->FileObject == NULL`, so `+960` (`TargetFileObject` inclusion) must stay `0` or notification construction aborts; `3010` static `.rdata` is `0x01`; `EventModify` supports only `{8000, 8001, 2000, 3007}`; `ESP_CONTEXT_KEY_LIFETIME` is strictly `1..2`; `ESP_SECURITY_DESCRIPTOR_FORMAT` is an unused orphan enum. | Keep `+960 = 0` on `4000`, restrict `EventModify` to `1..4` and context lifetimes to `1..2`, and treat `3010` as monitor-only on `29712.1013`. |
| `CMP-12` | Undocumented Kernel Quotas, Limits, & Wire Internals | Omitted by design from user-mode Win32 SDK pages. | `64` max clients (`ID=2980`), `100,000` max ROBDD nodes (`ID=3150`), `100 MiB` collection cap & `32,768` string entries (`ID=2829`), `64` context keys/object (`ID=2864`), `300,000 ms` `_FailFast_Unexpected` disconnect drain, `29` `\EspFilterPort` wire tags (`0..28`), `0xC0040023` subrule error, `WNF 0x418B0D3EA3BC0875`, `wesp_elam.sys` `BDCB_CLASSIFICATION = 2`, and `ESP_PROCESS_CONFIG_FLAGS` parent-chain bit parity (`0x08` = `FILTER_MATCH_ANY_PARENT` vs `0x10` = `FILTER_MATCH_ALL_PARENTS` — `espclient_rs` `FID 28` and `wesp_lib` `FID 971` translate wire TLV variants by name, so live Build `10.0.29712.1013` matches MSDN `0x08 = ANY` / `0x10 = ALL` empirically). | Preserve all reverse-engineered limits and wire invariants alongside official `espclient.h` / `esptypes.h` declarations. |

Harmless MSDN documentation typos verified against the `29712.1013` binaries: `wesp-execution-property-ids.md` comments write `ESP_MEMORY_ADDRESS_BASIC_QUERY` instead of `ESP_MEMORY_ADDRESS_BASIC` on `Thread:6` and `Thread:9`; `wesp-other-property-ids.md` writes `"pipe NT/DOS path"` in the `ESP_MAILSLOT_PROPERTY_ID` descriptions; `wesp-event-object-references.md` refers to `EspCreateEventObjectReferenceById` as `EspCreateEventObjectReference` in remarks; and `wesp-file-objects.md` writes `ESP_EVENT_OBJECT_TYPE_NONE` instead of `ESP_FO_TARGET_OBJECT_TYPE_NONE`.

## Consolidated Wire Protocol Matrix Reference

The complete 31-tag reference table detailing request message structures, response layouts, connection roles, and capability gates across wire tags 0 through 30 is documented as a primary specification in [Wire Protocol, Connection Roles, and Communication Ports](#wire-protocol-connection-roles-and-communication-ports) ([Consolidated Wire Protocol Matrix](#consolidated-wire-protocol-matrix)).

## Public C API Catalog

The official `espclient.h` and `esptypes.h` SDK (`wesp-api-reference.md`) defines **`155` callable items**: **`120` PE function exports** (`ordinals 1..120` in `espclient.dll`, alongside the non-API PE entry point `_DllMainCRTStartup`), **`33` header-only `inline` `EspGetProperty*` accessors** (cataloged in [Complete 33 Variant Types and Inline Property Accessors](#complete-33-variant-types-and-inline-property-accessors)), and **`2` callback function-pointer typedefs** (`ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` and `ESP_EVENT_QUEUE_STATE_CHANGE_CALLBACK`). The `120` PE exports partition across ten domains:

### Client Identity and Session Lifecycle

| Function Name         | Return Type | Architectural Purpose                                                                                                                                                                            |
| :-------------------- | :---------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspRegisterClient`   | `HRESULT`   | Ephemeral registration of `32`B `ESP_CLIENT_DESCRIPTOR` (`ClientId`, `ClientName`, `Altitude`) via Opcode 1 (`ID=3013`; uniqueness on `ClientId` and `Altitude` only, `64`-client cap).          |
| `EspUnregisterClient` | `HRESULT`   | Ephemeral unregistration removing client metadata, queues, collections, and persisted rules via Opcode 2. Requires disconnected state (`0x8007139F` if connected).                               |
| `EspConnectClient`    | `HRESULT`   | Persistent session connection establishing Role 1 communication port (`Cookie 1`) via Opcode 3. Returns `ESP_CLIENT` handle.                                                                     |
| `EspDisconnectClient` | `HRESULT`   | Closes the active client session port handle locally (no wire message), resets connection state to registered (State 2), and releases the control block. Server-side cleanup runs on port close. |

### Client Discovery and Metadata Enumeration

| Function Name                   | Return Type | Architectural Purpose                                                                                                                                             |
| :------------------------------ | :---------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspEnumerateRegisteredClients` | `HRESULT`   | Queries allowlist snapshot of all registered client GUIDs via Opcode 5 control port and Kind 7 (freed via `EspFreeMemory`).                                       |
| `EspEnumerateConnectedClients`  | `HRESULT`   | Queries array of currently active client session GUIDs via Opcode 5 control port and Kind 8 (freed via `EspFreeMemory`).                                          |
| `EspQueryClientDescriptor`      | `HRESULT`   | Queries single-block `ESP_CLIENT_DESCRIPTOR` (`32`B header plus embedded UTF-16 `ClientName` and `Altitude` strings) via Kind 9, freed with one `EspFreeMemory`. |

### Event Queue Management and Delivery Binding

| Function Name                            | Return Type | Architectural Purpose                                                                                                                                                                     |
| :--------------------------------------- | :---------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspCreateEventQueue`                    | `HRESULT`   | Allocates kernel event queue from `32`B `ESP_EVENT_QUEUE_DESCRIPTOR` via Kind 25 (`1 = ASYNC`, `Lifetime 1..3`) and returns `ESP_EVENT_QUEUE`.                                            |
| `EspOpenEventQueue`                      | `HRESULT`   | Opens existing `BOOT_SESSION` or `PERSISTED` event queue by `GUID` via Kind 26.                                                                                                           |
| `EspCloseEventQueue`                     | `HRESULT`   | Disconnects and releases event queue handle via Kind 27 (`300,000 ms` drain timeout).                                                                                                     |
| `EspClearEventQueue`                     | `HRESULT`   | Flushes pending buffered events (state 1) from kernel queue via Kind 23.                                                                                                                  |
| `EspDisconnectEventQueue`                | `HRESULT`   | Initiates orderly listener teardown (`BeginDisconnect` + `CompleteDisconnect` canceling pending I/O; sends no port message).                                                              |
| `EspConnectEventQueueWithCallback`       | `HRESULT`   | `4`-arg `(Queue, MaxWorkerThreadCount, Callback, Context)` binding `ESP_EVENT_QUEUE_NOTIFICATION_CALLBACK` via Opcode 4 (`Cookie 2`).                                                     |
| `EspConnectEventQueueWithIocp`           | `HRESULT`   | `3`-arg `(Queue, MaxWorkerThreadCount, &IocpHandle)` (`ID=1179`) outputting caller-owned `*IocpHandle` (`CloseHandle` required; keys `0 = NOTIFICATION`, `1 = TEARDOWN`).                 |
| `EspGetEventQueueId`                     | `HRESULT`   | Retrieves `16`-byte `GUID` associated with an `ESP_EVENT_QUEUE` handle.                                                                                                                   |
| `EspEnumerateEventQueueIds`              | `HRESULT`   | `(Client, Lifetime, &Count, &Ids)` enumerating queue GUIDs belonging to the calling client via Kind 24.                                                                                   |
| `EspSetEventQueueStateChangeCallback`    | `HRESULT`   | `5`-arg `(Queue, Callback, Context, MemoryThresholdPercent, RecoveryThresholdPercent)` opening Opcode 6 (`Cookie 3`) for `ESP_EVENT_QUEUE_STATE` (`1=FULL, 2=THRESHOLD, 3=RECOVERED`).    |
| `EspRemoveEventQueueStateChangeCallback` | `HRESULT`   | Tears down dedicated state-change channel listener and closes port handle.                                                                                                                |

### Telemetry Notification Handling and Relocation

| Function Name                  | Return Type               | Architectural Purpose                                                                                                                                     |
| :----------------------------- | :------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspAllocateEventNotification` | `ESP_EVENT_NOTIFICATION*` | Zero-arg allocator returning `32`B `ESP_EVENT_NOTIFICATION*` (`NULL` on OOM) backed by a `4,112`-byte (`0x1010`) Stage 1 receive buffer.                  |
| `EspArmEventNotification`      | `HRESULT`                 | `(Queue, Notification)` posting overlapped `FilterGetMessage` read (`Queue` may be `NULL` on re-arm of the same queue). Does not auto-re-arm.             |
| `EspCompleteEventNotification` | `HRESULT`                 | Issues synchronous Kind 2 acknowledgment to kernel, releasing tracking entry and refunding memory quota (no kernel deadline).                             |
| `EspFreeEventNotification`     | `VOID`                    | Frees user-mode notification envelope and overflow payload buffers (must never be called while `Notification` remains armed).                             |

### Filter and Predicate Construction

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

### Rule Definition and Deployment

| Function Name                   | Return Type | Architectural Purpose                                                                                        |
| :------------------------------ | :---------- | :----------------------------------------------------------------------------------------------------------- |
| `EspCreateRule`                 | `HRESULT`   | Validates descriptor fail-closed and constructs in-process rule handle. Sends no port message.               |
| `EspUpdateRules`                | `HRESULT`   | Flattens batch, compiles predicates into ROBDD decision graphs, and transmits Kind 0 update batch to driver. |
| `EspCloseRule`                  | `HRESULT`   | Decrements strong reference counter on rule handle. Does not uninstall rule from driver.                     |
| `EspGetRuleId`                  | `HRESULT`   | Retrieves 16-byte rule GUID from rule handle body.                                                           |
| `EspEnumerateRuleIds`           | `HRESULT`   | Queries array of active rule GUIDs configured for client via Kind 11.                                        |
| `EspEnumerateAllRulesForClient` | `HRESULT`   | Retrieves complete rule definitions configured for calling client.                                           |
| `EspRemoveAllRulesForClient`    | `HRESULT`   | Transmits Kind 12 message deleting every rule belonging to client and updating event counters.               |
| `EspRemoveRulesForClient`       | `HRESULT`   | Transmits Kind 13 message deleting rules filtered by lifetime category.                                      |

### Collections Management

| Function Name                   | Return Type | Architectural Purpose                                                                          |
| :------------------------------ | :---------- | :--------------------------------------------------------------------------------------------- |
| `EspCreateCollection`           | `HRESULT`   | Allocates client-scoped collection (Type 1 Integer, Type 2 String, Type 3 Binary) via Kind 17. |
| `EspOpenCollection`             | `HRESULT`   | Binds to existing client collection by GUID via Kind 18.                                       |
| `EspCloseCollection`            | `HRESULT`   | Releases collection handle via Kind 19.                                                        |
| `EspUpdateCollection`           | `HRESULT`   | Serializes and adds or removes collection entries via Kind 20 using `StableCollectionUpdates`. |
| `EspGetCollectionId`            | `HRESULT`   | Retrieves 16-byte collection GUID from collection handle.                                      |
| `EspGetCollectionType`          | `HRESULT`   | Queries collection data type code (1, 2, or 3).                                                |
| `EspEnumerateCollectionIds`     | `HRESULT`   | Lists collection GUIDs belonging to client via Kind 21.                                        |
| `EspEnumerateCollectionEntries` | `HRESULT`   | Retrieves stored entry data from collection via Kind 22.                                       |

### Correlation Context Keys

| Function Name                           | Return Type | Architectural Purpose                                                                       |
| :-------------------------------------- | :---------- | :------------------------------------------------------------------------------------------ |
| `EspSetClientContextKey`                | `HRESULT`   | Attaches persistent correlation key to calling client object via Kind 14 (Full Trust only). An update carrying no key payload is rejected with `E_INVALIDARG` (`0x80070057`). |
| `EspEnumerateAllClientContextKeys`      | `HRESULT`   | Retrieves all context keys defined on client object via Kind 15.                            |
| `EspSetEventObjectContextKey`           | `HRESULT`   | Attaches correlation key to specific kernel event object via Kind 1 (Full Trust only).      |
| `EspEnumerateAllEventObjectContextKeys` | `HRESULT`   | Retrieves all context keys defined on event object via Kind 16.                             |

### Object References, Views, and Property Queries

| Function Name                             | Return Type | Architectural Purpose                                                                                  |
| :---------------------------------------- | :---------- | :----------------------------------------------------------------------------------------------------- |
| `EspCreateProcessReference`               | `HRESULT`   | References process object by 32-bit PID via Kind 3 (Key 2, Size 4). Mints 32-byte reply.               |
| `EspCreateThreadReference`                | `HRESULT`   | References thread object by 32-bit TID via Kind 3 (Key 3, Size 4). Mints 32-byte reply.                |
| `EspCreateProcessTokenReference`          | `HRESULT`   | References primary token of process via Kind 3 (Key 13, Size 4).                                       |
| `EspCreateThreadTokenReference`           | `HRESULT`   | References impersonation token of thread via Kind 3 (Key 14, Size 4). Fails if no impersonation token. |
| `EspCreateFileReferenceByPath`            | `HRESULT`   | References physical file from `24`B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 4, `16`B wire `UNICODE_STRING`).                                                |
| `EspCreateFileReferenceById`              | `HRESULT`   | References physical file by `GUID*` and `FILE_ID_DESCRIPTOR*` (`Type == 2`, `dwSize >= 24`) via Kind 3 (Key 5, `32`B).                                          |
| `EspCreateFileStreamReferenceByPath`      | `HRESULT`   | References file stream from `24`B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 6, `16`B wire `UNICODE_STRING`).                                                  |
| `EspCreateFileStreamReferenceById`        | `HRESULT`   | `5`-arg `(Client, VolumeGuid, FileId, StreamName, &Ref)` via Kind 3 (Key 7, `48`B; `ID=1089` omits `E_INVALIDARG` return if `FileId->Type != 2`).               |
| `EspCreatePipeReference`                  | `HRESULT`   | References named pipe endpoint from `24`B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 10, `16`B wire `UNICODE_STRING`).                                          |
| `EspCreateMailslotReference`              | `HRESULT`   | References mailslot endpoint from `24`B `ESP_PATH` (`1=DOS, 2=NT`) via Kind 3 (Key 11, `16`B wire `UNICODE_STRING`).                                            |
| `EspCreateVolumeReference`                | `HRESULT`   | References mounted volume by `16`-byte `GUID*` via Kind 3 (Key 8, `16`B).                                                                                       |
| `EspCreateDiskReference`                  | `HRESULT`   | References disk from `24`B `ESP_PATH` via Kind 3 (Key 9, `16`B wire `UNICODE_STRING`; Build `29712.1013` `ID=2118` requires a mounted volume path).             |
| `EspCreateRegistryKeyReference`           | `HRESULT`   | Mints reference for `24`B `ESP_PATH` (`1=DOS` `HKLM\...` or `2=NT` `\REGISTRY\...`) via Kind 3 (Key 12, `16`B wire `UNICODE_STRING`) without opening key handle. |
| `EspCreateDesktopReference`               | `HRESULT`   | `(Client, PCWSTR DesktopName, &Ref)` (`ID=1085`): calls `USER32!OpenDesktopW` in user mode, sends `HDESK` via Kind 3 (Key 15, `8`B), and calls `CloseDesktop`.   |
| `EspCreateEventObjectReference`           | `HRESULT`   | References object directly by 64-bit `EventObjectId` via Kind 3 (Key 1, Size 8).                       |
| `EspCreateEventObjectReferenceById`       | `HRESULT`   | Direct identifier lookup alias addressing any active event-path object.                                |
| `EspDuplicateEventObjectReference`        | `HRESULT`   | Clones reference with independent refcount control block via Kind 3 (Key 1, same ID, fresh CloseKey).  |
| `EspCloseEventObjectReference`            | `HRESULT`   | Unlinks table entry and releases reference via Kind 4 transmitting `CloseKey`.                         |
| `EspGetEventObjectFromReference`          | `HRESULT`   | Extracts non-owning view (`EventObjectId`, `TypeCode`, ClientPtr) from reference handle body. No IPC.  |
| `EspGetEventObjectId`                     | `HRESULT`   | Returns 64-bit monotonic `EventObjectId` from view.                                                    |
| `EspGetEventObjectType`                   | `HRESULT`   | Returns the 32-bit `TypeCode` from the view.                                                           |
| `EspQueryClientProperties`                | `HRESULT`   | Queries live client object properties via Kind 6 on client handle.                                     |
| `EspQueryProcessProperties`               | `HRESULT`   | Queries live process properties via Kind 6 on process view. Negotiates buffer resize loop.             |
| `EspQueryThreadProperties`                | `HRESULT`   | Queries live thread properties via Kind 6 on thread view.                                              |
| `EspQueryTokenProperties`                 | `HRESULT`   | Queries live security token properties (SIDs, privileges) via Kind 6 on token view.                    |
| `EspQueryFileProperties`                  | `HRESULT`   | Queries live physical file properties via Kind 6 on file view.                                         |
| `EspQueryFileObjectProperties`            | `HRESULT`   | Queries live file object handle properties via Kind 6 on file object view.                             |
| `EspQueryFileStreamProperties`            | `HRESULT`   | Queries live file stream properties via Kind 6 on stream view.                                         |
| `EspQueryPipeProperties`                  | `HRESULT`   | Queries live named pipe properties via Kind 6 on pipe view.                                            |
| `EspQueryMailslotProperties`              | `HRESULT`   | Queries live mailslot properties via Kind 6 on mailslot view.                                          |
| `EspQueryVolumeProperties`                | `HRESULT`   | Queries live volume properties via Kind 6 on volume view.                                              |
| `EspQueryDiskProperties`                  | `HRESULT`   | Queries live physical disk properties via Kind 6 on disk view.                                         |
| `EspQueryRegistryKeyProperties`           | `HRESULT`   | Queries live registry key properties via Kind 6 on registry key view.                                  |
| `EspQueryRegistryKeyObjectProperties`     | `HRESULT`   | Queries live registry key object properties via Kind 6 on key object view.                             |
| `EspQueryDesktopProperties`               | `HRESULT`   | Queries live desktop object properties via Kind 6 on desktop view.                                     |
| `EspQueryKtmTransactionProperties`        | `HRESULT`   | Queries live KTM transaction properties via Kind 6 on transaction view.                                |
| `EspIsClientPropertySupported`            | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for client objects.            |
| `EspIsProcessPropertySupported`           | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for process objects.           |
| `EspIsThreadPropertySupported`            | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for thread objects.            |
| `EspIsTokenPropertySupported`             | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for token objects.             |
| `EspIsFilePropertySupported`              | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for file objects.              |
| `EspIsFileObjectPropertySupported`        | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for file object handles.       |
| `EspIsFileStreamPropertySupported`        | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for stream objects.            |
| `EspIsPipePropertySupported`              | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for pipe objects.              |
| `EspIsMailslotPropertySupported`          | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for mailslot objects.          |
| `EspIsVolumePropertySupported`            | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for volume objects.            |
| `EspIsDiskPropertySupported`              | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for disk objects.              |
| `EspIsRegistryKeyPropertySupported`       | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for registry keys.             |
| `EspIsRegistryKeyObjectPropertySupported` | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for key objects.               |
| `EspIsDesktopPropertySupported`           | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for desktop objects.           |
| `EspIsKtmTransactionPropertySupported`    | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for KTM transactions.          |
| `EspIsEventPropertySupported`             | `HRESULT`   | Static user-mode capability probe verifying if property ID is supported for event metadata.            |

### Utilities and Capability Probing

| Function Name             | Return Type | Architectural Purpose                                                                                                                                      |
| :------------------------ | :---------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EspGetEventCapabilities` | `HRESULT`   | `(Client, EventType, &Capabilities)` querying `4`-byte `ESP_EVENT_CAPABILITIES` bitmask via Kind 10 (`Cookie 1` session).                                   |
| `EspInitUnicodeString`    | `HRESULT`   | Initializes `16`B `ESP_UNICODE_STRING` from `PCWSTR` (`<= 0x7FFF` wide chars; note `L""` sets `{0, non-NULL}` and leaves `+2..+7` uninitialized in `ID=1072`). |
| `EspStringMatchesPattern` | `HRESULT`   | `3`-arg `(String, Pattern, &IsMatch)` (`ID=1073` / `ID=238`) running case-sensitive wildcard matching (`*`, `*{N}`, `?`, `\|` escape).                      |
| `EspFreeMemory`           | `VOID`      | Releases heap allocations returned by `EspQueryClientDescriptor`, `EspEnumerate*`, and `EspQuery*Properties` via `operator delete`.                         |

## Module Security Postures and Import Boundaries

Both binaries implement standard operating system security mitigations and strict import boundaries:

| Security Mitigation or Attribute          | Kernel Driver (`wesp.sys`)              | User-Mode Client (`espclient.dll`)                                                                                      |
| ----------------------------------------- | --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Address Space Layout Randomization (ASLR) | Enabled (`true`)                        | Enabled (`true`)                                                                                                        |
| Data Execution Prevention (DEP / NX)      | Enabled (`true`)                        | Enabled (`true`)                                                                                                        |
| Control Flow Guard (CFG)                  | Enabled (`true`)                        | Enabled (`true`)                                                                                                        |
| Structured Exception Handling (SEH)       | Present (`true`)                        | Present (`true`)                                                                                                        |
| Stack Canary (/GS) Coverage               | 46.6 percent                            | 15.1 percent                                                                                                            |
| Imported Modules                          | `FLTMGR.sys`, `ntoskrnl.exe`, `HAL.dll` | `ADVAPI32.dll`, `KERNEL32.dll`, `kernelbase.dll`, `ntdll.dll`, `ucrtbase.dll`, `FLTLIB.dll`, `RPCRT4.dll`, `USER32.dll` |
| Noise Ratio (Library / Total Functions)   | 0.0 (0 library functions reported)      | 0.102 (154 library functions out of 1,508)                                                                              |

The stack canary coverage of 15.1 percent in `espclient.dll` reflects the statically linked Rust core (`espclient_rs`), where memory safety and buffer bounds are enforced through slice bounds checks and panic handlers rather than compiler-injected stack canaries. The driver import surface is strictly limited to core kernel services, with zero dependencies on network, RPC, or user-mode APIs. The sole `HAL.dll` import is `KeQueryPerformanceCounter`, used to seed the antimalware-engine cookie.

## Platform Constants Reference

Key numerical constants, bitmasks, and operational boundaries across WESP:

| Constant or Identifier              | Value                        | Domain               | Architectural Purpose                                                                                                                                    |
| ----------------------------------- | ---------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FLT_MINIFILTER_ALTITUDE`           | `329500`                     | Kernel / FltMgr      | Minifilter load altitude in `FSFilter Anti-Virus` group (`above WdFilter.sys at 328010`).                                                                 |
| `MAX_FILTER_CONNECTIONS`            | `512`                        | Kernel / FltMgr      | Maximum concurrent connection ports on `\EspFilterPort`.                                                                                                 |
| `MAX_REGISTERED_CLIENTS`            | `64`                         | Kernel / Clients     | Maximum registered WESP clients in `ClientManager` (`wesp.sys` `ID=2980`).                                                                               |
| `TIER1_ALTITUDE_MIN` / `MAX`        | `320000` / `329998`          | Security / Clients   | Allowed decimal `Altitude` band for Tier 1 (`Restricted`) clients (`wesp.sys` `ID=3005`).                                                                 |
| `FULL_TRUST_PERMISSION`             | `2`                          | Security / Token     | `WESP_CLAIMS_V1.Permissions` value granting Tier 0 (`Full` / MVI) capabilities.                                                                          |
| `RESTRICTED_TRUST_PERMISSION`       | `1`                          | Security / Token     | `WESP_CLAIMS_V1.Permissions` value granting Tier 1 (`Restricted`) capabilities.                                                                          |
| `MVI_CLIENT_ID_DATA1_PREFIX`        | `0x4D564900` (`"MVI\0"`)     | Security / Protocol  | Retail (`!testsigning`) gate in `ID=3012`: enforces `(ClientId.Data1 == 0x4D564900) == (Permissions == 2)`.                                              |
| `CAPABILITY_PERMIT_SENTINEL`        | `8`                          | Security / Protocol  | Internal `verify_capabilities` return code authorizing message dispatch.                                                                                 |
| `CODEINTEGRITY_TESTSIGN_BIT`        | `0x2`                        | Security / CI        | `CODEINTEGRITY_OPTION_TESTSIGN` bit queried via `ZwQuerySystemInformation(0x67)`.                                                                         |
| `NOTIFICATION_ENVELOPE_SIZE`        | `4,112` (`0x1010` bytes)     | Telemetry / Buffer   | Size of Stage 1 receive buffer (`24`-byte transport prefix plus `4,088` bytes).                                                                          |
| `NOTIFICATION_HEADER_SIZE`          | `120` (`0x78` bytes)         | Telemetry / Buffer   | Size of internal `_ESP_EVENT_NOTIFICATION_HEADER_`.                                                                                                      |
| `USER_NOTIFICATION_SIZE`            | `32` (`0x20` bytes)          | Telemetry / SDK      | Size of user-mode `ESP_EVENT_NOTIFICATION` (`GUID EventQueueId`, `Version`, `NotificationData*`).                                                        |
| `NOTIFICATION_DATA_SIZE`            | `168` (`0xA8` bytes)         | Telemetry / SDK      | Size of `ESP_EVENT_NOTIFICATION_DATA_V1`.                                                                                                                |
| `POINTER_FIXUP_ENTRY_SIZE`          | `24` bytes                   | Telemetry / Buffer   | Size of individual `_ESP_POINTER_FIXUP_` relocation record.                                                                                              |
| `BDD_NODE_RECORD_SIZE`              | `32` bytes                   | Rule Engine / BDD    | Size of individual `BddNode` decision record.                                                                                                            |
| `MAX_BDD_NODES`                     | `100,000`                    | Rule Engine / BDD    | Maximum ROBDD nodes accepted per serialized filter graph (`wesp.sys` `ID=3150`).                                                                         |
| `STORED_PREDICATE_SIZE`             | `272` bytes                  | Rule Engine / Schema | Size of compiled `StoredPredicate` record.                                                                                                               |
| `RULE_UPDATE_RECORD_SIZE`           | `248` (`0xF8` bytes)         | Rule Engine / Wire   | Size of serialized `RuleUpdate` batch entry record.                                                                                                      |
| `RULE_CONFIG_BLOB_SIZE`             | `1,052` (`0x41C` bytes)      | Rule Engine / Client | `4`B alignment pad (`+36..+39`) plus `1,048`B `ESP_RULE_CONFIG` (`+40..+1087`) copied by `EspRsCreateRule`.                                              |
| `RULE_DESCRIPTOR_SIZE`              | `1,128` (`0x468` bytes)      | Rule Engine / SDK    | Exact `sizeof(ESP_RULE_DESCRIPTOR)` in `esptypes.h` and `EspRsCreateRule` (`ID=202`).                                                                    |
| `MAX_COLLECTION_BYTES_PER_CLIENT`   | `100 MiB` (`0x6400000`)      | Collections          | Per-client kernel memory quota across all collections (`wesp.sys` `ID=2829`).                                                                            |
| `MAX_STRING_COLLECTION_ENTRIES`     | `32,768`                     | Collections          | Maximum entries in an `ESP_COLLECTION_TYPE_STRING` (`2`) collection.                                                                                     |
| `MAX_CONTEXT_KEYS_PER_OBJECT`       | `64`                         | Context Keys         | Maximum simultaneous context keys attached to one client or event object (`wesp.sys` `ID=2864`).                                                         |
| `CONTEXT_KEY_PROPERTY_BIT`          | `0x80000000`                 | Properties / SDK     | High bit set by `ESP_<FAMILY>_PROPERTY_ID_CONTEXT_KEY(key)` across all `16` families (Tier 0 only).                                                      |
| `EVENT_TYPE_DENSE_COUNT`            | `47` (`0` + `46` active)     | Rule Engine / Event  | Packed ordinals `0..46` after `_ESP_EVENT_TYPE::to_index`.                                                                                               |
| `CORRELATION_TABLE_CAPACITY`        | `1,024` entries              | Dispatcher / State   | Active generation threshold triggering correlation table rotation.                                                                                       |
| `THREAD_TRACKER_CAPACITY`           | `256` buckets                | Dispatcher / State   | Bucket capacity of active thread tracking hash table.                                                                                                    |
| `STATE_CHANGE_TIMEOUT`              | `30` seconds                 | Transport / Queue    | Relative kernel timeout (`-300,000,000` 100-ns units) on state-change channel.                                                                           |
| `DISCONNECT_DRAIN_TIMEOUT`          | `300,000 ms` (`5` minutes)   | Client / Listener    | Unbiased-time drain bound in `PortListener::CompleteDisconnect` (`_FailFast_Unexpected` on timeout).                                                     |
| `PROPERTY_RETRY_BUDGET`             | `10` attempts                | Client / Query       | Maximum resize negotiation attempts in `EspQuery*Properties` before `0x800705B4`.                                                                        |
| `WNF_BOOT_STATE_NAME`               | `0x418B0D3EA3BC0875`         | Boot / WNF           | Stored in `wesp.sys` `.rdata` at `0x1803B5738` and passed via `&unk_1803B5738` at `0x1800015DF`; payload `3` stamps `boot_id`.                           |
| `KERNEL_STACK_THRESHOLD`            | `0x4000` (`16,384` bytes)    | Rule Engine / Stack  | Free kernel stack below which `process_event_internal_<Event>` invokes `KeExpandKernelStackAndCalloutEx`.                                                |
| `KERNEL_STACK_EXPAND_SIZE`          | `0x6000` (`24,576` bytes)    | Rule Engine / Stack  | Stack guarantee passed to `KeExpandKernelStackAndCalloutEx` on the slow path.                                                                            |

## Retrieved Panic String and PDB Path Inventory

Compiler strings, assertion diagnostics, and PDB paths embedded in the binaries define the build environment and module provenance.

### Symbol and Module Provenance

- `wesp.sys`: PDB file `wesp.pdb`, GUID `33A0A49D23124C899A0EDA57A6095A251`.
- `espclient.dll`: PDB file `C:\__w\1\s\bin\x64_Release\espclient.pdb`, GUID `BB190A0E8A07C060FB7D1D180EFE2FFE1`.
- `wesp_elam.sys`: PDB file `wesp_elam.pdb`.

### Leaked Driver Source Paths from Panic Strings

- `crates\fltmgr\src\callback.rs`: Minifilter callback dispatchers.
- `crates\fs\src\fileobject.rs`: File object argument parsing.
- `crates\fs\src\volume.rs`: Volume identity resolution and name formatting.
- `crates\bdd\src\apply.rs`: BDD unique table insertion assertions.
- `crates\elam-interop\src\notification.rs`: ELAM notification structure definitions.
- `crates\nt_types\src\stack.rs`: Kernel-stack-expansion callout ("callout runs exactly once") guard.
- `sys\src\server.rs`: Port connection and message decoding.
- `lib\src\client\rules.rs`: Rule collection bounds verification.
- `lib\src\event\registry.rs`: Registry callback synchronization.
- `lib\src\rule\table.rs`: Subrule resolution invariants.
- The in-memory rule module: In-memory override action invariants (module present; no path literal in extraction).
- `lib\src\event_queue\in_flight\mod.rs`: Memory quota accounting invariants.
- `lib\src\event_queue\elam_boot.rs`: ELAM boot remapping table assertions.
- The ELAM synchronization module: ELAM synchronization event state verification (module present; no path literal in extraction).
- `C:\__w\_temp\cargo_home\registry\src\pkgs.dev.azure.com-04623ce4b0629d08\tracelogging-1.2.4\src\native.rs`: Embedded TraceLogging crate provider registration.

### Leaked Client Source Paths from WIL Diagnostic Strings

- `client\dll\api.cpp`: Exported C API argument validation.
- `client\lib\client.cpp`: Client connection, registration, and dispatch.
- `client\lib\core.cpp`: Core handle management and creation.
- `client\lib\eventqueue.cpp`: Event queue listeners and callback dispatch.
- `client\lib\message.h`: Synchronous port send and retry loops.
- `client\lib\rustfilter.cpp`: Rust filter construction bridge.
- `client\lib\filter.cpp`: Composite filter allocation.
- `client\lib\rustrule.cpp`: Rust rule construction bridge.
- `client\lib\rustexports.cpp`: C++ callback shims invoked by Rust.
- `client\lib\rule.cpp`: Rule handle initialization.
- `client\wil\wil\opensource\wil\result.h`: Windows Implementation Library error macros.

## Functional Data Structures Catalog

Core user-mode SDK structures (`esptypes.h`) and kernel-internal wire/engine structures:

### `WESP_CLAIMS_V1` and `TOKEN_SECURITY_ATTRIBUTE_V1`

- `TOKEN_SECURITY_ATTRIBUTE_V1` (`WESP://Permission`): `ValueType = 0x10` (`CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING`), kernel claim flags `0x41` (`NON_INHERITABLE | SYSTEM`), `ValueCount >= 1`, `Length >= 16`.
- `WESP_CLAIMS_V1` (`16`B octet payload): `+0 UINT32 Version` (`1`), `+4 UINT32 Permissions` (`1 = Restricted`, `2 = Full`), `+8 UINT32 DebugAttributes` (`1` via IFEO `WespPermissions`, `0` via retail CI policy), `+12 UINT32 Reserved` (`0`).

### `ESP_EVENT_NOTIFICATION` (`32` Bytes) and `_ESP_EVENT_NOTIFICATION_HEADER_` (`120` Bytes)

- `ESP_EVENT_NOTIFICATION` (`32`B user-mode envelope): `+0 GUID EventQueueId` (`16`B), `+16 ESP_EVENT_NOTIFICATION_VERSION Version` (`1`, `+4`B pad), `+24 PVOID NotificationData` (`ESP_EVENT_NOTIFICATION_DATA_V1*`).
- `_ESP_EVENT_NOTIFICATION_HEADER_` (`120`B Stage 1 wire framing): tracks running cursor, kernel notification correlation cookie, total payload length, and `_ESP_POINTER_FIXUP_` (`24`B) relocation descriptors.

### `ESP_EVENT_NOTIFICATION_DATA_V1` (`168` Bytes)

- `+0 UINT64 EventId`, `+8 GUID RuleId` (`16`B), `+24 ESP_RULE_ACTION RuleAction` (`1..9`), `+28 ESP_EVENT_NOTIFICATION_FLAGS NotificationFlags` (`0x1 = DISCONNECTED`), `+32 ESP_THREAD_INFO CurrentThread` (`40`B), `+72 ESP_PROCESS_INFO CurrentProcess` (`48`B), `+120 ESP_EVENT_TYPE EventType` (sparse ID, `+4`B pad), `+128 ESP_PROPERTY_QUERY ClientQuery` (`16`B), `+144 ESP_PROPERTY_QUERY EventQuery` (`16`B), `+160 const void* EventParameters` (`ESP_<EVENT>_PARAMETERS*`).

### `_ESP_POINTER_FIXUP_` (`24` Bytes)

- `TargetOffset`, `SourceOffset`, and `Alignment` fields consumed by `EspRsInitNotification` to convert kernel-written relative offsets into user-mode pointers across the Stage 1 envelope and Stage 2 overflow heap buffer.

### `ESP_RULE_DESCRIPTOR` (`1,128` Bytes) and `ESP_RULE_UPDATE_ENTRY` (`24` Bytes)

- `ESP_RULE_DESCRIPTOR`: `+0 GUID RuleId`, `+16 UINT64 OrderGroup`, `+24 ESP_RULE_LIFETIME Lifetime` (`1..4`), `+28 ESP_RULE_FLAGS RuleFlags` (`0x1 = DISABLED`, `0x2 = NOTIFY_ON_COMPLETION`), `+32 ESP_EVENT_TYPE EventType` (`+4`B pad), `+40..+1087 ESP_RULE_CONFIG RuleConfig` (`+40 EventConfig [64B, EventTypeConfig* at +96]`, `+104 ClientConfig [56B]`, `+160 CurrentThreadConfig [520B]`, `+680 CurrentProcessConfig [392B]`, `+1072 ExtensionsCount=0 / +1080 Extensions=NULL`), `+1088..+1103 ESP_EVENT_MODIFY EventModify` (`Type 0..4`), `+1104 ESP_RULE_ACTION Action` (`1..9`, `+4`B pad), `+1112..+1127 union u`.
- `ESP_RULE_UPDATE_ENTRY` (`24`B): `+0 ESP_RULE_UPDATE_TYPE UpdateType` (`1 = ADD`, `2 = ADD_OR_REPLACE` taking `ESP_RULE` at `+8`; `3 = REMOVE`, `4 = ENABLE`, `5 = DISABLE` taking `16`-byte `GUID RuleId` at `+8..+23`).

### `BddNode` (`32` Bytes) and `StoredFilter`

- `BddNode` (`32`B): `Tag` (`0 = terminal`, `1 = decision`), `VariableIndex`, `LowBranchIndex`, `HighBranchIndex` (`100,000`-node ceiling).
- `StoredFilter`: `Magic`, `Version = 1`, `NodeCount` (`32`B `BddNode` records), `PredicateCount` (`272`B `StoredPredicate` records).

### `ESP_COLLECTION_DESCRIPTOR` (`28` Bytes)

- `+0 GUID CollectionId` (`16`B), `+16 ESP_COLLECTION_TYPE CollectionType` (`1 = INTEGER`, `2 = STRING`, `3 = BINARY`; remapped to `0`-based wire `0=string, 1=binary, 2=integer` and kernel `CollectionKind` `1=binary, 2=string, 3=integer`), `+20 ESP_COLLECTION_LIFETIME Lifetime` (`1..3`), `+24 ESP_STRING_COLLECTION_FLAGS StringFlags` (`0x1 = CASE_SENSITIVE`, `0x2 = SUPPORT_PATTERN_MATCH`).

### `ESP_CONTEXT_KEY_UPDATE` (`40` Bytes) and `ESP_CONTEXT_KEY_INFO` (`32` Bytes)

- `ESP_CONTEXT_KEY_UPDATE` (`40`B, `alignas(8)`): `+0 UINT32 ContextKey` (`< 0x80000000`), `+4 ESP_CONTEXT_KEY_LIFETIME Lifetime` (`1..2`), `+8 ESP_CONTEXT_KEY_UPDATE_TYPE UpdateType` (`1=CREATE, 2=CREATE_OR_REPLACE, 3=CREATE_IF_NOT_FOUND, 4=REMOVE, 5=MODIFY`), `+12 Flags` (`0`), `+16 ESP_NUMERICAL_TRANSFORM_TYPE TransformType` (`0` or `1..9`), `+20 ESP_CONTEXT_KEY_VALUE_TYPE ValueType` (`1=INTEGER, 2=STRING, 3=BINARY, 4=BINDING_KEY`), `+24..+39 Value`.
- `ESP_CONTEXT_KEY_INFO` (`32`B): `+0 UINT32 ContextKey`, `+4 ESP_CONTEXT_KEY_LIFETIME Lifetime`, `+8 ESP_CONTEXT_KEY_VALUE_TYPE ValueType` (`+4`B pad), `+16..+31 Value`.

### `ESP_NUMERICAL_TRANSFORM` (`16` Bytes)

- `+0 ESP_NUMERICAL_TRANSFORM_TYPE Type` (`1`-based FFI `1=ADD..9=BITWISE_NOT`, mapped to `0`-based internal discriminants `0..8`), `+8 UINT64 Value`.

### Packed `UNICODE_STRING` encoding

Rust stores both 16-bit `UNICODE_STRING` length fields in one DWORD as `(MaximumLength << 16) | Length`, with `Length` expressed in bytes. Values used at initialization include `0x001C001C` (14 wide characters, `\EspFilterPort`), `0x00080008` (4, `1234`), `0x000E000E` (7, `1000001`), `0x00480048` (36, the Policy key path), and `0x00700070` (56, the service key path).

### `OBJECT_ATTRIBUTES` flag values

- `0x240`: `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE`, used for the service key, persist clients, the port, and the ELAM events.
- `0x340`: `0x240` plus `OBJ_OPENLINK` (`0x100`), used on `\Registry\Machine\SYSTEM\WESP\PersistedStore` and Policy `ZwOpenKey` calls.
- `0x200`: `OBJ_KERNEL_HANDLE`, used for `PsCreateSystemThread`.

## Error Model and Status Conversion

WESP implements bidirectional error translation to bridge kernel-mode NTSTATUS codes with user-mode HRESULT codes.

### NTSTATUS to HRESULT Conversion (`wil::details::NtStatusToHr`)

When `FilterSendMessage` or `FilterConnectCommunicationPort` completes, returned NTSTATUS codes are converted:

- Success (`STATUS_SUCCESS` / `0x00000000`): Returns `S_OK` (`0x00000000`).
- Memory Exhaustion (`STATUS_NO_MEMORY` / `0xC0000017`): Returns `E_OUTOFMEMORY` (`0x8007000E`).
- Standard Conversion: Converted via `RtlNtStatusToDosErrorNoTeb` and formatted with `HRESULT_FROM_WIN32`:
  - `STATUS_INVALID_PARAMETER` (`0xC000000D`) maps to `E_INVALIDARG` (`0x80070057`).
  - `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) maps to `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (`0x8007007A`).
  - `STATUS_ACCESS_DENIED` (`0xC0000022`) maps to `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)` (`0x80070005`).
  - `STATUS_PORT_DISCONNECTED` (`0xC0000037`) maps to `HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)` (`0x80070006`).
- Unmapped Statuses: If no Win32 mapping exists, the NTSTATUS is preserved by asserting the `FACILITY_NT` bit (`status | 0x10000000`), allowing custom status codes to reach callers without data loss.

### HRESULT to NTSTATUS Conversion (`wil::details::HrToNtStatus`)

When the user-mode library formats return codes for drivers:

- `E_INVALIDARG` (`0x80070057`) maps to `STATUS_INVALID_PARAMETER` (`0xC000000D`).
- `E_OUTOFMEMORY` (`0x8007000E`) maps to `STATUS_NO_MEMORY` (`0xC0000017`).
- `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (`0x8007007A`) maps to `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
- `E_FAIL` (`0x80004005`) maps to `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- `FACILITY_NT` codes (`hr & 0x10000000`): Clears the facility bit, restoring the original NTSTATUS.

### Rust Internal Error Mapping

The Rust core maps internal result discriminants to HRESULTs before crossing the FFI boundary:

- Discriminant 0 maps to `S_OK` (`0x00000000`).
- Discriminant 1 maps to `E_INVALIDARG` (`0x80070057`).
- Discriminant 2 maps to `E_ILLEGAL_METHOD_CALL` (`0x8000000E`); the `E_OUTOFMEMORY` alternative appears in no examined code location (both examined sites emit `E_ILLEGAL_METHOD_CALL`).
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
participant WIL as espclient.dll<br/>wil Error Layer<br/>(NtStatusToHr / HrToNtStatus)
participant Rust as espclient.dll<br/>Rust Core<br/>(espclient_rs)
participant Port as FltMgr.sys<br/>\\EspFilterPort<br/>(Filter Manager)
participant Driver as wesp.sys<br/>Kernel Driver

    rect rgb(240, 245, 255)
        Note over App,Driver: Flow A: Kernel Driver NTSTATUS to User-Mode HRESULT
        Driver->>Port: Return NTSTATUS (e.g., STATUS_BUFFER_TOO_SMALL / 0xC0000023)
        Port->>Client: FilterSendMessage fails with 0xC0000023
        activate Client
        Client->>WIL: wil::details::NtStatusToHr(0xC0000023)
        activate WIL
        WIL->>WIL: RtlNtStatusToDosErrorNoTeb(0xC0000023)<br/>Returns Win32 122 (ERROR_INSUFFICIENT_BUFFER)
        WIL->>WIL: Format HRESULT_FROM_WIN32(122)<br/>Produces 0x8007007A
        WIL-->>Client: Return 0x8007007A
        deactivate WIL
        Note over Client: Resize loop catches 0x8007007A,<br/>reallocates buffer, and retries.
    end

    rect rgb(255, 250, 240)
        Note over App,Driver: Flow B: Unmapped Custom Driver Status Preservation
        Driver->>Port: Return Custom NTSTATUS (e.g., 0xC000A003)
        Port->>Client: FilterSendMessage returns 0xC000A003
        Client->>WIL: wil::details::NtStatusToHr(0xC000A003)
        activate WIL
        WIL->>WIL: RtlNtStatusToDosErrorNoTeb(0xC000A003)<br/>Returns 317 (ERROR_MR_MID_NOT_FOUND)
        WIL->>WIL: Assert FACILITY_NT Bit:<br/>(Status | 0x10000000) yields 0xD000A003
        WIL-->>Client: Return 0xD000A003 (Status preserved without loss)
        deactivate WIL
        Client-->>App: Return HRESULT 0xD000A003
        deactivate Client
    end

    rect rgb(250, 245, 255)
        Note over App,Driver: Flow C: User-Mode HRESULT to Kernel NTSTATUS
        activate Client
        Client->>WIL: wil::details::HrToNtStatus(0x80070057: E_INVALIDARG)
        activate WIL
        WIL->>WIL: Switch on HRESULT:<br/>0x80070057 maps to STATUS_INVALID_PARAMETER (0xC000000D)<br/>0x8007000E maps to STATUS_NO_MEMORY (0xC0000017)<br/>0x8007007A maps to STATUS_BUFFER_TOO_SMALL (0xC0000023)
        WIL-->>Client: Return 0xC000000D
        deactivate WIL
        deactivate Client
    end

    rect rgb(240, 255, 245)
        Note over App,Driver: Flow D: Rust Core Internal Discriminant to HRESULT
        activate Client
        Client->>Rust: FFI Function (e.g., Filter Construction)
        activate Rust
        Rust->>Rust: Validation Fails (Missing Parameter)
        Rust->>Rust: Map Discriminant 1 via hresult mapping:<br/>Discriminant 0 maps to S_OK (0x00000000)<br/>Discriminant 1 maps to E_INVALIDARG (0x80070057)<br/>Discriminant 2 maps to E_ILLEGAL_METHOD_CALL (0x8000000E)<br/>Discriminant 4 maps to 0x8007007A<br/>Discriminant 7 maps to Preserved Parameterized Win32 Error
        Rust-->>Client: Return HRESULT 0x80070057
        deactivate Rust
        Client-->>App: Return E_INVALIDARG (0x80070057)
        deactivate Client
    end
```

## Glossary of Terms

The table below defines terms as used in this specification; the defining section follows each definition.

| Term                                     | Definition                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| cookie (0-3)                             | First QWORD of the 40-byte inner session object; the connection-type tag that `message_notify` switches on (0 = admin, 1 = session, 2 = event-queue port, 3 = state-change port). (§ Connection Cookies and Port Model)                                                                                                                                                                                                                                                             |
| wire tag                                 | The kind number carried on the wire in a `FilterSendMessage` request (tags 0-28); the external message identifier. (§ Wire Tag to Internal Discriminant Mapping)                                                                                                                                                                                                                                                                                                                    |
| internal discriminant                    | The decoded in-memory message variant selector; the value the capability gate and dispatch switch test (tags 0-5 identity, tag 6 property query with unresolved discriminant, tags 7-9 control-port tags, tag 10 capability query, tags 11-12 enumerate and remove-all shapes, tags 13-27 minus 3, tag 28 payload retrieval, tags 29-30 reserved). (§ Wire Tag to Internal Discriminant Mapping)                                                                                    |
| BDD (Binary Decision Diagram)            | Client-compiled Reduced Ordered BDD of 32-byte `BddNode` records that the kernel walks iteratively to evaluate predicate trees without recursion; string predicates allocate per-evaluation scratch buffers from a pool-backed lookaside list. ( Binary Decision Diagram (BDD) Acceleration)                                                                                                                                                                                        |
| ELAM (Early Launch Anti-Malware)         | Boot-time coordination in which `wesp_elam.sys` registers a boot-driver callback (`IoRegisterBootDriverCallback`) and a registry callback (altitude `1000000`), evaluates load records against platform rules, stages evaluated notifications in the `\WespElamQueue` section, and a one-shot `wesp.sys` thread waits on `\WespElamQueueDrained`, maps the section, and remaps boot identifiers into client-visible references. ( Early Launch Anti-Malware (ELAM) Synchronization) |
| ECP (Extra Create Parameter)             | Create-time parameter list resolvable by the comparand engine (`resolve_ecp_list`); a kernel-mode ECP also triggers the `EspFltPreCreate` early-exit skip. ( Core and Optional Resolver Arms; Filesystem Minifilter Major-Function Surface)                                                                                                                                                                                                                                         |
| PPL (Protected Process Light)            | Process-protection requirement for Full Trust: signer Antimalware with type ProtectedLight, queried via `ProcessProtectionInformation` (class `0x3D`). ( Process Protection Audit)                                                                                                                                                                                                                                                                                                  |
| IL                                       | Integrity Level (IL; Windows mandatory-integrity rank as in Low/Medium); mandatory-integrity component of gate A on `\EspFilterPort` (unlabeled object, default-Medium; denial cutoff between Low and Medium); a Low-IL session connect fails with `0x80070005`. ( Layered Caller Authentication and Authorization; Connection Cookies and Port Model)                                                                                                                              |
| SID (Security Identifier)                | Windows identity value resolved by `resolve_sid` and carried in binary SID leaf payloads for token slots, group membership, and SD owner/group fields. ( Event Object Identity and Argument Resolution; Predicate Leaves)                                                                                                                                                                                                                                                           |
| DACL (Discretionary Access Control List) | The access-granting half of a security descriptor; the port DACL `D:(A;;0x1f0001;;;BA)(A;;0x1f0001;;;SY)` admits only Administrators and SYSTEM (gate A). ( Layered Caller Authentication and Authorization)                                                                                                                                                                                                                                                                        |
| SACL (System Access Control List)        | The auditing half of a security descriptor; neither binary constructs one for the port, and FS/registry set-security events cover DACL, SACL, and Owner together. ( Layered Caller Authentication and Authorization; Complete Functional Event Surface)                                                                                                                                                                                                                             |
| IRP major function                       | The I/O request class the minifilter registers for; the driver registers 18 majors (e.g. `CREATE`, `READ`, `FSCTL`); only `READ` and `SET_EA` skip paging I/O. ( Filesystem Minifilter Major-Function Surface)                                                                                                                                                                                                                                                                      |
| IOCP (I/O Completion Port)               | Delivery mode 2: the listener posts ready notifications via `PostQueuedCompletionStatus` and the application dequeues them with `GetQueuedCompletionStatus` on its own threads. ( Delivery Modes and Thread-Pool I/O)                                                                                                                                                                                                                                                               |
| APC_LEVEL                                | The IRQL ceiling for pageable buffer variants: user/kernel buffer gates require `KeGetCurrentIrql() <= APC_LEVEL`. ( Streaming and Input Output Buffers)                                                                                                                                                                                                                                                                                                                            |
| PASSIVE_LEVEL                            | The IRQL at which KTM queries run and at which a SYNCHRONIZE post-operation is forced to execute in the caller thread context. ( Kernel Transaction Manager Integration; Disposition Determination and Disposition Tables)                                                                                                                                                                                                                                                          |
| rundown protection                       | `EX_RUNDOWN_REF` domains (EspState, EspCore, boot-init) that callbacks acquire on entry and release on exit so teardown drains in-flight work before freeing state. ( Object Hierarchy and Rundown Protection)                                                                                                                                                                                                                                                                      |
| lookaside list | Pre-allocated nonpaged slabs for hot paths. Notification envelopes use a 4 KiB slab and payloads use a 64 KiB slab. String matching draws scratch from its own lookaside. |
| minifilter altitude                      | Installation-time Filter Manager ordering key (service-key property, not compiled in); `wesp.sys` attaches at `329500` (`FSFilter Anti-Virus`), above `WdFilter.sys` at `328010`. ( Operating Environment and Altitudes)                                                                                                                                                                                                                                                            |
| WdFilter                                 | The standard Windows Defender minifilter (`WdFilter.sys`, altitude `328010`) that `wesp.sys` (`329500`) pre-processes; the embedded C minifilter layer inside `wesp.sys` (`138` `EspFlt*`, `38` `EspFs*`, and `2` `EspKtm*` functions in Build `29712.1013`) is a specialized fork of its engine rather than an import dependency. (Operating Environment and Altitudes; Kernel Interception Callbacks) |
| MpRtp                                    | Defender Real-Time Protection plugin (`MpRtp.dll`, build `4.18.26110.4` on Build `29712.1013`), delay-importing `15` `espclient.dll` exports at `RVA 0x140038`, client GUID `{EDCF342B-E484-43A0-A8A6-A76C7ACAE8BF}`, altitude `328000`. (Target Host Integration)                                                                                                                                      |
| MsMpEng                                  | The Defender antimalware service engine process hosting `MpRtp.dll` under the `WinDefend` service identity (protected process environment). ( Target Host Integration)                                                                                                                                                                                                                                                                                                              |
| disposition                              | The per-family NTSTATUS outcome table entry (index 0-4 selects one of five statuses) that a callback consumes to fail an operation (filesystem/KTM packed table, shared registry table, process table). ( Disposition Determination and Disposition Tables)                                                                                                                                                                                                                     |
| verdict                                  | The `EspFltPreCreate` bridge return (emits 1, 5, 6) that the wrapper maps to `FLT_PREOP_*` statuses (1 = complete-with-status blocking path). ( Pre-Create Bridge and Verdict Mapping)                                                                                                                                                                                                                                                                                              |
| counter gate                             | The conjunction of the wildcard in-flight slot and the 47 typed `LONG` slots: a pre-operation proceeds when either is nonzero and early-outs only when both are zero. ( Counter Gate and Rule Arming)                                                                                                                                                                                                                                                                               |
| allowlist                                | The altitude-sorted, descriptor-validated in-memory client collection (`RtlCompareAltitudes` ordering; collision rejects) consulted after authentication at session connect. ( Client Descriptor Validation and Durable Allowlist)                                                                                                                                                                                                                                                  |
| persist store (`PersistedStore`)         | Driver-owned registry subtree (`Clients`, `Rules`, `Collections`, `EventQueues` category subkeys; per-object GUID subkeys with `REG_BINARY`) holding durable client/rule state across reboot. ( Client Descriptor Validation and Durable Allowlist)                                                                                                                                                                                                                                 |
| envelope                                 | The fixed 4,112-byte (`0x1010`) stage-1 delivery buffer: 24-byte transport prefix plus 4,088-byte data region carrying header, IDs, and fixup table but not the variable payload. ( Two-Stage Retrieval Protocol; Platform Constants Reference)                                                                                                                                                                                                                                     |
| fixup (pointer fixup)                    | 24-byte `_ESP_POINTER_FIXUP_` relocation records (target offset, source offset, alignment) that `EspRsInitNotification` applies across envelope and payload bases to rebuild user-mode pointers. ( Notification Formatting and Pointer Relocation; `_ESP_POINTER_FIXUP_`)                                                                                                                                                                                                           |
| CloseKey                                 | Per-client ascending-counter value returned in the 32-byte reference-reply blob; the handle by which kind 4 closes one reference (unknown/replayed/zero keys fail identically). ( Reply Blob and Type Codes; Close Keys and Release)                                                                                                                                                                                                                                                |
| TypeCode (`ESP_EVENT_OBJECT_TYPE`)       | 32-bit object-type enumerator (`1=THREAD`, `2=PROCESS`, `3=FILE`, `4=FILE_OBJECT`, `5=FILE_STREAM`, `6=VOLUME`, `7=DISK`, `8=REGISTRY_KEY`, `9=REGISTRY_KEY_OBJECT`, `10=DESKTOP`, `11=KTM_TRANSACTION`, `12=PIPE`, `13=MAILSLOT`, `14=TOKEN`) returned in the `32`-byte reference-reply blob and `EspGetEventObjectType`. (Reply Blob, All 14 `ESP_EVENT_OBJECT_TYPE` Schemas, and Views) |
| order key                                | The explicit integer that orders rules within one client (clients order by altitude); install path `OrderGroupedRules::insert_or_replace(OrderKey)`. ( Core Architectural Principles; Anatomy of One Rule)                                                                                                                                                                                                                                                                          |
| BDD bucket                               | The serialized per-rule BDD node set produced by `RuleBddBuilder` at `EspUpdateRules` time and shipped inside the kind-0 batch. ( Client-Side Rule Pipeline)                                                                                                                                                                                                                                                                                                                        |
| stable items arena (`StableItems`)       | Client-side pointer-stability store (`StableItems::stash`) where comparison RHS values are copied so their addresses stay valid during serialization. ( Client-Side Rule Pipeline)                                                                                                                                                                                                                                                                                                  |
| ForceAllow (in-memory override)          | Wire selector 9 stores internal discriminant 11. `Rule::to_persisted` panics on that discriminant, so the action is not written to the registry. ( Rule Definition and Action Model; Design Observations)                                                                                                                                                                                                                                                                                 |
| BootMonitor                              | The WNF subscription registered at `DriverEntry` that stamps the persisted `boot_id` from `KUSER_SHARED_DATA.BootId` when a boot-state WNF payload equals `3`. ( Boot-Time Persisted-Store Recovery and WNF BootMonitor)                                                                                                                                                                                                                                                            |
| boot_id | A 4-byte value under `HKLM\SYSTEM\Wesp\Boot` recording `KUSER_SHARED_DATA.BootId`. Recovery does not require the registry type to be `REG_DWORD`. A length other than 4, or a gap of 4 or more, discards stale persisted state. |
| WNF (Windows Notification Facility)      | Kernel notification mechanism (`ExSubscribeWnfStateChange` / `ExQueryWnfStateData`) the driver uses to detect boot completion and trigger the `boot_id` refresh; distinct from the `RtlQueryFeatureConfiguration` feature gate. ( Boot-Time Persisted-Store Recovery and WNF BootMonitor)                                                                                                                                                                                           |
| RecoveryMonitor | `recovery_needed` compares `boot_id` under `HKLM\SYSTEM\Wesp\Boot` with `KUSER_SHARED_DATA.BootId`. A gap of 4 or more, a missing value, or a value whose length is not 4 bytes discards stale persisted state. |
| kernel stack expansion                   | The `IoGetStackLimits` plus `KeExpandKernelStackAndCalloutEx` guard that re-dispatches rule evaluation onto a fresh 24 KB stack when less than 16 KB of kernel stack remains. ( Kernel Stack Expansion in Rule Evaluation)                                                                                                                                                                                                                                                          |

## Easily Confused Pairs

The table below separates terms that share namespaces, integer ranges, or names.

| Pair                                         | Distinguisher                                                                                                                                                                                                                                                    | See                                                                                                              |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Connect **opcode** vs send **kind**          | Opcodes 1-6 ride the `FilterConnectCommunicationPort` context (opcode 3 connects a session); kinds 0-28 ride the `FilterSendMessage` header (kind 2 completes a notification); the same small integers live in separate namespaces.                              | Connect-Context Opcode Catalog (Opcodes 1 to 6); Request Message Wire-Tag Catalog (Tags 0 to 28)                 |
| **Sparse** vs **dense** event IDs            | Sparse (`0-3`, `1000-1002`, ...) is the public ABI integer the client sends; dense (`0-46`) is the packed `to_index` ordinal the driver uses for arrays/bitmaps/counters; never send a dense value.                                                              | Complete Functional Event Surface                                                                                |
| `ESP_RULE_ACTION` **4** vs **5** vs **6**    | `4 = IGNORE` suppresses notifications and completion arming for the current client; `5 = BLOCK` fails the OS operation in-kernel across all clients (`EventModify.Type == 0`, `u.Block.Reason 1..5`); `6 = ALLOW` exempts the current client from blocking while lower-altitude clients still evaluate. | Rule Definition and Action Model; Policy Enforcement, Disposition Tables, and Deny Flow                          |
| Wire action **0** vs **1**                   | Wire action `0` (`NOTIFY`, public `1`) requires bit `0x01`; wire action `1` (`NOTIFY_ON_COMPLETION`, public `2`) requires bit `0x08` and a matching same-client pre-op rule with `RuleFlags \|= 0x2`.                                                                                                   | Rule Definition and Action Model; Event Capability Bitmask                                                       |
| The three **capabilities**                   | Connect/session capability (whether this process may open this cookie/kind) vs event capability (12-byte `{type,caps,extra}` record gating actions 1/3) vs Filter Manager filtering capability (`FLT_REGISTRATION` majors); only the first two live on the port. | Three Meanings of Capability                                                                                     |
| Client **tier** vs client **state**          | Tier (0/1/2+) is the trust byte the capability gate tests; state adds lifecycle values (2 = registered-disconnected, 4 = disconnecting, 5/6 = unregistering/terminal) on the same low byte.                                                                      | Per-Message Capability Gate and Post-Connect Escalation Barrier; Connection Cookies and Port Model               |
| **Register** vs **connect**                  | Register (opcode 1) is an ephemeral identity insert into the durable allowlist (port closes immediately); connect (opcode 3) opens the persistent Role 1 session port that carries all later messages.                                                           | Client Identity Versus Session Connection                                                                        |
| **Notify** vs **deny**                       | Notify enqueues telemetry and lets the operation complete; deny fails the operation in-kernel via a disposition-table status write; a successful rule install proves neither.                                                                                    | Policy Enforcement, Disposition Tables, and Deny Flow (Preconditions, What Deny Is Not); Actions and Enforcement |
| **Rule** vs **filter**                       | A filter is one typed predicate leaf (or combinator tree); a rule is the subscription bundle, event type plus predicate plus action plus order key plus queue binding, that the descriptor carries.                                                              | Anatomy of One Rule; Predicate Leaves; Functional Filter Type Space (Types 1 to 18)                              |
| **Queue** vs **session**                     | The session (cookie 1, opcode 3) is the control channel for rules/queries; the queue (cookie 2, opcode 4 plus kind 25) is the telemetry channel holding notifications; a product client holds both plus the state port.                                          | Connection Cookies and Port Model; Producer-Consumer Queue Architecture                                          |
| **Cookie** vs **role**                       | The cookie (0-3) is the per-connection type minted by the connect opcode; the role (0/1/2) is the message-partition the connection enforces; cookie 3 (state port) accepts no messages at all.                                                                   | Connection Cookies and Port Model; Connection Roles and Message Partitioning                                     |
| Property-query **variant 15** vs **kind 10** | Variant 15 of the kind-6 property query is ungated-but-inert (execute returns `0xC000000D`); the real capability query is wire kind 10; variant 15 is not the capability query.                                                                                  | Per-Message Capability Gate and Post-Connect Escalation Barrier; Event Capability Bitmask                        |
