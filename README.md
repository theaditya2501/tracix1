# TRACIX — Network Security & Intelligence Platform (V1 Standalone)

TRACIX is a high-performance, standalone network security monitoring and intelligence desktop application engineered in Java 21 and JavaFX. It provides real-time promiscuous packet capture, passive TCP/IP stack fingerprinting, deterministic threat detection, explainable risk scoring, and Layer-2 topology visualization.

TRACIX V1 is designed for **local, standalone operation**. Packet decoding, threat detection, network asset inventory, risk scoring, and deterministic reports work offline. Optional external-AI actions are disabled by default and, when explicitly enabled, send the disclosed network metadata to Groq.

---

## Key Capabilities

* **High-Throughput Packet Capture**: Integrated `pcap4j` native capture pipeline with configurable ring buffering, protocol decoding, and offline PCAP/PCAPNG replay.
* **Passive Device Identification**: Heuristic OS and device identification using TTL, TCP window sizes, TCP options, and JA3 TLS client fingerprints without active port scanning.
* **Optional Active Discovery**: Disabled by default. When explicitly enabled in Settings, TRACIX sends local multicast discovery requests and limited ICMP/TCP/SNMP fingerprint probes only to hosts on the selected capture interface's directly connected subnet.
* **Deterministic Threat Detection**: 11 purpose-built detection engines analyzing live flows in real time:
  1. `ARP Poisoning / Spoofing`: Bidirectional MAC-to-IP conflict detection.
  2. `SYN Flood`: Half-open connection flood detection with per-source tracking.
  3. `Port Scan`: Horizontal and vertical sweep detection with scan window correlation.
  4. `DNS Spoofing`: Conflicting DNS answers and suspicious response patterns.
  5. `Insecure HTTP`: Unencrypted HTTP traffic that could expose sensitive data.
  6. `Weak TLS`: TLS 1.0/1.1 handshake detection.
  7. `Potential Data Exfiltration`: High-volume uploads from local addresses.
  8. `C2 Beaconing`: Periodic low-bandwidth connection detection with multicast exclusions.
  9. `MITM Heuristics`: MAC/IP mapping conflicts that may indicate interception.
  10. `New Device Observation`: First-seen unicast MAC addresses, reported at informational severity.
  11. `Baseline Anomaly`: Moving-average traffic-rate spike detection.
* **Threat Lifecycle Management**: Enterprise state machine tracking threats across `NEW`, `INVESTIGATING`, `CONFIRMED`, and `RESOLVED` states with host whitelisting.
* **Explainable Risk Posture Scoring**: Deterministic score (0–100) with a transparent ledger of deductions and hygiene credits, bounded by telemetry sufficiency guards.
* **L2 Network Topology**: Real-time broadcast domain visualization differentiating observed active devices, inferred default gateways, and Layer-2 switch fabric.
* **Security Intelligence Reporting**: Structured offline synthesis generating executive summaries, telemetry audits, and actionable remediation checklists (with optional Groq LLM integration).

---

## System Requirements

| Component | Minimum Specification | Recommended |
|---|---|---|
| **OS** | Windows 10/11 (64-bit), Linux (Ubuntu 22.04+), macOS 13+ | Windows 11 64-bit |
| **Java Runtime** | Eclipse Temurin / OpenJDK 21 LTS | OpenJDK 21.0.8+ |
| **Packet Driver** | Npcap 1.70+ (Windows) or libpcap 1.10+ (Linux/macOS) | Npcap with "WinPcap API-compatible Mode" |
| **RAM** | 4 GB | 8 GB+ (JVM memory footprint bounded $\le$ 512 MB) |
| **Permissions** | Local Administrator / root | Required for promiscuous raw socket access |

---

## Installation & Setup

### 1. Install Packet Capture Driver (Windows)
Download and install **Npcap** from [https://npcap.com/](https://npcap.com/).
> **Important**: During installation, ensure the checkbox **"Install Npcap in WinPcap API-compatible Mode"** is enabled.

### 2. Verify Java 21 Installation
```bash
java -version
# Expected: openjdk version "21.x.x"
```

### 3. Build the Project
```bash
# Windows
.\gradlew.bat clean build

# Linux / macOS
./gradlew clean build
```

### 4. Run the Test Suite
```bash
# Windows
.\gradlew.bat test --rerun

# Linux / macOS
./gradlew test --rerun
```

Coverage reports are generated automatically after tests and are available at
`build/reports/jacoco/test/html/index.html`. The XML report used by CI is written
to `build/reports/jacoco/test/jacocoTestReport.xml`. The `check` task enforces a
25% project-wide line-coverage floor to prevent silent coverage regressions.

### 5. Launch Application
```bash
# Windows (Run PowerShell as Administrator)
.\gradlew.bat run

# Linux / macOS
sudo ./gradlew run
```

### 6. Build Native Packages

```bash
# Self-contained application image for the current OS
./gradlew jpackageImage

# Native MSI (Windows), DEB (Linux), or PKG (macOS)
./gradlew jpackageInstaller
```

Windows commands may use `gradlew.bat`. Native installers are produced under
`build/jpackage/installer`; platform packaging tools such as WiX may be required.
Npcap/libpcap remains an external system prerequisite.

---

## Architecture & Data Pipeline

```
                       ┌───────────────────────────────┐
                       │  Network Interface (Promisc)  │
                       └──────────────┬────────────────┘
                                      │ (pcap4j)
                       ┌──────────────▼────────────────┐
                       │  CaptureWorker (Thread Pool)  │
                       └──────────────┬────────────────┘
                                      │ Packet Buffer
            ┌─────────────────────────┴─────────────────────────┐
            ▼                                                   ▼
┌───────────────────────┐                           ┌───────────────────────┐
│   AnalyticsService    │                           │    SecurityService    │
│  - HostManager        │                           │  - ThreatEngine       │
│  - ConnectionManager  │                           │  - 10 Rule Detectors  │
│  - SessionManager     │                           │  - RiskEngine (Score) │
└───────────┬───────────┘                           └───────────┬───────────┘
            │                                                   │
            └─────────────────────────┬─────────────────────────┘
                                      │
                       ┌──────────────▼────────────────┐
                       │   JavaFX UI (Platform.runLater)│
                       │  - Dashboard / Analytics      │
                       │  - Security Feed & Lifecycle  │
                       │  - L2 Topology Map            │
                       │  - Security Assessment Engine │
                       └───────────────────────────────┘
```

### Memory Safety & Bounding Guarantees
TRACIX V1 is hardened for 24/7 continuous operation without heap exhaustion:
* **Active Hosts**: Bounded to 2,000 hosts with LRU eviction.
* **Active Connections**: Bounded to 10,000 flows with 300-second idle eviction.
* **Active Sessions**: Bounded to 5,000 sessions with 600-second idle eviction and state machine tracking (`NEW` -> `ACTIVE` -> `IDLE` -> `EXPIRED` -> `CLOSED`).
* **Threat Alerts**: Bounded to 200 active incidents with duplicate aggregation and resolved-first eviction.
* **Historical Snapshots**: High-efficiency array-bounded memory storage (up to 5,000 snapshots) with thread-safe synchronized snapshots.
* **UI Dispatch**: Coalesced batch updates (300 ms flush window) to prevent JavaFX thread starvation.
* **Graceful Lifecycle Shutdown**: Safe Application-level teardown of daemon worker pools (`processorExecutor`, `ioExecutor`, `aiExecutor`), PcapHandles, and background monitoring timers without abrupt `System.exit`.

---

## Testing & Quality Assurance

The codebase includes an extensive suite of automated unit, integration, and stress tests:
* **Session Lifecycle**: Verification of state transitions (`NEW` $\rightarrow$ `ACTIVE` $\rightarrow$ `IDLE` $\rightarrow$ `EXPIRED` $\rightarrow$ `CLOSED`).
* **Whitelist Round-Trip**: JSON persistence, dynamic expiry evaluation, and automatic purge validation.
* **Security Detector Clearing**: Verification that `SecurityService.clear()` completely resets threat engines and internal detector state across capture restarts.
* **Capture Lifecycle Stress**: 30+ consecutive START / STOP and PAUSE / RESUME cycles ensuring zero native PcapHandle leaks, no "Already closed" exceptions, and strict thread baseline recovery.
* **Passive Stack Fingerprinting**: High-confidence OS identification tests against Windows, Linux, and FreeBSD packet traces.
* **Deterministic Threat Rules**: Full unit coverage for ARP poisoning, SYN flood, port scanning, insecure HTTP, weak TLS, and DNS spoofing.
* **Timestamp-faithful Replay**: Offline PCAP tests verify that original frame timestamps reach analytics and detector windows.
* **JavaFX Smoke Tests**: Core packet-detail and status components are constructed on the JavaFX application thread under CI/Xvfb.
* **Cross-platform CI**: GitHub Actions tests and packages self-contained application images on Windows, Linux, and macOS; tagged builds and manual runs produce native installers.

---

## Standalone Operation vs. External AI

TRACIX V1 is 100% functional without an external API key or network access:
* **Local Mode (Default)**: Generates deterministic, evidence-based security assessments using statistical flow analysis, telemetry baselines, and detector findings.
* **External AI (Optional Enrichment)**: External AI is disabled by default. If the user explicitly enables it and supplies a Groq API key, AI actions send selected telemetry to Groq for inference. This can include IP and MAC addresses, hostnames, domains, TLS/JA3 fingerprints, observed services, traffic summaries, and threat descriptions; raw packet payload bytes are not included in AI prompts.
* **API Key Handling**: Keys entered in Settings are retained in process memory only and disappear when TRACIX exits. For persistent configuration, set the `GROQ_API_KEY` environment variable. Keys are not stored in `settings.properties` or bundled resources.

---

## V2 / V3 Product Roadmap

The following enterprise capabilities are cataloged for future major releases:
* **V2**: Multi-user authentication, Role-Based Access Control (RBAC), TLS client certificate authentication, SQLite persistent historical storage.
* **V3**: Centralized SIEM / Syslog forwarding (CEF/LEEF), distributed sensor probe architecture, multi-tenant cloud dashboard.

---

## License & Notice

© 2026 TRACIX Security. Engineered for professional network security and intelligence.
