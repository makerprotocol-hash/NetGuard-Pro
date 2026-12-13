# NetGuard Pro — Product Roadmap & Milestones

**Maintainer:** **MakerProtocol** &bull; [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)  
**Repository:** `https://github.com/makerprotocol-hash/NetGuard-Pro`  
**Current Release:** `v1.3.0` (`versionCode = 4`)

---

## Milestone Overview

| Milestone | Version | Status | Target Window | Primary Focus |
| :--- | :--- | :--- | :--- | :--- |
| **M1: Core Reconnaissance Engine** | `v1.0.0` | Completed | Nov 2026 | Native Compose UI, Topology Map, Port/CVE/SSL/Wi-Fi/BLE scanners, AI Analyst, PDF/JSON exports |
| **M2: Real-Telemetry & Permission Reliability** | `v1.1.0` | Completed | Nov 2026 | Progressive background location & Doze permissions, non-synthetic telemetry, persistent topology state, release governance |
| **M3: Public Hardening, Privacy Exports & Tests** | `v1.2.0` | Completed | Dec 2026 | Public GitHub secret sanitization, SSRF/CSV/deadlock fixes, Privacy-Redacted Exports, Security Grades, History filters, JUnit + Robolectric suite |
| **M4: Autonomous WorkManager Watchdog & SOC Dashboard** | `v1.3.0` | **Released** | Dec 2026 | WorkManager recurring audits with constraints & exponential backoff, rogue-device & port-drift alerts, Executive Security Dashboard + sparklines, custom icon & animated banner |
| **M5: IPv6, Deep Discovery & Enterprise Exports** | `v1.4.0` | Planned | Q2 2027 | Neighbor Discovery (IPv6 NDP), SNMPv2c/v3 read-only sysDescr polling, TLS/SSH fingerprint history, SARIF/Markdown audit exports |
| **M6: Production Play Track & Team Workspace** | `v2.0.0` | Future | H2 2027 | Play Store signed AAB track, encrypted cloud multi-device sync, shared organization audit workspaces, Wear OS quick-status companion |

---

## Detailed Milestones

### M1 — Core Reconnaissance Engine (`v1.0.0`) — Completed
- [x] Material 3 dark/light adaptive Jetpack Compose UI (`minSdk 26`, `targetSdk 36`)
- [x] Interactive Topology Map (Orbit, Range, Risk Tiers, filters, pinch/drag)
- [x] Concurrent TCP Port Scanner (Quick, Standard, Full, Aggressive 1–65535, Custom, Specialized profiles)
- [x] Hybrid Room + IEEE OUI MAC vendor database & randomized MAC protection
- [x] SSL/TLS, HTTP Headers, DNS/DoH, Traceroute, Speed Test, Wi-Fi & BLE RF Radar, Wake-on-LAN, Subnet Calculator
- [x] Firebase AI Logic Vulnerability Analyst + PDF/TXT/JSON/CSV/QR reporting

---

### M2 — Real-Telemetry & Permission Reliability (`v1.1.0`) — Completed
- [x] `ACCESS_BACKGROUND_LOCATION` & `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` integration
- [x] Progressive 2-step permission guidance inside `SettingsScreen` & scanner headers
- [x] Removal of synthetic/mock fallback telemetry across Topology, Router Monitor, Wi-Fi/BLE, and Security Checklists
- [x] `ConnectivityManager.getLinkProperties()` subnet & gateway detection + reliable ICMP RTT/TTL parsing
- [x] Persistent topology map snapshot across navigation and lifecycle transitions
- [x] MakerProtocol branding, proprietary `LICENSE`, `CHANGELOG.md`, `SECURITY.md`, `ROADMAP.md`, `RELEASE_NOTES.md`, and `SHA256SUMS.txt`

---

### M3 — Public Hardening, Privacy Exports & Verification Suite (`v1.2.0`) — Released
- [x] Mandatory Google Sign-In via Jetpack Credential Manager (removal of guest timer bypass) and authenticated widget trigger checks
- [x] Public GitHub repository sanitization (`.gitignore`, `google-services.example.json`, `firebase_applet_config.example.xml`, masked logs, release log stripping)
- [x] SSRF prevention in SSDP UPnP XML fetches, root `su` pipe deadlock resolution, strict CIDR/DoH validation, and CSV formula injection neutralization
- [x] **Privacy-Redacted Export** mode (masks private LAN IPs, MACs, SSIDs) & offline `netguardpro://` QR share payloads
- [x] `A+`–`F` Security Grade badges, History search/risk filters + delete confirmations, and one-tap Settings custom port presets
- [x] Comprehensive JUnit + Robolectric + Jetpack Compose UI regression test suite

---

### M4 — Autonomous WorkManager Watchdog & SOC Dashboard (`v1.3.0`) — Released
**Goal:** Turn scheduled LAN scans into continuous defensive monitoring with actionable alerts and an executive security command center.
- [x] **WorkManager Recurring Scheduling & Constraints:** Configurable `6h`/`12h`/`24h`/`Weekly` schedules, audit profile selection, `NetworkType.UNMETERED` Wi-Fi gating, battery/charging constraints, exponential retry backoff, and live `WorkInfo` status telemetry
- [x] **Rogue Device & Port-Drift Comparison:** User-scoped baseline analyzer (`AuditDriftAnalyzer`) flagging newly joined LAN hosts, newly opened TCP ports, new CVEs, and elevated threat scores
- [x] **Executive Security Dashboard:** Animated `A+`–`F` posture gauge, 4 adaptive KPI cards, live WorkManager Watchdog control dock, and Canvas-drawn multi-scan Risk Posture Timeline sparkline
- [x] **WorkManager & Dashboard Verification:** Added `androidx-work-testing` integration tests and Robolectric Compose dashboard tests

---

### M5 — IPv6, Deep Discovery & Enterprise Exports (`v1.4.0`) — Planned
**Goal:** Support modern dual-stack networks and standardized security reporting formats.
- [ ] **Dual-Stack IPv6 Discovery:** Parse IPv6 neighbor tables (`/proc/net/ipv6_neigh` / `LinkProperties`) and probe link-local `fe80::` hosts
- [ ] **Read-Only SNMP / mDNS Service Tree:** Display full TXT records (`_airplay`, `_ipp`, `_ssh`, `_http`, `_matter`) per topology node
- [ ] **Certificate Pinning & SSH Key Tracking:** Warn when a local host's TLS leaf fingerprint or SSH host key changes between audits
- [ ] **SARIF & Executive Markdown Reports:** Add CI/audit-friendly SARIF JSON and executive Markdown summary exports alongside PDF/CSV
- [ ] **Localized UI Polish:** Complete full parity across supported `AppLanguage` packs

---

### M6 — Production Play Track & Team Workspace (`v2.0.0`) — Future
**Goal:** Deliver signed production Play Store distribution and collaborative multi-site auditing.
- [ ] **Signed Release AAB Pipeline:** Automated CI release workflow producing Play-signed `.aab` + GitHub Release APKs with provenance
- [ ] **Encrypted Team Workspaces:** Opt-in Firestore end-to-end encrypted audit sync for authorized IT teams (with Google Credential Manager auth)
- [ ] **Multi-Site Profiles:** Group baselines by site (`Home`, `Office`, `Branch Lab`) with cross-site posture scoring
- [ ] **Tablet / ChromeOS Split-Pane Workspace:** Canonical List-Detail + Supporting Pane topology inspector for `Expanded` window size classes

---

## Requesting Features or Reporting Bugs
Authorized users and testers can open structured reports using the issue templates in `.github/ISSUE_TEMPLATE/` or reach out directly to **[makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)**.
