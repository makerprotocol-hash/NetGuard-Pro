# Changelog

All notable changes to **NetGuard Pro** (`com.aistudio.netguardpro.xkqmpz`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.2.0] - 2026-12-05

### Added
- **Public GitHub Credential Hygiene & Templates:**
  - Added `.gitignore` exclusions for live Firebase configs (`app/google-services.json`, `app/src/main/res/values/firebase_applet_config.xml`), `.env` secrets, and signing keystores (`debug.keystore`, `debug.keystore.base64`, `*.jks`), plus sanitized templates `app/google-services.example.json` and `app/firebase_applet_config.example.xml`.
- **Privacy-Redacted Report Exports:**
  - Added `Privacy-Redacted Export (GitHub/Forum Safe)` switch in `ExportTab` and `ReportExporter.redactReport`, masking RFC 1918 LAN IPv4 addresses, MAC addresses, BSSIDs, and connected Wi-Fi SSIDs across PDF, TXT, JSON, CSV, and QR outputs.
  - Switched QR share payloads from hardcoded hosting URLs to offline `netguardpro://report/...` URIs.
- **Security Grade Badges, Search/Filters & Port Presets:**
  - Added `A+`–`F` `security_grade_badge` in `ResultsScreen` (`ThreatScoreCalculator.securityGradeForScore`).
  - Added `history_search_input`, RiskLevel filter chips (`All`, `High / Critical`, `Medium`, `Low`), and swipe-to-delete confirmation dialog (`delete_confirm_dialog`) in `HistoryScreen`.
  - Added inline target validation (`validateScanTarget`) in `HomeScreen` and one-tap Web/DB/Admin/Mail custom port preset chips in `SettingsScreen`.
- **Automated JUnit & Robolectric Test Suite:**
  - Added `ScannerAndSecurityLogicTest`, `ScanSerializationAndStorageTest`, and `NetGuardRobolectricUiTest` covering scoring, CIDR/target validation, CSV formula escaping, redaction, JSON serialization/diffs, Room DAOs, and Jetpack Compose UI flows.

### Changed
- **Mandatory Authenticated Access:** Removed guest trial fallback and timer so Google Sign-In via Credential Manager is required across the app and widget triggers.
- **Distinguished Router Portal Scoring & Hotspot Classification:** Updated `ThreatScoreCalculator` to score HTTPS-only router admin panels (`+2`) separately from plaintext HTTP (`+5`), and improved `WifiSpectrumScanner` randomized-MAC hotspot detection.
- **Scheduled Scan Cloud Sync:** Unified `ScheduledScanWorker` Room record IDs and added best-effort Firestore sync alongside non-blocking `Dispatchers.IO` report file generation in `ExportTab`.
- **Release Optimization:** Updated `app/proguard-rules.pro` to strip `Log.i` and `Log.w` alongside `Log.d`/`Log.v` in release builds.

### Fixed
- **SSRF & Redirect Guard in UPnP / HTTP Probes:** Restricted `LocalNetworkModules.fetchUpnpXmlSummary` to HTTP/HTTPS site-local/link-local addresses matching the SSDP sender (blocking loopback and cloud metadata `169.254.169.254`, disabling redirects, bounding reads to 8,192 chars, and always disconnecting). Enforced HTTP/HTTPS redirect validation and DoH query encoding in `NetworkToolsRunner`.
- **Root Process Pipe Deadlock:** Drained `su` and `which su` stdout/stderr streams asynchronously via `CompletableFuture` in `RootAccessManager` before `waitFor(...)` to avoid hangs on large kernel ARP tables.
- **Silent CIDR Prefix Fallback:** Fixed `NetworkToolsRunner.calculateSubnet` so invalid prefixes (e.g., `/abc`) return failure instead of silently defaulting to `/24`.
- **CSV Formula Injection & PDF Cleanup:** Prefixed spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) in `ReportExporter.escapeCsvCell` and ensured `PdfDocument` always closes in `finally`.
- **Unsafe Activity Cast & Sensitive Logs:** Added recursive `Context.findActivity()` unwrap in `AuthHelper`, sanitized Shodan/Censys error strings in `ExternalIntelClient`, masked UID/email in `FirestoreErrorHandler`, gated debug logs with `BuildConfig.DEBUG`, and secured `NetGuardWidgetProvider` broadcasts.
- **Memory & Dead UI Cleanups:** Capped live throughput chart lists in `SpeedTestEngine` to 60 samples with active cancellation checks, wrapped share choosers safely, and removed a dead disabled button in `TopologyScreen`.

---

## [1.1.0] - 2026-11-27

### Added
- **Expanded Runtime & System Permissions:**
  - Added `ACCESS_BACKGROUND_LOCATION` and `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` to `AndroidManifest.xml`.
  - Built a progressive 2-step permission onboarding card inside `PermissionHelper` and `SettingsScreen` so Android 10+ background Wi-Fi/BSSID access and Doze exemptions can be granted reliably without blocking initial app launch.
- **Persistent Topology Snapshot Cache:**
  - Topology scans now retain the last discovered map and connected devices across tab switches and temporary connectivity hiccups instead of clearing the canvas.
- **Release & Governance Suite:**
  - Added `ROADMAP.md`, `RELEASE_NOTES.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/RELEASE_CHECKLIST.md`, `.github/ISSUE_TEMPLATE/`, and SHA-256 verification sums (`the apk ready/SHA256SUMS.txt`).
- **Dynamic Version Reporting:**
  - Wired `BuildConfig.VERSION_NAME` into `SettingsScreen` so the About card always matches the built APK version.

### Changed
- **Real Hardware & Network Telemetry (Zero Synthetic Data):**
  - Replaced fallback/placeholder data paths across LAN Discovery, Topology Map, Router & Connected Devices Monitor, Wi-Fi/BLE Spectrum Scanner, and Security Hardening checklists with authentic Android API, `/proc/net/arp`, ICMP, TCP socket, mDNS, SSDP, and `ConnectivityManager` telemetry.
  - Upgraded subnet detection via `ConnectivityManager.getLinkProperties()` to accurately derive local IPv4 prefixes and gateway routes across Wi-Fi, tethering, and VPN-less interfaces.
  - Improved ICMP ping RTT and TTL parsing and tightened concurrent scanner process cleanup to prevent leaked native ping processes.
- **MakerProtocol Attribution & Licensing:**
  - Standardized branding, author attribution (**Walid Benbouzid / MakerProtocol**), contact (`makerprotocol@gmail.com`), and proprietary license terms across `README.md`, `LICENSE`, and in-app strings.

### Fixed
- Fixed background scan failures caused by missing `ACCESS_BACKGROUND_LOCATION` and Android Doze throttling.
- Fixed Router & Connected Devices and Topology scan failures triggered when `WifiManager` alone returned incomplete subnet state.
- Fixed the Topology Map disappearing unexpectedly after scan completion or screen recomposition.

---

## [1.0.0] - 2026-11-20

### Added
- **Initial Release of NetGuard Pro** (`versionCode = 1`, `minSdk = 26`, `targetSdk = 36`).
- Interactive Network Topology Map with **Orbit**, **Range (m/ft)**, and **Risk Tiers** views, pinch-to-zoom, node dragging, and hardware glyphs.
- Concurrent LAN Device Discovery & hybrid Local Room + IEEE OUI lookup with randomized private MAC protection.
- Multi-profile asynchronous TCP Port Scanner, banner grabbing, SMBv1 (EternalBlue) check, and local Room CVE correlation.
- SSL/TLS certificate chain analyzer, HTTP security headers grader, DNS/DNSSEC/DoH auditor, Traceroute hop visualizer, Speed Test, Wi-Fi/BLE Spectrum Radar, Wake-on-LAN, and CIDR calculator.
- NetGuard Pro AI Vulnerability Analyst powered by Firebase AI Logic, hardware-backed AndroidKeyStore AES-256-GCM credential storage, scan history & diff comparisons, and Multi-Page PDF / TXT / JSON / CSV / QR exports.
