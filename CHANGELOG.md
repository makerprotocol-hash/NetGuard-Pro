# Changelog

All notable changes to **NetGuard Pro** (`com.aistudio.netguardpro.xkqmpz`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- NetGuard Pro AI Vulnerability Analyst powered by Firebase AI Logic, encrypted credential storage (`EncryptedSharedPreferences`), scan history & diff comparisons, and Multi-Page PDF / TXT / JSON / CSV / QR exports.
