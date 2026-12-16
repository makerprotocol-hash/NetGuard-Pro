<p align="center">
  <img src="docs/netguard_pro_banner.svg" alt="NetGuard Pro — Autonomous Network Security, LAN Reconnaissance &amp; WorkManager Auditing" width="100%" />
</p>

<p align="center">
  <img src="docs/netguard_pro_logo.png" alt="NetGuard Pro Logo" width="112" />
</p>

<h1 align="center">NetGuard Pro</h1>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=16&duration=3200&pause=1100&color=00E5FF&center=true&vCenter=true&width=760&lines=Autonomous+WorkManager+LAN+Watchdog+%26+Drift+Alerts;16-Module+Security+Auditor+%2B+Executive+SOC+Dashboard;Engineered+by+MakerProtocol+%E2%80%A2+Kotlin+%2B+Jetpack+Compose" alt="NetGuard Pro Animated Telemetry" />
</p>

<p align="center">
  <strong>Professional Native Android Network Security, Autonomous Watchdog &amp; Topology Scanner</strong><br/>
  Built and made by <strong>MakerProtocol</strong> &bull;
  <a href="mailto:makerprotocol@gmail.com">makerprotocol@gmail.com</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Release-v1.3.0-7C4DFF?style=for-the-badge" alt="Release v1.3.0" />
  <img src="https://img.shields.io/badge/Platform-Android%20(APK)-00E5FF?style=for-the-badge" alt="Platform Android" />
  <img src="https://img.shields.io/badge/Language-Kotlin%20%2B%20Compose-1E88E5?style=for-the-badge" alt="Kotlin and Compose" />
  <img src="https://img.shields.io/badge/WorkManager-Watchdog%20Active-00C853?style=for-the-badge" alt="WorkManager Watchdog" />
  <img src="https://img.shields.io/badge/Min%20SDK-26%20%7C%20Target%20SDK-36-00C853?style=for-the-badge" alt="SDK Support" />
  <img src="https://img.shields.io/badge/License-All%20Rights%20Reserved-D50000?style=for-the-badge" alt="Proprietary License" />
</p>

<p align="center">
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk">
    <img src="https://img.shields.io/badge/DOWNLOAD%20APK-v1.3.0%20(NetGuardPro.apk)-00C853?style=for-the-badge&logo=android&logoColor=white" alt="Download NetGuard Pro v1.3.0 APK" />
  </a>
  &nbsp;
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/SHA256SUMS.txt">
    <img src="https://img.shields.io/badge/SHA--256-Checksum-263238?style=for-the-badge&logo=shield&logoColor=white" alt="Download SHA-256 Checksum" />
  </a>
</p>

---

## Overview

**NetGuard Pro** is a native Kotlin &amp; Jetpack Compose Android cybersecurity and network diagnostics application engineered for real-time LAN reconnaissance, topology mapping, vulnerability auditing, Wi-Fi/RF spectrum analysis, and device profiling — packaged cleanly into a ready-to-install APK (`the apk ready/NetGuardPro.apk`).

---

## Key Capabilities

- **Interactive Network Topology Map**
  - Visualizes your gateway router and all connected LAN devices with **Orbit**, **Range (m/ft)**, and **Risk Tiers** layout modes.
  - Animated sonar pulses, traveling data-packet links, custom hardware glyphs (router, phone, PC/Mac, TV/media, printer, IoT), category filters (`Apple`, `Android`, `TV/IoT`, `Threats`, `Heavy Load`), pinch-to-zoom, node dragging, and tap-to-inspect telemetry with one-tap deep scanning.
- **Full LAN Device Discovery &amp; Hybrid MAC OUI Lookup**
  - Combines full `/24` subnet sweeps, ICMP/TCP SYN-RST probing, post-sweep ARP/neighbor cache harvesting, mDNS/Bonjour, SSDP/UPnP, NetBIOS, and optional **Root Kernel Mode (`su`)**.
  - Hybrid **Local Room IEEE OUI Database + Live IEEE API Cache** identifies device manufacturers and hardware model hints while protecting randomized private MAC addresses.
- **Router &amp; Connected Devices Monitor**
  - Live **LAN Proximity &amp; Load Mini-Map**, router device ID (BSSID), firmware/admin portal audit (HTTPS vs. HTTP scoring), UPnP exposure check, estimated distance (`m` / `ft`), connected duration, connection load %, open ports, and per-device threat flags.
- **Concurrent Port Scanner &amp; Vulnerability Correlation**
  - Semaphore-controlled asynchronous TCP port scanner supporting **Quick**, **Standard**, **Full**, **Aggressive (1–65535)**, **Custom** (with one-tap Web/DB/Admin/Mail presets), **Web Server**, **IoT Device**, **Printer**, **Router**, and **Full Audit** profiles, plus background **Foreground Service** execution.
  - Service banner grabbing, **SMBv1 (EternalBlue)** exposure detection, and local **Room CVE correlation**.
- **SSL/TLS, HTTP Headers &amp; DNS Security Audits**
  - Inspects certificate chains, expiry countdown, weak TLS protocols (`1.0`/`1.1`), weak ciphers, self-signed/mismatch flags, Certificate Transparency logs, HTTP security header grades, and DNS/DNSSEC/DoH verification.
- **Built-in Network &amp; RF Toolkit**
  - **Internet Speed Test** (live gauge + bounded throughput curves + history).
  - **Wi-Fi &amp; BLE Spectrum Scanner** with an interactive **RF Proximity Radar Map**, rogue/Open/Evil-Twin alerts, randomized hotspot detection, and animated **2.4 GHz / 5 GHz Channel Congestion Maps**.
  - **Traceroute Visual Hop Map**, **IPv4 CIDR Subnet Calculator**, **DNS-over-HTTPS &amp; MAC OUI Inspector**, **Live Ping &amp; Jitter Graph**, **WHOIS/RDAP &amp; Public IP**, **HTTP/SSL Probe**, and **Wake-on-LAN**.
- **NetGuard Pro AI Vulnerability Analyst &amp; Privacy-Redacted Reporting**
  - Generates structured remediation reports via Firebase AI Logic + App Check, shows an `A+`–`F` Security Grade badge, supports scan history search, risk filters, delete confirmations, and side-by-side scan diffs, and exports **Multi-Page PDF**, **TXT**, **JSON**, **CSV**, and **Offline QR Share** payloads with one-tap **Privacy-Redacted Export** (masks RFC 1918 IPs, MACs, and SSIDs).

- **Executive Security Operations Dashboard &amp; Live Risk Sparklines**
  - Displays an animated `A+`–`F` Security Posture Gauge, 4 responsive KPI cards (**Threat Score &amp; Delta**, **LAN Nodes**, **Exposure Surface**, and **Live WorkManager Watchdog**), and a multi-audit **Risk Posture Timeline** sparkline above the real-time radar console.
- **Autonomous WorkManager Watchdog &amp; Baseline Drift Alerts**
  - Schedules constraint-aware recurring security audits (**6h / 12h / 24h / Weekly**) with **Unmetered Wi-Fi**, **Battery Not Low**, **Charging**, exponential retry backoff, user-scoped baseline comparison, and instant notifications when rogue LAN devices, newly opened TCP ports, or new CVEs appear.

---

## Release &amp; Installable APK (`v1.3.0`)

Click the button below to download the pre-built **v1.3.0** (`versionCode = 4`) APK directly:

<p>
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk">
    <img src="https://img.shields.io/badge/Download%20NetGuardPro.apk-v1.3.0%20(Direct%20Download)-00C853?style=for-the-badge&logo=android&logoColor=white" alt="Download NetGuardPro.apk v1.3.0" />
  </a>
</p>

Included release artifacts in the repository:

```text
the apk ready/NetGuardPro.apk
the apk ready/SHA256SUMS.txt
```

Verify the APK checksum before installing:

```bash
sha256sum -c "the apk ready/SHA256SUMS.txt"
```

See [RELEASE_NOTES.md](RELEASE_NOTES.md) and [CHANGELOG.md](CHANGELOG.md) for everything included in `v1.3.0`.

---

## Public Repository Setup &amp; Credential Hygiene

To keep private project credentials out of public version control, `.gitignore` excludes `app/google-services.json`, `app/src/main/res/values/firebase_applet_config.xml`, `.env`, and signing keystores. Sanitized templates are committed instead:

1. Copy the Firebase templates and supply your own Firebase project values (for `com.aistudio.netguardpro.xkqmpz`):
   ```bash
   cp app/google-services.example.json app/google-services.json
   cp app/firebase_applet_config.example.xml app/src/main/res/values/firebase_applet_config.xml
   ```
2. Optional personal Gemini, Shodan, and Censys keys are entered inside **Settings** at runtime and encrypted per user on-device with hardware-backed **AndroidKeyStore AES-256-GCM** (no API keys required in `.env`).
3. If migrating an existing clone that previously tracked real Firebase configs or keystores, untrack them before pushing:
   ```bash
   git rm --cached app/google-services.json app/src/main/res/values/firebase_applet_config.xml debug.keystore debug.keystore.base64
   ```
4. Build and verify locally:
   ```bash
   gradle :app:testDebugUnitTest
   gradle :app:assembleDebug
   ```

---

## Roadmap, Milestones &amp; Governance

| Milestone | Version | Status | Focus |
| :--- | :--- | :--- | :--- |
| **M1** | `v1.0.0` | Completed | Core LAN/Topology, Port/CVE, SSL/DNS, Wi-Fi/BLE Radar &amp; AI Analyst |
| **M2** | `v1.1.0` | Completed | Background location &amp; Doze permissions, non-synthetic telemetry, persistent map |
| **M3** | `v1.2.0` | Completed | Security hardening, public-repo sanitization, Privacy-Redacted Export, Security Grades, History filters &amp; automated tests |
| **M4** | `v1.3.0` | **Released** | Autonomous WorkManager watchdog audits, rogue-device &amp; port-drift alerts, executive SOC dashboard, risk sparklines &amp; custom cyber branding |
| **M5** | `v1.4.0` | Planned | IPv6 neighbor discovery, SNMP/mDNS tree, TLS/SSH fingerprint tracking &amp; SARIF |
| **M6** | `v2.0.0` | Future | Signed Play AAB track, encrypted team workspaces &amp; tablet split-pane |

- **Full Roadmap &amp; Milestones:** [ROADMAP.md](ROADMAP.md)
- **Version History:** [CHANGELOG.md](CHANGELOG.md)
- **Release Checklist &amp; Signing:** [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Issue &amp; Contributor Rules:** [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Author &amp; Credits

- **Creator / Organization:** **MakerProtocol**
- **Brand:** MakerProtocol
- **Contact Email:** [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

## Legal Notice, Copyright &amp; Anti-Theft Protection

> **Copyright &copy; 2026 MakerProtocol. All Rights Reserved.**

This software (**NetGuard Pro**), including without limitation all Kotlin/Java source code, Jetpack Compose UI designs, custom vector/canvas graphics, banner artwork, OUI &amp; CVE databases, architecture, documentation, and compiled APK binaries (`NetGuardPro.apk`), is the **exclusive intellectual property of MakerProtocol (`makerprotocol@gmail.com`)**.

**Strictly Prohibited Without Prior Written Permission:**
1. **No Unauthorized Copying or Cloning:** You may **not** copy, clone, fork for redistribution, mirror, or publish this repository or application under your own or another name.
2. **No Rebranding or Resale:** You may **not** remove or alter author attribution, copyright notices, or branding, nor repackage, re-upload, sell, sublicense, or monetize NetGuard Pro on Google Play or any third-party store.
3. **No Reverse Engineering or Derivative Distribution:** Decompiling, disassembling, extracting proprietary assets, or distributing modified APKs or source derivatives without an explicit signed license from **MakerProtocol** is strictly forbidden.

To request licensing, commercial partnerships, or authorized usage rights, contact **[makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)**. Unauthorized use or theft of this codebase or APK will be pursued under applicable copyright and intellectual property laws.

---

## Privacy Policy &amp; Responsible Security Use

- **Local-First Telemetry &amp; Authenticated Cloud Sync:** Wi-Fi SSIDs/BSSIDs, Bluetooth LE scans, ARP tables, open-port findings, and device inventory are cached locally in Room and synced exclusively to your authenticated Firebase user collection under strict per-user Firestore Security Rules (Google Sign-In via Jetpack Credential Manager required).
- **Private MAC Protection:** Locally administered / randomized private MAC addresses (used by modern iOS and Android devices) are detected locally and **never** transmitted to external OUI lookup APIs.
- **User-Controlled Credentials:** Optional third-party API keys (such as Shodan or Censys) and user settings are encrypted locally using hardware-backed **AndroidKeyStore AES-256-GCM**.
- **Authorized Auditing Only:** NetGuard Pro is built strictly for network administrators, security professionals, and device owners to audit **networks and devices they own or have explicit written authorization to test**. The creator assumes no liability for unauthorized scanning or misuse.
