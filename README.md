<p align="center">
  <img src="docs/netguard_pro_banner.jpg" alt="NetGuard Pro — Network Security & Topology Scanner" width="100%" />
</p>

<h1 align="center">NetGuard Pro</h1>

<p align="center">
  <strong>Professional Native Android Network Security, LAN Reconnaissance &amp; Topology Scanner</strong><br/>
  Built and made by <strong>MakerProtocol</strong> — <strong>Walid Benbouzid</strong> &bull;
  <a href="mailto:makerprotocol@gmail.com">makerprotocol@gmail.com</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Release-v1.1.0-7C4DFF?style=for-the-badge" alt="Release v1.1.0" />
  <img src="https://img.shields.io/badge/Platform-Android%20(APK)-00E5FF?style=for-the-badge" alt="Platform Android" />
  <img src="https://img.shields.io/badge/Language-Kotlin%20%2B%20Compose-1E88E5?style=for-the-badge" alt="Kotlin and Compose" />
  <img src="https://img.shields.io/badge/Min%20SDK-26%20%7C%20Target%20SDK-36-00C853?style=for-the-badge" alt="SDK Support" />
  <img src="https://img.shields.io/badge/License-All%20Rights%20Reserved-D50000?style=for-the-badge" alt="Proprietary License" />
</p>

<p align="center">
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk">
    <img src="https://img.shields.io/badge/DOWNLOAD%20APK-v1.1.0%20(NetGuardPro.apk)-00C853?style=for-the-badge&logo=android&logoColor=white" alt="Download NetGuard Pro v1.1.0 APK" />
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
  - Hybrid **Local Room IEEE OUI Database + Live IEEE API Cache** identifies device manufacturers and hardware model hints (e.g., iPhone, iPad, Mac, Samsung Galaxy, Pixel, Xiaomi, routers, smart TVs, printers) while protecting randomized private MAC addresses.
- **Router &amp; Connected Devices Monitor**
  - Live **LAN Proximity &amp; Load Mini-Map**, router device ID (BSSID), firmware/admin portal audit, UPnP exposure check, estimated distance (`m` / `ft`), connected duration, connection load %, open ports, and per-device threat flags.
- **Concurrent Port Scanner &amp; Vulnerability Correlation**
  - Semaphore-controlled asynchronous TCP port scanner supporting **Quick**, **Standard**, **Full**, **Aggressive (1–65535)**, **Custom**, **Web Server**, **IoT Device**, **Printer**, **Router**, and **Full Audit** profiles, plus background **Foreground Service** execution.
  - Service banner grabbing, **SMBv1 (EternalBlue)** exposure detection, and local **Room CVE correlation**.
- **SSL/TLS, HTTP Headers &amp; DNS Security Audits**
  - Inspects certificate chains, expiry countdown, weak TLS protocols (`1.0`/`1.1`), weak ciphers, self-signed/mismatch flags, Certificate Transparency logs, HTTP security header grades, and DNS/DNSSEC/DoH verification.
- **Built-in Network &amp; RF Toolkit**
  - **Internet Speed Test** (live gauge + download/upload throughput curves + history).
  - **Wi-Fi &amp; BLE Spectrum Scanner** with an interactive **RF Proximity Radar Map**, rogue/Open/Evil-Twin alerts, and animated **2.4 GHz / 5 GHz Channel Congestion Maps**.
  - **Traceroute Visual Hop Map**, **IPv4 CIDR Subnet Calculator**, **DNS-over-HTTPS &amp; MAC OUI Inspector**, **Live Ping &amp; Jitter Graph**, **WHOIS/RDAP &amp; Public IP**, **HTTP/SSL Probe**, and **Wake-on-LAN**.
- **NetGuard Pro AI Vulnerability Analyst &amp; Reporting**
  - Generates structured remediation reports, tracks scan history with side-by-side scan diff comparison, and exports **Multi-Page PDF**, **TXT**, **JSON**, **CSV**, and **QR Share** payloads.

---

## Release &amp; Installable APK (`v1.1.0`)

Click the button below to download the pre-built **v1.1.0** (`versionCode = 2`) APK directly:

<p>
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk">
    <img src="https://img.shields.io/badge/Download%20NetGuardPro.apk-v1.1.0%20(Direct%20Download)-00C853?style=for-the-badge&logo=android&logoColor=white" alt="Download NetGuardPro.apk v1.1.0" />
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

See [RELEASE_NOTES.md](RELEASE_NOTES.md) and [CHANGELOG.md](CHANGELOG.md) for everything included in `v1.1.0`.

---

## Roadmap, Milestones &amp; Governance

| Milestone | Version | Status | Focus |
| :--- | :--- | :--- | :--- |
| **M1** | `v1.0.0` | Completed | Core LAN/Topology, Port/CVE, SSL/DNS, Wi-Fi/BLE Radar &amp; AI Analyst |
| **M2** | `v1.1.0` | Released | Background location &amp; Doze permissions, non-synthetic telemetry, persistent map |
| **M3** | `v1.2.0` | Planned | Scheduled WorkManager watchdog, rogue-device alerts &amp; port-drift diffs |
| **M4** | `v1.3.0` | Planned | IPv6 neighbor discovery, SNMP/mDNS tree, TLS/SSH fingerprint tracking &amp; SARIF |
| **M5** | `v2.0.0` | Future | Signed Play AAB track, encrypted team workspaces &amp; tablet split-pane |

- **Full Roadmap &amp; Milestones:** [ROADMAP.md](ROADMAP.md)
- **Version History:** [CHANGELOG.md](CHANGELOG.md)
- **Release Checklist &amp; Signing:** [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Issue &amp; Contributor Rules:** [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Author &amp; Credits

- **Creator / Lead Developer:** Walid Benbouzid (**MakerProtocol**)
- **Brand:** MakerProtocol
- **Contact Email:** [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

## Legal Notice, Copyright &amp; Anti-Theft Protection

> **Copyright &copy; 2026 Walid Benbouzid (MakerProtocol). All Rights Reserved.**

This software (**NetGuard Pro**), including without limitation all Kotlin/Java source code, Jetpack Compose UI designs, custom vector/canvas graphics, banner artwork, OUI &amp; CVE databases, architecture, documentation, and compiled APK binaries (`NetGuardPro.apk`), is the **exclusive intellectual property of Walid Benbouzid / MakerProtocol (`makerprotocol@gmail.com`)**.

**Strictly Prohibited Without Prior Written Permission:**
1. **No Unauthorized Copying or Cloning:** You may **not** copy, clone, fork for redistribution, mirror, or publish this repository or application under your own or another name.
2. **No Rebranding or Resale:** You may **not** remove or alter author attribution, copyright notices, or branding, nor repackage, re-upload, sell, sublicense, or monetize NetGuard Pro on Google Play or any third-party store.
3. **No Reverse Engineering or Derivative Distribution:** Decompiling, disassembling, extracting proprietary assets, or distributing modified APKs or source derivatives without an explicit signed license from **Walid Benbouzid (MakerProtocol)** is strictly forbidden.

To request licensing, commercial partnerships, or authorized usage rights, contact **[makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)**. Unauthorized use or theft of this codebase or APK will be pursued under applicable copyright and intellectual property laws.

---

## Privacy Policy &amp; Responsible Security Use

- **Local-First Telemetry:** Wi-Fi SSIDs/BSSIDs, Bluetooth LE scans, ARP tables, open-port findings, and device inventory remain stored locally on your device in Room &amp; encrypted preferences unless you explicitly choose to sign in and sync scan reports to your own authenticated account.
- **Private MAC Protection:** Locally administered / randomized private MAC addresses (used by modern iOS and Android devices) are detected locally and **never** transmitted to external OUI lookup APIs.
- **User-Controlled Credentials:** Optional third-party API keys (such as Shodan or Censys) and user settings are secured locally using `EncryptedSharedPreferences`.
- **Authorized Auditing Only:** NetGuard Pro is built strictly for network administrators, security professionals, and device owners to audit **networks and devices they own or have explicit written authorization to test**. The creator assumes no liability for unauthorized scanning or misuse.
