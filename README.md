# NetGuard Pro

<p align="center">
  <img src="docs/netguard_pro_banner.svg" alt="NetGuard Pro — Android network security and diagnostics" width="100%" />
</p>

<p align="center">
  <strong>Network visibility, security checks and diagnostics for Android.</strong><br />
  Developed and maintained by <strong>MakerProtocol</strong>.
</p>

<p align="center">
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk">
    <strong>Download APK · v1.3.0</strong>
  </a>
  &nbsp;·&nbsp;
  <a href="https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/SHA256SUMS.txt">SHA-256 checksum</a>
  &nbsp;·&nbsp;
  <a href="RELEASE_NOTES.md">Release notes</a>
</p>

---

## About

NetGuard Pro is a native Android application built with Kotlin and Jetpack Compose. It brings together local network discovery, device and router inspection, service checks, wireless diagnostics, and recurring security monitoring in one interface.

Use it to understand what is connected to a network, review exposed services, inspect common security settings, and keep track of changes over time.

## Features

### Network discovery
- Interactive topology map for the gateway and discovered LAN devices.
- Device discovery using subnet probes, ARP and neighbor information, mDNS/Bonjour, SSDP/UPnP, and NetBIOS.
- Device details, manufacturer lookup, router inspection, and device-level findings.

### Security checks
- Configurable TCP port scans and service banner inspection.
- Local CVE correlation and SMBv1 exposure checks.
- TLS certificate and protocol inspection.
- HTTP security-header review.
- DNS, DNSSEC, and DNS-over-HTTPS checks.

### Wireless and network tools
- Wi-Fi and Bluetooth LE discovery with spectrum and RF views.
- Wi-Fi channel congestion visualization.
- Internet speed test, ping and jitter, and traceroute.
- IPv4 subnet calculator, MAC OUI lookup, WHOIS/RDAP, and Wake-on-LAN.

### Monitoring and reports
- Scheduled audits through Android WorkManager.
- Baseline comparisons for newly discovered devices, opened ports, and CVE findings.
- Security dashboard with risk trends.
- AI-assisted vulnerability analysis.
- PDF, TXT, JSON, CSV, and QR report exports, including privacy-redacted exports.

Feature availability depends on the Android version, device hardware, permissions, network configuration, and connectivity. Some discovery options may require root access. Results should be reviewed in context and are not a guarantee that a network is secure.

## Current release

| Item | Details |
| --- | --- |
| Version | **1.3.0** (versionCode 4) |
| Release date | December 13, 2026 |
| Platform | Android 8.0 or later |
| Minimum SDK | 26 |
| Target SDK | 36 |
| Package ID | `com.aistudio.netguardpro.xkqmpz` |
| APK | `the apk ready/NetGuardPro.apk` |

[Download NetGuard Pro](https://github.com/makerprotocol-hash/NetGuard-Pro/raw/HEAD/the%20apk%20ready/NetGuardPro.apk)

Before installing, verify the downloaded file:

```bash
sha256sum -c "the apk ready/SHA256SUMS.txt"
```

## Setup and build

The project uses Gradle, Kotlin, Android SDK, Jetpack Compose, and Firebase services.

1. Clone the repository and open it in Android Studio.
2. Copy the example Firebase configuration files and add values from your own Firebase project:

   ```bash
   cp app/google-services.example.json app/google-services.json
   cp app/firebase_applet_config.example.xml app/src/main/res/values/firebase_applet_config.xml
   ```

3. Add optional service credentials through the app's Settings screen. User-provided API keys are stored locally using Android Keystore encryption.
4. Run the unit tests and build:

   ```bash
   gradle :app:testDebugUnitTest
   gradle :app:assembleDebug
   ```

Google Sign-In is required for authenticated app access. Do not commit live Firebase configuration, API keys, signing keys, or other secrets.

## Privacy and responsible use

- Network and device findings are stored locally and may be synchronized to the signed-in user's Firebase account.
- Randomized/private MAC addresses are handled locally and are not sent to external OUI lookup services.
- Optional third-party credentials are encrypted on-device.
- Scan only networks and devices you own or have explicit permission to assess. Stay within the scope of that authorization.

For vulnerability reports, see [SECURITY.md](SECURITY.md).

## Project files

- [Release notes](RELEASE_NOTES.md)
- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)

## License

Copyright © 2026 MakerProtocol. All rights reserved.

NetGuard Pro is proprietary software. No permission is granted to copy, modify, redistribute, rebrand, sublicense, or commercially distribute the application or its assets without prior written permission.

Licensing enquiries: [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

**MakerProtocol**
