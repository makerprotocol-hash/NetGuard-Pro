# NetGuard Pro v1.3.0 — Release Notes

**Release Tag:** `v1.3.0` (`versionCode = 4`)  
**Release Date:** 2026-12-13  
**Author / Owner:** **MakerProtocol** &bull; [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)  
**Package ID:** `com.aistudio.netguardpro.xkqmpz`  
**Android Support:** Android 8.0+ (`minSdk 26`, `targetSdk 36`)

---

## Highlights

1. **Autonomous WorkManager Watchdog & Baseline Drift Detection**
   - Constraint-aware periodic background security audits (`6h`, `12h`, `24h`, `Weekly`) with selectable scan profiles (`Quick`, `Standard`, `Router`, `IoT Device`), `NetworkType.UNMETERED` Wi-Fi gating, battery-not-low and charging constraints, and `BackoffPolicy.EXPONENTIAL` retry handling.
   - User-scoped baseline comparison (`AuditDriftAnalyzer`) alerts immediately via high-priority notifications when new/rogue LAN devices join, new TCP ports open, new CVEs are detected, or threat scores escalate.
   - Real-time `WorkInfo` state observation (`ARMED`, `RUNNING`, `WAITING`, `COMPLETED`, `DISABLED`) and one-tap **Run WorkManager Watchdog Now** triggers in both the Dashboard and Settings.
2. **Executive Security Operations Dashboard**
   - Redesigned Home Dashboard with an animated `A+`–`F` Security Posture Gauge hero card, 4 adaptive telemetry KPI cards (Threat Score & delta, LAN Nodes, Exposure Surface, Live WorkManager Watchdog dock), and a Canvas-drawn **Risk Posture Timeline** sparkline across recent scans.
3. **New Custom Branding & Animated GitHub Showcase**
   - Updated adaptive launcher icon (`netguard_logo_v2`) and animated Splash Screen sonar ring, plus a new animated SVG GitHub banner (`docs/netguard_pro_banner.svg`).
4. **Targeted Fixes & Expanded Automated Verification**
   - Fixed URL `:port` and path stripping in `NetworkScannerEngine.normalizeScanTarget` so DNS/DoH, TLS, HTTP headers, and explicit target port scanning succeed cleanly.
   - Scoped scheduled baseline queries to the signed-in user (`getLatestScanForUser`), fixed `RouterDevicesScreen` `LazyColumn` key collision edge cases, added missing Spanish channel localization strings, and added `WorkManagerSchedulerTest` (`androidx-work-testing`) + expanded Robolectric Compose UI tests.

---

## Installation & Checksum Verification

Download the pre-built APK from this release or directly from the repository path:

```text
the apk ready/NetGuardPro.apk
```

Verify file integrity before installing on your Android device:

```bash
sha256sum -c "the apk ready/SHA256SUMS.txt"
```

---

## License & Intellectual Property
Copyright &copy; 2026 **MakerProtocol**. All Rights Reserved.  
See `LICENSE` and `README.md` for full proprietary terms and anti-theft protections.
