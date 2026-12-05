# NetGuard Pro v1.2.0 — Release Notes

**Release Tag:** `v1.2.0` (`versionCode = 3`)  
**Release Date:** 2026-12-05  
**Author / Owner:** Walid Benbouzid (**MakerProtocol**) &bull; [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)  
**Package ID:** `com.aistudio.netguardpro.xkqmpz`  
**Android Support:** Android 8.0+ (`minSdk 26`, `targetSdk 36`)

---

## Highlights

1. **Public GitHub Security Hygiene & Privacy Sanitization**
   - Added `.gitignore` exclusions for live Firebase configs (`app/google-services.json`, `app/src/main/res/values/firebase_applet_config.xml`), `.env` secrets, and keystores, plus clean `.example` templates for contributors.
   - Masked user UIDs/emails and API query tokens in logs/error messages, gated auth/Firestore logs behind `BuildConfig.DEBUG`, and configured ProGuard to strip `Log.i` and `Log.w` in release builds.
   - Added **Privacy-Redacted Export (GitHub/Forum Safe)** in `ExportTab`, masking RFC 1918 LAN IPs, MAC addresses, BSSIDs, and Wi-Fi SSIDs across PDF, TXT, JSON, CSV, and offline `netguardpro://` QR payloads.
2. **Major Security, Network & Stability Fixes**
   - Hardened UPnP SSDP XML location fetches against SSRF (blocks loopback, metadata `169.254.169.254`, redirects, and cross-host URLs) and tightened HTTP redirect & DoH record validation.
   - Fixed root `su` subprocess pipe deadlocks by draining streams asynchronously before process timeout checks.
   - Fixed CIDR calculation to reject malformed prefixes cleanly instead of falling back to `/24`, neutralized CSV spreadsheet formula injection (`=`, `+`, `-`, `@`), closed `PdfDocument` in `finally`, and gated widget quick-scan broadcasts on active sign-in.
   - Unified `ScheduledScanWorker` Room records with best-effort Firestore cloud sync, bounded live throughput sample arrays, and moved report file generation onto `Dispatchers.IO`.
3. **UX Upgrades & Automated Verification Suite**
   - Added `A+`–`F` Security Grade badges in `ResultsScreen`, search + risk filter chips + delete confirmation dialogs in `HistoryScreen`, inline target validation in `HomeScreen`, and one-tap port presets (`Web Stack`, `Databases`, `Remote Admin`, `Mail`) in `SettingsScreen`.
   - Added a comprehensive JUnit + Robolectric + Jetpack Compose UI regression test suite verifying scoring, validation, redaction, CSV escaping, Room DAOs, and primary screens.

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

### Required Android Permissions (Granted Progressively In-App)
- **Nearby Wi-Fi Devices / Fine Location:** Required by Android OS to read local Wi-Fi BSSID/SSID, subnet, and scan nearby APs/BLE beacons.
- **Background Location *(Step 2)*:** Optional/recommended for scheduled background LAN monitoring while the app is minimized.
- **Battery Optimization Exemption:** Prevents Android Doze from killing long-running full-subnet or 65,535-port sweeps.
- **Post Notifications:** Displays Foreground Service scan progress and security alerts.

---

## Known Notes
- Signing in with Google via Credential Manager is required to access NetGuard Pro scanning, cloud history sync, and Gemini AI Vulnerability Analyst features.
- The bundled `the apk ready/NetGuardPro.apk` is signed with the project's debug keystore for direct sideloading and QA verification. Signed Play Store release bundles (`bundleRelease` / `assembleRelease`) require release keystore environment variables documented in `docs/RELEASE_CHECKLIST.md`.
- Only scan networks and hosts you own or have explicit written authorization to audit.

---

## License & Intellectual Property
Copyright &copy; 2026 **Walid Benbouzid (MakerProtocol)**. All Rights Reserved.  
See `LICENSE` and `README.md` for full proprietary terms and anti-theft protections.
