# NetGuard Pro v1.1.0 — Release Notes

**Release Tag:** `v1.1.0` (`versionCode = 2`)  
**Release Date:** 2026-11-27  
**Author / Owner:** Walid Benbouzid (**MakerProtocol**) &bull; [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)  
**Package ID:** `com.aistudio.netguardpro.xkqmpz`  
**Android Support:** Android 8.0+ (`minSdk 26`, `targetSdk 36`)

---

## Highlights

1. **Reliable Background & Router/Topology Scans**
   - Added `ACCESS_BACKGROUND_LOCATION` and `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` declarations alongside a progressive 2-step runtime permission flow so background monitoring and Wi-Fi BSSID/SSID reads succeed on Android 10–16 devices.
   - Upgraded subnet and gateway resolution using `ConnectivityManager.getLinkProperties()` so Router & Connected Devices and Topology scans no longer fail on modern Android networking stacks.
2. **100% Authentic Telemetry (Zero Synthetic Fallbacks)**
   - Removed all placeholder/fabricated fallback outputs across the Topology Map, Router Monitor, Wi-Fi/BLE Spectrum Scanner, and Hardening Checklists. Empty or permission-gated states now report clear diagnostics rather than mock devices.
   - Improved ICMP RTT/TTL output parsing and tightened subprocess lifecycle management to prevent leaked ping processes.
3. **Persistent Interactive Topology Map**
   - Topology scan snapshots now remain visible across screen switches and UI recompositions instead of resetting the map.
4. **Dynamic Version Tracking & Rebranding**
   - Updated in-app About metadata to pull `BuildConfig.VERSION_NAME` dynamically and unified all project branding and legal attribution under **MakerProtocol** (`makerprotocol@gmail.com`).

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
- The bundled `the apk ready/NetGuardPro.apk` is signed with the project's debug keystore for direct sideloading and QA verification. Signed Play Store release bundles (`bundleRelease` / `assembleRelease`) require release keystore environment variables documented in `docs/RELEASE_CHECKLIST.md`.
- Only scan networks and hosts you own or have explicit written authorization to audit.

---

## License & Intellectual Property
Copyright &copy; 2026 **Walid Benbouzid (MakerProtocol)**. All Rights Reserved.  
See `LICENSE` and `README.md` for full proprietary terms and anti-theft protections.
