# Security Policy

**Project:** NetGuard Pro (`com.aistudio.netguardpro.xkqmpz`)  
**Maintainer:** Walid Benbouzid (**MakerProtocol**)  
**Security Contact:** [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `v1.1.x` | Yes | Current release receiving security fixes and telemetry updates |
| `v1.0.x` | No | Upgrade to `v1.1.0` for permission, telemetry, and process-cleanup fixes |

---

## Reporting a Vulnerability

If you discover a security issue in **NetGuard Pro** (including credential storage, Firebase rules, intent/permission handling, native command execution, or APK integrity), **please do not open a public GitHub issue**.

Instead, email **[makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)** with the subject line `[SECURITY] NetGuard Pro — <short summary>` and include:
1. Affected version (`versionName` / `versionCode`) and Android OS / device model.
2. Clear reproduction steps or proof-of-concept details.
3. Potential impact and any suggested remediation.

You can expect an initial acknowledgment within **72 hours** and status updates while the fix is verified and released.

---

## Built-In Security & Privacy Guarantees
- **Encrypted Local Secrets:** Optional third-party API keys (e.g., Shodan/Censys) are stored via Android `EncryptedSharedPreferences` backed by Android Keystore.
- **Private MAC Protection:** Locally administered randomized MAC addresses are identified on-device and never sent to external IEEE OUI APIs.
- **Zero-Trust Cloud Rules:** Firebase Firestore security rules enforce strict authenticated per-user ownership and schema validation.
- **Authorized Auditing Only:** NetGuard Pro must only be used on networks and devices you own or have explicit written authorization to assess.
