# Security Policy

**Project:** NetGuard Pro (`com.aistudio.netguardpro.xkqmpz`)  
**Maintainer:** Walid Benbouzid (**MakerProtocol**)  
**Security Contact:** [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `v1.2.x` | Yes | Current release with SSRF/CSV/root-process hardening, public-repo credential hygiene, and Privacy-Redacted Exports |
| `v1.1.x` | No | Upgrade to `v1.2.0` for security hardening and exported-component fixes |
| `v1.0.x` | No | Upgrade to `v1.2.0` |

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
- **Hardware-Backed Encrypted Local Secrets:** Optional third-party API keys (e.g., Shodan/Censys) and user settings are encrypted on-device with **AndroidKeyStore hardware-backed AES-256-GCM** (`SecurePrefsManager`).
- **Public Repository Sanitization:** Real Firebase configs (`google-services.json`, `firebase_applet_config.xml`), `.env` secrets, and keystores are git-ignored; sanitized `.example` templates are provided for contributors.
- **Authenticated Cloud Access & Zero-Trust Rules:** Google Sign-In via Jetpack Credential Manager is mandatory; Firestore security rules enforce strict authenticated per-user ownership, schema bounds, and immutable audit ownership.
- **Exported Component & Broadcast Hardening:** App widget scan broadcasts are non-implicit and gated on active authenticated user state.
- **Network Parser & Subprocess Hardening:** UPnP SSDP XML location fetches block loopback/metadata/non-sender targets and disable redirects; DoH/HTTP probes validate schemes and URL-encode parameters; root (`su`) command streams drain asynchronously with bounded timeouts; CSV exports neutralize spreadsheet formula prefixes; logs redact UIDs/emails and strip debug logging in release builds.
- **Privacy-Redacted Exports & Private MAC Protection:** Locally administered randomized MAC addresses are never sent to external IEEE OUI APIs, and `ExportTab` includes one-tap masking for private IPs, MACs, and Wi-Fi SSIDs across PDF/TXT/JSON/CSV/QR outputs.
- **Authorized Auditing Only:** NetGuard Pro must only be used on networks and devices you own or have explicit written authorization to assess.
