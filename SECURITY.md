# Security Policy

**Project:** NetGuard Pro (`com.aistudio.netguardpro.xkqmpz`)  
**Maintainer:** MakerProtocol  
**Security contact:** [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

## Supported versions

| Version | Status |
| --- | --- |
| `v1.3.x` | Supported |
| `v1.2.x` and earlier | Not supported; upgrade to the latest release |

## Report a vulnerability

Please do not publish details of an unpatched vulnerability in a public issue.

Email [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com) with the subject `[SECURITY] NetGuard Pro — <short summary>`. Include the affected version, Android version and device model, reproduction steps, potential impact, and any suggested remediation.

MakerProtocol aims to acknowledge reports within 72 hours and provide updates while an issue is assessed and addressed.

## Security and privacy controls

NetGuard Pro includes the following controls:

- Optional third-party API credentials and user settings are encrypted locally using Android Keystore.
- Live Firebase configuration, environment files, and signing keys are excluded from version control. Example configuration files are provided for local setup.
- Authenticated cloud access uses Google Sign-In and per-user Firestore rules.
- Sensitive identifiers are redacted from selected logs and error reports.
- Network probes validate supported URL schemes and constrain UPnP lookups to the relevant local network context.
- CSV exports neutralize spreadsheet formula prefixes.
- Randomized/private MAC addresses are not sent to external OUI lookup services. Privacy-redacted report exports can mask private IP addresses, MAC addresses, and Wi-Fi SSIDs.

These controls reduce specific risks; they do not guarantee that every device, network, or scan result is secure.

## Responsible use

Use NetGuard Pro only on networks and devices you own or have explicit authorization to assess. Follow the scope and conditions of that authorization.
