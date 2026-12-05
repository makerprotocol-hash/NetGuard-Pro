# Contributing & Issue Guidelines

Thank you for your interest in **NetGuard Pro** by **Walid Benbouzid (MakerProtocol)**.

> **Proprietary License Reminder:** NetGuard Pro is **not** open-source software. All source code, assets, and compiled APKs remain the exclusive intellectual property of **Walid Benbouzid / MakerProtocol** under `LICENSE` (**All Rights Reserved**). Do not fork for redistribution, rebrand, or publish derivative APKs without explicit written permission from [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com).

---

## How Authorized Contributors & Testers Can Help
1. **Report Bugs:** Use `.github/ISSUE_TEMPLATE/bug_report.yml` with your Android version, device model, `versionName`, and exact reproduction steps.
2. **Suggest Features:** Use `.github/ISSUE_TEMPLATE/feature_request.yml` and check `ROADMAP.md` first to see if the capability is already scheduled in an upcoming milestone (`M4`–`M6`).
3. **Authorized Code Contributions:** If you have explicit written contributor authorization from MakerProtocol:
   - Copy the sanitized Firebase templates locally before building (`app/google-services.example.json` &rarr; `app/google-services.json`, `app/firebase_applet_config.example.xml` &rarr; `app/src/main/res/values/firebase_applet_config.xml`) and never commit real `.env` files, keystores, or live Firebase config files.
   - Follow Kotlin + Jetpack Compose Material 3 conventions (`Theme.kt`, `ViewModel` + `StateFlow`, `Modifier.testTag` on interactive controls).
   - Never hardcode secrets, API keys, or synthetic/mock telemetry into scanners.
   - Verify builds and Robolectric tests before submitting changes:
     ```bash
     gradle :app:testDebugUnitTest
     gradle :app:assembleDebug
     ```
