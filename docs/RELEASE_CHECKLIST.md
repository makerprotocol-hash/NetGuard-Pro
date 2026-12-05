# NetGuard Pro — Release Engineering Checklist

**Maintainer:** Walid Benbouzid (**MakerProtocol**) &bull; [makerprotocol@gmail.com](mailto:makerprotocol@gmail.com)

---

## 1. Pre-Release Checks
- [ ] Confirm `app/build.gradle.kts` `versionCode` is incremented and `versionName` matches the target tag (`X.Y.Z`).
- [ ] Confirm `SettingsScreen.kt` uses `BuildConfig.VERSION_NAME` dynamically.
- [ ] Confirm `app/src/main/res/values/strings.xml` and `metadata.json` app names match (`NetGuard Pro`).
- [ ] Confirm no secrets, `.env`, `google-services.json`, `firebase_applet_config.xml`, keystores, or `local.properties` files are tracked in Git (`git ls-files app/google-services.json app/src/main/res/values/firebase_applet_config.xml`).
- [ ] Update `CHANGELOG.md`, `RELEASE_NOTES.md`, `ROADMAP.md`, and `README.md`.

## 2. Build & Automated Verification
Run all checks cleanly from the repository root:

```bash
gradle :app:testDebugUnitTest
gradle :app:assembleDebug
```

## 3. Package Sideload APK & Checksums
Copy the freshly built APK and generate verifiable SHA-256 hashes:

```bash
mkdir -p "the apk ready"
cp app/build/outputs/apk/debug/app-debug.apk "the apk ready/NetGuardPro.apk"
sha256sum "the apk ready/NetGuardPro.apk" > "the apk ready/SHA256SUMS.txt"
```

## 4. Production Signed Release Build (CI / Local Upload Keystore)
When building a Play Store / signed release binary (never modify `signingConfigs` in `app/build.gradle.kts`):

```bash
export KEYSTORE_PATH=/path/to/my-upload-key.jks
export STORE_PASSWORD="<your-store-password>"
export KEY_PASSWORD="<your-key-password>"

gradle :app:bundleRelease
gradle :app:assembleRelease
```

## 5. Git Tag & GitHub Release Publication
```bash
git add -A
git commit -m "chore(release): prepare NetGuard Pro v1.2.0"
git tag -a v1.2.0 -m "NetGuard Pro v1.2.0"
git push origin main --tags
```

Create the GitHub Release on `https://github.com/makerprotocol-hash/NetGuard-Pro/releases/new`:
- **Tag:** `v1.2.0`
- **Title:** `NetGuard Pro v1.2.0`
- **Description:** Paste the contents of `RELEASE_NOTES.md`
- **Attachments:** Upload `the apk ready/NetGuardPro.apk` and `the apk ready/SHA256SUMS.txt`
