# Security Summary

**Reviewed Files**: 22  
**Issues Resolved**: 8

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Live Configs & Hardcoded URL | `app/src/main/java/com/example/export/ReportExporter.kt`, `.gitignore` | 149 | Report QR codes embedded an external project Firebase Hosting URL, and live Firebase config/keystore files risked accidental public commits. | High | Fixed | Switched QR links to offline `netguardpro://report/...` URIs, excluded live Firebase configs/keystores in `.gitignore`, added `.example` templates, and stripped `Log.i`/`Log.w` in ProGuard. |
| SSRF in UPnP Descriptor Fetch | `app/src/main/java/com/example/scanner/LocalNetworkModules.kt` | 406 | SSDP `LOCATION` URLs from untrusted LAN devices were requested over HTTP(S) without host validation or redirect limits, allowing SSRF to loopback or metadata services. | High | Fixed | Restricted `fetchUpnpXmlSummary` to HTTP/HTTPS site/link-local hosts matching the SSDP sender IP, blocked loopback and `169.254.169.254`, disabled redirects, bounded reads to 8,192 chars, and disconnected in `finally`. |
| Unauthenticated Widget Broadcast | `app/src/main/AndroidManifest.xml`, `app/src/main/java/com/example/widget/NetGuardWidgetProvider.kt` | 28 | Exported widget receiver declared an implicit custom broadcast action without checking whether a user session was active before queuing background scans. | High | Fixed | Removed `com.example.ACTION_WIDGET_SCAN_NOW` from the exported `<intent-filter>` and gated `onReceive` / `PendingIntent` creation on `Firebase.auth.currentUser != null`. |
| Sensitive Metadata & Key Exposure | `app/src/main/java/com/example/data/remote/FirestoreErrorHandler.kt`, `app/src/main/java/com/example/data/remote/ExternalIntelClient.kt`, `app/src/main/java/com/example/auth/AuthHelper.kt` | 20, 30, 146 | Error logs could include raw UID/email values, Firestore paths, or external API error payloads containing query/bearer tokens, while an unsafe `context as Activity` cast could crash. | Medium | Fixed | Added `maskEmailForLogs`, `maskUidForLogs`, and `sanitizeErrorMessage`, gated verbose exception logging behind `BuildConfig.DEBUG`, and added a recursive `Context.findActivity()` unwrap. |
| Root Subprocess Pipe Deadlock | `app/src/main/java/com/example/security/RootAccessManager.kt` | 81 | `waitFor` was invoked before draining stdout/stderr on `su` and `which su`, risking process hangs when kernel ARP output filled OS pipe buffers. | Medium | Fixed | Drained `inputStream` asynchronously via `CompletableFuture.supplyAsync` concurrently with bounded `waitFor`, closing streams and destroying processes in `finally`. |
| Spreadsheet CSV Formula Injection | `app/src/main/java/com/example/export/ReportExporter.kt` | 129 | Unsanitized service names or banners in CSV port exports starting with `=`, `+`, `-`, or `@` could execute formulas when opened in spreadsheet software. | Medium | Fixed | Added `escapeCsvCell` to prefix leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters with `'` before RFC 4180 CSV escaping. |
| DNS / Redirect / CIDR Input Validation | `app/src/main/java/com/example/scanner/NetworkToolsRunner.kt`, `app/src/main/java/com/example/ui/screens/HomeScreen.kt` | 379, 550, 629, 99 | Invalid CIDR prefixes silently fell back to `/24`, DNS record types lacked an allowlist, HTTP probe redirects were not scheme-checked, and malformed scan targets had no inline check. | Medium | Fixed | Enforced strict numeric CIDR/octet bounds, DNS record type allowlisting with URL encoding, HTTP/HTTPS redirect checks, and `validateScanTarget` in `HomeScreen`. |
| Cleartext vs. HTTPS Admin Scoring | `app/src/main/java/com/example/scanner/ThreatScoreCalculator.kt`, `app/src/main/java/com/example/export/ReportExporter.kt` | 119, 66 | Router admin scoring penalized HTTPS and HTTP portals identically, and public report sharing lacked masking for private LAN IPs, MACs, and SSIDs. | Low | Fixed | Scored HTTPS-only portals separately from plaintext HTTP and added `redactReport` with an in-app **Privacy-Redacted Export** switch in `ExportTab`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Hardware-Backed Key Storage | `app/src/main/java/com/example/security/SecurePrefsManager.kt` | Encrypts optional Shodan/Censys keys and settings on-device with AndroidKeyStore AES-256-GCM. |
| Authentication & Cloud Access | `app/src/main/java/com/example/auth/AuthHelper.kt`, `firestore.rules` | Enforces Google Sign-In via Credential Manager; Firestore rules restrict reads/writes to the authenticated owner's UID and validated schemas. |
| Local SQL Queries | `app/src/main/java/com/example/data/local/ScanDaos.kt` | All Room queries use compile-time parameterized SQL bindings (`:userId`, `:id`, `:port`). |
| App Check & Network Security | `app/src/main/java/com/example/security/AppCheckConfig.kt`, `app/src/main/res/xml/network_security_config.xml` | Verifies requests with Firebase App Check (Play Integrity / reCAPTCHA / debug provider in debug builds). |

## PoC Verification

### UPnP SSDP Location SSRF & Metadata Access
#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side / Client-Triggered Request Forgery |
| Impact | High |
| Affected File | `app/src/main/java/com/example/scanner/LocalNetworkModules.kt:406` |
| Test Scenario | Spoofed SSDP `LOCATION: http://169.254.169.254/latest/meta-data/` or cross-host `http://127.0.0.1:8080/admin` sent from LAN host `192.168.1.42` |

#### How It Was Fixed
`fetchUpnpXmlSummary` parses the `URL`, enforces `http`/`https`, resolves the target host IP, blocks loopback and `169.254.169.254`, requires site-local/link-local addresses matching `expectedSenderIp`, disables redirects, and caps reads at 8,192 characters.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Spoofed SSDP packet arrives with `location = "http://169.254.169.254/latest/meta-data/"` and `ip = "192.168.1.42"`. | Enters `fetchUpnpXmlSummary` |
| 2 | `InetAddress.getByName(host)` resolves `resolvedIp = "169.254.169.254"` at `LocalNetworkModules.kt:413`. | Matches blocked metadata & sender mismatch check |
| 3 | Lines `415–417` immediately `return@runCatching null` before opening any socket connection. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Untrusted SSDP responses cannot trigger outbound connections to cloud metadata endpoints, loopback services, or arbitrary third-party hosts.

### Exported CSV Formula Injection
#### Summary
| Field | Value |
|---|---|
| Issue Type | Spreadsheet Formula Injection |
| Impact | Medium |
| Affected File | `app/src/main/java/com/example/export/ReportExporter.kt:129` |
| Test Scenario | Service string `=cmd\|' /C calc'!A0` exported to CSV via `ReportExporter.exportCsvFile` |

#### How It Was Fixed
Every string column in `exportCsvFile` passes through `escapeCsvCell`, which prefixes values beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` with a single quote (`'`) prior to RFC 4180 quoting.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `PortResult.service` contains `=cmd\|' /C calc'!A0`. | Passed to `escapeCsvCell` |
| 2 | `ReportExporter.kt:130` checks `raw.first() in charArrayOf('=', '+', '-', '@', '\t', '\r')`. | Trigger prefix matched |
| 3 | Outputs `"'=cmd\|' /C calc'!A0"` in the generated `.csv` file (verified by `ScannerAndSecurityLogicTest`). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Leading formula characters are neutralized before writing CSV rows to disk.

### Unauthenticated Widget Quick-Scan Trigger
#### Summary
| Field | Value |
|---|---|
| Issue Type | Exported Broadcast Receiver Bypass |
| Impact | High |
| Affected File | `app/src/main/AndroidManifest.xml`, `app/src/main/java/com/example/widget/NetGuardWidgetProvider.kt:28` |
| Test Scenario | Implicit broadcast intent `com.example.ACTION_WIDGET_SCAN_NOW` sent while signed out |

#### How It Was Fixed
Removed `com.example.ACTION_WIDGET_SCAN_NOW` from the manifest `<intent-filter>` and verified `Firebase.auth.currentUser != null` inside `NetGuardWidgetProvider.onReceive` before calling `ScheduledScanWorker.triggerOneTimeQuickScan`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Signed-out device or external caller targets `NetGuardWidgetProvider`. | External implicit intent not delivered; `onReceive` checks auth state |
| 2 | `NetGuardWidgetProvider.kt:28` evaluates `Firebase.auth.currentUser != null` as `false`. | Skips worker enqueue |
| 3 | Widget updates UI prompt to `"Sign in via app to scan"` and directs taps to `MainActivity`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Widget-initiated background scans require an active authenticated session and no longer accept implicit third-party broadcasts.
