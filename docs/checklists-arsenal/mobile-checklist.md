---
title: "Mobile (Android & iOS) Checklist"
description: "Interactive mobile penetration testing checklist from basic to advanced for Android and iOS: traffic, storage, IPC, WebView, deep links, binary protections and backend abuse."
tags:
  - Checklists
  - Android
  - iOS
  - Mobile
  - Methodology
---

# Mobile (Android & iOS) Checklist

The coverage tracker for a mobile app test. The Android section holds the deep-dive notes and the exact commands behind most of these items; this page is the order to work in and the record of what was tested.

!!! note "What this page is doing"
    Use each checkbox as a test record: note the OS/app version, device (rooted/jailbroken?), identity, method, result and evidence reference. "Not vulnerable", "blocked by a control" and "not applicable" are useful outcomes when explained.

!!! tip "Levels"
    **Basic** gets traffic flowing and covers the storage and manifest review every app needs. **Intermediate** is the IPC surface and the code-driven findings. **Advanced** is bypassing hardened protections, instrumentation and backend abuse. The deep Android commands live in the [Android section](../android/index.md).

---

## Basic

### 1. Setup & traffic

Notes: [Lab setup & ADB](../android/setup-adb.md) · [Intercepting traffic](../android/proxy-certificates.md)

- [ ] Test device/emulator ready; app installed and running
- [ ] System proxy set and Burp/mitmproxy CA installed in the system store
- [ ] HTTPS traffic visible, or the reason it is not (pinning, custom stack) recorded
- [ ] Cleartext (HTTP) traffic checked for; `usesCleartextTraffic` / ATS reviewed
- [ ] All backend hosts, APIs and third-party endpoints mapped from traffic

### 2. Package & manifest review

Notes: [APK structure & signing](../android/apk-structure.md) · [App components](../android/components.md)

- [ ] `AndroidManifest.xml` / `Info.plist` reviewed
- [ ] `debuggable` and `allowBackup` flags checked (Android)
- [ ] Exported components listed (activities, services, receivers, providers)
- [ ] Requested permissions reviewed against what the app actually does
- [ ] URL schemes, deep links and App/Universal Links enumerated
- [ ] Signer certificate reviewed (algorithm, v1/v2/v3, debug key)

### 3. Local storage & logs

Notes: [Dynamic analysis](../android/dynamic-analysis.md) · [Insecure data storage](../android/vulnerabilities/insecure-data-storage.md)

- [ ] Shared preferences / `NSUserDefaults` and plists checked for secrets
- [ ] Local databases (SQLite / Realm / Core Data) checked for sensitive data
- [ ] Cache, temp and external storage checked
- [ ] Logs (`logcat` / Console) checked for credentials, tokens and PII
- [ ] Keystore / Keychain usage reviewed
- [ ] Backup output checked for exported secrets (`allowBackup`, iTunes/iCloud)

### 4. Static review basics

Notes: [Static analysis](../android/static-analysis.md) · [Hardcoded secrets](../android/vulnerabilities/hardcoded-secrets.md)

- [ ] MobSF run and the report triaged
- [ ] Hardcoded secrets searched for in code, resources and native libraries
- [ ] API keys and Firebase config extracted and noted for backend testing
- [ ] Obfuscation quality assessed

## Intermediate

### 5. IPC & exported components

Notes: [Exported activities](../android/exploit-activities.md) · [Services & receivers](../android/exploit-services-receivers.md) · [Content providers](../android/exploit-content-providers.md) · [Insecure IPC](../android/vulnerabilities/insecure-ipc.md)

- [ ] Exported activities launched for auth bypass and crash states
- [ ] Broadcast receivers triggered with crafted actions and extras
- [ ] Content providers queried, injected (SQL) and walked for path traversal
- [ ] Services started/bound with crafted intents
- [ ] FileProvider / `content://` exposure tested for arbitrary file read
- [ ] Pasteboard/clipboard and app-to-app data sharing reviewed

### 6. Deep links & WebView

Notes: [Deep links & intents](../android/exploit-deeplinks.md) · [WebViews](../android/exploit-webviews.md) · [WebView vulnerabilities](../android/vulnerabilities/webview-vulnerabilities.md)

- [ ] Every deep link / URL scheme tested for auth bypass and sensitive actions
- [ ] Deep-link parameters tested for injection and open redirect
- [ ] Intent redirection, spoofing and sniffing tested (Android)
- [ ] WebView JavaScript bridge (`@JavascriptInterface`) reachability tested
- [ ] WebView `file://` and content access tested
- [ ] WebView loads attacker-controllable URLs? tested for script injection

### 7. Crypto & insecure coding

Notes: [Insufficient cryptography](../android/vulnerabilities/insufficient-cryptography.md) · [Insecure communication](../android/vulnerabilities/insecure-communication.md)

- [ ] Weak/static keys, ECB mode and predictable IVs identified
- [ ] Weak random (`java.util.Random`) used for security values
- [ ] World-readable/writable files or permissive modes
- [ ] Certificate/hostname validation disabled or overly permissive
- [ ] Sensitive data sent to third-party SDKs or analytics

### 8. Backend & API

Notes: [API checklist](api-checklist.md)

- [ ] The mobile API tested as a web API: IDOR/BOLA, mass assignment, broken authz
- [ ] Older/mobile-only API versions checked against current authz
- [ ] Firebase endpoints tested for open read and write
- [ ] Cloud storage (S3/GCS) buckets from the app tested for public access
- [ ] Rate limiting on OTP, login and paid actions tested

## Advanced

### 9. Protection bypasses

Notes: [Frida](../android/frida.md) · [Biometric bypass](../android/vulnerabilities/biometric-bypass.md) · [Binary protection](../android/vulnerabilities/insufficient-binary-protection.md)

- [ ] SSL pinning bypassed (Frida / Objection / patched config) or confirmed absent
- [ ] Root / jailbreak detection bypassed (or noted as a control that held)
- [ ] Emulator detection bypassed
- [ ] Biometric / local-auth bypassed (hook `onAuthenticationSucceeded` / `evaluatePolicy`)
- [ ] App memory dumped and searched for secrets at runtime

### 10. Integrity & tampering

Notes: [Task hijacking](../android/vulnerabilities/task-hijacking.md) · [Tools](../android/tools.md)

- [ ] Integrity checks tested by repackaging and re-signing
- [ ] APK signing / tamper detection bypass attempted (smali patching)
- [ ] Task hijacking / StrandHogg tested (Android)
- [ ] Background screen caching and `FLAG_SECURE` tested
- [ ] Insecure deserialization tested where the app accepts serialized objects
- [ ] Anti-debugging (ptrace / PT_DENY_ATTACH) assessed (iOS)

### 11. iOS specifics

Notes: [iOS & cross-platform](../android/ios-cross-platform.md)

- [ ] Keychain dumped and reviewed (objection / Frida)
- [ ] Binary protections checked: PIE, stack canary, ARC, encryption (Cryptid)
- [ ] `NSAppTransportSecurity` exceptions reviewed for cleartext allowances
- [ ] URL schemes and Universal Links tested for hijack and token leak
- [ ] Pasteboard, snapshot caching and local data protection class reviewed

## Reporting

- [ ] Each finding has a PoC: exact command/intent, screenshot or short video
- [ ] The missing security control is named for each finding
- [ ] Impact stated in terms of device loss, backup, or hostile-network scenarios
- [ ] Test device reset and test accounts/data cleaned up
