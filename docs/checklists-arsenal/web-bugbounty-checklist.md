---
title: "Web & Bug Bounty Pentesting Checklist"
description: "Interactive web application penetration testing checklist from basic to advanced: recon, auth, authorization, injection, logic, client-side, APIs and reporting."
tags:
  - Checklists
  - Web
  - Bug Bounty
  - Methodology
---

# Web & Bug Bounty Pentesting Checklist

!!! note "What this page is doing"
    Check an item only after recording the identity, target, test, result and evidence reference. The checklist organizes coverage; the deep-dive pages explain how to reason about a result and when to stop.

!!! tip "Levels"
    **Basic** is the coverage every web test needs and is safe to run almost anywhere. **Intermediate** needs more than one account, careful comparison, or a bypass. **Advanced** covers chains, protocol-level attacks and anything that can affect other users — confirm scope before those. Tick items as you go; progress is saved in your browser.

---

## Basic

### 1. Reconnaissance & mapping

- [ ] Enumerate subdomains (passive + active) and resolve live hosts
- [ ] Probe ports & services; identify all web-facing services
- [ ] Fingerprint the technology stack (frameworks, servers, CDN, WAF)
- [ ] Discover directories, files and backups (`ffuf` / `feroxbuster`)
- [ ] Crawl the application with an authenticated session (Katana / Burp Spider)
- [ ] Extract endpoints & secrets from JavaScript bundles and source maps
- [ ] Check for exposed `.git`, `.svn`, `.env`, `actuator`, `swagger`, `phpinfo`
- [ ] Enumerate API versions (v1/v2/beta/internal/mobile)
- [ ] Identify all third-party integrations (S3, Firebase, Stripe, analytics, SSO)

### 2. Configuration & transport

- [ ] HTTP security headers present (HSTS, CSP, X-Content-Type-Options, Referrer-Policy)
- [ ] TLS configuration checked (weak ciphers, certificate issues, old protocols)
- [ ] Cookie flags set on all sessions (Secure, HttpOnly, SameSite)
- [ ] Error handling does not leak stack traces or internal paths
- [ ] Default credentials fail on all admin/management interfaces
- [ ] Directory listing and backup/temp files are not exposed

### 3. Authentication basics

- [ ] Test username/email enumeration on login, register and reset endpoints
- [ ] Test password policy and brute-force protection (lockout, rate limits)
- [ ] Test session fixation and session invalidation on logout / password change
- [ ] Test remember-me and long-lived token behaviour after revocation
- [ ] Test that protected pages are not reachable without a session

### 4. Authorization basics

- [ ] Enumerate all object identifiers (numeric, UUID, base64, hashed, slugs)
- [ ] Test forced browsing to admin/privileged functionality
- [ ] Test IDOR horizontally (same role, different user)
- [ ] Test that server-side checks match client-side hidden/disabled controls
- [ ] Test file/attachment access is scoped to the owner

### 5. Basic input validation

- [ ] Reflected XSS in every reflection context (HTML, attribute, JS, URL)
- [ ] Stored XSS in all persisted fields (including admin-only views)
- [ ] SQLi: boolean, error and time-based on the obvious parameters
- [ ] Open redirect on all redirect/return parameters
- [ ] Path traversal in file/download parameters

## Intermediate

### 6. Authentication

Notes: [Account takeover, OAuth & JWT](../web-bugbounty/auth-ato-oauth-jwt.md)

- [ ] Test password reset: host header poisoning, token leakage, token reuse, weak tokens
- [ ] Test pre-account takeover via unverified email + SSO linking
- [ ] Test email/MFA change flows for missing re-authentication
- [ ] Test JWT: alg=none, key confusion, weak secret, kid/jku injection, claim tampering
- [ ] Test OAuth: redirect_uri bypass, state CSRF, code leak, PKCE downgrade
- [ ] Test 2FA/OTP bypass: response manipulation, brute force, reuse, missing enforcement
- [ ] Test API keys: scope, expiry, rotation, leakage in logs/URLs/JS

### 7. Authorization & access control

Notes: [Access control, IDOR & race conditions](../web-bugbounty/access-control-idor-race.md)

- [ ] Test IDOR/BOLA vertically (lower → higher role) and on every method (GET/POST/PUT/PATCH/DELETE)
- [ ] Test multi-tenant boundaries (X-Org-Id, tenant params, org switching)
- [ ] Test 403/401 bypasses: path obfuscation, header spoofing, method tampering
- [ ] Test mass assignment on create/update endpoints (role, is_admin, verified, balance)
- [ ] Test authorization on exports, reports, PDFs and bulk endpoints
- [ ] Test GraphQL: introspection, node() IDOR, field suggestions, hidden mutations

### 8. Injection & input handling

Notes: [Injection attacks](../web-bugbounty/injection-attacks.md)

- [ ] SQLi: out-of-band and second-order on all parameters, headers and cookies
- [ ] NoSQLi: `$ne`, `$gt`, `$regex`, `$where` in JSON and query params
- [ ] SSTI: polyglot detection on reflected/templated fields and email/PDF generators
- [ ] OS command injection (including argument injection and blind time-based)
- [ ] LDAP / XPath / IMAP / SMTP header injection
- [ ] CRLF injection leading to response splitting, header injection, cache poisoning
- [ ] Deserialization endpoints (Java/PHP/.NET/Python) and gadget chains

### 9. Client-side & browser

Notes: [XSS, CSP & client-side](../web-bugbounty/xss-csp-client-side.md)

- [ ] Blind XSS in support tickets, user-agent, referer, filenames, EXIF
- [ ] DOM XSS: `innerHTML`, `eval`, `document.write`, `location` sinks
- [ ] postMessage: missing origin checks, sensitive data leakage, wildcard targetOrigin
- [ ] Clickjacking (missing X-Frame-Options / frame-ancestors + sensitive actions)
- [ ] Tabnabbing (`target="_blank"` without `rel="noopener"`) on sensitive flows
- [ ] CSP analysis and basic bypass (JSONP, whitelisted CDN gadgets, nonce reuse)

### 10. Files, uploads & downloads

Notes: [File upload](../web-application-pentesting/file-upload/index.md)

- [ ] Extension & content-type bypass (`.php.jpg`, `%00`, double extension)
- [ ] SVG/HTML upload → stored XSS on the app or a CDN domain
- [ ] XXE via DOCX/XLSX/SVG/PDF upload
- [ ] Path traversal in filename handling and download endpoints
- [ ] SSRF via remote file import / "import from URL"
- [ ] Access control on uploaded file URLs (guessable vs. signed)

### 11. SSRF, CORS & CSRF

Notes: [SSRF, CORS, CSRF & smuggling](../web-bugbounty/ssrf-cors-csrf-smuggling.md)

- [ ] SSRF on URL/webhook/import/render parameters (in-band + blind via Collaborator)
- [ ] SSRF filter bypasses (IP encoding, redirects, DNS rebinding, IPv6)
- [ ] CORS: reflected origin with credentials, null origin, regex bypass, subdomain trust
- [ ] CSRF: token presence/validation, SameSite behaviour, method override, JSON CSRF
- [ ] Host header injection (password reset, cache, routing, absolute URLs)

## Advanced

### 12. Business logic & race conditions

Notes: [Race conditions](../web-application-pentesting/race-conditions/index.md)

- [ ] Negative/zero/huge quantities and amounts (price manipulation)
- [ ] Multi-step flows: skip steps, replay steps, reorder steps
- [ ] Coupon/gift-card/referral abuse and stacking
- [ ] Trial/subscription abuse (re-register, change email, cancel race)
- [ ] Limit overrun with the HTTP/2 single-packet attack (coupons, withdrawals, votes)
- [ ] OTP/quota/attempt counters under parallel requests
- [ ] Refund, transfer and cancellation logic for state confusion
- [ ] Currency/rounding/decimal precision handling

### 13. Advanced protocol & infrastructure

- [ ] HTTP request smuggling (CL.TE, TE.CL, TE.TE, H2.CL/H2.TE) if a front-end proxy exists. **Can affect other users**
- [ ] Web cache poisoning / deception (unkeyed headers, unkeyed query params). **Can affect other users**
- [ ] WebSocket handshake for origin validation and message-level authz
- [ ] GraphQL batching/aliasing for rate-limit and 2FA brute-force bypass
- [ ] Subdomain takeover on dangling CNAMEs
- [ ] Cloud metadata access via SSRF (AWS IMDSv1/v2, GCP, Azure, DigitalOcean)
- [ ] Rate-limit bypass via headers, rotation, batching and version downgrade

### 14. Advanced client-side

- [ ] DOM Clobbering and client-side prototype pollution
- [ ] Advanced CSP bypass (base-uri, dangling markup, script gadgets in trusted libs)
- [ ] Reverse tabnabbing on password reset / OAuth pages (Referer token leak)
- [ ] Clipboard / pastejacking and drag-and-drop injection

### 15. Chaining

- [ ] Chain open redirect into OAuth/SSRF/CSRF
- [ ] Chain self-XSS with CSRF or login/logout flaws into exploitable XSS
- [ ] Chain IDOR + leaked identifier into full account access
- [ ] Chain SSRF + metadata into cloud credential theft
- [ ] Chain mass assignment + a privileged function into privilege escalation

## Reporting & wrap-up

- [ ] Every finding has a reproducible PoC (raw request/response or exact steps)
- [ ] Impact is expressed in business terms (data, money, users, compliance)
- [ ] Severity is justified with CVSS + a real-world attack scenario
- [ ] Remediation is specific and actionable (code-level where possible)
- [ ] Test data created during the engagement is cleaned up or reported
- [ ] Screenshots/evidence are timestamped and stored in the report folder
- [ ] A coverage summary (what was tested and what was NOT) is included
