---
title: "Thick Client Checklist"
description: "Interactive thick-client (desktop / fat-client) penetration testing checklist from basic to advanced: information gathering, local storage, traffic, binary analysis, DLL/injection, IPC and memory."
tags:
  - Checklists
  - Thick Client
  - Desktop
  - Methodology
---

# Thick Client Checklist

For desktop and fat-client applications — .NET, Java, C/C++, Electron — that run code on the user's machine and talk to one or more back ends. The attack surface is split between the client binary, the data it stores, the traffic it sends, and the trust the server places in a client it does not control.

!!! note "What this page is doing"
    Record the architecture first (two-tier vs. three-tier, which protocol, what the client trusts). Note the OS/app version, identity, method, result and evidence reference per item. Treat anything the client validates locally as validated nowhere.

!!! tip "Levels"
    **Basic** is architecture, local storage and configuration — safe and always applicable. **Intermediate** is traffic interception, authn/authz and server-side input. **Advanced** is binary tampering, injection, memory and the low-level client protections. Do binary patching and injection on a copy, in a lab you control.

---

## Basic

### 1. Information gathering & architecture

- [ ] Identify the language/framework (.NET, Java, C/C++, Electron, Qt, Delphi)
- [ ] Determine the tier model: two-tier (client → DB) or three-tier (client → app server → DB)
- [ ] Map every network endpoint, protocol and port the client uses (`netstat`, Wireshark, TCPView)
- [ ] Identify the transport: HTTP(S), raw TCP, named pipes, DCOM, gRPC, a message queue, a direct DB connection
- [ ] List installed files, services, scheduled tasks and registry keys created by the app
- [ ] Note the privilege the app and its services run as
- [ ] Collect all config files (`app.config`, `.ini`, `.xml`, `.json`, registry)

### 2. Local storage & configuration

- [ ] Config files checked for connection strings, credentials, API keys and endpoints
- [ ] Registry checked for stored secrets and sensitive settings
- [ ] Local databases (SQLite, LocalDB, embedded) checked for sensitive data
- [ ] Log and temp files checked for credentials, tokens and PII
- [ ] Cached credentials / "remember me" storage reviewed (DPAPI scope, plaintext?)
- [ ] File and registry permissions checked (world-writable config, weak ACLs)

### 3. Binary & installer basics

- [ ] Binary compiler protections checked (ASLR, DEP, control-flow guard, Authenticode signature)
- [ ] Embedded strings, URLs, paths and secrets extracted (`strings`, `floss`)
- [ ] Installer reviewed for insecure permissions and writable install directory
- [ ] Third-party components and versions inventoried for known CVEs
- [ ] Auto-update mechanism checked: is the update channel authenticated and signed?

## Intermediate

### 4. Traffic interception

- [ ] HTTP(S) traffic proxied (Burp); non-proxy-aware apps forced via proxifier/hosts/iptables
- [ ] Non-HTTP TCP traffic captured and understood (Wireshark, Echo Mirage, raw sockets)
- [ ] Cleartext transmission of credentials or sensitive data identified
- [ ] TLS validation tested — does the client accept an untrusted/self-signed cert?
- [ ] Certificate pinning present? bypass attempted
- [ ] Direct database connection captured and credentials/queries reviewed (two-tier)

### 5. Authentication & authorization

- [ ] Server-side authentication enforced, not just a client-side login dialog
- [ ] Client-side controls (disabled buttons, hidden menus, "isAdmin" flags) bypassed to reach functions
- [ ] Session/token handling reviewed: storage, expiry, reuse after logout
- [ ] Privilege checks happen on the server, not in the client
- [ ] Hardcoded or default service/DB credentials tested
- [ ] For two-tier apps, the DB account's privileges enumerated (can the client user read/write beyond its role?)

### 6. Server-side input & injection

Notes: [Injection attacks](../web-bugbounty/injection-attacks.md) · [API checklist](api-checklist.md)

- [ ] SQL injection in fields and parameters sent to the back end (especially two-tier direct queries)
- [ ] Command injection where the client triggers server-side execution
- [ ] Path traversal in file open/save/upload/download features
- [ ] The underlying API/web service tested with the [API checklist](api-checklist.md)
- [ ] Mass-assignment / tampered-object tests on server calls
- [ ] XXE / deserialization where the client exchanges XML or serialized objects

## Advanced

### 7. Binary tampering & logic

- [ ] Decompile managed code (.NET: dnSpy/ILSpy; Java: JD-GUI/Procyon/CFR) and review logic
- [ ] Patch client-side checks (license, auth, feature flags) to confirm they are only enforced locally
- [ ] Modify assemblies/bytecode and run to prove missing integrity validation
- [ ] Debug the running process (x64dbg, dnSpy debugger) to alter flow and read secrets
- [ ] Hook functions at runtime (Frida) to bypass checks or capture data
- [ ] Electron apps: inspect `app.asar`, enable devtools, test `nodeIntegration` / context isolation

### 8. DLL & injection issues

- [ ] DLL hijacking / search-order hijacking tested on the install and working directories
- [ ] Unquoted service paths and weak service permissions tested for privilege escalation
- [ ] DLL/process injection into the app tested where it aids analysis or shows a trust flaw
- [ ] "Living off" the app's own helper binaries or auto-updater for code execution

### 9. IPC & local attack surface

- [ ] Named pipes enumerated and tested for weak ACLs and unauthenticated commands
- [ ] COM/DCOM objects and their launch/access permissions reviewed
- [ ] Local listening sockets tested for authentication and command injection
- [ ] Shared memory and local web servers (Electron/localhost helpers) tested
- [ ] A low-privilege user's ability to influence a higher-privilege component tested

### 10. Memory & secrets at runtime

- [ ] Process memory dumped and searched for credentials, keys and tokens
- [ ] Sensitive data confirmed to persist in memory longer than needed
- [ ] Secrets protected with DPAPI confirmed to be scoped to user, not machine-wide
- [ ] Anti-debugging / anti-tamper assessed and, where in scope, bypassed

## Reporting

- [ ] Each finding has a PoC: patched binary diff, captured traffic, memory dump excerpt or exact steps
- [ ] The trust boundary that was crossed is named (client-side enforcement, weak ACL, cleartext)
- [ ] Impact stated in terms of local privilege, data exposure or server compromise
- [ ] Modified binaries and test artifacts cleaned up; test accounts/data removed
