---
title: "API checklist"
description: "API penetration testing checklist from basic to advanced: REST, GraphQL, gRPC, WebSocket and SOAP, mapped to the OWASP API Security Top 10."
tags:
  - Checklists
  - API
  - GraphQL
  - Methodology
---

# API checklist

Covers REST, GraphQL, gRPC, WebSocket and SOAP. Work through it with at least two users per role, because most API findings are authorization findings and you can't prove those with one account.

!!! note "Levels"
    **Basic** is the coverage every API test needs. **Intermediate** needs several identities, manual comparison or a bypass. **Advanced** covers protocol-specific attacks, chains and tests that can disrupt the service.

## Basic

### Discovery and documentation

Notes: [REST methodology](../web-bugbounty/api-graphql-modern-web.md#1-rest-api-testing-methodology)

- [ ] Collect the documentation: OpenAPI/Swagger, Postman collections, WSDL, `.proto` files, developer portal
- [ ] Probe common documentation paths: `/swagger.json`, `/openapi.json`, `/v3/api-docs`, `/api-docs`, `/redoc`, `?wsdl`
- [ ] Import the specification into Burp or Postman and confirm that each documented endpoint responds
- [ ] Extract undocumented endpoints from JavaScript bundles, source maps and the mobile app
- [ ] Fuzz for hidden routes with an API wordlist (`kiterunner`, `ffuf`)
- [ ] List every version and host: `v1`, `v2`, `beta`, `internal`, `mobile`, staging
- [ ] Record which methods each route accepts, including ones the documentation leaves out
- [ ] Record the authentication type, roles, tenant model and rate limits before testing

### Transport and configuration

- [ ] HTTPS is enforced and plain HTTP requests carrying tokens are rejected, not just redirected
- [ ] Weak TLS versions and ciphers are disabled (`testssl.sh`)
- [ ] CORS does not reflect arbitrary origins with credentials
- [ ] Responses with sensitive data send `Cache-Control: no-store`
- [ ] `X-Content-Type-Options: nosniff` and the correct `Content-Type` are set on JSON responses
- [ ] Errors do not expose stack traces, SQL, internal hosts or framework versions
- [ ] Debug, health and metrics endpoints are not public (`/actuator`, `/metrics`, `/debug`, `/health`)
- [ ] Default credentials fail on gateways, admin APIs and documentation consoles

### Authentication basics

- [ ] Every endpoint is requested with no token, an empty token and a malformed token
- [ ] Expired and logged-out tokens are rejected
- [ ] Tokens and API keys are not accepted in, or leaked through, URLs and logs
- [ ] Login, reset and OTP endpoints have rate limits and lockout
- [ ] Login, registration and reset responses do not reveal which accounts exist
- [ ] API keys found in clients are checked for scope, expiry and rotation

### Data exposure and basic input

- [ ] Responses are compared with what the UI shows; extra fields are recorded
- [ ] List endpoints do not return other users' records
- [ ] Wrong types, missing fields, nulls, arrays and oversized values are handled cleanly
- [ ] Single-character injection probes (`'`, `"`, `{{7*7}}`, `;`) are sent in body, query, path and headers

## Intermediate

### Object-level authorization (BOLA)

Notes: [IDOR and BOLA hunting](../web-bugbounty/access-control-idor-race.md#1-idor-bola-hunting-methodology)

- [ ] Every object ID is swapped between two users of the same role
- [ ] The swap is repeated for each method: GET, POST, PUT, PATCH, DELETE
- [ ] IDs are tested in path, query, body, headers and nested objects
- [ ] UUIDs and hashed IDs are traced to places that leak them (lists, exports, notifications, referrals)
- [ ] ID wrapping is tried: `[1]`, `{"id":1}`, `1,2`, duplicate parameters, wildcards
- [ ] Tenant boundaries are tested by changing the org ID in the header, body, path and token separately
- [ ] Exports, reports, attachments and bulk endpoints apply the same object checks
- [ ] Child objects are checked against their parent (`/orgs/A/users/{user of B}`)

### Function-level authorization (BFLA)

- [ ] Each admin request is replayed with a normal user's token and with no token
- [ ] Admin routes are guessed from user routes (`/users/me` → `/admin/users`)
- [ ] Method changes and `X-HTTP-Method-Override` do not reach protected functions
- [ ] Older API versions enforce the same role checks as the current one
- [ ] Path tricks do not bypass the gateway: `//`, `/./`, `;`, `%2f`, trailing slash, case changes

### Property-level authorization

Notes: [Business logic and mass assignment](../web-bugbounty/access-control-idor-race.md#4-business-logic-mass-assignment)

- [ ] Fields seen in responses are sent back on create and update (`role`, `isAdmin`, `verified`, `balance`, `tenantId`)
- [ ] Nested and array forms of the same fields are tried
- [ ] Read-only fields stay unchanged after PUT, PATCH and JSON Patch
- [ ] `fields`, `expand`, `include` and `select` parameters cannot pull restricted properties

### Tokens, JWT and OAuth

Notes: [JWT attacks](../web-application-pentesting/jwt/index.md) · [OAuth](../web-application-pentesting/oauth/index.md)

- [ ] JWT signature is verified; `alg: none` and a stripped signature are rejected
- [ ] HMAC secrets survive an offline crack attempt (`hashcat -m 16500`)
- [ ] RS256 to HS256 key confusion is rejected
- [ ] `kid`, `jku`, `jwk` and `x5u` headers cannot select an attacker's key
- [ ] `exp`, `nbf`, `aud` and `iss` are enforced, and a token for one service fails on another
- [ ] Refresh tokens rotate, are bound to the client and are revoked on logout and password change
- [ ] OAuth scopes are enforced per endpoint, not only at login
- [ ] `redirect_uri`, `state` and PKCE are validated

### Injection and server-side input

Notes: [Injections](../web-bugbounty/injection-attacks.md)

- [ ] SQL injection in filters, sorting, pagination and search parameters
- [ ] NoSQL operators in JSON bodies: `$ne`, `$gt`, `$regex`, `$where`
- [ ] Command and template injection in export, conversion and notification features
- [ ] XXE after switching `Content-Type` to XML on JSON endpoints
- [ ] SSRF in webhook, callback, import, avatar and preview URLs, including blind callbacks
- [ ] Path traversal in file name, template and export parameters
- [ ] Stored payloads sent through the API are encoded when the web or admin UI renders them

### Resource consumption and business flows

- [ ] Rate limits apply per account and per token, not only per IP
- [ ] Limits cannot be reset with `X-Forwarded-For`, key rotation, case changes or a different version
- [ ] `limit`, `page_size` and date ranges have a server-side maximum
- [ ] Upload size, array length and JSON depth are capped
- [ ] Paid actions (SMS, email, AI calls) cannot be triggered without limit
- [ ] Multi-step flows reject skipped, repeated and reordered steps
- [ ] Automated abuse of sensitive flows is limited: signup, purchase, referral, booking

### GraphQL

Notes: [GraphQL deep dive](../web-bugbounty/api-graphql-modern-web.md#2-graphql-deep-dive)

- [ ] Endpoint located (`/graphql`, `/graphiql`, `/v1/graphql`) and engine fingerprinted (`graphw00f`)
- [ ] Introspection tested; when blocked, the schema is recovered from suggestions (`clairvoyance`)
- [ ] Authorization is checked per field and per resolver, not only on the top-level query
- [ ] `node(id:)` and nested edges do not return other users' objects
- [ ] Hidden and deprecated mutations are called with a low-privilege token
- [ ] Aliases and batching do not bypass login, OTP or rate limits
- [ ] Mutations over GET or form content types are not exposed to CSRF
- [ ] Arguments are tested for SQL, NoSQL and command injection

## Advanced

### GraphQL abuse

- [ ] Depth, complexity, alias and directive limits hold. **Agree on load limits first**
- [ ] Circular fragments are rejected by validation
- [ ] Subscriptions over WebSocket enforce authentication and per-object authorization
- [ ] Persisted-query allowlists cannot be bypassed or poisoned
- [ ] Federation internals (`_service`, `_entities`) and subgraphs are not directly reachable

### WebSocket and streaming

Notes: [WebSocket security](../web-bugbounty/api-graphql-modern-web.md#3-websocket-security)

- [ ] The handshake validates `Origin`; cross-site WebSocket hijacking is not possible
- [ ] Authorization is applied to each message, not only at the handshake
- [ ] Channel, room and topic names cannot be changed to read other users' events
- [ ] Open sockets close when the session is revoked
- [ ] Message fields are tested for the same injections as REST parameters

### gRPC and SOAP

- [ ] gRPC reflection is disabled, or its exposed services are enumerated (`grpcurl -plaintext host:port list`)
- [ ] gRPC metadata is tested for auth bypass and spoofed identity headers
- [ ] Internal gRPC methods are not reachable through gRPC-Web or a transcoding gateway
- [ ] SOAP is tested for XXE, XPath injection and `SOAPAction` spoofing
- [ ] WS-Security signatures resist XML signature wrapping

### Parser and gateway differences

- [ ] Duplicate JSON keys are handled the same way by the gateway and the backend
- [ ] Content-type confusion is tested: JSON, form, multipart, XML, and charset variants
- [ ] Large numbers, exponent notation and Unicode normalization do not change an ID after validation
- [ ] Identity headers set by the gateway (`X-User-Id`, `X-Forwarded-User`) are stripped from client input
- [ ] The backend cannot be reached directly, bypassing the gateway or WAF
- [ ] Request smuggling and HTTP/2 downgrade issues are tested on the front end. **Can affect other users**
- [ ] Cache keys include the identity; authenticated JSON cannot be cached and read by others
- [ ] Secondary-context traversal is tested where input becomes part of an internal URL (`../`, `%2e%2e%2f`, `?`, `#`)

### Concurrency and state

Notes: [Race conditions](../web-application-pentesting/race-conditions/index.md)

- [ ] Limit-overrun races on coupons, balance, withdrawals and invites (HTTP/2 single-packet attack)
- [ ] Idempotency keys are bound to the user and the request body
- [ ] Race between permission revocation and token use
- [ ] Partial failure in multi-service operations does not leave money or rights in an exploitable state

### Third parties and supply chain

- [ ] Incoming webhooks verify signature, timestamp and replay
- [ ] Data from upstream APIs is validated before use
- [ ] Redirects from upstream services are not followed blindly with credentials attached
- [ ] Server-side prototype pollution is tested on Node.js backends
- [ ] Deserialization is tested where the API accepts typed JSON, MessagePack, pickle or Java objects
- [ ] Chains are attempted from low-severity findings: leaked ID + BOLA, SSRF + cloud metadata, mass assignment + admin function

## OWASP API Top 10 coverage

| Risk (2023) | Where it is tested |
| :--- | :--- |
| API1 Broken object-level authorization | Intermediate: object-level authorization |
| API2 Broken authentication | Basic: authentication; Intermediate: tokens |
| API3 Broken object property-level authorization | Basic: data exposure; Intermediate: property-level |
| API4 Unrestricted resource consumption | Intermediate: resource consumption; Advanced: GraphQL abuse |
| API5 Broken function-level authorization | Intermediate: function-level authorization |
| API6 Unrestricted access to sensitive business flows | Intermediate: business flows; Advanced: concurrency |
| API7 Server-side request forgery | Intermediate: injection |
| API8 Security misconfiguration | Basic: transport; Advanced: gateway differences |
| API9 Improper inventory management | Basic: discovery |
| API10 Unsafe consumption of APIs | Advanced: third parties |
