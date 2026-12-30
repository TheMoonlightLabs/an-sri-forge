# SRI Forge — Subresource Integrity Hash & Tag Auditor

A zero-dependency Cloudflare Worker utility for generating W3C Subresource Integrity (SRI) hashes, verifying existing integrity attributes, and auditing HTML documents for unprotected external scripts and stylesheets.

## Features
- **Web Crypto SRI Hashing (`POST /api/hash`)**: Computes SHA-256, SHA-384, and SHA-512 base64 digests for any UTF-8 script or CSS payload.
- **Integrity Verification**: Verifies an existing `integrity="..."` attribute against the computed payload digests.
- **Tag & CSP Generation**: Outputs ready-to-paste `<script>` / `<link>` tags with `crossorigin="anonymous"` and CSP hash-source directives.
- **HTML Tag Auditor (`POST /api/audit-html`)**: Scans HTML snippets for external `<script>` and `<link rel="stylesheet">` tags missing `integrity`, missing `crossorigin`, using weak algorithms, or loaded over plaintext HTTP.
- **Health Check (`GET /health`)**: Returns `{"ok":true}` with OWASP security headers.