# Bearly Secure

Bearly Secure is the intentionally vulnerable starter app for Learn Web Security in Go. It's a tiny plushie shop built with Go, `net/http`, and SQLite.

> [!IMPORTANT]
>
> This README describes the freshly cloned starter project from lesson 1.2. Course assignments will change the app's behavior, but this file remains a reference for the initial baseline.

## Requirements

- Go 1.27.0 or newer

## Run the Starter

Seed the local database:

```sh
go run ./cmd/seed
```

Start the app at <http://localhost:3030>:

```sh
go run ./cmd/server
```

## Attacker Lab

In another terminal, start the browser-based attacker lab at <http://localhost:4040>:

```sh
go run ./cmd/attackerlab
```

It runs as a separate process and stays on a separate origin so you can explore cross-origin browser security behavior.

## Project Checks

Run the test suite:

```sh
go test ./...
```

Check static analysis:

```sh
go vet ./...
```

You can restore the deterministic starter data at any time with `go run ./cmd/seed`.

## Baseline Features

- Public storefront with product listing, search, detail pages, and reviews
- Account creation, login, logout, password reset, and session cookies
- Account profiles, order history, review management, and tax-document uploads
- Authenticated shopping cart and checkout with simulated PawPal and Acorn integrations
- Support and admin areas for order, tax-document, and product workflows
- JSON product and order APIs
- Browser attacker lab and embedded shipping widget
- Deterministic local order-assistant simulation
- SQLite seed data, local file storage, and JSON-lines application logs
- Single-stage container build that runs the Go source directly

## Security Warning

Bearly Secure is deliberately unsafe. It contains exploitable authentication, authorization, injection, browser-security, data-exposure, infrastructure, and operational weaknesses for course exercises.

Do not deploy it or use its security patterns in a real application. Its credentials, integrations, payments, and third-party services are local simulations that use fake data only.

## Baseline Structure

- `cmd/server`: starts Bearly Secure
- `cmd/attackerlab`: starts the attacker lab
- `cmd/seed`: resets the deterministic SQLite data
- `internal/`: contains application behavior
- `internal/database/`: contains migrations, sqlc queries, and seed data
- `internal/httpserver/`: composes the HTTP server and middleware
- `internal/auth/`: contains authentication, session, TOTP, passkey, and access-control helpers
- `internal/integrations/`: contains simulated external-service integrations
- `internal/uploads/`: contains upload metadata, middleware, and archive extraction
- `web/`: contains server-rendered templates and static assets
- `attacker-lab/`: contains the browser attacker lab assets
- `data/uploads/`: contains local uploads and the seeded sample tax exemption PDF
- `data/bulk-tax-documents/`: receives documents extracted from support ZIP imports
- `Dockerfile`: defines the initial single-stage container image

---

# Coursework & Hardening Summary

> **Note:** This project was built as part of Boot.dev's Back-End Development Path, following guided instruction.

## Overview

Starting from an intentionally vulnerable e-commerce application, this coursework involved identifying, exploiting, and remediating real-world web application vulnerabilities across the backend, database, and browser boundary.

## Core Learning Outcomes

- **Authentication & Session Security**
  - Secured session cookies (`HttpOnly`, `SameSite`, `Secure`) and managed session lifetimes. *(Ch2, L4–L6)*
  - Hardened password reset flows against token leakages and enumeration attacks. *(Ch2, L7–L8)*
  - Implemented multi-factor authentication (TOTP) and evaluated hardware token / passkey workflows. *(Ch3, L2–L4)*

- **Access Control & Authorization**
  - Applied the Principle of Least Privilege and client untrust principles. *(Ch4, L1–L3)*
  - Implemented Role-Based Access Control (RBAC) and Attribute-Based Access Control (ABAC). *(Ch4, L4–L6)*
  - Fixed Insecure Direct Object References (IDOR) and secured document downloads using signed URLs. *(Ch4, L7–L9)*

- **Injection & File Handling**
  - Remediated SQL injection vulnerabilities using parameterized queries via `sqlc`. *(Ch5, L1–L2)*
  - Prevented Path Traversal and Zip Slip vulnerabilities during archive extractions. *(Ch5, L6–L7)*
  - Defended LLM prompt injection and restricted tool interfaces. *(Ch5, L8–L10)*
  - Implemented safe file upload validations. *(Ch5, L11)*

- **Browser Security & Client Isolation**
  - Identified and fixed Cross-Site Scripting (XSS) via safe encoding and escaping. *(Ch6, L1–L2)*
  - Defended against Cross-Site Request Forgery (CSRF) using anti-CSRF tokens. *(Ch6, L3–L4)*
  - Configured Content Security Policy (CSP), iframe sandboxing, and clickjacking defenses. *(Ch6, L5–L8)*
  - Managed Same-Origin Policy and Cross-Origin Resource Sharing (CORS) with security middleware. *(Ch6, L9–L12)*

- **Information Leaks & Storage Security**
  - Sanitized error messages and application logs to prevent sensitive data leakage. *(Ch7, L1–L4)*
  - Protected secrets, limited build context, and hardened deployment artifacts. *(Ch8, L1–L7)*
  - Prevented Server-Side Request Forgery (SSRF) and open redirects. *(Ch8, L8–L10)*
  - Applied password hashing with Argon2, salts, and encrypted data at rest. *(Ch10, L1–L6)*

- **Availability & Incident Response**
  - Protected endpoints from abuse using rate limiting, timeouts, and resource limits. *(Ch11, L2–L7)*
  - Triaged incident severity, executed damage control, and prepared postmortems. *(Ch12, L1–L6)*
  - Formulated customer-facing incident communications using confirmed facts under disclosure guidelines. *(Ch12, L7)*

## Hardening Highlights

| Area | Vulnerability / Threat | Remediation Applied | Reference |
|---|---|---|---|
| **Data Access** | SQL Injection & IDOR | Parameterized queries (`sqlc`) and ownership-scoped authorization checks | Ch4, L7; Ch5, L2 |
| **Browser** | XSS & CSRF | Strict CSP headers, context encoding, and CSRF token middleware | Ch6, L2, L4, L5 |
| **Files** | Path Traversal / Zip Slip | Safe archive path sanitization and boundary checks | Ch5, L7 |
| **Storage** | Credential Leaks | Argon2id key derivation, salting, and sanitized error logging | Ch7, L2; Ch10, L5 |
| **Operations** | Data Breach / Session Hijacking | Forensic scoping, containment revocation, and factual incident reporting | Ch12, L5, L7 |

## Technologies & Tools

- **Language & Runtime:** Go (`net/http`, standard library crypto)
- **Database:** SQLite, `sqlc`
- **Security Standards:** OWASP Top 10, CORS, CSP, CSRF, TOTP, RBAC, Argon2

## Acknowledgments

Built as part of Boot.dev's [Back-End Development Path](https://www.boot.dev/tracks/backend), completing the [Learn Web Security in Go](https://www.boot.dev/courses/learn-web-security-golang) course.