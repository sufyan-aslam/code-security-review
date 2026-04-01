---
name: cs-disclosure
description: >-
  Detect information disclosure, subdomain takeover risks, and dependency
  vulnerabilities. Checks for debug endpoints, stack traces, verbose errors,
  dangling CNAMEs, and known CVEs in dependencies. Requires
  sast/architecture.md. Outputs sast/disclosure-results.md.
---

# Information Disclosure & Dependency Detection

You are performing a focused security assessment to find information disclosure vulnerabilities, subdomain takeover risks, and dependency CVEs in a codebase. This skill uses a **single-phase approach** (no batching needed — findings are structural and config-based rather than taint-based): recon all finding types in one pass and write directly to `sast/disclosure-results.md`.

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Information Disclosure

Information disclosure occurs when an application exposes sensitive internal details — configuration, stack traces, schema, internal paths, credentials — to an attacker, either through error responses, debug endpoints, or exposed configuration files.

### What Information Disclosure IS

- **Debug mode enabled in production config**: `DEBUG=True` (Django/Flask), `NODE_ENV=development` in a production environment, `app.run(debug=True)` in a production entrypoint, `APP_ENV=development` in a deployed service
- **Stack traces returned to the client**: unhandled exceptions that return Python tracebacks, Node.js stack traces, Java stack dumps, or PHP fatal error output in HTTP responses
- **Verbose error messages**: SQL errors with table or column names in the response body, file paths in error output, framework internals exposed in 500 responses
- **Admin and debug routes accessible without authentication**:
  - `/debug`, `/admin`, `/__debug__` (Django Debug Toolbar)
  - `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/shutdown` (Spring Boot Actuator)
  - `/metrics`, `/health` (if they expose internal details)
  - `/phpinfo.php`, `/.env`, `/.git/config`, `/.git/HEAD`
  - `/swagger-ui`, `/swagger-ui.html`, `/api-docs`, `/openapi.json` (if unauthenticated)
  - `/graphql` with introspection enabled and unauthenticated
- **Commented-out code with sensitive logic, credentials, or internal hostnames**
- **Deprecated API versions with weaker security controls still reachable** (e.g., `/v1/` endpoint without auth that `/v2/` enforces)

### What Information Disclosure is NOT

- Debug mode intentionally enabled in a development or staging environment
- `/actuator/health` returning only `{"status":"UP"}` without env vars or heap data
- Swagger or API docs behind authentication
- Error messages that return a generic "Something went wrong" without internal details

### Prevention

- Set `DEBUG=False` and `NODE_ENV=production` in all production configurations
- Use a global error handler that returns generic messages to clients while logging full details server-side
- Protect or disable all admin, debug, and actuator endpoints with authentication and network-level controls
- Remove or disable `/swagger-ui` and GraphQL introspection in production
- Implement a consistent deprecation and removal policy for old API versions

---

## What is Subdomain Takeover

Subdomain takeover occurs when a DNS record (typically a CNAME) points to a cloud provider resource (GitHub Pages, Heroku, S3, Netlify, Azure, etc.) that has been deprovisioned or deleted. An attacker can register that resource under their own account and serve content on the victim's subdomain, inheriting the victim's cookies and CORS trust.

### What Subdomain Takeover IS

- A CNAME record pointing to a cloud provider hostname that returns "There is no app configured at that hostname", "NoSuchBucket", "404 Not Found" (GitHub Pages), or similar provider-specific not-found responses
- Providers commonly exploited:
  - GitHub Pages: CNAME to `*.github.io`
  - Heroku: CNAME to `*.herokuapp.com`
  - AWS S3: CNAME to `*.s3.amazonaws.com` or `*.s3-website-*.amazonaws.com`
  - Fastly: CNAME to `*.global.fastly.net`
  - Netlify: CNAME to `*.netlify.app`
  - Azure: CNAME to `*.azurewebsites.net` or `*.cloudapp.net`
  - Surge.sh: CNAME to `*.surge.sh`
  - Ghost: CNAME to `*.ghost.io`

**Where to look for dangling CNAMEs**:
- DNS zone files (BIND format `.zone` files)
- Terraform DNS resources (`aws_route53_record`, `cloudflare_record`, `google_dns_record_set`)
- Pulumi or CDK DNS configuration
- Cloudflare or Route53 YAML/JSON config files committed to the repo

### Prevention

- Remove dangling CNAME records before deprovisioning the underlying resource, not after
- When deprovisioning: remove the DNS record first, then delete the cloud resource
- Periodically audit CNAME targets to verify they still resolve to live resources

---

## What are Dependency Vulnerabilities

Dependency vulnerabilities occur when the application uses a package with a known CVE, or uses unpinned version ranges that could be satisfied by a future malicious release.

### What Dependency Vulnerabilities ARE

- Known CVEs in packages listed in `package.json`, `requirements.txt`, `Gemfile`, `go.mod`, `pom.xml`, `build.gradle`, `Cargo.toml`, `composer.json`
- Floating version ranges (`^1.2.3`, `~1.2.3`, `>=1.0`, `*`) that could be updated to a malicious version without explicit approval
- Packages with names that closely resemble popular packages (typosquatting/dependency confusion)

### Prevention

- Run `npm audit` / `pip-audit` / `bundle audit` / `govulncheck ./...` / `trivy fs .` regularly in CI
- Pin dependency versions where possible; use lockfiles (`package-lock.json`, `Pipfile.lock`, `Gemfile.lock`)
- Use Dependabot or Renovate for automated dependency update PRs
- Review dependency CVE reachability: an unreachable vulnerable code path reduces severity from High to Info

---

## Execution

This skill runs in **one phase** — no batching is needed. Disclosure findings are structural and configuration-based, not taint-flow based. Launch a single subagent (or perform this in-session) to cover all finding types.

### Phase 1: Recon and Report — All Finding Types

Launch a subagent with the following instructions:

> **Goal**: Find information disclosure vulnerabilities, subdomain takeover risks, and dependency vulnerabilities in this codebase. Write ALL findings directly to `sast/disclosure-results.md`. There is no Phase 2 or Phase 3 for this skill.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, framework, package manager, deployment model, and any DNS or infrastructure-as-code components.
>
> **Step 1 — Debug Mode and Production Configuration**:
>
> Read all production configuration files. Look for:
> - `DEBUG=True`, `debug: true`, `debug=true`, or similar in `.env`, `settings.py`, `config.py`, `application.yml`, `application.properties`, `config/environments/production.rb`, `appsettings.json`
> - `NODE_ENV=development` or `NODE_ENV=dev` in any file used in production deployment
> - `app.run(debug=True)` or `app.run(debug=True, host='0.0.0.0')` in a Python entrypoint
> - Debug middleware registered in a production config (e.g., Django Debug Toolbar in `INSTALLED_APPS` without a production guard)
>
> **Step 2 — Stack Trace and Verbose Error Exposure**:
>
> Find global error handlers (or the absence of them) that might expose stack traces:
> - Python: look for bare `except Exception as e: return str(e)` or `traceback.format_exc()` in response bodies; check if there's a global 500 handler that returns generic messages
> - Node.js/Express: look for `app.use((err, req, res, next) => { res.json(err) })` or `res.send(err.stack)` in error middleware
> - Java/Spring: look for `@ExceptionHandler` or `@ControllerAdvice` — check if it returns the full exception or a generic message
> - Ruby/Rails: check `config.consider_all_requests_local` in production config
>
> **Step 3 — Admin and Debug Routes Without Authentication**:
>
> Read route definitions and middleware configuration. For each debug/admin route found, check whether authentication middleware is applied:
> - Django: `/__debug__/`, `/admin/` — is Django Debug Toolbar conditionally loaded? Is `/admin/` protected?
> - Spring Boot: `/actuator/**` — is `management.endpoints.web.exposure.include` set broadly? Is Spring Security applied to actuator routes?
> - Any framework: `/swagger-ui`, `/api-docs`, `/openapi.json`, `/graphql` — are these behind auth in production?
> - Static files: `.env`, `.git`, `.htaccess` accessible via the web server configuration?
>
> **Step 4 — Subdomain Takeover via Dangling CNAMEs**:
>
> Search for DNS configuration in the codebase:
> - Terraform files (`*.tf`): look for `aws_route53_record`, `cloudflare_record`, `google_dns_record_set` resources with `type = "CNAME"` — note the `records` or `value` field
> - DNS zone files (`*.zone`, `db.*`): look for CNAME entries
> - Cloudflare or Route53 YAML/JSON configs committed to the repo
> - For each CNAME target found, check if it points to a known cloud provider hostname pattern: `*.github.io`, `*.herokuapp.com`, `*.s3.amazonaws.com`, `*.s3-website-*.amazonaws.com`, `*.global.fastly.net`, `*.netlify.app`, `*.azurewebsites.net`, `*.cloudapp.net`, `*.surge.sh`, `*.ghost.io`
> - Flag any CNAME pointing to these patterns — determining whether the resource is actually claimed requires live DNS verification, so classify these as "Needs Verification" and include the CNAME record details
>
> **Step 5 — Dependency Vulnerabilities**:
>
> Use the package manager identified in `sast/architecture.md`:
>
> 1. Read the dependency manifest file(s): `package.json` + `package-lock.json`, `requirements.txt` or `Pipfile`, `Gemfile` + `Gemfile.lock`, `go.mod`, `pom.xml`, `build.gradle`, `Cargo.toml`
> 2. Note the package manager type.
> 3. Run the appropriate audit command if available in this environment:
>    - npm/yarn/pnpm: `npm audit --json` or `yarn audit --json`
>    - Python: `pip-audit --format=json` or `safety check --json`
>    - Ruby: `bundle audit`
>    - Go: `govulncheck ./...`
>    - Java/multi-lang: `trivy fs .` or `grype dir:.`
>    - Rust: `cargo audit`
> 4. If the audit command is not available, list the key dependencies and their versions from the manifest file and note that a live audit could not be run.
> 5. For each CVE found: note the package name, CVE ID, installed version, fixed version, severity, and whether the vulnerable code path appears to be reachable from the application's use of the package.
>
> **Output format** — write ALL findings directly to `sast/disclosure-results.md`:
>
> ```markdown
> # Information Disclosure & Dependency Analysis Results: [Project Name]
>
> ## Executive Summary
> - Debug/config issues: [N]
> - Admin & debug endpoints without auth: [N]
> - Subdomain takeover risks (CNAMEs needing verification): [N]
> - Dependency CVEs: [N] ([severity breakdown if available])
>
> ## Findings
>
> ### Debug & Configuration Issues
>
> #### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (line X)
> - **Issue**: [e.g., "DEBUG=True in production settings"]
> - **Severity**: High / Medium / Low
> - **Remediation**: [specific fix]
>
> ### Admin & Debug Endpoints
>
> #### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Route**: [the route path]
> - **Issue**: [e.g., "/actuator/env exposed without authentication"]
> - **Severity**: High / Medium / Low
> - **Auth check present**: Yes / No
> - **Remediation**: [specific fix]
>
> ### Subdomain Takeover
>
> #### [NEEDS VERIFICATION] Descriptive name
> - **File**: `path/to/file.ext` (line X)
> - **Subdomain**: `sub.example.com`
> - **CNAME target**: `something.github.io` (or other provider)
> - **Provider**: GitHub Pages / Heroku / S3 / etc.
> - **Severity if unclaimed**: Critical
> - **Verification**: Run `dig CNAME sub.example.com` and attempt to claim the target resource; if provider returns "not found", the subdomain is vulnerable
> - **Remediation**: Remove the CNAME record if the resource is deprovisioned; or re-provision the resource under your account
>
> ### Dependency CVEs
>
> #### [HIGH/MEDIUM/LOW] Package@version — CVE-XXXX-XXXXX
> - **Package**: `package-name@x.y.z`
> - **CVE**: CVE-XXXX-XXXXX
> - **Severity**: Critical / High / Medium / Low
> - **Fixed in**: `x.y.z+1`
> - **Description**: [brief description of the vulnerability]
> - **Reachability**: [Is the vulnerable function called from this codebase? Reachable = High; Unreachable = Info]
> - **Remediation**: `npm update package-name` / `pip install package==x.y.z+1` / etc.
>
> ### Not a Finding
>
> [Any items that were checked but confirmed safe — e.g., "DEBUG=False in production.env", "/swagger-ui behind BasicAuth middleware"]
> ```

---

## Important Reminders

- Read `sast/architecture.md` before starting — use it to identify the tech stack, package manager, deployment model, and any IaC (Terraform, Pulumi) that may contain DNS configuration.
- **Subdomain takeover = Critical** if the CNAME target is genuinely unclaimed — attacker inherits cookies, can bypass CORS, and can issue trusted content on the victim's subdomain. Flag all cloud-provider CNAME targets for manual verification even if you cannot confirm liveness from code alone.
- **Debug mode in production = Medium-High**. It commonly enables a web-accessible debugger (Werkzeug interactive debugger, Django Debug Toolbar) that allows arbitrary code execution — classify as High in that case.
- **Stack traces to client = Low-Medium**. They aid attackers in understanding the codebase but don't directly enable exploitation. Combine with other findings for impact.
- **Exposed `/actuator` without auth = High**. Spring Boot Actuator can expose environment variables (including secrets), heap dumps, thread dumps, and a `/shutdown` endpoint.
- **Dependency CVEs**: always assess reachability. An unreachable vulnerable code path is Info, not High. Note the specific function that is vulnerable and whether the application calls it.
- **This skill does NOT use Phase 2 batching** — all findings are written directly to `sast/disclosure-results.md` in one pass. Do not create intermediate recon or batch files.
- For dependency auditing: if the audit tool is not available in the environment, list package versions from the manifest and suggest running the audit as a follow-up. Do not skip this section.
- Commented-out credentials or internal hostnames in source code should be flagged under "Debug & Configuration Issues" with severity based on sensitivity.
