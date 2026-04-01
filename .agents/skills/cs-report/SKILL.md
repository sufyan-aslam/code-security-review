---
name: cs-report
description: >-
  Consolidate all code security review findings from the sast/ folder into a
  single final report ranked by severity and confidentiality impact. Reads all
  *-results.md files and produces sast/final-report.md. Run after all
  vulnerability detection skills complete. Use when asked to generate a final
  report, consolidate findings, or summarise security results.
---

# Final Security Report Generation

You are consolidating all completed code security review vulnerability scan results into a single prioritized security report.

**Prerequisites**: At least one `sast/*-results.md` file must exist. Run the vulnerability detection skills first if they don't.

---

## What to Include

Only include findings with these classifications from each result file:
- `[VULNERABLE]`
- `[LIKELY VULNERABLE]`

Exclude `[NOT VULNERABLE]` and `[NEEDS MANUAL REVIEW]` findings from the main report body (count them only in the summary).

---

## Severity Ranking

Assign each finding a severity tier — **Critical**, **High**, **Medium**, or **Low** — using the table below as your baseline. Adjust up or down based on context (e.g., an IDOR that exposes financial records is High, not Medium).

| Vulnerability Class | Default Severity |
|---------------------|------------------|
| RCE via command injection, eval, or unsafe deserialization | Critical |
| SSTI (Server-Side Template Injection) | Critical |
| SQLi on authentication endpoints | Critical |
| JWT algorithm confusion (alg:none, RS256→HS256) | Critical |
| File upload leading to code execution (webshell) | Critical |
| Hardcoded cloud credentials or private keys in source | Critical |
| SQLi with full data extraction capability | High–Critical |
| SSRF reaching cloud metadata endpoints (e.g., 169.254.169.254) | High–Critical |
| XXE with file read or internal SSRF | High–Critical |
| GraphQL injection (user-controlled operation document enabling unauthorized fields or gateway abuse) | High–Critical |
| Missing authentication on sensitive endpoints | High–Critical |
| OAuth token theft or authorization code interception | High–Critical |
| SAML signature bypass or XML wrapping attack | High–Critical |
| SSRF reaching internal services | High |
| XSS (stored/persistent) | High |
| IDOR on PII, financial, or health data | High |
| Path traversal reading sensitive or config files | High |
| Prototype pollution leading to RCE or privilege escalation | High |
| Insecure deserialization (non-RCE, e.g., object injection) | High |
| JWT with missing or bypassable claim validation | Medium–High |
| CSRF on sensitive state-changing actions | Medium–High |
| Race condition on financial or privilege operations | Medium–High |
| OAuth PKCE missing on public clients | Medium–High |
| Mass assignment of privileged or sensitive fields | Medium–High |
| XSS (reflected or DOM) | Medium |
| IDOR on non-sensitive data | Medium |
| Open redirect | Medium |
| Business logic flaws (price manipulation, workflow bypass) | Medium |
| Missing nonce in OIDC flows | Medium |
| ReDoS in authentication or request-handling middleware | Medium |
| Clickjacking (missing X-Frame-Options / CSP frame-ancestors) | Low |
| Missing security headers (HSTS, X-Content-Type-Options, etc.) | Low |
| Information disclosure (stack traces, version banners, debug output) | Low |
| Subdomain takeover (unclaimed external service) | Low |
| Weak cryptographic algorithms not applied to sensitive data | Low |
| Debug endpoints or admin interfaces left enabled | Info |
| Verbose error messages leaking internal paths or schema | Info |
| Dependency CVEs in code paths that are unreachable | Info |

**Confidentiality as a tiebreaker**: When two findings share the same baseline severity, rank higher the one with greater confidentiality impact — i.e., the greater its potential to expose sensitive user data, credentials, or system internals.

---

## Execution

Perform all steps in-session (no subagents needed).

### Step 1: Discover result files

Check which of these files exist in `sast/`:
- `injection-results.md`
- `auth-results.md`
- `access-control-results.md`
- `output-results.md`
- `files-results.md`
- `network-results.md`
- `crypto-results.md`
- `availability-results.md`
- `disclosure-results.md`
- `api-results.md`
- `platform-results.md`

Also read `sast/architecture.md` if it exists (use it for the project name and context when writing severity rationale).

### Step 2: Read and extract findings

Read each existing result file. For every finding classified as `[VULNERABLE]` or `[LIKELY VULNERABLE]`, extract:
- Finding title
- Vulnerability type (derived from the source file)
- File / endpoint affected
- Issue description
- Impact description
- Proof / code path
- Remediation
- Dynamic test steps (if present)

### Step 3: Score and sort

Assign each finding a severity level (Critical / High / Medium / Low / Info) using the table above. Sort all findings:

1. Critical first, then High, Medium, Low, Info
2. Within each tier, sort by confidentiality impact (highest first)

### Step 4: Write `sast/final-report.md`

Use exactly this output format:

---

```markdown
# Security Assessment Final Report

**Project**: [name from architecture.md, or infer from codebase]
**Generated**: [current date]
**Scans completed**: [comma-separated list of scan types that had result files]

---

## Executive Summary

| Severity | Count |
|----------|-------|
| Critical | N |
| High     | N |
| Medium   | N |
| Low      | N |
| Info     | N |
| **Total confirmed findings** | **N** |

Scans with no confirmed vulnerabilities: [list]
Findings requiring manual review: N (see individual result files for details)

---

## Vulnerability Index

| # | Title | Type | Severity | Endpoint / File |
|---|-------|------|----------|----------------|
| 1 | ... | RCE | Critical | `POST /api/exec` |
| 2 | ... | SQLi | High | `GET /api/users` |

---

## Findings

### Critical

#### [Finding Title] — [Vuln Type]

- **Source scan**: `sast/[type]-results.md`
- **Classification**: Vulnerable *(or "Likely Vulnerable")*
- **Endpoint / File**: ...
- **Severity rationale**: [1–2 sentences explaining why this is Critical, with focus on confidentiality and integrity impact]
- **Issue**: ...
- **Impact**: ...
- **Proof**:
  ```
  [code path or evidence from original finding]
  ```
- **Remediation**: ...
- **Dynamic Test**:
  ```
  [curl command or step-by-step test instructions from original finding]
  ```

---

### High

[Same structure as Critical section]

---

### Medium

[Same structure]

---

### Low

[Same structure]

---

### Info

[Same structure]

---

## Appendix: Scan Coverage

| Scan | Result File | Status |
|------|-------------|--------|
| Injection | `sast/injection-results.md` | Completed / Not run |
| Authentication | `sast/auth-results.md` | Completed / Not run |
| Access Control | `sast/access-control-results.md` | Completed / Not run |
| Output Encoding | `sast/output-results.md` | Completed / Not run |
| File Handling | `sast/files-results.md` | Completed / Not run |
| Network Security | `sast/network-results.md` | Completed / Not run |
| Cryptography | `sast/crypto-results.md` | Completed / Not run |
| Availability | `sast/availability-results.md` | Completed / Not run |
| Information Disclosure | `sast/disclosure-results.md` | Completed / Not run |
| API Security | `sast/api-results.md` | Completed / Not run |
| Platform Security | `sast/platform-results.md` | Completed / Not run |
```

---

## Important Reminders

- Include ONLY `[VULNERABLE]` and `[LIKELY VULNERABLE]` findings in the Findings section.
- Mark `[LIKELY VULNERABLE]` findings clearly: append **⚠ Likely Vulnerable** after the finding title.
- Preserve all details from the original findings — do not summarize or truncate Proof, Remediation, or Dynamic Test sections.
- If `sast/architecture.md` exists, use it to enrich the severity rationale with application-specific context (e.g., "this endpoint handles payment data, making confidentiality impact Critical").
- Omit severity sections entirely (e.g., the `### Low` heading) if no findings fall in that tier.
