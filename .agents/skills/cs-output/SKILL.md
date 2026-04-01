---
name: cs-output
description: >-
  Detect output encoding vulnerabilities (XSS, open redirect, host header
  injection) using a three-phase approach: recon (find unescaped output sinks
  and redirect handlers), batched verify (taint analysis in parallel subagents,
  3 sites each), and merge. Requires sast/architecture.md. Outputs
  sast/output-results.md.
---

# Output & Redirect Vulnerability Detection

You are performing a focused security assessment to find output encoding vulnerabilities (XSS, open redirect, and host header injection) in a codebase. This skill uses a three-phase approach with subagents: **recon** (find unescaped output sinks and redirect handlers), **batched verify** (taint analysis in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Output & Redirect Injection

Output vulnerabilities occur when user-supplied data is written to a response without proper encoding or when user-supplied URLs are used to redirect users without validation. This allows attackers to execute arbitrary scripts in the victim's browser (XSS), redirect users to attacker-controlled sites (open redirect), or manipulate request routing by injecting into the Host header.

The core pattern: *unvalidated, unencoded user input reaches an output sink, redirect call, or Host-derived URL construction.*

### What XSS IS

- Server-side template no-escape markers used with user-supplied data: `{{ val | safe }}`, `{{ val | raw }}`, `{!! val !!}`, `{{{ val }}}`, `<%== val %>`, `html_safe`, `<%- val %>`, `th:utext`, `template.HTML(val)`, `bypassSecurityTrustHtml()`, `[innerHTML]` binding
- DOM sinks assigned user-controlled data: `innerHTML =`, `outerHTML =`, `document.write()`, `document.writeln()`, `insertAdjacentHTML()`, `eval()`, `setTimeout(string)`, `setInterval(string)`, `new Function(string)()`
- Framework-specific sinks: React `dangerouslySetInnerHTML`, Vue `v-html`, jQuery `.html(val)`, `.append(htmlString)`
- Stored XSS: user-supplied data written to the database and later output through an unescaped sink
- Rich-text fields with no sanitiser, or an overly permissive allowlist (e.g., `style` attribute allowed = CSS injection / data exfiltration)

### What Open Redirect IS

- Redirect destination taken from user input without validation: `redirect(request.args.get('next'))`, `res.redirect(req.query.url)`, `header("Location: " . $_GET['redirect'])`
- Same-origin check absent or bypassable: `return redirect(url)` where url is user-supplied and not verified as relative or same-origin
- OAuth flow abuse: open redirect on a trusted domain used to steal the authorization code (`https://trusted.com/redirect?to=http://evil.com`)

### What Host Header Injection IS

- Password-reset emails constructed using `request.host` or the raw `Host` header to build the reset URL
- Cache poisoning via an injected Host header that reaches a cached response
- Internal routing or link generation that trusts `X-Forwarded-Host` without validation against a fixed config value

### What XSS / Open Redirect / Host Header Injection is NOT

Do not flag these as vulnerabilities:

- **Auto-escaped template variables**: `{{ val }}` in Jinja2/Django/Twig/Handlebars, `<%= val %>` in ERB — these are escaped by default
- **`textContent =`** instead of `innerHTML`: safe assignment, no HTML parsed
- **`DOMPurify.sanitize(val)`** before `innerHTML`: sanitisation makes the sink safe
- **Redirect to allowlisted URLs only**: no open redirect if the destination is validated against a fixed set of permitted targets
- **Host validated against config**: `settings.ALLOWED_HOSTS` (Django) or equivalent — not injectable
- **IDOR via URL parameter**: Changing `?id=1` to `?id=2` — that is Insecure Direct Object Reference, a separate class

### Patterns That Prevent These Vulnerabilities

**XSS prevention**:
```
# Framework auto-escaping (safe — do not flag)
{{ user_value }}        # Jinja2, Django, Twig
<%= user_value %>       # ERB (Rails)

# DOM: use textContent instead of innerHTML
element.textContent = userInput;   // safe

# Rich text: sanitise before inserting
element.innerHTML = DOMPurify.sanitize(userInput);   // safe

# CSP with nonce as defence-in-depth
Content-Security-Policy: script-src 'nonce-{random}'
```

**Open redirect prevention**:
```python
# Python — validate redirect is relative or matches trusted domain
from urllib.parse import urlparse

ALLOWED_HOSTS = {'example.com', 'app.example.com'}

def safe_redirect(url):
    parsed = urlparse(url)
    if parsed.scheme and parsed.netloc not in ALLOWED_HOSTS:
        return redirect('/')
    return redirect(url)
```

```javascript
// Node.js — allowlist check
const ALLOWED_REDIRECT = new Set(['/dashboard', '/profile', '/home']);
const next = req.query.next;
res.redirect(ALLOWED_REDIRECT.has(next) ? next : '/');
```

**Host header prevention**:
```python
# Django — always use ALLOWED_HOSTS, construct URLs from settings
from django.conf import settings
reset_url = f"https://{settings.SITE_DOMAIN}/reset/{token}"  # safe — config, not request

# Never do:
reset_url = f"https://{request.get_host()}/reset/{token}"    # vulnerable
```

---

## Vulnerable vs. Secure Examples

### XSS — Python Jinja2 (server-side template, `| safe` bypass)

```python
# VULNERABLE: | safe disables auto-escaping, user input rendered as raw HTML
@app.route('/greet')
def greet():
    name = request.args.get('name', '')
    return render_template_string("<div>Hello, {{ name | safe }}</div>", name=name)

# SECURE: auto-escaping (default) — no | safe
@app.route('/greet')
def greet():
    name = request.args.get('name', '')
    return render_template_string("<div>Hello, {{ name }}</div>", name=name)
```

### XSS — Node.js (raw HTML concatenation)

```javascript
// VULNERABLE: user input concatenated directly into HTML response
app.get('/search', (req, res) => {
  const query = req.query.q;
  res.send(`<div>Results for: ${query}</div>`);
});

// SECURE: escape HTML before inserting
const escapeHtml = require('escape-html');
app.get('/search', (req, res) => {
  const query = escapeHtml(req.query.q);
  res.send(`<div>Results for: ${query}</div>`);
});
```

### XSS — React `dangerouslySetInnerHTML`

```jsx
// VULNERABLE: user-controlled content set via dangerouslySetInnerHTML
function Comment({ text }) {
  return <div dangerouslySetInnerHTML={{ __html: text }} />;
}

// SECURE: render as text, or sanitise with DOMPurify for rich text
function Comment({ text }) {
  return <div>{text}</div>;
  // or for rich text:
  // return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(text) }} />;
}
```

### XSS — Vue `v-html`

```html
<!-- VULNERABLE: v-html bypasses Vue's escaping -->
<template>
  <div v-html="userComment"></div>
</template>

<!-- SECURE: use text interpolation -->
<template>
  <div>{{ userComment }}</div>
</template>
```

### XSS — DOM sink (`innerHTML`)

```javascript
// VULNERABLE: user-controlled data assigned to innerHTML
const msg = new URLSearchParams(location.search).get('msg');
document.getElementById('output').innerHTML = msg;

// SECURE: use textContent
document.getElementById('output').textContent = msg;
```

### Open Redirect — Flask

```python
# VULNERABLE: redirect destination taken directly from query param
@app.route('/login')
def login():
    next_url = request.args.get('next', '/')
    # ... authenticate ...
    return redirect(next_url)

# SECURE: validate next_url is relative or same-origin
from urllib.parse import urlparse

@app.route('/login')
def login():
    next_url = request.args.get('next', '/')
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc:
        next_url = '/'   # reject absolute URLs
    return redirect(next_url)
```

### Open Redirect — Express (Node.js)

```javascript
// VULNERABLE
app.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

// SECURE: allowlist of permitted destinations
const ALLOWED = ['https://partner.example.com', 'https://docs.example.com'];
app.get('/redirect', (req, res) => {
  const dest = req.query.url;
  if (!ALLOWED.includes(dest)) return res.status(400).send('Invalid redirect');
  res.redirect(dest);
});
```

### Open Redirect — Django

```python
# VULNERABLE: no validation on 'next' parameter
from django.shortcuts import redirect

def login_view(request):
    next_url = request.GET.get('next', '/')
    # ... authenticate ...
    return redirect(next_url)

# SECURE: use Django's url_has_allowed_host_and_scheme
from django.utils.http import url_has_allowed_host_and_scheme

def login_view(request):
    next_url = request.GET.get('next', '/')
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        next_url = '/'
    return redirect(next_url)
```

### Host Header Injection — Django password reset

```python
# VULNERABLE: reset URL built from request Host header (attacker can spoof)
def send_password_reset(user, request):
    reset_token = generate_token(user)
    reset_url = f"https://{request.get_host()}/reset/{reset_token}"
    send_email(user.email, "Reset your password", reset_url)

# SECURE: use settings.SITE_DOMAIN from config
from django.conf import settings

def send_password_reset(user, request):
    reset_token = generate_token(user)
    reset_url = f"https://{settings.SITE_DOMAIN}/reset/{reset_token}"
    send_email(user.email, "Reset your password", reset_url)
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Unescaped Output Sinks and Redirect Handlers

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where user-supplied data could reach an unescaped output sink, an unvalidated redirect, or a Host-header-derived URL construction. Write results to `sast/output-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, template engine, frontend framework, and HTTP handling patterns.
>
> **What to search for**:
>
> **1. XSS Sinks — server-side template no-escape markers**:
>    - `| safe`, `| raw` (Jinja2, Django, Twig)
>    - `{!! val !!}` (Laravel Blade)
>    - `{{{ val }}}` (older Handlebars triple-stache)
>    - `html_safe` method call (Rails)
>    - `<%== val %>` or `<%- val %>` (Ruby ERB / EJS)
>    - `th:utext` (Thymeleaf)
>    - `template.HTML(val)` cast (Go html/template)
>    - `bypassSecurityTrustHtml()` (Angular DomSanitizer)
>    - `[innerHTML]="expr"` (Angular property binding)
>    - Direct `res.send('<div>' + var + '</div>')` / `res.write` with concatenated HTML
>
> **2. DOM Sinks — client-side JavaScript**:
>    - `element.innerHTML =`
>    - `element.outerHTML =`
>    - `document.write(` / `document.writeln(`
>    - `insertAdjacentHTML(`
>    - `eval(`
>    - `setTimeout(` or `setInterval(` with a string argument (not a function)
>    - `new Function(` with a string argument
>
> **3. Framework-specific sinks**:
>    - `dangerouslySetInnerHTML` (React)
>    - `v-html="` (Vue)
>    - `$.html(` / `.html(` or `.append(` with a string variable (jQuery)
>
> **4. Redirect handlers using user-supplied URL**:
>    - `redirect(request.args.get(` / `redirect(request.GET.get(` / `redirect(request.form.get(`
>    - `res.redirect(req.query.` / `res.redirect(req.body.` / `res.redirect(req.params.`
>    - `header("Location: " . $_GET[` / `header("Location: " . $_POST[` (PHP)
>    - Any `redirect(` / `return redirect(` / `HttpResponseRedirect(` where the argument is a variable
>
> **5. Host header used to construct URLs**:
>    - `request.get_host()` / `request.host` / `request.META['HTTP_HOST']`
>    - `req.headers['host']` / `req.hostname`
>    - `$_SERVER['HTTP_HOST']` (PHP)
>    - `X-Forwarded-Host` header read in application code
>    - Any of the above used in string construction for emails, links, or cache keys
>
> **Output format** — write to `sast/output-recon.md`:
>
> ```markdown
> # Output Recon: [Project Name]
>
> ## Summary
> Found [N] locations across XSS Sinks, DOM Sinks, Redirect Handlers, and Host Header Usage.
>
> ## XSS Sinks (Server-Side)
>
> ### 1. [Descriptive name — e.g., "| safe in user bio template"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Sink type**: [| safe / html_safe / {!! !!} / th:utext / res.send concat / etc.]
> - **Variable(s) at sink**: `var_name` — [brief note on apparent origin]
> - **Code snippet**:
>   ```
>   [the sink expression in context]
>   ```
>
> ## DOM Sinks (Client-Side)
>
> ### N. [Descriptive name — e.g., "innerHTML assigned from URL param"]
> - **File**: `path/to/file.js` (lines X-Y)
> - **Sink type**: [innerHTML / document.write / eval / etc.]
> - **Variable(s) at sink**: `var_name`
> - **Code snippet**:
>   ```
>   [the sink assignment]
>   ```
>
> ## Redirect Handlers
>
> ### N. [Descriptive name — e.g., "Login 'next' param redirect"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [route]
> - **Redirect call**: [redirect() / res.redirect() / header(Location) / etc.]
> - **User-supplied variable**: `var_name`
> - **Code snippet**:
>   ```
>   [the redirect call]
>   ```
>
> ## Host Header Usage
>
> ### N. [Descriptive name — e.g., "Password reset URL from request.get_host()"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name]
> - **Header read**: [request.get_host() / req.hostname / etc.]
> - **Usage**: [URL construction / email link / cache key / etc.]
> - **Code snippet**:
>   ```
>   [the header read and usage]
>   ```
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/output-recon.md`. If the recon found **zero candidates** across all four sections (the summary reports "Found 0" or all sections are empty), **skip Phase 2 entirely**. Instead, write the following content to `sast/output-results.md` and stop:

```markdown
# Output & Redirect Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate.

### Phase 2: Verify — Taint Analysis (Batched)

After Phase 1 completes, read `sast/output-recon.md` and collect all numbered candidates across all sections (XSS Sinks, DOM Sinks, Redirect Handlers, Host Header Usage). Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent traces user input only for its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/output-recon.md` and count all numbered candidates across all sub-sections.
2. Divide them into batches of up to 3. For example, 7 candidates → 3 batches (3+3+1).
3. For each batch, extract the full text of those candidate sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/output-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate, determine whether user-supplied data reaches the output sink or redirect, and whether it is properly encoded / validated. Write results to `sast/output-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand request entry points, middleware, template engines, and data flow.
>
> **Taint analysis — trace the variable at the sink backwards to its origin**:
>
> 1. **Direct user input** reaching the sink with no encoding/validation:
>    - HTTP params: `request.GET.get(...)`, `req.query.x`, `params[:x]`, `$_GET['x']`
>    - Request body / form: `request.POST.get(...)`, `req.body.x`, `$_POST['x']`
>    - URL path params: `request.path_params['id']`, `req.params.id`
>    - Headers and cookies: `request.headers.get(...)`, `req.cookies.x`
>    - For DOM sinks: `location.search`, `location.hash`, `document.referrer`, `postMessage` data
>
> 2. **Indirect user input** — variable derived from user input through intermediate assignments, helper calls, or DB reads originally populated from user input (stored XSS). Trace the full chain.
>
> 3. **Mitigations that make the sink safe**:
>    - For XSS: framework default auto-escaping on the output variable (only flagged sinks with explicit no-escape markers); `DOMPurify.sanitize()` before DOM sink; `textContent` instead of `innerHTML`
>    - For open redirect: same-origin check with `urlparse`; allowlist of permitted redirect targets; Django's `url_has_allowed_host_and_scheme`
>    - For Host header: URL constructed from settings/config rather than request header; `ALLOWED_HOSTS` enforced by framework
>
> **Note on stored XSS**: If the variable at the sink is read from a database, trace back to where it was stored. If it was stored from user input without server-side sanitisation, classify as Stored XSS (typically higher severity).
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably reaches the unescaped sink / unvalidated redirect / host-derived URL with no effective mitigation.
> - **Likely Vulnerable**: User input probably reaches the sink (indirect flow or stored path) or only weak/bypassable mitigation is present.
> - **Not Vulnerable**: The variable is server-side only, OR proper escaping/validation is in place.
> - **Needs Manual Review**: Cannot determine the variable's origin with confidence (opaque helpers, external libraries, complex flows).
>
> **Output format** — write to `sast/output-batch-[N].md`:
>
> ```markdown
> # Output Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [XSS — Reflected / XSS — Stored / XSS — DOM / Open Redirect / Host Header Injection]
> - **Issue**: [e.g., "HTTP query param `name` flows into Jinja2 | safe without encoding"]
> - **Taint trace**: [Step-by-step from entry point to the sink]
> - **Impact**: [What an attacker can do — steal session cookies, redirect to phishing page, poison reset email, etc.]
> - **Remediation**: [Remove | safe and rely on auto-escaping; use textContent; DOMPurify; redirect allowlist; construct URL from config]
> - **Dynamic Test**:
>   ```
>   [Payload or curl command. For XSS: show the injected string and expected browser behaviour.
>    Example: GET /greet?name=<script>alert(1)</script> — expect alert if vulnerable]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [XSS / Open Redirect / Host Header Injection]
> - **Issue**: [Indirect flow or weak mitigation]
> - **Taint trace**: [Best-effort trace; mark uncertain steps]
> - **Concern**: [Why it remains a risk]
> - **Remediation**: [Specific fix]
> - **Dynamic Test**:
>   ```
>   [payload to attempt]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "auto-escaping active" or "redirect validated against allowlist"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why origin could not be determined]
> - **Suggestion**: [What to trace manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/output-batch-*.md` file and merge them into a single `sast/output-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/output-batch-1.md`, `sast/output-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/output-results.md` using this format:

```markdown
# Output & Redirect Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### XSS Vulnerabilities

[All XSS findings — VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### Open Redirect Vulnerabilities

[All open redirect findings, same ordering.]

### Host Header Injection

[All host header findings, same ordering.]
```

5. After writing `sast/output-results.md`, **delete all intermediate files** (`sast/output-recon.md` and all `sast/output-batch-*.md` files).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent.
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text, not the entire recon file.
- **Stored XSS is High severity**: trace from DB write to template output. A variable read from the DB at an unescaped sink is a finding if that column was ever populated from user input.
- **Reflected/DOM XSS is Medium severity** by default; escalate to High if it bypasses CSP or affects authenticated users.
- **Open redirect in OAuth flow is High** (can be chained to authorization code theft via `redirect_uri` confusion).
- **Credentialed CORS misconfiguration + open redirect = Critical chain**: flag this combination explicitly if found.
- **Host Header Injection to password reset = High** (account takeover via reset link poisoning).
- Second-order (stored) XSS: trace from the DB storage call to the template output. They may be in completely different files or services.
- Do not flag auto-escaped template variables as XSS. Only flag sinks with explicit no-escape markers (`| safe`, `html_safe`, `{!! !!}`, `th:utext`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML =`, etc.).
- `textContent =` is safe — do not flag it as a DOM XSS sink.
- Rich-text fields with an overly permissive sanitiser allowlist (e.g., `style` attribute permitted) can enable CSS exfiltration — flag as Medium.
- Clean up intermediate files: delete `sast/output-recon.md` and all `sast/output-batch-*.md` files after the final `sast/output-results.md` is written.
