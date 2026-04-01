---
name: cs-auth
description: >-
  Detect authentication and session vulnerabilities (missing/broken auth, JWT
  flaws, session management, CSRF, CORS, OAuth/OIDC, SAML, clickjacking,
  account enumeration) using a three-phase approach: recon (find auth
  entry points and token handling), batched verify (check protections in
  parallel subagents, 3 candidates each), and merge. Requires
  sast/architecture.md. Outputs sast/auth-results.md.
---

# Authentication & Session Security Detection

You are performing a focused security assessment to find authentication and session vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find auth entry points and token/session handling), **batched verify** (check protections in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run cs-analysis first if it doesn't.

---

## What is Authentication & Session Security

Authentication and session vulnerabilities arise when an application fails to correctly verify who a user is, improperly manages the credentials or tokens that represent a session, or allows cross-origin or cross-site requests to act on behalf of an authenticated user without explicit consent.

The core pattern: *a user identity claim (token, session, cookie) is accepted without adequate verification, can be forged, or can be leveraged by a third party without the user's intent.*

### What Auth/Session IS

**1. Missing / Broken Authentication**
- Endpoints that handle sensitive data or privileged actions without any authentication middleware or decorator
- Admin functionality reachable without authentication (e.g., `/admin/` route with no login required)
- Authentication that can be bypassed by changing a header value (`X-Authenticated: true`), cookie value, or query parameter (`?admin=1`)
- Role check performed only on the client side; server trusts a user-supplied role claim

**2. JWT Vulnerabilities**
- `alg: none` attack: library configured to accept unsigned tokens (`verify_signature=False`, `algorithms=["none"]`, or missing algorithm check)
- Algorithm confusion: RS256 key pair where the public key is used as the HMAC secret for HS256 (attacker forges tokens with the public key)
- Weak or hardcoded secret: `jwt.encode(payload, "secret")`, `jwt.encode(payload, "changeme")`
- Missing claim validation: no check for `exp` (expiry), `iss` (issuer), or `aud` (audience) after signature verification
- JWT stored or transmitted in URL query parameters (logged in access logs, Referer headers)

**3. Session Management**
- Session fixation: session ID not rotated after successful login (attacker sets a known session ID pre-login, then takes it over)
- Session cookie missing security flags: `HttpOnly` absent (XSS can steal cookie), `Secure` absent (cookie sent over HTTP), `SameSite` absent or set to `None` without `Secure`
- Server-side session not invalidated on logout: only the cookie is cleared client-side; old session token remains valid on the server
- Session ID exposed in URLs: `PHPSESSID` or `jsessionid` in query strings (logged, leaked via Referer)

**4. CSRF (Cross-Site Request Forgery)**
- State-changing endpoints (POST, PUT, PATCH, DELETE) without CSRF token validation, `SameSite=Strict/Lax` cookie, or custom header check (`X-Requested-With`)
- APIs that accept `application/x-www-form-urlencoded` or `multipart/form-data` without CSRF protection: HTML forms can submit these cross-origin, bypassing CORS
- CSRF middleware disabled or exempted for specific routes without documented justification

**5. CORS Misconfiguration**
- `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` (browsers block this, but some frameworks mishandle it)
- `Origin` header reflected verbatim in `Access-Control-Allow-Origin` without allowlist validation — any origin can make credentialed requests
- `null` origin accepted with credentials: `Access-Control-Allow-Origin: null` + credentials
- Overly broad origin patterns: prefix match (`startsWith("https://example")`) allows `https://example.evil.com`

**6. OAuth / OIDC Vulnerabilities**
- Missing `state` parameter in authorization request (CSRF on the OAuth flow itself)
- Reused or predictable `state` value (not a CSPRNG value stored in session)
- `redirect_uri` validated by prefix match or substring match rather than exact match; attacker redirects the authorization code to a controlled URI
- Authorization code reuse not prevented (no one-time use enforcement)
- PKCE absent for public clients (native apps, SPAs), enabling authorization code interception
- Implicit flow (`response_type=token`): token in URL fragment, logged in browser history and access logs
- Tokens logged in application logs or stored insecurely
- Missing `nonce` in OIDC ID token validation (replay attacks)
- `iss` and `aud` claims not validated after signature verification

**7. SAML Vulnerabilities**
- XML Signature Wrapping (XSW): attacker wraps a valid signed element inside a crafted assertion; application reads the unsigned forged element
- XML comment injection in `NameID` or attribute values altering the parsed identity string
- Signature validation disabled or partial: `wantAssertionsSigned: false`, signature verification skipped in code, or only the response signature checked while assertion is unsigned

**8. Clickjacking**
- Sensitive pages (login, account settings, payment, admin) missing `X-Frame-Options: DENY` or `X-Frame-Options: SAMEORIGIN`
- No `Content-Security-Policy: frame-ancestors 'none'` or `frame-ancestors 'self'` directive
- Both protections absent means the page can be embedded in a cross-origin iframe and UI-redressed

**9. Account Enumeration & Timing Attacks**
- Different HTTP responses or error messages for "wrong password" vs. "account not found" — reveals account existence
- Password reset endpoint confirms whether an email address is registered: `"If that email is registered, you will receive a reset link"` vs. `"No account found"`
- Timing side-channel: bcrypt (or Argon2) only runs when the account exists; a fast response on unknown users vs. a slow response on known users reveals account existence
- No rate limiting or lockout on login, password reset, OTP verification, or MFA endpoints

### What Auth/Session is NOT

Do not flag these as vulnerabilities:

- **Properly implemented CSRF middleware on all routes**: Django's `CsrfViewMiddleware`, Spring Security CSRF protection, Laravel CSRF middleware — if applied globally and not exempted for sensitive routes, it is safe
- **JWT with explicit algorithm allowlist + all claims validated**: `jwt.decode(token, secret, algorithms=["HS256"])` + `exp`, `iss`, `aud` all checked — not vulnerable
- **Session with key rotation after login**: `request.session.cycle_key()` (Django), `req.session.regenerate()` (Express) — properly prevents fixation
- **CORS with an explicit validated allowlist**: origin checked against a hardcoded set of allowed origins before reflection — not vulnerable
- **OAuth with exact `redirect_uri` match + PKCE + `state` with CSPRNG + `nonce` + `iss`/`aud` validation** — properly implemented OAuth/OIDC
- **`SameSite=Strict` cookies for authenticated sessions**: provides robust CSRF protection without a separate token
- **`HttpOnly` + `Secure` + `SameSite=Strict` cookie flags all present**: properly configured session cookie

### Patterns That Prevent Auth/Session Vulnerabilities

**JWT — safe decode with algorithm allowlist and claim validation**
```
# Python — PyJWT
payload = jwt.decode(
    token,
    settings.SECRET_KEY,
    algorithms=["HS256"],
    options={"require": ["exp", "iss", "aud"]},
    audience="myapp",
    issuer="https://auth.myapp.com",
)

# Node.js — jsonwebtoken
jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256'],
  audience: 'myapp',
  issuer: 'https://auth.myapp.com',
});
```

**Session — rotate session ID after login, set cookie flags, invalidate on logout**
```
# Django — cycle_key after login
from django.contrib.auth import login
login(request, user)
request.session.cycle_key()

# Express — regenerate session after login
req.session.regenerate((err) => {
  req.session.userId = user.id;
});

# Session cookie settings (Express)
app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { httpOnly: true, secure: true, sameSite: 'strict' },
  resave: false,
  saveUninitialized: false,
}));

# Logout — flush server-side session (Django)
request.session.flush()
```

**CSRF — framework middleware enabled globally**
```
# Django — CsrfViewMiddleware in MIDDLEWARE (not removed)
MIDDLEWARE = [
    'django.middleware.csrf.CsrfViewMiddleware',
    ...
]

# Express — csurf middleware on all state-changing routes
const csrf = require('csurf');
app.use(csrf());
```

**CORS — explicit allowlist, no verbatim reflection**
```
# Node.js — validate origin against allowlist before reflecting
const ALLOWED_ORIGINS = ['https://app.example.com', 'https://admin.example.com'];
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  next();
});
```

**OAuth — state with CSPRNG, exact redirect_uri, PKCE, nonce**
```
# Python — generate state with secrets module, store in session
import secrets
state = secrets.token_urlsafe(32)
session['oauth_state'] = state
# ... on callback:
if request.args.get('state') != session.pop('oauth_state', None):
    abort(400)

# PKCE — generate code verifier and challenge
code_verifier = secrets.token_urlsafe(64)
code_challenge = base64url(sha256(code_verifier.encode()))
```

---

## Vulnerable vs. Secure Examples

### JWT — alg:none Attack (Python PyJWT)

```python
# VULNERABLE — accepts unsigned tokens
payload = jwt.decode(token, options={"verify_signature": False})

# VULNERABLE — no algorithm constraint
payload = jwt.decode(token, SECRET_KEY)  # older PyJWT versions default to accepting none

# SECURE
payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
```

### JWT — alg:none Attack (Node.js jsonwebtoken)

```javascript
// VULNERABLE — algorithms not specified; accepts "none"
const payload = jwt.verify(token, secret);

// SECURE
const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
```

### JWT — Weak / Hardcoded Secret

```python
# VULNERABLE
token = jwt.encode({"user_id": user.id}, "secret", algorithm="HS256")
token = jwt.encode({"user_id": user.id}, "changeme", algorithm="HS256")

# SECURE
import os
token = jwt.encode({"user_id": user.id, "exp": ...}, os.environ["JWT_SECRET"], algorithm="HS256")
```

### OAuth — Missing state Parameter (Python)

```python
# VULNERABLE — no state generated or validated
@app.route('/oauth/callback')
def oauth_callback():
    code = request.args.get('code')
    token = exchange_code(code)  # no CSRF check
    return redirect('/')

# SECURE
@app.route('/oauth/start')
def oauth_start():
    state = secrets.token_urlsafe(32)
    session['oauth_state'] = state
    return redirect(build_auth_url(state=state))

@app.route('/oauth/callback')
def oauth_callback():
    if request.args.get('state') != session.pop('oauth_state', None):
        abort(400, "Invalid state")
    code = request.args.get('code')
    token = exchange_code(code)
    return redirect('/')
```

### CORS — Reflected Origin (Node.js)

```javascript
// VULNERABLE — any origin reflected verbatim with credentials
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

// SECURE — allowlist validation
const ALLOWED_ORIGINS = ['https://app.example.com'];
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  next();
});
```

### Session Fixation (Django)

```python
# VULNERABLE — session not rotated after login
def login_view(request):
    user = authenticate(username=request.POST['username'], password=request.POST['password'])
    if user:
        request.session['user_id'] = user.id  # old session ID kept
        return redirect('/')

# SECURE
def login_view(request):
    user = authenticate(username=request.POST['username'], password=request.POST['password'])
    if user:
        login(request, user)       # sets session
        request.session.cycle_key()  # rotates session ID
        return redirect('/')
```

### Session Fixation (Express)

```javascript
// VULNERABLE — session ID not regenerated after login
app.post('/login', (req, res) => {
  const user = authenticate(req.body);
  if (user) {
    req.session.userId = user.id;  // keeps attacker-set session ID
    res.redirect('/');
  }
});

// SECURE
app.post('/login', (req, res) => {
  const user = authenticate(req.body);
  if (user) {
    req.session.regenerate((err) => {
      req.session.userId = user.id;
      res.redirect('/');
    });
  }
});
```

### Session Cookie — Missing Flags (Express)

```javascript
// VULNERABLE — no HttpOnly, Secure, or SameSite
app.use(session({ secret: 'abc', cookie: {} }));

// SECURE
app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { httpOnly: true, secure: true, sameSite: 'strict' },
  resave: false,
  saveUninitialized: false,
}));
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Auth Entry Points and Token Handling

Launch a subagent with the following instructions:

> **Goal**: Find every authentication-related location in the codebase that could harbour the vulnerabilities listed above. Write results to `sast/auth-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the framework, auth libraries, session store, and request flow.
>
> **What to search for per category**:
>
> **1. Missing / Broken Auth** — routes and endpoints without authentication:
> - Route definitions (Express `app.get/post`, Flask `@app.route`, Django `urlpatterns`, Rails `routes.rb`, Spring `@GetMapping/@PostMapping`) — look for routes that handle sensitive operations (admin, user data, payment, account settings) without a preceding auth middleware or decorator
> - Auth middleware/decorator usage: `@login_required`, `authenticate`, `requireAuth`, `@PreAuthorize`, `[Authorize]` — note any sensitive routes that lack these
> - Middleware ordering: check that auth middleware is applied globally or explicitly to sensitive route groups
>
> **2. JWT** — JWT creation and decode/verify calls:
> - `jwt.encode(...)` / `jwt.decode(...)` (PyJWT), `jwt.sign(...)` / `jwt.verify(...)` (jsonwebtoken), `JwtBuilder`/`Jwts.parser()` (Java), `JWT::decode`/`JWT.encode` (Ruby)
> - Check: algorithm specified? algorithm allowlist used? `exp`, `iss`, `aud` claims validated? token stored/transmitted in URL?
> - Look for `verify_signature=False`, `algorithms=["none"]`, missing `algorithms=` parameter, or missing claim checks
>
> **3. Session Management** — session configuration and lifecycle:
> - Session cookie configuration: search for `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_SAMESITE`, `cookie: { httpOnly`, `sameSite`, `secure`
> - Post-login session rotation: `cycle_key()`, `session.regenerate(`, `session.invalidate()` — note login handlers that do NOT call these
> - Logout handlers: `session.flush()`, `session.destroy()`, `invalidateHttpSession(true)` — note logouts that only clear the cookie without server-side invalidation
> - Session ID in URLs: `PHPSESSID`, `jsessionid`, `session_id` appearing in route definitions or redirect URLs
>
> **4. CSRF** — CSRF protection configuration:
> - CSRF middleware: `CsrfViewMiddleware`, `csrf()`, `@csrf_protect`, `_token` field, `csrfmiddlewaretoken` — check if applied globally or per-route
> - Routes decorated with `@csrf_exempt` or equivalent — note these for review
> - State-changing API endpoints (POST/PUT/PATCH/DELETE) that accept form-encoded or multipart content types without CSRF protection
>
> **5. CORS** — CORS configuration:
> - `Access-Control-Allow-Origin` header set in code or middleware configuration
> - CORS library configuration: `cors()` (Node), `CORS_ALLOWED_ORIGINS` / `CORS_ORIGIN_WHITELIST` (Django), `@CrossOrigin` (Spring)
> - Look for verbatim reflection of `Origin` header, `*` with credentials, or `null` origin acceptance
>
> **6. OAuth / OIDC** — authorization flow handlers:
> - OAuth callback route handlers (`/oauth/callback`, `/auth/callback`, `/callback`)
> - `state` parameter: generated? stored in session? validated on callback?
> - `redirect_uri` validation: exact match or prefix/substring?
> - PKCE: `code_verifier`/`code_challenge` present for public clients?
> - Token handling after callback: `nonce` checked? `iss` and `aud` validated?
>
> **7. SAML** — SAML assertion handling:
> - SAML callback/ACS endpoint handlers
> - `wantAssertionsSigned` configuration setting — check if `false`
> - Signature verification code — look for any early returns or skipped verification paths
> - `NameID` or attribute extraction — check if done before or after signature verification
>
> **8. Clickjacking** — frame protection headers:
> - Middleware that sets `X-Frame-Options` or `Content-Security-Policy` with `frame-ancestors`
> - Login, account settings, payment, admin pages — check if these are covered by the middleware
>
> **9. Account Enumeration** — login, registration, and password reset endpoints:
> - Error messages on login failure: do they distinguish "wrong password" from "no account"?
> - Password reset: does the response confirm email existence?
> - Rate limiting middleware on login/reset/OTP endpoints: `ratelimit`, `throttle`, `RateLimit`, `@Throttle`
> - Timing: bcrypt/Argon2 called only when account found (fast path for unknown users)?
>
> **Output format** — write to `sast/auth-recon.md`:
>
> ```markdown
> # Auth Recon: [Project Name]
>
> ## Summary
> Found [N] candidates: [N_auth] Missing/Broken Auth, [N_jwt] JWT, [N_session] Session, [N_csrf] CSRF, [N_cors] CORS, [N_oauth] OAuth/OIDC, [N_saml] SAML, [N_click] Clickjacking, [N_enum] Enumeration.
>
> ## Missing / Broken Auth Candidates
>
> ### 1. [Descriptive name — e.g., "Admin route without auth middleware"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: Missing/Broken Auth
> - **Endpoint / function**: [route or handler name]
> - **Concern**: [e.g., "POST /admin/users has no @login_required decorator"]
> - **Code snippet**:
>   ```
>   [relevant route definition or handler]
>   ```
>
> [Repeat for each candidate]
>
> ## JWT Candidates
> [Same format, numbered continuing from previous section]
>
> ## Session Management Candidates
> [Same format]
>
> ## CSRF Candidates
> [Same format]
>
> ## CORS Candidates
> [Same format]
>
> ## OAuth / OIDC Candidates
> [Same format]
>
> ## SAML Candidates
> [Same format]
>
> ## Clickjacking Candidates
> [Same format]
>
> ## Account Enumeration Candidates
> [Same format]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/auth-recon.md`. If the recon found **zero candidates** across all categories (all section counts are zero or sections are empty), **skip Phase 2 entirely**. Instead, write the following content to `sast/auth-results.md` and stop:

```markdown
# Auth Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate.

### Phase 2: Verify — Check Auth Protections (Batched)

After Phase 1 completes, read `sast/auth-recon.md` and collect all numbered candidates across all sections. Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies only its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/auth-recon.md` and count all numbered candidate sections across all category sections. Each numbered entry is one candidate.
2. Divide them into batches of up to 3. For example, 7 candidates → 3 batches (1-3, 4-6, 7).
3. For each batch, extract the full text of those candidate sections from the recon file, preserving their category label.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/auth-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned auth candidate, determine whether the vulnerability is present. Write results to `sast/auth-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving category label and original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand the framework, auth libraries, and request flow.
>
> **Verification questions per category**:
>
> **Missing / Broken Auth**: Is there an auth decorator/middleware applied to this route? Is it in the correct position in the middleware stack? Can it be bypassed by a header or param?
>
> **JWT**: Is the algorithm explicitly constrained to a safe allowlist? Are `exp`, `iss`, and `aud` all validated? Is the secret hardcoded or sourced from a secret store? Is the token ever placed in a URL?
>
> **Session**: Is `cycle_key()` / `session.regenerate()` called immediately after login? Are `HttpOnly`, `Secure`, and `SameSite` all set on the session cookie? Is `session.flush()` / `session.destroy()` called on logout (not just cookie clearing)?
>
> **CSRF**: Is CSRF middleware applied globally or to all state-changing routes? Are any state-changing routes exempted without justification? Do any POST APIs accept form-encoded or multipart without CSRF protection?
>
> **CORS**: Is the `Access-Control-Allow-Origin` value from an explicit validated allowlist or is the `Origin` header reflected verbatim? Is `*` used with credentials? Is `null` accepted?
>
> **OAuth / OIDC**: Is `state` generated with CSPRNG and stored in session? Is `redirect_uri` validated with exact match? Is PKCE used for public clients? Are `nonce`, `iss`, and `aud` validated?
>
> **SAML**: Is `wantAssertionsSigned` set to `true`? Is signature verification performed before reading any assertion data? Is `NameID` extraction protected against comment injection?
>
> **Clickjacking**: Is `X-Frame-Options` or `CSP frame-ancestors` set for this page? Does the middleware cover all sensitive pages?
>
> **Account Enumeration**: Do login/reset endpoints return identical responses for wrong password vs. unknown account? Is bcrypt/Argon2 always called (even for unknown accounts) to prevent timing side-channels? Is rate limiting applied?
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: The protection is absent or demonstrably bypassable.
> - **Likely Vulnerable**: The protection appears incomplete or inconsistently applied.
> - **Not Vulnerable**: The protection is correctly and completely implemented.
> - **Needs Manual Review**: Cannot determine the state of the protection from static analysis alone (e.g., middleware applied dynamically, or depends on runtime config).
>
> **Severity guidance** (use in the Impact field):
> - CORS credentialed reflected origin = Critical
> - JWT algorithm confusion (RS256→HS256) = Critical
> - Missing auth on admin endpoints = High-Critical
> - JWT alg:none or hardcoded secret = High
> - Session fixation = High
> - CSRF on state-changing endpoint = Medium-High
> - Account enumeration timing = Medium
> - Clickjacking on sensitive page = Low-Medium
>
> **Output format** — write to `sast/auth-batch-[N].md`:
>
> ```markdown
> # Auth Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [Missing/Broken Auth / JWT / Session / CSRF / CORS / OAuth-OIDC / SAML / Clickjacking / Enumeration]
> - **Severity**: [Critical / High / Medium / Low]
> - **Endpoint / function**: [route or function name]
> - **Issue**: [Specific vulnerability description]
> - **Evidence**: [Code or config that confirms the vulnerability]
> - **Impact**: [What an attacker can do]
> - **Remediation**: [Specific fix]
> - **Dynamic Test**:
>   ```
>   [curl command, JWT manipulation, or manual test steps]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [category]
> - **Severity**: [severity]
> - **Endpoint / function**: [route or function name]
> - **Issue**: [What appears incomplete or inconsistent]
> - **Concern**: [Why it may still be exploitable]
> - **Remediation**: [Specific fix]
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [category]
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "SameSite=Strict + HttpOnly + Secure all present" or "algorithm allowlist + all claims validated"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [category]
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why the protection state cannot be determined statically]
> - **Suggestion**: [What to verify at runtime or in config]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/auth-batch-*.md` file and merge them into a single `sast/auth-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/auth-batch-1.md`, `sast/auth-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them, preserving every field.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/auth-results.md` using this format:

```markdown
# Auth Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings by Category

### Missing / Broken Authentication
[All findings for this category, grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### JWT Vulnerabilities
[All JWT findings]

### Session Management
[All Session findings]

### CSRF
[All CSRF findings]

### CORS Misconfiguration
[All CORS findings]

### OAuth / OIDC
[All OAuth/OIDC findings]

### SAML
[All SAML findings]

### Clickjacking
[All Clickjacking findings]

### Account Enumeration & Timing
[All Enumeration findings]
```

5. After writing `sast/auth-results.md`, **delete all intermediate files**: `sast/auth-recon.md` and all `sast/auth-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text from the recon file, not the entire recon file.
- **Phase 1 is structural discovery**: find locations that could harbour auth vulnerabilities — do not attempt to determine exploitability in Phase 1.
- **Phase 2 is verification**: for each candidate, check whether the protection is present, complete, and correctly applied.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives in auth assessment can have severe consequences.
- **CORS with credentialed reflected origin = Critical severity**: this allows arbitrary origins to make authenticated requests on behalf of the user.
- **JWT algorithm confusion (RS256→HS256)** is Critical: an attacker can forge tokens using the public key, which is often public.
- **Missing auth on admin endpoints** is High-Critical: verify that auth middleware is both present AND applied in the correct position in the middleware stack.
- **Account enumeration timing**: even if error messages are identical, a timing difference (bcrypt only runs for found accounts) reveals account existence. Check that a constant-time path (dummy hash comparison) is used for unknown accounts.
- For SAML, always flag `wantAssertionsSigned: false` — this alone makes the implementation vulnerable to XSW regardless of other settings.
- For OAuth, a `state` parameter that is not validated on the callback is equivalent to having no `state` at all — both are CSRF on the auth flow.
- Session fixation is often missed: check that `cycle_key()` or `session.regenerate()` is called immediately after setting the authenticated user, not just anywhere during the request.
- Clean up intermediate files: delete `sast/auth-recon.md` and all `sast/auth-batch-*.md` files after `sast/auth-results.md` is written.
