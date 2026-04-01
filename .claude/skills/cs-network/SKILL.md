---
name: cs-network
description: >-
  Detect network-layer vulnerabilities (SSRF and HTTP request smuggling) using
  a two-phase approach for SSRF (recon + verify) and a configuration-analysis
  phase for smuggling. Requires sast/architecture.md. Outputs
  sast/network-results.md.
---

# Network Vulnerability Detection

You are performing a focused security assessment to find network-layer vulnerabilities (SSRF and HTTP request smuggling) in a codebase. This skill uses a three-phase approach with subagents: **recon** (find outbound HTTP calls with user-controlled URLs and proxy infrastructure), **batched verify** (SSRF taint analysis in parallel batches of 3, plus smuggling config analysis), and **merge** (consolidate into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is SSRF and HTTP Request Smuggling

**SSRF (Server-Side Request Forgery)** occurs when user-supplied input controls the URL, hostname, or IP of an outbound HTTP request made by the server. This allows attackers to probe internal services, reach cloud metadata endpoints, or exfiltrate data via protocol handler abuse — all using the server as a proxy.

**HTTP Request Smuggling** occurs when a frontend proxy and backend origin server disagree on how to frame HTTP request bodies (Content-Length vs. Transfer-Encoding), allowing an attacker to prefix a hidden request to the backend that is processed in the context of a subsequent victim's request.

The core patterns:
- SSRF: *user-supplied URL or hostname reaches an outbound HTTP client call without scheme/IP validation.*
- Smuggling: *frontend and backend use different body-framing rules on the same persistent connection.*

### What SSRF IS

- User-controlled URL/hostname/IP passed to outbound HTTP client: `requests.get(user_url)`, `axios.get(req.body.url)`, `curl($url)`, `fetch(userUrl)`, `urllib.urlopen(user_input)`
- Webhook registration endpoints, URL preview/screenshot features, import-from-URL, PDF/HTML renderer (wkhtmltopdf, Puppeteer, Playwright) serving user-supplied URLs
- DNS lookup calls with user-supplied hostname where the result is then used in a connection
- `allow_redirects=True` (default in Python `requests`) on a URL that comes from user input — open redirect on a trusted domain can chain to SSRF against an internal IP
- DNS Rebinding: URL is validated against a safe IP on first resolution; attacker's DNS then returns an internal IP on the second lookup (short TTL). Fix requires resolve-once-pin-connect pattern
- Protocol handler abuse: `file://`, `gopher://`, `dict://`, `ftp://` — only `http` and `https` should be permitted schemes
- Cloud metadata endpoints reachable: `169.254.169.254/latest/meta-data/` (AWS), `metadata.google.internal` (GCP), `169.254.169.254/metadata/` (Azure)
- Bypass techniques to be aware of during verification: decimal IP (`2130706433` = `127.0.0.1`), hex (`0x7f000001`), octal (`0177.0.0.1`), IPv6 (`[::1]`), URL auth confusion (`http://evil.com@169.254.169.254/`)

### What SSRF IS NOT

Do not flag these as SSRF:

- Outbound requests to hardcoded URLs with no user input in the URL or hostname
- DNS lookup of internal hostnames controlled entirely by application config (not user input)
- User input that only controls a query parameter appended to a fixed, validated base URL: `requests.get(f"https://api.example.com/v1/data?id={user_id}")` — the scheme and host are fixed

### What HTTP Request Smuggling IS

- Frontend proxy and backend origin disagree on body framing: CL.TE (frontend uses Content-Length, backend uses Transfer-Encoding), TE.CL, or TE.TE (both use Transfer-Encoding but one can be confused by a deformed header)
- Proxy that strips or ignores `Transfer-Encoding` headers from the client before forwarding
- Mismatched HTTP versions between proxy and origin on a persistent connection (HTTP/1.1 chunked to HTTP/1.0 backend)
- Infrastructure configuration showing nginx/HAProxy/Cloudflare/ALB forwarding to an origin over keepalive connections with no explicit body-framing normalisation

### Patterns That Prevent These Vulnerabilities

**SSRF prevention — scheme + IP validation**:
```python
# Python — resolve once, validate resolved IP, connect to pinned IP
import socket
import ipaddress
import requests

PRIVATE_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),  # link-local (cloud metadata)
    ipaddress.ip_network('::1/128'),
]

def is_private_ip(ip_str):
    ip = ipaddress.ip_address(ip_str)
    return any(ip in net for net in PRIVATE_RANGES)

def safe_fetch(user_url):
    from urllib.parse import urlparse
    parsed = urlparse(user_url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError("Only http/https allowed")
    ip = socket.gethostbyname(parsed.hostname)   # resolve ONCE
    if is_private_ip(ip):
        raise ValueError("Private/internal IP not allowed")
    # Connect to resolved IP directly (pin), set Host header to original hostname
    safe_url = user_url.replace(parsed.hostname, ip, 1)
    return requests.get(safe_url, headers={'Host': parsed.hostname},
                        allow_redirects=False)  # disable redirect following
```

```javascript
// Node.js — scheme allowlist + IP block
const dns = require('dns').promises;
const ipaddr = require('ipaddr.js');
const axios = require('axios');

async function safeFetch(userUrl) {
  const url = new URL(userUrl);
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Only http/https allowed');
  }
  const { address } = await dns.lookup(url.hostname);
  const ip = ipaddr.parse(address);
  if (ip.range() !== 'unicast') {
    throw new Error('Private/internal IP not allowed');
  }
  return axios.get(userUrl, { maxRedirects: 0 });
}
```

**HTTP Request Smuggling prevention**:
```nginx
# nginx — normalize body framing: reject requests with both CL and TE
# and use HTTP/2 or HTTP/1.1 with explicit chunked handling end-to-end
proxy_http_version 1.1;
proxy_set_header Connection "";   # close hop-by-hop headers
# Use HTTP/2 end-to-end where possible to eliminate smuggling surface
```

---

## Vulnerable vs. Secure Examples

### SSRF — Python `requests.get` with user URL (direct)

```python
# VULNERABLE: user-controlled URL passed directly to requests.get
@app.route('/preview')
def preview():
    url = request.args.get('url')
    resp = requests.get(url)   # attacker can reach 169.254.169.254/latest/meta-data/
    return resp.text

# SECURE: scheme allowlist + resolve-once + private IP check + disable redirects
@app.route('/preview')
def preview():
    url = request.args.get('url')
    return safe_fetch(url).text   # safe_fetch as defined above
```

### SSRF — Node.js `axios.get` with user URL

```javascript
// VULNERABLE
app.post('/webhook/test', async (req, res) => {
  const { url } = req.body;
  const response = await axios.get(url);   // SSRF
  res.json({ status: response.status });
});

// SECURE
app.post('/webhook/test', async (req, res) => {
  const { url } = req.body;
  const response = await safeFetch(url);   // safeFetch as defined above
  res.json({ status: response.status });
});
```

### SSRF — DNS Rebinding (wrong vs. correct fix)

```python
# WRONG FIX: resolve, check, then re-request (DNS rebinding window between check and request)
def bad_ssrf_check(user_url):
    parsed = urlparse(user_url)
    ip = socket.gethostbyname(parsed.hostname)   # first resolution
    if is_private_ip(ip):
        raise ValueError("Blocked")
    return requests.get(user_url)   # second resolution — attacker's DNS returns internal IP now

# CORRECT FIX: resolve once, pin to resolved IP, connect to IP directly
def good_ssrf_check(user_url):
    parsed = urlparse(user_url)
    ip = socket.gethostbyname(parsed.hostname)   # resolve ONCE
    if is_private_ip(ip):
        raise ValueError("Blocked")
    pinned_url = user_url.replace(parsed.hostname, ip)
    return requests.get(pinned_url,
                        headers={'Host': parsed.hostname},
                        allow_redirects=False)
```

### SSRF — Protocol handler abuse

```python
# VULNERABLE: no scheme check — attacker can use file:// or gopher://
resp = requests.get(user_url)

# VULNERABLE: gopher:// to send arbitrary bytes to Redis/SMTP
# e.g. user_url = "gopher://redis:6379/_FLUSHALL%0D%0A"

# SECURE: scheme allowlist before any request
from urllib.parse import urlparse
parsed = urlparse(user_url)
if parsed.scheme not in ('http', 'https'):
    raise ValueError("Scheme not allowed")
```

### SSRF — PDF renderer with user-supplied URL

```python
# VULNERABLE: wkhtmltopdf fetches user-supplied URL server-side
@app.route('/pdf')
def generate_pdf():
    url = request.args.get('url')
    pdf = subprocess.check_output(['wkhtmltopdf', url, '-'])  # SSRF
    return pdf, 200, {'Content-Type': 'application/pdf'}

# SECURE: render user-supplied HTML content (not URL) with a sandboxed renderer,
# or validate URL against allowlist before passing to renderer
ALLOWED_PDF_DOMAINS = {'docs.example.com', 'reports.example.com'}

@app.route('/pdf')
def generate_pdf():
    url = request.args.get('url')
    parsed = urlparse(url)
    if parsed.netloc not in ALLOWED_PDF_DOMAINS:
        abort(400)
    pdf = subprocess.check_output(['wkhtmltopdf', url, '-'])
    return pdf, 200, {'Content-Type': 'application/pdf'}
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Outbound HTTP Calls and Proxy Infrastructure

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where user input may control the destination of an outbound HTTP request or DNS lookup, and identify infrastructure configuration that may enable HTTP request smuggling. Write results to `sast/network-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, outbound HTTP clients used, and infrastructure components (proxies, load balancers).
>
> **What to search for**:
>
> **1. Outbound HTTP calls where URL/host/IP includes a user-supplied variable**:
>    - Python: `requests.get(`, `requests.post(`, `requests.request(`, `urllib.request.urlopen(`, `httpx.get(`, `aiohttp.ClientSession().get(` — with any variable URL argument
>    - Node.js: `axios.get(`, `axios.post(`, `fetch(`, `http.request(`, `https.request(` — with any variable URL
>    - PHP: `curl_setopt($ch, CURLOPT_URL, `, `file_get_contents(` with variable
>    - Go: `http.Get(`, `http.NewRequest(` with variable URL
>    - Java: `new URL(` / `.openConnection()`, `RestTemplate.getForObject(` with variable
>    - Any HTTP client call where the first argument (URL) includes a variable
>
> **2. Feature-level SSRF entry points**:
>    - Webhook registration or test endpoints: routes named `/webhook`, `/notify`, `/callback`, `/ping` that accept a URL parameter
>    - URL preview, link unfurling, screenshot, or metadata fetch features
>    - Import-from-URL functionality: "import data from URL", "fetch remote file"
>    - PDF or HTML rendering endpoints that accept a URL: wkhtmltopdf, Puppeteer, Playwright, headless Chrome calls with user-supplied URL
>
> **3. DNS lookup calls with user-supplied hostname**:
>    - `socket.gethostbyname(`, `dns.resolve(`, `dns.lookup(` with a variable argument
>    - Any function that resolves a user-supplied hostname to an IP
>
> **4. Infrastructure configuration files showing proxy-to-backend chains**:
>    - `nginx.conf`, `nginx/*.conf`: `proxy_pass` directives, `proxy_http_version`, keepalive config
>    - `haproxy.cfg`: `server` lines, `balance` config, HTTP version settings
>    - `docker-compose.yml` / `docker-compose.yaml`: service networking, proxy service definitions
>    - AWS ALB / CloudFront config files or CDK/Terraform files defining load balancer rules
>    - Any file showing a frontend proxy forwarding to a backend origin over a persistent connection
>
> **5. `allow_redirects=True` on user-supplied URLs**:
>    - Python `requests`: `allow_redirects` defaults to True — flag any `requests.get(user_url)` where redirect following is not explicitly disabled
>    - Axios: `maxRedirects` not set to 0 on user-supplied URLs
>
> **Output format** — write to `sast/network-recon.md`:
>
> ```markdown
> # Network Recon: [Project Name]
>
> ## Summary
> Found [N] SSRF candidates and [M] proxy infrastructure configurations to review.
>
> ## SSRF Candidates
>
> ### 1. [Descriptive name — e.g., "requests.get with user URL in /preview endpoint"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **HTTP client**: [requests / axios / fetch / urllib / curl / etc.]
> - **Variable URL argument**: `var_name` — [apparent origin note]
> - **Redirect following**: [enabled (default) / explicitly disabled]
> - **Code snippet**:
>   ```
>   [the outbound HTTP call]
>   ```
>
> ### N. [Descriptive name — e.g., "wkhtmltopdf PDF renderer with user URL"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [route]
> - **Type**: [renderer / webhook / import-from-URL / DNS lookup / etc.]
> - **Variable**: `var_name`
> - **Code snippet**:
>   ```
>   [the relevant call]
>   ```
>
> ## Proxy Infrastructure
>
> ### N. [Descriptive name — e.g., "nginx proxy_pass to Node.js backend over HTTP/1.1"]
> - **File**: `path/to/config.conf` (lines X-Y)
> - **Frontend**: [nginx / HAProxy / ALB / Cloudflare / etc.]
> - **Backend**: [service name or address]
> - **HTTP version**: [frontend version / backend version]
> - **Keepalive**: [yes / no / unknown]
> - **Transfer-Encoding handling**: [stripped / passed through / normalised / unknown]
> - **Notes**: [any ambiguity in body framing]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/network-recon.md`. If the recon found **zero SSRF candidates AND no proxy infrastructure**, **skip Phase 2 entirely**. Instead, write the following content to `sast/network-results.md` and stop:

```markdown
# Network Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one SSRF candidate or proxy infrastructure entry.

### Phase 2: Verify — Taint Analysis and Config Review (Batched)

After Phase 1 completes, read `sast/network-recon.md` and collect all numbered SSRF candidates plus proxy infrastructure entries. Treat each proxy infrastructure entry as one candidate for batching purposes. Split all candidates into **batches of up to 3 each**. Launch **one subagent per batch in parallel**.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/network-recon.md` and count all SSRF candidates plus proxy infrastructure entries as a combined list.
2. Divide into batches of up to 3. For example, 5 SSRF candidates + 2 proxy entries = 7 total → 3 batches (3+3+1).
3. For each batch, extract the full text of those candidate sections.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/network-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned SSRF candidate, determine whether user input controls the outbound request destination and whether sufficient validation is in place. For proxy infrastructure entries, assess HTTP request smuggling risk. Write results to `sast/network-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand request entry points, middleware, and infrastructure topology.
>
> **SSRF verification — for each outbound HTTP call**:
>
> 1. **Is the URL/host user-supplied?** Trace the variable backwards:
>    - Direct: `request.args.get('url')`, `req.body.url`, `req.query.url`
>    - Indirect: user input stored in DB and later retrieved as a webhook URL; user input passed through helper functions
>
> 2. **Is the scheme validated?** Only `http` and `https` should be permitted. `file://`, `gopher://`, `dict://`, `ftp://` enable protocol abuse.
>
> 3. **Is the resolved IP checked against private ranges?** Look for:
>    - Explicit IP validation using `ipaddress` module (Python) or `ipaddr.js` (Node.js)
>    - Private ranges checked: 10.x.x.x, 172.16-31.x.x, 192.168.x.x, 127.x.x.x, 169.254.x.x (cloud metadata), ::1
>
> 4. **Is the resolve-once-pin-connect pattern used?** Resolving, validating, and then making a new request with the original hostname is vulnerable to DNS rebinding. The fix is: resolve once to an IP, validate that IP, connect to that IP directly.
>
> 5. **Is redirect following disabled?** If `allow_redirects=True` (Python requests default) or `maxRedirects` not set to 0, an open redirect on a whitelisted domain can chain to SSRF.
>
> **HTTP Request Smuggling verification — for each proxy infrastructure entry**:
>
> 1. Does the frontend proxy and backend use different HTTP versions on the same connection?
> 2. Does the proxy strip or modify `Transfer-Encoding` headers before forwarding?
> 3. Are keepalive connections used between frontend and backend (persistent connections required for smuggling)?
> 4. Is there any explicit normalisation of `Content-Length` vs. `Transfer-Encoding` conflicts?
>
> **Mitigations that make an SSRF candidate safe**:
> - Scheme allowlist (`http`/`https` only) AND private IP check AND resolve-once-pin — all three required
> - Domain allowlist where the full URL (not just hostname) is compared against a fixed set
> - No user input in the URL at all (false positive from recon)
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably controls the outbound URL/host with no or bypassable validation (e.g., DNS rebinding window present, no scheme check, no IP check).
> - **Likely Vulnerable**: User input probably controls the URL (indirect flow), or partial validation is present but insufficient (scheme checked but not IP, or IP checked but DNS rebinding possible).
> - **Not Vulnerable**: URL is hardcoded or comes from server config only, OR all three mitigations are present (scheme allowlist + private IP check + resolve-once-pin + redirect disabled).
> - **Needs Manual Review**: Cannot determine URL origin, or validation logic is in an external library or helper not visible in the codebase.
> - **Smuggling Risk**: For infrastructure entries — flag as High if ambiguous body framing is confirmed; Medium if keepalive is present but HTTP versions appear matched; Low if normalisation is configured.
>
> **Output format** — write to `sast/network-batch-[N].md`:
>
> ```markdown
> # Network Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [SSRF — Direct / SSRF — DNS Rebinding / SSRF — Protocol Handler / SSRF — Renderer / SSRF — Redirect Chain / HTTP Request Smuggling]
> - **Issue**: [e.g., "User-supplied URL passed to requests.get with no scheme or IP validation; default allow_redirects=True"]
> - **Taint trace**: [Step-by-step from entry point to the outbound call]
> - **Impact**: [What an attacker can do — reach cloud metadata endpoint, probe internal services, exfil credentials via gopher://, smuggle request to backend, etc.]
> - **Remediation**: [Specific fix: scheme allowlist + resolve-once-pin + private IP check + disable redirects; or domain allowlist; or HTTP/2 end-to-end for smuggling]
> - **Dynamic Test**:
>   ```
>   [For SSRF: curl command showing payload URL. Example:
>    GET /preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/
>    For smuggling: note that active testing requires a specialised tool like smuggler.py]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [SSRF / Smuggling]
> - **Issue**: [Indirect flow or partial validation]
> - **Taint trace**: [Best-effort trace; mark uncertain steps]
> - **Concern**: [e.g., "DNS rebinding window: resolve-check-request pattern instead of resolve-once-pin"]
> - **Remediation**: [Specific fix]
> - **Dynamic Test**:
>   ```
>   [payload to attempt]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "URL is hardcoded" or "scheme + IP validation + resolve-once-pin all present"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why determination could not be made]
> - **Suggestion**: [What to trace manually]
>
> ### [SMUGGLING RISK: High/Medium/Low] Descriptive name
> - **File**: `path/to/config.conf` (lines X-Y)
> - **Frontend**: [proxy type]
> - **Issue**: [Body framing ambiguity description]
> - **Impact**: [Request prefix injection to backend, cache poisoning, session hijacking]
> - **Remediation**: [HTTP/2 end-to-end; proxy normalisation; reject CL+TE]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/network-batch-*.md` file and merge them into a single `sast/network-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/network-batch-1.md`, `sast/network-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/network-results.md` using this format:

```markdown
# Network Analysis Results: [Project Name]

## Executive Summary
- SSRF candidates analyzed: [N]
- Proxy infrastructure entries reviewed: [N]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### SSRF Vulnerabilities

[All SSRF findings — VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### HTTP Request Smuggling

[All smuggling risk entries from infrastructure analysis. Include SMUGGLING RISK: High/Medium/Low findings here.]
```

5. After writing `sast/network-results.md`, **delete all intermediate files** (`sast/network-recon.md` and all `sast/network-batch-*.md` files).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent.
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text, not the entire recon file.
- **SSRF to cloud metadata = Critical** (IAM credential theft, instance metadata exfiltration).
- **SSRF to internal services = High** (probe databases, message queues, admin interfaces).
- **Protocol handler abuse (gopher:// to Redis/SMTP) = Critical** — allows arbitrary command injection via protocol.
- **Open redirect chaining to SSRF = High** — even if the initial URL passes a domain check, redirect following to an internal IP is a full SSRF.
- **DNS Rebinding requires resolve-once-pin-connect as the fix** — checking the IP and then making a new HTTP request with the original hostname is not a fix.
- **PDF/HTML renderer SSRF**: headless browsers (Puppeteer, Playwright, wkhtmltopdf) make server-side requests to whatever URL they are given — they are full SSRF vectors.
- Be aware of SSRF bypass techniques when classifying "Likely Vulnerable": decimal IP, hex IP, octal IP, IPv6 `::1`, and URL auth confusion (`http://evil.com@169.254.169.254/`) can all bypass naive hostname or IP checks.
- HTTP Request Smuggling cannot be confirmed through static analysis alone — flag it as a risk based on infrastructure configuration and note that active testing with smuggler.py or Burp Suite is needed to confirm.
- Clean up intermediate files: delete `sast/network-recon.md` and all `sast/network-batch-*.md` files after the final `sast/network-results.md` is written.
