---
name: cs-crypto
description: >-
  Detect cryptographic weaknesses and hardcoded secrets (weak algorithms,
  broken primitives, IV reuse, predictable RNG, weak password hashing, custom
  crypto, hardcoded API keys/tokens/passwords) using recon and in-session
  analysis. Requires sast/architecture.md. Outputs sast/crypto-results.md.
---

# Cryptography & Secrets Detection

You are performing a focused security assessment to find cryptographic weaknesses and hardcoded secrets in a codebase. This skill uses a two-phase approach: **recon** (pattern-match for weak algorithms, IV/nonce issues, predictable RNG, weak password hashing, and hardcoded credentials), then **in-session verify** (you confirm or rule out each candidate directly — no batched subagents needed for most crypto findings since they are structural).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Cryptographic Weakness and Hardcoded Secrets

Cryptographic weaknesses occur when algorithms with known breaks are used, when randomness is predictable, when authenticated encryption is omitted, or when primitives are implemented incorrectly (e.g., IV reuse). Hardcoded secrets occur when credentials, API keys, or private keys are committed to source code or configuration files rather than being read from environment variables or a secrets manager.

The core patterns:
- *A broken or misconfigured cryptographic primitive is used in a security-sensitive context.*
- *A credential or private key is present as a literal value in source code or a committed config file.*

### What Cryptographic Weakness IS

**Broken algorithms**:
- MD5 or SHA-1 used to hash passwords, generate session tokens, or produce security-sensitive MACs
- DES, 3DES (Triple DES), or RC4 for encryption
- AES in ECB mode: identical plaintext blocks produce identical ciphertext — pattern leakage

**IV/nonce issues**:
- Hardcoded IV: `b'\x00' * 16`, a static bytes literal as the IV
- Timestamp-based IV: `int(time.time()).to_bytes(...)` — predictable
- Static/reused nonce for AES-GCM: reusing a nonce with the same key completely breaks GCM authentication and reveals the key
- Non-random IV passed to a cipher constructor

**Predictable RNG for security-sensitive values**:
- `Math.random()` (JavaScript) — not cryptographically secure
- `random.random()`, `random.randint()`, `random.choice()` (Python) — not cryptographically secure
- `rand()` seeded with `srand(time())` (C/PHP) — predictable seed
- Used to generate session IDs, password reset tokens, CSRF tokens, OTP codes, API keys

**Weak password hashing**:
- `hashlib.sha256(password)`, `MD5(password)`, `sha1(password)` — no work factor, GPU-crackable
- `bcrypt` with cost factor < 10 — too fast
- Missing salt — enables rainbow table attacks
- Storing plaintext passwords

**Missing authenticated encryption**:
- AES-CBC used without an accompanying HMAC (no MAC = malleable ciphertext)
- Raw RSA without OAEP padding — textbook RSA is not IND-CCA2 secure

**Custom / roll-your-own crypto**:
- XOR "encryption", Caesar cipher, Vigenère, ROT13 used for anything security-sensitive
- Custom hash function or custom PRNG
- DIY AES or RSA implementation

### What Hardcoded Secrets IS

- API keys, tokens, passwords, private keys as literal values in source files: `api_key = "sk-abc123"`, `password = "supersecret"`
- Private key material: `-----BEGIN PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN EC PRIVATE KEY-----`
- Cloud provider credentials: `AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEM"`, AWS access key ID pattern `AKIA[0-9A-Z]{16}`
- Common token prefixes indicating real secrets: `ghp_` (GitHub PAT), `sk-` (OpenAI key), `SG.` (SendGrid), `xoxb-` (Slack bot token), `ya29.` (Google OAuth)
- Config files committed to the repository: `.env`, `.env.production`, `.env.local`, `application.properties`, `config/secrets.yml`, `docker-compose.yml` with literal environment variable values, `*.tfvars` with sensitive values, `.github/workflows/*.yml` with literal secrets in `env:` blocks
- Git history: secrets added in a previous commit and later removed are still accessible via `git log`

### What Cryptographic Weakness / Hardcoded Secrets is NOT

Do not flag these:

- **MD5 / SHA-1 for non-security purposes**: cache keys, ETags, content addresses, deduplication — not a security finding (note this explicitly)
- **`password = os.environ.get('DB_PASSWORD')`**: reading from environment variable — safe
- **`api_key = config['API_KEY']`** where config reads from env or a secrets manager — safe
- **`secret = "REPLACE_ME"`**, `"<your_password_here>"`, `"changeme"`, `"example_key"`: placeholder values — not a finding (note as placeholder)
- **AES-GCM**: authenticated encryption — safe; do not flag unless the nonce/IV is reused or hardcoded
- **`argon2id`**, **`bcrypt` with cost ≥ 10**, **`scrypt`**: secure password hashing — do not flag
- **`secrets.token_urlsafe()`** (Python), **`crypto.randomBytes()`** (Node.js), **`SecureRandom`** (Java): CSPRNG — safe, do not flag

### Patterns That Prevent These Vulnerabilities

**Secure encryption (authenticated)**:
```python
# Python — AES-256-GCM (authenticated encryption — preferred)
from Crypto.Cipher import AES
import os

def encrypt(key, plaintext):
    nonce = os.urandom(16)   # random nonce per operation
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext   # store nonce with ciphertext
```

```javascript
// Node.js — AES-256-GCM
const crypto = require('crypto');
function encrypt(key, plaintext) {
  const iv = crypto.randomBytes(16);   // random IV per operation
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]);
}
```

**Secure password hashing**:
```python
# Python — bcrypt (work factor ≥ 10)
import bcrypt
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))

# Or argon2id (preferred for new code)
from argon2 import PasswordHasher
ph = PasswordHasher()
hashed = ph.hash(password)
```

**CSPRNG for tokens**:
```python
# Python — secrets module (CSPRNG)
import secrets
reset_token = secrets.token_urlsafe(32)
otp = secrets.randbelow(1_000_000)   # 6-digit OTP
```

```javascript
// Node.js — crypto.randomBytes (CSPRNG)
const token = crypto.randomBytes(32).toString('hex');
```

**Secrets from environment**:
```python
# Python — read from environment, never hardcode
import os
api_key = os.environ['OPENAI_API_KEY']       # raises if missing — intentional
db_password = os.environ.get('DB_PASSWORD')  # or with fallback
```

---

## Vulnerable vs. Secure Examples

### Weak password hashing — Python

```python
# VULNERABLE: SHA-256 has no work factor — GPU can crack millions/second
import hashlib

def store_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# VULNERABLE: MD5 — broken and no work factor
def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()

# SECURE: bcrypt with cost factor ≥ 10
import bcrypt

def store_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
```

### AES in ECB mode — Python

```python
# VULNERABLE: ECB mode — identical plaintext blocks → identical ciphertext blocks
from Crypto.Cipher import AES

def encrypt(key, data):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pad(data, AES.block_size))

# SECURE: AES-GCM (authenticated encryption)
def encrypt(key, data):
    nonce = os.urandom(16)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return nonce + tag + ciphertext
```

### Hardcoded IV — Python

```python
# VULNERABLE: static IV — same key+IV pair used for every encryption
IV = b'\x00' * 16

def encrypt(key, data):
    cipher = AES.new(key, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data, AES.block_size))

# SECURE: random IV per operation, stored alongside ciphertext
def encrypt(key, data):
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(data, AES.block_size))
```

### Predictable RNG — Python (OTP generation)

```python
# VULNERABLE: random module is not cryptographically secure
import random

def generate_otp():
    return random.randint(100000, 999999)   # predictable with knowledge of seed

# SECURE: secrets module (CSPRNG)
import secrets

def generate_otp():
    return secrets.randbelow(900000) + 100000
```

### Predictable RNG — Node.js (session token)

```javascript
// VULNERABLE: Math.random() is not cryptographically secure
function generateSessionToken() {
  return Math.random().toString(36).substring(2);
}

// SECURE: crypto.randomBytes() (CSPRNG)
const crypto = require('crypto');
function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}
```

### Weak password hashing — Node.js

```javascript
// VULNERABLE: SHA-256 for password storage — no work factor
const crypto = require('crypto');
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// SECURE: bcrypt with cost factor ≥ 10
const bcrypt = require('bcrypt');
async function hashPassword(password) {
  return bcrypt.hash(password, 12);
}
```

### Hardcoded API key

```python
# VULNERABLE: literal API key in source code
OPENAI_API_KEY = "sk-abc123realkey456def789"
client = openai.OpenAI(api_key=OPENAI_API_KEY)

# SECURE: read from environment
import os
client = openai.OpenAI(api_key=os.environ['OPENAI_API_KEY'])
```

### Hardcoded password in config

```yaml
# VULNERABLE: docker-compose.yml with literal database password committed to repo
services:
  db:
    image: postgres
    environment:
      POSTGRES_PASSWORD: mysecretpassword123

# SECURE: reference an external secret or env file not committed to repo
services:
  db:
    image: postgres
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}   # read from .env file (gitignored)
```

---

## Execution

This skill runs in two phases. Phase 1 uses a subagent for broad pattern-matching recon. Phase 2 is performed by you (the orchestrator) in-session — most crypto findings are structural and can be confirmed or ruled out without further file tracing.

Pass the contents of `sast/architecture.md` to the Phase 1 subagent as context.

### Phase 1: Recon — Pattern Search for Crypto Weaknesses and Hardcoded Secrets

Launch a subagent with the following instructions:

> **Goal**: Search the codebase for all cryptographic weakness patterns and hardcoded secret patterns. Write results to `sast/crypto-recon.md`. You are doing broad pattern matching — Phase 2 (in-session) will confirm or rule out each candidate.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, crypto libraries used, and config file locations.
>
> **What to search for**:
>
> **1. Weak / broken algorithm usage**:
>    - `hashlib.md5(`, `hashlib.sha1(` (Python) — flag; Phase 2 checks if used for security-sensitive purpose
>    - `MessageDigest.getInstance("MD5"` / `"SHA-1"` (Java)
>    - `crypto.createHash('md5'` / `crypto.createHash('sha1'` (Node.js)
>    - `MD5::hexdigest(` (Ruby)
>    - `AES.new(key, AES.MODE_ECB` / `createCipheriv('aes-*-ecb'` / `Cipher.getInstance("AES/ECB` — ECB mode
>    - `DES` / `3DES` / `TripleDES` / `RC4` / `Blowfish` in any cipher constructor or algorithm name
>    - `RSA` without `OAEP` in padding specification (textbook RSA): `PKCS1_v1_5`, `NoPadding`
>
> **2. IV / nonce issues**:
>    - Hardcoded IV: `b'\x00' * `, `b"\x00" * `, `bytes([0] * 16)`, any static bytes literal passed as `iv=` or `IV =`
>    - Timestamp-based IV: `int(time.time()` or `Date.now()` or `System.currentTimeMillis()` used to generate an IV or nonce
>    - A variable named `iv`, `nonce`, `IV`, or `NONCE` that is assigned from a non-random source
>    - Reused nonce in AES-GCM: a nonce assigned once at module level and used across multiple encrypt calls
>
> **3. Predictable RNG for security-sensitive values**:
>    - `Math.random()` (JavaScript/TypeScript)
>    - `random.random(`, `random.randint(`, `random.choice(`, `random.shuffle(` (Python `random` module — not `secrets`)
>    - `rand()` / `mt_rand()` (PHP)
>    - `srand(time(` (C/PHP — time-seeded)
>    - Look for context: these functions near variables named `token`, `session`, `key`, `password`, `otp`, `code`, `csrf`, `nonce`, `salt`
>
> **4. Weak password hashing**:
>    - `hashlib.sha256(` / `hashlib.sha512(` / `hashlib.md5(` / `hashlib.sha1(` applied to a variable named `password`, `passwd`, `pwd`, `pass`, `secret`
>    - `createHash('sha256'` / `createHash('sha512'` (Node.js) applied to a password-like variable
>    - `bcrypt.hashpw(` or `bcrypt.hash(` — flag if rounds/cost factor is < 10 or if the work factor is a variable (check the value)
>    - Any password stored directly without a recognised KDF (bcrypt, argon2, scrypt, PBKDF2)
>    - `PASSWORD_DEFAULT` / `password_hash(` (PHP) — check which algorithm is used
>
> **5. Hardcoded secret patterns**:
>    - Assignment patterns (check right-hand side for literals ≥ 4 characters that are not placeholders):
>      - `password\s*=\s*["'][^"']{4,}["']`
>      - `api_key\s*=\s*["'][^"']{4,}["']`
>      - `secret\s*=\s*["'][^"']{4,}["']`
>      - `token\s*=\s*["'][^"']{4,}["']`
>      - `private_key\s*=\s*["'][^"']{4,}["']`
>      - `access_key\s*=\s*["'][^"']{4,}["']`
>    - Private key PEM headers: `-----BEGIN PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN EC PRIVATE KEY-----`, `-----BEGIN OPENSSH PRIVATE KEY-----`
>    - Cloud provider key patterns: `AKIA[0-9A-Z]{16}` (AWS access key ID)
>    - Token prefixes indicating real secrets: `ghp_` (GitHub PAT), `sk-` (OpenAI), `SG.` (SendGrid), `xoxb-` (Slack bot), `xoxp-` (Slack user token), `ya29.` (Google OAuth)
>
> **6. Config files — check these files specifically for literal credentials**:
>    - `.env`, `.env.production`, `.env.staging`, `.env.local`, `.env.example` (flag if .env.example has real-looking values)
>    - `application.properties`, `application.yml`, `application.yaml` (Spring Boot)
>    - `config/secrets.yml`, `config/database.yml` (Rails)
>    - `docker-compose.yml` / `docker-compose.yaml` — environment sections
>    - `.github/workflows/*.yml` — `env:` blocks with literal values
>    - `.gitlab-ci.yml` — `variables:` blocks with literal values
>    - `Jenkinsfile` — `environment { }` blocks
>    - `*.tfvars`, `terraform.tfvars` — Terraform variable files with sensitive values
>
> **7. Git history check (suggest, do not execute)**:
>    - Note in your output that the following commands should be run manually to check git history for secrets that were added and later removed:
>      ```
>      git log --all -S "BEGIN PRIVATE KEY" --diff-filter=A
>      git log --all -S "AKIA" --diff-filter=A
>      git log --all --full-history -- .env
>      ```
>
> **Output format** — write to `sast/crypto-recon.md`:
>
> ```markdown
> # Crypto Recon: [Project Name]
>
> ## Summary
> Found candidates: [N] Weak Algorithms, [N] IV/Nonce Issues, [N] Password Hashing, [N] Predictable RNG, [N] Hardcoded Secrets, [N] Config File Issues.
>
> ## Weak Algorithms
>
> ### 1. [Descriptive name — e.g., "hashlib.md5 in session token generation"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / context**: [function name or usage context]
> - **Algorithm**: [MD5 / SHA-1 / DES / ECB / RC4 / etc.]
> - **Usage context note**: [password hashing / session token / cache key / content hash / unknown]
> - **Code snippet**:
>   ```
>   [the algorithm usage]
>   ```
>
> ## IV / Nonce Issues
>
> ### N. [Descriptive name — e.g., "Hardcoded zero IV in AES-CBC encrypt function"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / context**: [function name]
> - **Issue**: [hardcoded IV / timestamp IV / reused nonce / etc.]
> - **Code snippet**:
>   ```
>   [the IV/nonce assignment and cipher usage]
>   ```
>
> ## Predictable RNG
>
> ### N. [Descriptive name — e.g., "Math.random() for session token"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / context**: [function name]
> - **RNG call**: [Math.random() / random.randint() / rand() / etc.]
> - **Variable name / context**: [token / otp / session_id / etc.]
> - **Code snippet**:
>   ```
>   [the RNG usage]
>   ```
>
> ## Password Hashing
>
> ### N. [Descriptive name — e.g., "SHA-256 used to hash user passwords"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / context**: [function name]
> - **Hash function**: [sha256 / md5 / bcrypt with rounds=N / etc.]
> - **Variable name**: [password / passwd / etc.]
> - **Code snippet**:
>   ```
>   [the hashing call]
>   ```
>
> ## Hardcoded Secrets
>
> ### N. [Descriptive name — e.g., "Hardcoded OpenAI API key"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Secret type**: [API key / password / private key / token / etc.]
> - **Pattern matched**: [variable name or PEM header or token prefix]
> - **Value preview**: [first 4 chars + "..." — never include the full secret]
> - **Code snippet**:
>   ```
>   [the assignment line — truncate the value: api_key = "sk-ab..."]
>   ```
>
> ## Config File Issues
>
> ### N. [Descriptive name — e.g., "docker-compose.yml with literal POSTGRES_PASSWORD"]
> - **File**: `path/to/config/file` (lines X-Y)
> - **Config type**: [.env / docker-compose / GitHub Actions / etc.]
> - **Secret type**: [database password / API key / etc.]
> - **Value preview**: [first 4 chars + "..." or "[REDACTED]"]
>
> ## Git History Check (Manual)
> [Note the git log commands above that should be run manually to check for removed-but-present secrets.]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/crypto-recon.md`. If the recon found **zero candidates** across all sections (the summary reports all zeroes or all sections are empty), write the following content to `sast/crypto-results.md` and stop:

```markdown
# Cryptography & Secrets Analysis Results

No vulnerabilities found.
```

Otherwise, proceed to Phase 2 in-session.

### Phase 2: In-Session Verify — Confirm or Rule Out Each Candidate

You (the orchestrator) perform this phase directly, without launching subagents. Read `sast/crypto-recon.md` and evaluate each candidate:

**For each Weak Algorithm candidate**:
- Is the algorithm used for a security-sensitive purpose (password storage, session token, MAC, CSRF token) or a non-security purpose (cache key, content address, ETag, file deduplication)?
- Non-security use of MD5/SHA-1 = **not a finding** (note "non-security use" in results).
- Security-sensitive use = **Vulnerable** (flag with appropriate severity).

**For each IV/Nonce Issue candidate**:
- Is the IV actually a static literal (hardcoded zero bytes, a fixed string)?
- Is the IV derived from `time()` or `Date.now()` (predictable)?
- For AES-GCM: is the nonce assigned at module/class level (reused) vs. generated fresh per encrypt call?
- Hardcoded or reused nonce = **Vulnerable** (High). Timestamp IV = **Vulnerable** (Medium-High).

**For each Predictable RNG candidate**:
- Is the output used for a security-sensitive value: session ID, password reset token, CSRF token, OTP, API key, salt?
- If used only for display ordering, pagination, or non-security randomisation = **not a finding**.
- If used for any security token or secret = **Vulnerable** (High).

**For each Password Hashing candidate**:
- Is the hash function applied to a variable that represents a user password?
- Is there a work factor? (SHA-256 / MD5 / SHA-1 have none — always vulnerable for passwords.)
- bcrypt with rounds < 10 = **Likely Vulnerable** (too fast). bcrypt with rounds ≥ 10 = not a finding.
- Any non-KDF hash (SHA-*, MD5) applied to a password = **Vulnerable** (High).

**For each Hardcoded Secret candidate**:
- Is the value a real credential (non-empty, non-placeholder)?
- Placeholder values (`REPLACE_ME`, `changeme`, `<your_key>`, `example`, `test`) = **not a finding** (note as placeholder).
- Real-looking values = **Vulnerable** (Critical for private keys and cloud credentials; High for API keys and passwords).
- Token prefixes (`sk-`, `ghp_`, `SG.`, `AKIA`) matched = always flag as Vulnerable regardless of surrounding context.

**For each Config File candidate**:
- Is the file committed to the repository (not gitignored)?
- Does the value look like a real credential vs. a placeholder?
- Committed config with real credential = **Vulnerable** (Critical/High depending on secret type).

After evaluating all candidates, write the final report directly to `sast/crypto-results.md`.

**Output format** for `sast/crypto-results.md`:

```markdown
# Cryptography & Secrets Analysis Results: [Project Name]

## Executive Summary
- Candidates reviewed: [N]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not a Finding: [N]

## Findings

### Weak Algorithms

#### [VULNERABLE] Descriptive name
- **File**: `path/to/file.ext` (lines X-Y)
- **Function / context**: [function name]
- **Issue**: [e.g., "SHA-256 used to hash user passwords — no work factor, GPU-crackable"]
- **Impact**: [password cracking / session token prediction / MAC forgery / pattern leakage, etc.]
- **Severity**: [Critical / High / Medium]
- **Remediation**: [bcrypt/argon2id for passwords; AES-GCM for encryption; CSPRNG for tokens]

#### [NOT A FINDING] Descriptive name
- **File**: `path/to/file.ext` (lines X-Y)
- **Reason**: [e.g., "MD5 used as cache key — not security-sensitive"]

### IV / Nonce Issues

[Same format as above]

### Predictable RNG

[Same format]

### Password Hashing

[Same format]

### Hardcoded Secrets

#### [VULNERABLE] Descriptive name
- **File**: `path/to/file.ext` (lines X-Y)
- **Secret type**: [Private key / API key / Database password / Cloud credential / etc.]
- **Severity**: [Critical / High]
- **Impact**: [Credential theft, account takeover, service abuse, infrastructure access]
- **Remediation**: [Remove from source; rotate immediately; store in env var or secrets manager (AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager)]
- **Git history note**: [If secret may be in git history even after removal, note: "Run git log --all -S '<pattern>' to check history; rotation is required even if removed from HEAD"]

### Config File Issues

[Same format as Hardcoded Secrets]

### Git History
[Remind the reviewer to run the git log commands noted in the recon output to check for secrets removed from HEAD but still present in git history.]
```

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to the Phase 1 subagent as context.
- Phase 2 is performed by you (the orchestrator) in-session — no batch subagents are needed. Crypto findings are structural and can be confirmed by reading the flagged code snippets.
- **Hardcoded private key or cloud credential = Critical** — these require immediate rotation, not just code fix. State this explicitly.
- **MD5 / SHA-1 for password storage = High** — no work factor makes these GPU-crackable at billions of hashes/second.
- **AES-ECB mode = High** — pattern leakage means identical plaintext blocks produce identical ciphertext blocks, revealing data patterns even without the key.
- **Predictable RNG for session ID / reset token = High** — an attacker who knows or can narrow the seed can enumerate valid tokens.
- **Hardcoded IV = High** (CBC), **Critical** (GCM — nonce reuse in GCM allows key recovery and full authentication bypass).
- **MD5 for cache key / ETag / content hash = Not a finding** — document this explicitly to avoid false positives.
- **Always check git history**: a secret removed from HEAD is still accessible to anyone with git clone access. Rotation is always required, regardless of whether the commit is "cleaned up".
- **`.env.example` with real-looking values** is a finding — developers often copy `.env.example` to `.env` without changing values, and the example file is committed.
- **CI/CD secrets in workflow files**: hardcoded secrets in `.github/workflows/*.yml` or `.gitlab-ci.yml` are exposed to anyone who can read the repository, including forks on pull requests.
- Placeholder detection: `REPLACE_ME`, `changeme`, `<your_key>`, `your_secret_here`, `example_value`, `TODO`, `FIXME` — these are not findings; note them as placeholders.
- No intermediate files to clean up after this skill (no batch files are created). Only `sast/crypto-recon.md` is created by Phase 1 and can be deleted after `sast/crypto-results.md` is written.
