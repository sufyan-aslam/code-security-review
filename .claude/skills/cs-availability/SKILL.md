---
name: cs-availability
description: >-
  Detect availability vulnerabilities (race conditions/TOCTOU and ReDoS)
  using a recon and verify approach. Requires sast/architecture.md. Outputs
  sast/availability-results.md.
---

# Availability Vulnerability Detection

You are performing a focused security assessment to find availability vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find race condition and ReDoS candidates), **batched verify** (confirm exploitability in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is an Availability Vulnerability

Availability vulnerabilities allow attackers to cause denial of service, duplicate actions, or inconsistent state by exploiting timing or computational weaknesses in the application.

This skill covers two distinct classes:

### 1. Race Conditions / TOCTOU (Time-of-Check Time-of-Use)

The unsafe pattern: read state → decide → write state, with no atomicity guarantee between the check and the action. Concurrent requests can both pass the check before either commits the write.

**What race conditions ARE**:
- Balance or credit check followed by deduction not wrapped in an atomic DB operation: `if user.balance >= amount: user.balance -= amount` without an atomic `UPDATE ... WHERE balance >= amount`
- Coupon or single-use code check-then-set: read `is_used=False` → process → set `is_used=True`; concurrent requests both see `False` before either commits
- File existence checked before write without locking: `if not os.path.exists(path): open(path, 'w')`
- Account credit race: concurrent referral bonus claims both read zero credits before either increments

**What race conditions are NOT**:
- Atomic DB operations: `UPDATE balance SET amount = amount - ? WHERE id = ? AND balance >= ?` (one query, atomically checks and updates)
- `SELECT FOR UPDATE` or advisory locks used around the check-and-update
- Database transactions with SERIALIZABLE isolation level for critical sections
- Redis `INCR`/`DECR` atomic commands; `MULTI`/`EXEC` for atomic multi-step operations

**Prevention**:
- Use atomic DB operations: `UPDATE table SET col = col - ? WHERE id = ? AND col >= ?` — one query that checks and updates atomically, returning rows affected
- `SELECT FOR UPDATE` to lock the row for the duration of the transaction
- Transactions with SERIALIZABLE isolation for critical financial operations
- Redis `MULTI`/`EXEC` or Lua scripts for atomic multi-step operations
- Check `rows_affected == 1` after the atomic update to confirm success

### 2. ReDoS (Regular Expression Denial of Service)

Regexes with catastrophic backtracking applied to unbounded user input can cause the server to spin the CPU for seconds or minutes on a single crafted input.

**What ReDoS IS**:
- Nested quantifiers: `(a+)+`, `(a*)*`, `(\w+)+`
- Overlapping alternations: `(a|aa)+`, `(ab|a)+b`
- Most dangerous: regex in auth or routing middleware — every request triggers it, so 100ms slowdown = full DoS at modest traffic
- Common vulnerable patterns: email validation with nested quantifiers, URL validation, username validation with multi-character classes in a repeated group

**What ReDoS is NOT**:
- Linear-time regex engines (RE2, Go `regexp` package — safe by design)
- Input length bounded to a small constant before the regex runs
- Simple non-backtracking patterns with no nested or overlapping quantifiers

**Prevention**:
- Use RE2-compatible patterns (no backreferences, no lookaheads)
- Enforce maximum input length before the regex runs
- Avoid nested quantifiers: replace `(\w+\s*)+` with a simple `\w[\w\s]*`
- Use a regex analyzer (`safe-regex`, `vuln-regex-detector`) in CI
- Test against catastrophic backtracking with adversarial inputs before deploying

---

## Vulnerable vs. Secure Examples

### Race Condition — Python Flask (Balance Deduction)

```python
# VULNERABLE: read-then-write without atomicity
@app.route('/purchase', methods=['POST'])
def purchase():
    user = User.query.get(current_user.id)
    cost = get_item_cost(request.json['item_id'])
    if user.credits >= cost:           # check
        user.credits -= cost           # write — not atomic
        db.session.commit()
        return jsonify({'status': 'ok'})
    return jsonify({'error': 'insufficient credits'}), 402

# SECURE: single atomic UPDATE with WHERE guard
@app.route('/purchase', methods=['POST'])
def purchase():
    cost = get_item_cost(request.json['item_id'])
    rows = User.query.filter_by(id=current_user.id)\
                     .filter(User.credits >= cost)\
                     .update({'credits': User.credits - cost})
    db.session.commit()
    if rows == 0:
        return jsonify({'error': 'insufficient credits'}), 402
    return jsonify({'status': 'ok'})
```

### Race Condition — Coupon Single-Use

```python
# VULNERABLE: check then set in two queries
coupon = Coupon.query.filter_by(code=code, is_used=False).first()
if coupon:
    coupon.is_used = True
    db.session.commit()
    apply_discount()

# SECURE: atomic UPDATE, check rows affected
rows = db.session.execute(
    "UPDATE coupons SET is_used=1 WHERE code=:code AND is_used=0",
    {"code": code}
).rowcount
db.session.commit()
if rows == 1:
    apply_discount()
else:
    return error("Coupon already used or invalid")
```

### ReDoS — Python

```python
# VULNERABLE: nested quantifier, unbounded user input
import re
email_re = re.compile(r'^(\w+\s*)+@[\w.]+$')  # catastrophic backtracking on long non-matching input

@app.route('/register', methods=['POST'])
def register():
    email = request.json.get('email', '')
    if not email_re.match(email):               # hangs on 'aaaaaaaaaaaaaaaaaaaaaaaa!'
        return jsonify({'error': 'invalid email'}), 400

# SECURE: enforce length, use simple pattern
MAX_EMAIL_LEN = 254
email_re_safe = re.compile(r'^[\w.+-]+@[\w-]+\.[\w.]+$')

@app.route('/register', methods=['POST'])
def register():
    email = request.json.get('email', '')
    if len(email) > MAX_EMAIL_LEN or not email_re_safe.match(email):
        return jsonify({'error': 'invalid email'}), 400
```

### ReDoS — Node.js

```javascript
// VULNERABLE: overlapping alternation in auth middleware
const usernameRe = /^(a|aa)+$/;  // catastrophic backtracking

app.use((req, res, next) => {
  const username = req.headers['x-username'] || '';
  if (!usernameRe.test(username)) return res.status(400).end();  // DoS on crafted input
  next();
});

// SECURE: bounded length + linear pattern
const usernameSafe = /^[a-z0-9_-]{1,64}$/i;

app.use((req, res, next) => {
  const username = req.headers['x-username'] || '';
  if (username.length > 64 || !usernameSafe.test(username)) return res.status(400).end();
  next();
});
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Race Condition and ReDoS Candidates

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase that is a candidate for a race condition/TOCTOU vulnerability or a ReDoS vulnerability. Write results to `sast/availability-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, database layer, ORM patterns, and concurrency model.
>
> **What to search for — Race Condition / TOCTOU candidates**:
>
> Look for read-then-write patterns on shared mutable state where the check and the update are NOT in the same atomic operation. Flag ANY site where a condition is checked and then a separate write follows — you are not yet confirming race window size; that is Phase 2's job.
>
> 1. **Balance / credit / quota check-then-deduct** without an atomic DB update:
>    - `if user.balance >= amount:` followed by `user.balance -= amount; db.commit()` (two separate operations)
>    - `if account.credits >= cost:` → `account.credits -= cost` → `session.save()`
>    - Any pattern where a numeric field is read, compared, then decremented in separate statements
>
> 2. **Single-use token / coupon check-then-mark** as used:
>    - `if coupon.is_used == False:` → `coupon.is_used = True` → `db.commit()`
>    - `if token.redeemed is None:` → `token.redeemed = datetime.now()`
>    - `SELECT ... WHERE is_used=0` followed by a separate `UPDATE ... SET is_used=1`
>
> 3. **File or resource existence check before creation**:
>    - `if not os.path.exists(path):` → `open(path, 'w')`
>    - `if not File.exists?(path)` → `File.open(path)`
>    - `if (!fs.existsSync(path))` → `fs.writeFileSync(path)`
>
> 4. **Concurrent bonus or reward claim**:
>    - Referral bonus logic: check if referral was already claimed, then credit both parties without locking
>    - Any "first N users get X" logic without atomic counter
>
> **What to skip for race conditions**:
> - `UPDATE table SET col = col - ? WHERE id = ? AND col >= ?` — single atomic SQL statement, safe
> - `SELECT FOR UPDATE` / `FOR UPDATE SKIP LOCKED` wrapping the read
> - Redis `INCR`, `DECR`, `SETNX`, `MULTI`/`EXEC` atomic operations
> - Explicit mutex / advisory lock wrapping the full check-and-update block
>
> **What to search for — ReDoS candidates**:
>
> Look for regex patterns applied to user-controlled input. Flag ANY regex containing nested quantifiers or overlapping alternations — you are not yet confirming catastrophic backtracking mathematically; that is Phase 2's job.
>
> 1. **Nested quantifiers** in a compiled or inline regex:
>    - `(a+)+`, `(a*)*`, `(\w+)+`, `(\s*\w+)+`, `(.+)+`
>    - `([a-z]+\s*)+`, `(\d+\.)+`, `([\w-]+\.)+` applied to user input
>
> 2. **Overlapping alternations** in a repeated group:
>    - `(a|aa)+`, `(ab|a)+`, `(foo|fo)+`
>
> 3. **Location matters — flag with higher priority if in**:
>    - Auth middleware (runs on every request)
>    - Router/dispatcher middleware
>    - Email or URL validation called from registration or login
>    - Rate-limit key extraction from request data
>
> 4. **Language-specific patterns**:
>    - Python: `re.compile(r'...')`, `re.match(...)`, `re.search(...)` where the pattern contains the above
>    - Node.js: `/pattern/` literal or `new RegExp(pattern)` in middleware or validator
>    - Ruby: `Regexp.new(...)`, `/pattern/` in a route constraint or validator
>    - Java: `Pattern.compile(...)` in a filter or servlet
>    - PHP: `preg_match('/.../', $user_input)`
>
> **What to skip for ReDoS**:
> - Go `regexp` package — RE2-based, no catastrophic backtracking possible
> - Rust `regex` crate — RE2-based
> - Patterns applied only to hardcoded or server-controlled strings
> - Simple patterns with no nesting or alternation: `^\d{1,10}$`, `^[a-z]+$`
>
> **Output format** — write to `sast/availability-recon.md`:
>
> ```markdown
> # Availability Recon: [Project Name]
>
> ## Summary
> Found [N] race condition candidates and [M] ReDoS candidates.
>
> ## Race Condition / TOCTOU Candidates
>
> ### RC-1. [Descriptive name — e.g., "Balance check-then-deduct in purchase endpoint"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Pattern type**: [balance deduction / coupon single-use / file existence / bonus claim]
> - **Check statement**: [the condition being checked]
> - **Write statement**: [the mutation that follows]
> - **Atomicity gap**: [are these in the same SQL statement? in a transaction? no protection?]
> - **Code snippet**:
>   ```
>   [the check and write statements with surrounding context]
>   ```
>
> ## ReDoS Candidates
>
> ### RE-1. [Descriptive name — e.g., "Nested quantifier in email validation middleware"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route — note if in middleware]
> - **Regex pattern**: `[the full pattern]`
> - **Problematic construct**: [e.g., "nested quantifier `(\w+\s*)+`" or "overlapping alternation `(a|aa)+`"]
> - **Input source**: [where the input comes from — request header / body / query param / etc.]
> - **Input bounded**: [yes/no — is length validated before the regex runs?]
> - **Code snippet**:
>   ```
>   [the regex definition and the call site applying it to user input]
>   ```
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/availability-recon.md`. If the recon found **zero candidates** across both sections (both summaries report 0, or both candidate sections are empty or absent), **skip Phase 2 entirely**. Instead, write the following content to `sast/availability-results.md` and stop:

```markdown
# Availability Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate (race condition or ReDoS).

### Phase 2: Verify — Confirm Exploitability (Batched)

After Phase 1 completes, read `sast/availability-recon.md` and collect all candidates (RC-N and RE-N items combined). Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies only its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/availability-recon.md` and count all candidates across both sections (RC-1, RC-2, ..., RE-1, RE-2, ...).
2. Combine them into a single ordered list and divide into batches of up to 3.
3. For each batch, extract the full text of those candidate sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/availability-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select only the matching examples from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate, confirm whether it is a real vulnerability. Write results to `sast/availability-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand the concurrency model, database, and request lifecycle.
>
> **Verification instructions by type**:
>
> **For Race Condition / TOCTOU candidates**:
> 1. Is the check-and-write pair wrapped in a database transaction? If yes, what isolation level? SERIALIZABLE prevents races; READ COMMITTED does not.
> 2. Is the update an atomic single SQL statement that checks and writes in one operation (`UPDATE ... WHERE balance >= ?`)? If yes, NOT VULNERABLE.
> 3. Is there a `SELECT FOR UPDATE` or advisory lock acquired before the check? If yes, likely NOT VULNERABLE (confirm lock scope).
> 4. Is the shared state protected by an in-process mutex? Note: in-process mutexes do NOT protect against races in multi-process or multi-server deployments.
> 5. Is this endpoint callable concurrently by the same user (no rate limit, session lock, or serialization that would prevent two simultaneous requests)? If concurrent calls are possible and there's no atomic protection, it's VULNERABLE.
>
> **For ReDoS candidates**:
> 1. Is the regex engine RE2-based (Go `regexp`, Rust `regex`)? If yes, NOT VULNERABLE — RE2 guarantees linear time.
> 2. Does the pattern contain nested quantifiers (`(x+)+`, `(x*)*`) or overlapping alternations (`(a|aa)+`)? Confirm by reading the exact pattern.
> 3. Is the input length bounded to a small constant (e.g., ≤ 64 chars) before the regex runs? If yes, the backtracking window is limited — note the bound and classify as LOW risk even if the pattern is technically vulnerable.
> 4. Is the regex applied in middleware or on every request? If yes, a single crafted request can cause DoS — HIGH severity.
> 5. Is the regex applied only on a low-traffic or authenticated endpoint? If yes, impact is reduced — MEDIUM severity.
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: Race condition with no atomic protection; OR ReDoS with catastrophic backtracking pattern on unbounded user input.
> - **Likely Vulnerable**: Race condition with partial protection (e.g., in-process mutex only, no DB-level atomicity); OR ReDoS with bounded input but a very large bound (> 1000 chars).
> - **Not Vulnerable**: Atomic DB operation or SELECT FOR UPDATE; OR RE2 engine; OR input length bounded to ≤ 100 chars before a mildly risky pattern.
> - **Needs Manual Review**: Cannot determine isolation level, lock scope, or input origin with confidence.
>
> **Output format** — write to `sast/availability-batch-[N].md`:
>
> ```markdown
> # Availability Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **Type**: Race Condition / ReDoS
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Severity**: Critical / High / Medium
> - **Issue**: [e.g., "Balance check and deduction in two non-atomic operations — concurrent requests both pass the check before either commits"]
> - **Verification**: [What was checked and what confirmed the vulnerability]
> - **Impact**: [What an attacker can do — overdraw funds, reuse coupon, duplicate bonus, crash server via CPU exhaustion]
> - **Remediation**: [Atomic DB update / SELECT FOR UPDATE / RE2 pattern / length bound]
> - **Dynamic Test**:
>   ```
>   [For race conditions: concurrent curl commands or load test scenario.
>    For ReDoS: crafted input string that triggers backtracking, e.g., 'a' * 30 + '!']
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **Type**: Race Condition / ReDoS
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Severity**: Medium / Low
> - **Issue**: [partial protection present, explain gap]
> - **Concern**: [why it remains a risk]
> - **Remediation**: [specific fix]
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "Single atomic UPDATE with WHERE guard" or "Go regexp (RE2) engine — linear time guaranteed"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [what could not be determined]
> - **Suggestion**: [what to trace manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/availability-batch-*.md` file and merge them into a single `sast/availability-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/availability-batch-1.md`, `sast/availability-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/availability-results.md` using this format:

```markdown
# Availability Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### Race Conditions / TOCTOU

[All race condition findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]

### ReDoS

[All ReDoS findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]
```

5. After writing `sast/availability-results.md`, **delete all intermediate files**: `sast/availability-recon.md` and all `sast/availability-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text from the recon file, not the entire recon file.
- **Race condition on financial operation** (balance, payment, refund) = High severity at minimum. Coupon race = Medium-High.
- **ReDoS in auth middleware** = High (affects every request). ReDoS on a single non-middleware endpoint = Medium.
- **Atomic DB pattern is the key fix for race conditions** — not application-level locking, which doesn't work across processes.
- **In-process mutexes are insufficient** for multi-process or horizontally scaled deployments — always note this in the finding.
- **Go `regexp` and Rust `regex` are safe from ReDoS** — they use RE2 engines. Do not flag regex vulnerabilities in these languages unless using a non-standard library.
- **Input length bounding matters for ReDoS severity**: a nested quantifier on a 10-char bounded input is Low risk; the same pattern on unbounded input is High.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/availability-recon.md` and all `sast/availability-batch-*.md` files after the final `sast/availability-results.md` is written.
