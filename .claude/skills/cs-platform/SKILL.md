---
name: cs-platform
description: >-
  Detect platform-specific vulnerabilities (insecure deserialization and
  prototype pollution) using a recon and verify approach. Requires
  sast/architecture.md. Outputs sast/platform-results.md.
---

# Platform-Specific Vulnerability Detection

You are performing a focused security assessment to find platform-specific vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find insecure deserialization and prototype pollution call sites), **batched verify** (confirm exploitability in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What are Platform-Specific Vulnerabilities

This skill covers two distinct classes of platform-level vulnerabilities: insecure deserialization and prototype pollution.

### 1. Insecure Deserialization

Insecure deserialization occurs when an application deserializes data from an untrusted source using a format that can instantiate arbitrary objects or execute code during the deserialization process.

**What insecure deserialization IS**:

- **Python**:
  - `pickle.loads(user_data)` — can execute arbitrary code during deserialization via `__reduce__`
  - `yaml.load(user_data)` without `Loader=yaml.SafeLoader` — full Python object deserialization
  - `marshal.loads(user_data)` — arbitrary code execution
  - `shelve` opened with a user-controlled key or storing user-provided values deserialized on access

- **Node.js / JavaScript**:
  - `node-serialize` library with user input: `serialize.unserialize(user_data)` — IIFE gadget in serialized functions
  - `serialize-javascript` with `eval()` or `Function()` on the result
  - `JSON.parse()` with a reviver function that calls `eval()` or `Function()` on string values

- **Java**:
  - `new ObjectInputStream(userStream).readObject()` with a user-supplied byte stream
  - XStream without a security framework: `xstream.fromXML(userInput)` — arbitrary class instantiation
  - Kryo deserializing untrusted data without a class allowlist
  - Hessian deserializing untrusted data
  - Apache Commons Collections, Spring Framework, or other libraries with known gadget chains in the classpath

- **PHP**:
  - `unserialize($_POST['data'])` — arbitrary object instantiation, `__wakeup` / `__destruct` gadget chains
  - `unserialize(base64_decode($cookie))` — cookie deserialization

- **Ruby**:
  - `Marshal.load(user_data)` — arbitrary code execution
  - `YAML.load(user_data)` (not `safe_load`) — arbitrary Ruby object instantiation

- **.NET**:
  - `BinaryFormatter.Deserialize(userStream)` — deprecated, arbitrary code execution
  - `SoapFormatter.Deserialize(userStream)`
  - `TypeNameHandling.Auto` or `TypeNameHandling.All` in Newtonsoft.Json (JSON.NET) — arbitrary type instantiation via `$type` field

**Impact note**: Even without immediate RCE evidence in the code, flag insecure deserialization — gadget chain exploits may exist in the classpath/imported packages, and property injection and DoS are independently sufficient for High severity.

**What insecure deserialization is NOT**:
- `yaml.safe_load(data)` (Python) — safe: only basic YAML types, no object instantiation
- `json.loads(data)` (Python) without a dangerous reviver — safe: JSON only maps to primitive types and dicts
- `JSON.parse(str)` (JavaScript) without a dangerous reviver — safe
- Deserialization of data that is exclusively internal and never reaches a user-controlled channel — not a finding (but note if the data transits through a user-controlled storage layer)
- Java `ObjectInputStream` reading from a localhost socket in a clearly internal service-to-service call where no user data reaches the stream

**Prevention**:
- Never deserialize untrusted data with `pickle`, `marshal`, `ObjectInputStream`, `BinaryFormatter`, `Marshal.load`, or `unserialize()`
- Python: use `json.loads()` + schema validation (pydantic, marshmallow); use `yaml.safe_load()` for YAML
- Java: use JSON (Jackson, Gson) with schema validation; if ObjectInputStream is required, use SerialKiller or NotSoSerial javaagent with an allowlist; prefer protobuf or Avro for binary formats
- PHP: use `json_decode()` instead of `unserialize()`; if `unserialize()` is required, use the `allowed_classes` option to restrict instantiable classes
- Ruby: avoid `Marshal.load` and `YAML.load` on untrusted data; use `JSON.parse` or `YAML.safe_load`
- .NET: avoid `BinaryFormatter` (deprecated); use `System.Text.Json` or `Newtonsoft.Json` with `TypeNameHandling.None`

### 2. Prototype Pollution (JavaScript / Node.js)

Prototype pollution occurs when user-controlled JSON containing `__proto__`, `constructor`, or `prototype` keys is merged into an existing JavaScript object in a way that sets properties on `Object.prototype`, affecting all objects in the process.

**What prototype pollution IS**:

- Recursive merge or deep clone utilities applied to user-controlled JSON:
  - `_.merge(target, userObject)` — Lodash `merge` (fixed in lodash >= 4.17.21 only for the `_.merge` path, but other paths may remain)
  - `_.defaultsDeep(target, userInput)` — Lodash `defaultsDeep`
  - `jQuery.extend(true, target, userInput)` — deep extend with user input
  - Custom recursive merge functions that iterate object keys with `obj[key] = source[key]` without filtering prototype keys
  - `deepmerge`, `merge-deep`, `object-assign-deep`, `hoek` — many small utility libraries have had prototype pollution CVEs

- Impact: setting `__proto__.x = value` affects `Object.prototype.x` for all objects in the current Node.js process. This can:
  - Override expected default values and bypass application logic
  - Enable RCE in Node.js via gadget chains (e.g., setting `__proto__.env.NODE_OPTIONS` or `__proto__.main`)
  - Cause server crashes via property conflicts

**What prototype pollution is NOT**:
- `Object.create(null)` used as the accumulator — creates an object with no prototype, cannot be polluted
- `structuredClone(obj)` — deep clone that strips prototype-altering keys
- Deep merge that explicitly filters `__proto__`, `constructor`, and `prototype` keys before merging
- `JSON.parse(JSON.stringify(obj))` — strips prototype keys (a simple but effective sanitizer)

**Prevention**:
- Filter `__proto__`, `constructor`, and `prototype` keys before any deep merge: `Object.entries(obj).filter(([k]) => !['__proto__', 'constructor', 'prototype'].includes(k))`
- Use `Object.create(null)` as the accumulator object for key-value collection
- Prefer `structuredClone()` (Node.js 17+) for deep copy operations
- Use schema validation (ajv, joi, zod) to allow-list expected keys before passing user JSON to merge functions
- Keep Lodash and other utility libraries updated — many prototype pollution CVEs have been fixed in patch releases

---

## Vulnerable vs. Secure Examples

### Python — Insecure Deserialization (pickle)

```python
# VULNERABLE: pickle.loads on user-controlled data (cookie, request body, etc.)
import pickle, base64

@app.route('/load', methods=['POST'])
def load_session():
    data = base64.b64decode(request.cookies.get('session_data'))
    obj = pickle.loads(data)  # arbitrary code execution
    return jsonify(obj)

# SECURE: use JSON with schema validation
import json
from pydantic import BaseModel

class SessionData(BaseModel):
    user_id: int
    preferences: dict

@app.route('/load', methods=['POST'])
def load_session():
    data = json.loads(request.cookies.get('session_data'))
    obj = SessionData(**data)  # schema-validated, no object instantiation
    return jsonify(obj.dict())
```

### Python — YAML Deserialization

```python
# VULNERABLE: yaml.load without SafeLoader
import yaml

@app.route('/config', methods=['POST'])
def parse_config():
    config = yaml.load(request.data, Loader=yaml.Loader)  # full object deserialization
    return jsonify(config)

# SECURE: yaml.safe_load
@app.route('/config', methods=['POST'])
def parse_config():
    config = yaml.safe_load(request.data)  # only basic YAML types
    return jsonify(config)
```

### Java — ObjectInputStream

```java
// VULNERABLE: deserializing user-supplied byte stream
@PostMapping("/import")
public ResponseEntity<String> importData(@RequestBody byte[] data) throws Exception {
    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
    Object obj = ois.readObject();  // arbitrary class instantiation
    return ResponseEntity.ok("Imported");
}

// SECURE: use JSON with strict typing
@PostMapping("/import")
public ResponseEntity<String> importData(@RequestBody ImportRequest req) {
    // Jackson maps to ImportRequest only — no arbitrary class instantiation
    processImport(req);
    return ResponseEntity.ok("Imported");
}
```

### PHP — unserialize

```php
// VULNERABLE: unserialize on cookie value
function loadCart() {
    $cartData = $_COOKIE['cart'];
    $cart = unserialize(base64_decode($cartData));  // __wakeup gadget chain possible
    return $cart;
}

// SECURE: json_decode
function loadCart() {
    $cartData = $_COOKIE['cart'];
    $cart = json_decode(base64_decode($cartData), true);  // no object instantiation
    return $cart;
}
```

### Ruby — Marshal.load

```ruby
# VULNERABLE: Marshal.load on user input
def load_state
  data = Base64.decode64(params[:state])
  obj = Marshal.load(data)  # arbitrary code execution
  render json: obj
end

# SECURE: JSON.parse
def load_state
  data = Base64.decode64(params[:state])
  obj = JSON.parse(data)  # safe primitive types only
  render json: obj
end
```

### Node.js — Prototype Pollution (Lodash merge)

```javascript
// VULNERABLE: lodash merge with user-supplied JSON
const _ = require('lodash');

app.post('/config/update', (req, res) => {
  const userConfig = req.body;  // attacker sends { "__proto__": { "isAdmin": true } }
  const merged = _.merge({}, userConfig);  // pollutes Object.prototype.isAdmin
  applyConfig(merged);
  res.json({ ok: true });
});

// SECURE: filter prototype keys before merge
app.post('/config/update', (req, res) => {
  const userConfig = req.body;
  const safe = Object.fromEntries(
    Object.entries(userConfig).filter(
      ([k]) => !['__proto__', 'constructor', 'prototype'].includes(k)
    )
  );
  const merged = _.merge({}, safe);
  applyConfig(merged);
  res.json({ ok: true });
});
```

### Node.js — Custom Recursive Merge

```javascript
// VULNERABLE: custom deep merge without key filtering
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);  // no __proto__ filter
    } else {
      target[key] = source[key];  // target.__proto__.x = source.__proto__.x
    }
  }
  return target;
}

// SECURE: filter prototype-polluting keys
function deepMerge(target, source) {
  const DENY = new Set(['__proto__', 'constructor', 'prototype']);
  for (const key of Object.keys(source)) {
    if (DENY.has(key)) continue;  // skip dangerous keys
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = Object.create(null);
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Deserialization and Prototype Pollution Call Sites

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase that calls a potentially unsafe deserialization function, or passes user-controlled data into a deep merge or object cloning utility. Write results to `sast/platform-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack and which serialization/utility libraries are in use.
>
> **Section 1 — Insecure Deserialization Call Sites**:
>
> Search for calls to known unsafe deserialization functions. Flag ANY call — you are not yet tracing whether the input is user-controlled; that is Phase 2's job.
>
> **Python**:
> - `pickle.loads(`, `pickle.load(`, `cPickle.loads(`, `cPickle.load(`
> - `yaml.load(` — flag unless it has `Loader=yaml.SafeLoader` as a keyword argument on the same call
> - `marshal.loads(`, `marshal.load(`
> - `shelve.open(` — flag if any user-controlled value is used as a key or stored value
>
> **Node.js / JavaScript**:
> - `require('node-serialize')` or `serialize.unserialize(`
> - `require('serialize-javascript')` followed by `eval(` or `Function(`
> - `JSON.parse(` with a second argument (reviver function) — read the reviver to check if it calls `eval` or `Function`
>
> **Java**:
> - `new ObjectInputStream(` followed by `.readObject(`
> - `xstream.fromXML(`, `XStream` class usage with `fromXML(`
> - `Kryo` with `.readObject(` or `.readClassAndObject(`
> - `HessianInput` with `.readObject(`
>
> **PHP**:
> - `unserialize(` — flag all calls; note whether the argument is a request variable, cookie, or session value
>
> **Ruby**:
> - `Marshal.load(`, `Marshal.restore(`
> - `YAML.load(` (Ruby) — flag unless it is `YAML.safe_load(`
>
> **.NET**:
> - `BinaryFormatter` with `.Deserialize(`
> - `SoapFormatter` with `.Deserialize(`
> - `TypeNameHandling.Auto` or `TypeNameHandling.All` in any `JsonSerializerSettings`
>
> **Section 2 — Prototype Pollution Call Sites (JavaScript / Node.js only)**:
>
> Search for deep merge, deep clone, or recursive object assignment utilities applied to any variable (especially one derived from request data):
>
> - `_.merge(`, `lodash.merge(` — note both arguments; flag if either could be user-supplied JSON
> - `_.defaultsDeep(`, `lodash.defaultsDeep(`
> - `jQuery.extend(true,` — the `true` makes it a deep extend
> - `deepmerge(`, `merge(` from `deepmerge` package
> - `require('hoek').merge(`, `require('hoek').applyToDefaults(`
> - Custom recursive merge functions: look for functions that iterate `Object.keys(source)` and assign `target[key] = source[key]` or recurse — check if they filter `__proto__`/`constructor`/`prototype`
>
> For each call site, note whether the source argument could be a parsed JSON object from a request body, query parameter, or other user input.
>
> **Output format** — write to `sast/platform-recon.md`:
>
> ```markdown
> # Platform-Specific Recon: [Project Name]
>
> ## Summary
> Found [N] deserialization call sites and [M] prototype pollution candidates.
>
> ## Insecure Deserialization Call Sites
>
> ### DESER-1. [Descriptive name — e.g., "pickle.loads in session loader"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Deserialization call**: [e.g., "pickle.loads(data)" or "ObjectInputStream.readObject()"]
> - **Input variable**: [the variable being deserialized — what does it appear to represent?]
> - **SafeLoader used**: N/A / Yes / No (Python yaml only)
> - **Code snippet**:
>   ```
>   [the deserialization call and the lines immediately before it that obtain the input]
>   ```
>
> ## Prototype Pollution Candidates
>
> ### PP-1. [Descriptive name — e.g., "_.merge with request body in config update handler"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Merge call**: [e.g., "_.merge(config, userInput)" or "deepMerge(target, req.body)"]
> - **Source argument**: [the variable that could be user-controlled — e.g., "req.body", "parsed JSON"]
> - **Key filtering present**: Yes / No / Unknown
> - **Code snippet**:
>   ```
>   [the merge call and context showing where the source argument comes from]
>   ```
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/platform-recon.md`. If the recon found **zero candidates** across both sections (both summaries report 0, or both sections are empty or absent), **skip Phase 2 entirely**. Instead, write the following content to `sast/platform-results.md` and stop:

```markdown
# Platform-Specific Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate (deserialization or prototype pollution).

### Phase 2: Verify — Confirm Exploitability (Batched)

After Phase 1 completes, read `sast/platform-recon.md` and collect all candidates (DESER-N and PP-N items combined). Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies only its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/platform-recon.md` and count all candidates across both sections.
2. Combine them into a single ordered list and divide into batches of up to 3.
3. For each batch, extract the full text of those candidate sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/platform-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select only the matching examples from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate, confirm whether user-controlled data reaches the unsafe call and classify the finding. Write results to `sast/platform-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand request entry points, middleware, and how data flows through the application.
>
> **Verification instructions for Insecure Deserialization**:
>
> 1. Trace the input variable backwards to its origin:
>    - Is it from a request source? HTTP body, cookie, query param, header, form field — flag as VULNERABLE.
>    - Is it from a database, where the stored value was originally accepted from user input? Trace back to the write — flag as VULNERABLE if user-controlled at write time.
>    - Is it from a config file, environment variable, or hardcoded constant with no user influence? Flag as NOT VULNERABLE.
>    - Cannot determine origin? Flag as NEEDS MANUAL REVIEW.
> 2. For Python yaml: confirm whether `Loader=yaml.SafeLoader` is passed. If `yaml.load(data)` with no Loader argument, the default is `FullLoader` in PyYAML >= 5.1 (still allows some objects) or fully unsafe in older versions — flag as VULNERABLE regardless.
> 3. For Java ObjectInputStream: check whether a SerialKiller or NotSoSerial javaagent is configured, or whether the `ObjectInputStream` is subclassed to override `resolveClass()` with an allowlist. If not, flag as VULNERABLE.
> 4. For PHP unserialize: check whether the `allowed_classes` option is used. `unserialize($data, ['allowed_classes' => false])` is safe for data-only payloads. If not present, flag as VULNERABLE.
>
> **Verification instructions for Prototype Pollution**:
>
> 1. Trace the source argument of the merge call to its origin:
>    - Is it `req.body`, `req.query`, `JSON.parse(req.body)`, or any other user-supplied JSON? Flag as VULNERABLE.
>    - Is it data read from a database that was originally user-supplied? Trace back to write — flag as VULNERABLE if user-controlled at write time.
>    - Is it a hardcoded object or a server-side config object with no user influence? Flag as NOT VULNERABLE.
> 2. Check whether prototype keys are filtered before the merge:
>    - Explicit filter of `__proto__`, `constructor`, `prototype` keys = protected — NOT VULNERABLE.
>    - `Object.create(null)` as the target/accumulator only = does not prevent pollution of shared objects — still VULNERABLE if source is user-controlled.
>    - `JSON.parse(JSON.stringify(userInput))` before merge = effectively strips prototype keys — NOT VULNERABLE.
> 3. Check library version for known-fixed CVEs (lodash, hoek, etc.) — note in finding.
>
> **Classification**:
> - **Vulnerable**: User-controlled data demonstrably reaches the unsafe deserialization call or deep merge without effective filtering.
> - **Likely Vulnerable**: User data probably reaches the call (indirect flow or opaque intermediate), or filtering is present but incomplete.
> - **Not Vulnerable**: Data is server-side only, OR safe alternative is used (yaml.safe_load, JSON.parse, allowed_classes), OR prototype keys are effectively filtered.
> - **Needs Manual Review**: Cannot determine data origin or filtering with confidence.
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Output format** — write to `sast/platform-batch-[N].md`:
>
> ```markdown
> # Platform-Specific Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **Type**: Insecure Deserialization / Prototype Pollution
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Severity**: Critical / High / Medium
> - **Issue**: [e.g., "pickle.loads() called with a base64-decoded cookie value — arbitrary code execution"]
> - **Taint trace**: [Step-by-step from entry point to the unsafe call]
> - **Impact**: [What an attacker can do — RCE / property injection / DoS / data exfiltration]
> - **Remediation**: [Specific safe alternative — yaml.safe_load, JSON + pydantic, allowed_classes, key filtering]
> - **Dynamic Test**:
>   ```
>   [For pickle/marshal: Python snippet generating a malicious payload.
>    For YAML: YAML payload using !!python/object or !!python/object/apply.
>    For prototype pollution: JSON body { "__proto__": { "isAdmin": true } } and verification step.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **Type**: Insecure Deserialization / Prototype Pollution
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Severity**: [severity]
> - **Issue**: [partial protection or indirect flow]
> - **Concern**: [why it remains a risk]
> - **Remediation**: [specific fix]
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Reason**: [e.g., "yaml.safe_load() used" or "Key filtering confirmed: __proto__ and constructor excluded" or "Data is a hardcoded server-side config"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Uncertainty**: [what could not be determined]
> - **Suggestion**: [what to trace manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/platform-batch-*.md` file and merge them into a single `sast/platform-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/platform-batch-1.md`, `sast/platform-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/platform-results.md` using this format:

```markdown
# Platform-Specific Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### Insecure Deserialization

[All deserialization findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]

### Prototype Pollution

[All prototype pollution findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]
```

5. After writing `sast/platform-results.md`, **delete all intermediate files**: `sast/platform-recon.md` and all `sast/platform-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text from the recon file, not the entire recon file.
- **Flag insecure deserialization even when immediate RCE is not proven** — gadget chains may exist in the classpath or installed packages, and property injection and DoS are independently sufficient for High severity.
- **Prototype pollution with an RCE gadget = Critical**. Even without a known gadget, prototype pollution that affects shared server state = High.
- **`pickle.loads` on user data = Critical** — always flag regardless of how the data appears to be used after deserialization.
- **`yaml.load` vs `yaml.safe_load` is a one-word fix but a Critical severity finding** — arbitrary Python object instantiation is equivalent to RCE.
- **PHP `unserialize()` on cookies = Critical** — PHP gadget chains are well-documented and widely exploited.
- **`yaml.safe_load()` is safe** — do not flag it.
- **Go is not affected by prototype pollution** — skip this check for Go-only codebases. Only flag if the codebase includes a JavaScript/Node.js component.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Second-order deserialization: a value serialized from user input at write time and deserialized at read time is still vulnerable — trace back to the write operation.
- Clean up intermediate files: delete `sast/platform-recon.md` and all `sast/platform-batch-*.md` files after the final `sast/platform-results.md` is written.
