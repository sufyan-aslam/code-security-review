---
name: cs-files
description: >-
  Detect file operation vulnerabilities (path traversal, insecure file upload
  including Zip Slip and SVG) using a three-phase approach: recon (find file
  path construction and upload handling), batched verify (check sanitisation in
  parallel subagents, 3 candidates each), and merge. Requires
  sast/architecture.md. Outputs sast/files-results.md.
---

# File Operation Vulnerability Detection

You are performing a focused security assessment to find file operation vulnerabilities (path traversal, insecure file upload, and Zip Slip) in a codebase. This skill uses a three-phase approach with subagents: **recon** (find file path construction sites and upload handlers), **batched verify** (sanitisation analysis in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What is Path Traversal and Insecure File Upload

File operation vulnerabilities occur when user-supplied input controls file paths or upload destinations without proper sanitisation, allowing attackers to read or write files outside the intended directory. Archive extraction without path validation enables Zip Slip, which can overwrite arbitrary files on the server.

The core pattern: *user-supplied path or filename reaches a file operation call without canonical path validation or content type enforcement.*

### What Path Traversal IS

- User-supplied path/filename used in file operations without sanitisation: `open(base_dir + user_input)`, `Path(user_path)`, `os.path.join(base, user_input)`
- `os.path.join` with an absolute second argument silently ignores the base: `os.path.join('/var/uploads', '/etc/passwd')` returns `/etc/passwd` — this is a very common false-safe pattern
- `send_file(request.args.get('filename'))`, `res.sendFile(req.query.file)` with no path validation
- Archive extraction without checking member paths: `zipfile.extractall()`, `tarfile.extract()` without canonical path assertions (Zip Slip)
- `realpath()` / `resolve()` used incorrectly — the resolved path must be asserted to start with the allowed base after resolution, not before

### What Insecure File Upload IS

- Extension bypass: validating only the file extension, which can be bypassed with double extensions (`shell.php.jpg`, `file.pHp`, `.php5`, `.phtml`)
- Content-Type bypass: trusting the MIME type from the `Content-Type` request header — the attacker controls this header
- No content validation: magic bytes not checked; SVG files with embedded `<script>` tags served without sanitisation
- Storage in a web-accessible directory: uploaded executable scripts can be served and executed by the web server
- User-supplied filename used directly: missing randomisation allows path traversal via filename (`../../../etc/cron.d/evil`)
- Zip Slip via archive upload: a zip or tar archive containing member paths like `../../etc/cron.d/evil` that escape the extraction directory

### What Path Traversal / File Upload IS NOT

Do not flag these as vulnerabilities:

- `os.path.realpath()` followed by an assertion that the result starts with the allowed base: safe canonical path check
- `werkzeug.utils.secure_filename()` applied to user-supplied filenames: strips path separators and dangerous characters
- File type validated by magic bytes (not just extension): robust content-type check
- Files stored outside the web root with randomised names (UUID): no traversal possible via web serving
- Zip/tar extraction with a canonical path check: `assert str(canonical_path).startswith(str(extract_dir))` before extraction

### Patterns That Prevent These Vulnerabilities

**Path traversal prevention**:
```python
# Python — resolve canonical path and assert prefix
import os

BASE_DIR = '/var/app/uploads'

def safe_open(user_filename):
    # SECURE: resolve, then assert
    full_path = os.path.realpath(os.path.join(BASE_DIR, user_filename))
    if not full_path.startswith(BASE_DIR + os.sep):
        raise ValueError("Path traversal attempt detected")
    return open(full_path)

# Using werkzeug for filenames
from werkzeug.utils import secure_filename
filename = secure_filename(user_supplied_name)  # strips ../ etc.
```

```javascript
// Node.js — resolve and assert prefix
const path = require('path');
const BASE = path.resolve('/var/app/uploads');

function safeReadFile(userInput) {
  const resolved = path.resolve(BASE, userInput);
  if (!resolved.startsWith(BASE + path.sep)) {
    throw new Error('Path traversal attempt');
  }
  return fs.readFileSync(resolved);
}
```

**File upload prevention**:
```python
# Python — magic bytes check + secure filename + store outside web root
import magic
import uuid

ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png', 'image/gif'}
UPLOAD_DIR = '/var/secure/uploads'   # outside web root

def handle_upload(file):
    header = file.read(1024)
    file.seek(0)
    mime = magic.from_buffer(header, mime=True)
    if mime not in ALLOWED_MIME_TYPES:
        raise ValueError("File type not allowed")
    filename = str(uuid.uuid4())   # randomised, no user input
    file.save(os.path.join(UPLOAD_DIR, filename))
```

**Zip Slip prevention**:
```python
# Python — check canonical path of each member before extracting
import zipfile, os

def safe_extract(zip_path, extract_dir):
    extract_dir = os.path.realpath(extract_dir)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            member_path = os.path.realpath(os.path.join(extract_dir, member))
            if not member_path.startswith(extract_dir + os.sep):
                raise ValueError(f"Zip Slip attempt: {member}")
        zf.extractall(extract_dir)  # safe after all members checked
```

---

## Vulnerable vs. Secure Examples

### Path Traversal — Python (os.path.join absolute path bypass)

```python
# VULNERABLE: os.path.join ignores BASE_DIR when user_path is absolute
BASE_DIR = '/var/app/uploads'

@app.route('/download')
def download():
    filename = request.args.get('file')
    full_path = os.path.join(BASE_DIR, filename)   # if filename='/etc/passwd', returns '/etc/passwd'
    return send_file(full_path)

# SECURE: realpath + prefix assertion
@app.route('/download')
def download():
    filename = request.args.get('file')
    full_path = os.path.realpath(os.path.join(BASE_DIR, filename))
    if not full_path.startswith(BASE_DIR + os.sep):
        abort(400)
    return send_file(full_path)
```

### Path Traversal — Node.js (res.sendFile)

```javascript
// VULNERABLE: no path validation
app.get('/file', (req, res) => {
  const file = req.query.name;
  res.sendFile(path.join(__dirname, 'uploads', file));
});

// SECURE: resolve and assert prefix
app.get('/file', (req, res) => {
  const file = req.query.name;
  const resolved = path.resolve(__dirname, 'uploads', file);
  const base = path.resolve(__dirname, 'uploads');
  if (!resolved.startsWith(base + path.sep)) {
    return res.status(400).send('Invalid path');
  }
  res.sendFile(resolved);
});
```

### Insecure File Upload — Flask (extension check only)

```python
# VULNERABLE: only checks extension — bypass with double extension (shell.php.jpg)
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    if '.' not in file.filename or file.filename.rsplit('.', 1)[1].lower() not in {'jpg', 'png'}:
        return 'Not allowed', 400
    file.save(os.path.join(UPLOAD_DIR, file.filename))   # also: user filename used directly
    return 'Uploaded'

# SECURE: magic bytes check + secure_filename + random name + outside web root
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    header = file.read(1024)
    file.seek(0)
    mime = magic.from_buffer(header, mime=True)
    if mime not in {'image/jpeg', 'image/png'}:
        return 'Not allowed', 400
    filename = str(uuid.uuid4())
    file.save(os.path.join('/var/secure/uploads', filename))
    return 'Uploaded'
```

### Insecure File Upload — Content-Type bypass

```python
# VULNERABLE: trusts attacker-controlled Content-Type header
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    if request.content_type not in ['image/jpeg', 'image/png']:
        return 'Not allowed', 400
    # Attacker sends a PHP webshell with Content-Type: image/jpeg
    file.save(os.path.join(WEB_ROOT, 'uploads', file.filename))
    return 'Uploaded'
```

### Zip Slip — Python (extractall without path check)

```python
# VULNERABLE: extracts all members without checking paths — allows ../../ escape
import zipfile

@app.route('/import', methods=['POST'])
def import_archive():
    uploaded = request.files['archive']
    with zipfile.ZipFile(uploaded) as zf:
        zf.extractall('/var/app/data')   # Zip Slip: member '../../etc/cron.d/evil' escapes
    return 'Imported'

# SECURE: check each member's canonical path before extracting
@app.route('/import', methods=['POST'])
def import_archive():
    uploaded = request.files['archive']
    extract_dir = os.path.realpath('/var/app/data')
    with zipfile.ZipFile(uploaded) as zf:
        for member in zf.namelist():
            dest = os.path.realpath(os.path.join(extract_dir, member))
            if not dest.startswith(extract_dir + os.sep):
                return 'Zip Slip attempt detected', 400
        zf.extractall(extract_dir)
    return 'Imported'
```

### SVG Upload with embedded script

```python
# VULNERABLE: SVG accepted and served directly — SVG can contain <script> tags
ALLOWED_EXTENSIONS = {'png', 'jpg', 'gif', 'svg'}

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    ext = file.filename.rsplit('.', 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return 'Not allowed', 400
    file.save(os.path.join(WEB_ROOT, 'avatars', file.filename))
    return 'Uploaded'

# SECURE option 1: reject SVG entirely for user uploads
# SECURE option 2: sanitise SVG with a library (strip <script>, event handlers) before saving
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find File Path Construction and Upload Handling Sites

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where user-supplied input is used in file operations, upload handling, or archive extraction without evident sanitisation. Write results to `sast/files-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, file storage patterns, and upload handling libraries.
>
> **What to search for**:
>
> **1. File open/read/write/delete with user-supplied path component**:
>    - `open(` / `Path(` / `pathlib.Path(` with any variable argument
>    - `os.path.join(` with at least one variable argument
>    - `fs.readFile(` / `fs.writeFile(` / `fs.unlink(` with a variable path
>    - File operations in any language where the path argument includes a request-derived variable
>
> **2. serve-file / send-file calls with user-supplied filename**:
>    - `send_file(request.args.` / `send_file(request.GET.` / `send_from_directory(` with variable
>    - `res.sendFile(req.query.` / `res.sendFile(req.params.`
>    - `ServeFile(` / `StaticFile(` with variable path (Go)
>    - Any equivalent file-serving call where the path is user-controlled
>
> **3. File upload handlers**:
>    - Multipart form file handling: `request.files[`, `req.file`, `req.files`, `multer`, `busboy`
>    - File save calls: `file.save(`, `shutil.move(`, `fs.writeFile(` in an upload handler
>    - Check whether filename comes from the user (`file.filename`, `req.file.originalname`) vs. randomised
>    - Check whether file type is validated and how (extension only vs. magic bytes)
>    - Check whether files are stored in a web-accessible directory
>
> **4. Archive extraction calls**:
>    - `zipfile.extractall(` / `zipfile.extract(` (Python)
>    - `tarfile.extractall(` / `tarfile.extract(` (Python)
>    - `ZipFile.extractAll(` / `unzipper.Extract(` (Node.js)
>    - `unzip` / `tar xf` in subprocess calls with user-supplied archive
>    - Any archive extraction where a path check on member names is not immediately visible
>
> **5. `os.path.join` / `Path()` / `path.join` with any variable argument**:
>    - Flag even if only one argument is a variable — Phase 2 will determine whether it's user-controlled
>    - Pay special attention to patterns where the variable could be an absolute path (bypassing the base)
>
> **Output format** — write to `sast/files-recon.md`:
>
> ```markdown
> # Files Recon: [Project Name]
>
> ## Summary
> Found [N] candidates across Path Operations, File Serving, Upload Handlers, and Archive Extraction.
>
> ## Path Operations
>
> ### 1. [Descriptive name — e.g., "os.path.join with user filename in download handler"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Operation**: [open / read / write / delete / Path() / os.path.join / etc.]
> - **Variable(s) in path**: `var_name` — [apparent origin note]
> - **Code snippet**:
>   ```
>   [the file operation call]
>   ```
>
> ## File Serving
>
> ### N. [Descriptive name]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [route]
> - **Serve call**: [send_file / res.sendFile / etc.]
> - **Variable(s)**: `var_name`
> - **Code snippet**:
>   ```
>   [the serve call]
>   ```
>
> ## Upload Handlers
>
> ### N. [Descriptive name — e.g., "Flask upload endpoint: extension-only check, user filename, web-accessible dir"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [route]
> - **Filename source**: [user-supplied / randomised]
> - **Type validation**: [none / extension only / Content-Type header / magic bytes]
> - **Storage location**: [relative path — is it web-accessible?]
> - **Code snippet**:
>   ```
>   [the upload handler]
>   ```
>
> ## Archive Extraction
>
> ### N. [Descriptive name — e.g., "zipfile.extractall without Zip Slip check"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Extraction call**: [zipfile.extractall / tarfile.extract / etc.]
> - **Path check visible**: [yes / no]
> - **Code snippet**:
>   ```
>   [the extraction call]
>   ```
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/files-recon.md`. If the recon found **zero candidates** across all sections (the summary reports "Found 0" or all sections are empty), **skip Phase 2 entirely**. Instead, write the following content to `sast/files-results.md` and stop:

```markdown
# File Operation Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate.

### Phase 2: Verify — Sanitisation Analysis (Batched)

After Phase 1 completes, read `sast/files-recon.md` and collect all numbered candidates across all sections. Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies sanitisation only for its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/files-recon.md` and count all numbered candidates across all sub-sections.
2. Divide them into batches of up to 3. For example, 8 candidates → 3 batches (3+3+2).
3. For each batch, extract the full text of those candidate sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/files-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate, determine whether the file operation is properly protected against path traversal, insecure upload, or Zip Slip. Write results to `sast/files-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, file storage patterns, and where the web root is relative to the upload directory.
>
> **Verification questions by candidate type**:
>
> **Path operations and file serving**:
> 1. Is the path/filename user-supplied (from request params, form data, headers)?
> 2. Is `realpath()` / `resolve()` called on the full path *before* use?
> 3. Is the resolved path asserted to start with the intended base directory?
> 4. Is `werkzeug.secure_filename()` or equivalent applied to the filename component?
> 5. Could the variable be an absolute path that would cause `os.path.join` to ignore the base?
>
> **Upload handlers**:
> 1. Is the filename user-supplied or server-generated (UUID/random)?
> 2. Is file type validated? If yes, how: extension only (bypassable), Content-Type header (bypassable), or magic bytes (robust)?
> 3. Is the storage directory inside the web root (serving risk) or outside it (safer)?
> 4. Are SVG files accepted? If so, is their content sanitised before storage?
> 5. Could a malicious filename cause path traversal during the save operation?
>
> **Archive extraction**:
> 1. Is there a canonical path check on each member before extraction?
> 2. Does the check assert that the canonical member path starts with the canonical extraction directory?
> 3. Is the check done *before* any extraction, or only after (too late)?
>
> **Mitigations that make an operation safe**:
> - Path: `realpath` + prefix assertion with `os.sep` appended (prevents partial prefix match)
> - Upload: magic bytes check + randomised server-generated filename + storage outside web root
> - Archive: per-member canonical path check before any extraction call
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably reaches an unprotected file operation / upload / extraction.
> - **Likely Vulnerable**: User input probably reaches the operation (indirect flow) or only partial mitigation is present (extension-only check, Content-Type only).
> - **Not Vulnerable**: Proper canonical path check / magic bytes / randomised filename / outside web root — all relevant mitigations in place.
> - **Needs Manual Review**: Cannot determine whether input is user-controlled or whether mitigations are sufficient without tracing deeper.
>
> **Output format** — write to `sast/files-batch-[N].md`:
>
> ```markdown
> # Files Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [Path Traversal / Insecure File Upload / Zip Slip / SVG XSS]
> - **Issue**: [e.g., "User-supplied filename passed to os.path.join without realpath check; absolute path bypasses base"]
> - **Taint trace**: [Step-by-step from entry point to the file operation]
> - **Impact**: [What an attacker can do — read /etc/passwd, write webshell, overwrite cron job, etc.]
> - **Remediation**: [realpath + assert startswith; secure_filename; magic bytes; store outside webroot; Zip Slip member check]
> - **Dynamic Test**:
>   ```
>   [Example payload. For path traversal: GET /download?file=../../../etc/passwd
>    For Zip Slip: craft zip with member '../../evil' and upload]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Vulnerability type**: [Path Traversal / Insecure File Upload / Zip Slip / SVG XSS]
> - **Issue**: [Indirect flow or partial mitigation]
> - **Taint trace**: [Best-effort trace; mark uncertain steps]
> - **Concern**: [Why it remains a risk — e.g., extension-only check bypassable with double extension]
> - **Remediation**: [Specific fix]
> - **Dynamic Test**:
>   ```
>   [payload to attempt]
>   ```
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "realpath + prefix assertion present" or "magic bytes check + UUID filename + outside web root"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why determination could not be made]
> - **Suggestion**: [What to trace manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/files-batch-*.md` file and merge them into a single `sast/files-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/files-batch-1.md`, `sast/files-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/files-results.md` using this format:

```markdown
# File Operation Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### Path Traversal

[All path traversal findings — VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### Insecure File Upload

[All file upload findings, same ordering.]

### Zip Slip

[All Zip Slip findings, same ordering.]
```

5. After writing `sast/files-results.md`, **delete all intermediate files** (`sast/files-recon.md` and all `sast/files-batch-*.md` files).

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent.
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text, not the entire recon file.
- **Critical severity**: webshell upload to a web-accessible directory; Zip Slip to write to `/etc/cron.d` or init scripts.
- **High severity**: path traversal reading `/etc/passwd`, private keys, or app config files.
- **Medium-High severity**: SVG upload with embedded `<script>` served directly to other users.
- **`os.path.join(base, user_input)` where user_input is absolute silently ignores base** — this is the most common false-safe pattern. Always flag any `os.path.join` with a variable second argument for Phase 2 verification.
- `realpath()` / `resolve()` are only safe when the returned path is *asserted* to start with the allowed base (plus `os.sep` to prevent partial prefix matches like `/var/uploads-evil`).
- Extension-only validation is always Likely Vulnerable — flag it even if the bypass requires a specific server configuration (e.g., Apache `.htaccess` treating `.php5` as PHP).
- Content-Type header validation alone is always Likely Vulnerable — the attacker controls this header.
- Zip Slip in archive upload = Critical if the extraction directory is writable and system files are in scope.
- Clean up intermediate files: delete `sast/files-recon.md` and all `sast/files-batch-*.md` files after the final `sast/files-results.md` is written.
