---
name: cs-injection
description: >-
  Detect injection vulnerabilities (SQL, NoSQL, Command/RCE, SSTI, XXE, LDAP,
  Expression Language) using a three-phase approach: recon (find unsafe
  construction sites for all injection types), batched verify (taint analysis
  in parallel subagents, 3 sites each), and merge (consolidate results).
  Requires sast/architecture.md. Outputs sast/injection-results.md. Use when
  asked to find injection flaws, SQLi, command injection, RCE, SSTI, or XXE.
---

# Injection Vulnerability Detection

You are performing a focused security assessment to find injection vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find unsafe construction sites for all injection types), **batched verify** (taint analysis in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run cs-analysis first if it doesn't.

---

## What is Injection

Injection occurs when user-supplied input is incorporated into an interpreted context — a query, a command, a template, or a markup parser — without proper separation of code and data. Attackers can alter the intended semantics of the target interpreter, leading to data theft, privilege escalation, remote code execution, or denial of service.

The core pattern: *unvalidated, unescaped user input reaches an interpreter that acts on it as code or structured data rather than as a literal value.*

### What Injection IS

**SQL Injection (SQLi)**
- Concatenating user input directly into a SQL string: `"SELECT * FROM users WHERE name = '" + username + "'"`
- Using string formatting to build queries: `f"SELECT * FROM orders WHERE id = {order_id}"`
- Dynamic `ORDER BY` / column / table names from user input with no allowlist validation
- ORM raw query methods with unsanitized input: `User.objects.raw(f"SELECT * WHERE id={id}")`, `$queryRawUnsafe(input)`
- Second-order injection: input stored in the DB and later used in a raw query without re-sanitization

**NoSQL Injection**
- MongoDB `$where` operator with user-supplied string: `db.collection.find({ $where: userInput })`
- Passing raw parsed JSON from the user directly to `find()` or `findOne()`, allowing operator injection
- Elasticsearch `_search` endpoint with `script.source` set to user-supplied string
- Redis raw command execution with user-controlled arguments

**Command Injection / RCE**
- `subprocess.call(cmd, shell=True)` where `cmd` contains user input
- `os.system(user_input)`, `os.popen(user_input)`
- `eval(user_input)` or `exec(user_input)` in Python
- Node.js `child_process.exec(` `` `rm -rf ${userInput}` `` `)`
- Java `Runtime.getRuntime().exec("cmd " + userInput)`
- Unsafe deserialization: `pickle.loads(data)`, `yaml.load(data)` without `SafeLoader`, `node-serialize` deserializing untrusted input

**SSTI (Server-Side Template Injection)**
- User input used as the template string itself, not as data passed to a fixed template:
  - Jinja2: `Template(user_input).render()`
  - Twig: `$twig->createTemplate($userInput)->render([])`
  - Handlebars: `Handlebars.compile(userInput)(context)`
  - Pebble: `engine.getLiteralTemplate(userInput).evaluate(writer, context)`
  - Velocity / Freemarker: template loaded from user-supplied string

**XXE (XML External Entity)**
- XML parsers with DTD processing enabled receiving user-supplied XML:
  - Python `lxml.etree.fromstring(userXml)` without defusedxml or `resolve_entities=False`
  - Java `DocumentBuilderFactory` without `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
  - PHP `simplexml_load_string($userXml, null, LIBXML_NOENT)`
  - C# `XmlReader` without `XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }`

**LDAP & Expression Language (EL) Injection**
- LDAP filter string built by concatenating user input: `"(&(uid=" + username + ")(objectClass=user))"`
- Spring EL injection: `@Value("#{" + userInput + "}")` or `ExpressionParser.parseExpression(userInput).getValue()`
- JSP EL: `${userInput}` when user input is rendered into an EL-evaluated context
- OGNL/MVEL eval with user-supplied expression string

### What Injection is NOT

Do not flag these as injection vulnerabilities:

- **Proper parameterized SQL**: `cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))` — the query string is static
- **ORM safe query builders**: `.filter()`, `.where(col: val)`, `.findOne({ field: val })`, `prisma.$queryRaw` with tagged template literals
- **Allowlist-validated dynamic identifiers**: column/table names validated against a hardcoded set before interpolation
- **defusedxml / lxml with `resolve_entities=False`**: these disable XXE by design
- **`yaml.safe_load()`**: safe YAML loading; not the same as `yaml.load()`
- **`subprocess` with list args and no `shell=True`**: `subprocess.run(["ls", "-la", user_path])` does not invoke a shell
- **`child_process.execFile()`** or `child_process.spawn()` with an argument array: these do not pass through a shell
- **NoSQL typed queries** where operators come from server-side code, not user input: `collection.find({ userId: req.user.id })`
- **IDOR**: fetching a record by user-supplied ID without ownership check is a separate vulnerability class
- **XSS via stored data**: injecting `<script>` into the DB that renders unescaped is XSS, not injection in this context

### Patterns That Prevent Injection

When you see these patterns, the code is likely **not vulnerable**:

**Parameterized SQL**
```
# Python — psycopg2 / sqlite3
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

# Python — SQLAlchemy text() with bound params
db.session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})

# Node.js — mysql2 placeholder binding
db.query("SELECT * FROM users WHERE id = ?", [userId])

# Node.js — pg named params
pool.query("SELECT * FROM users WHERE id = $1", [userId])

# Java — PreparedStatement
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
ps.setInt(1, userId);

# Go — database/sql
db.QueryRow("SELECT * FROM users WHERE id = $1", userID)

# PHP — PDO prepared statement
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute(['id' => $userId]);

# C# — SqlCommand with parameters
cmd.CommandText = "SELECT * FROM Users WHERE Username = @username";
cmd.Parameters.AddWithValue("@username", username);
```

**ORM safe query builders**
```
# Django ORM
User.objects.filter(id=user_id)

# ActiveRecord (Rails)
User.where(name: params[:name])

# Prisma tagged template literal
await prisma.$queryRaw`SELECT * FROM users WHERE id = ${userId}`

# Mongoose typed query
Order.findOne({ _id: id, userId: req.user.id })
```

**NoSQL safe patterns**
```
# MongoDB — typed operator query, no $where
db.collection.find({ userId: req.user._id, status: "active" })

# Elasticsearch — parameterized query DSL (no script with user input)
{ "query": { "term": { "userId": userId } } }
```

**Command injection prevention**
```
# Python — list args, no shell=True
subprocess.run(["ffmpeg", "-i", user_filename, output_path], check=True)

# Node.js — execFile or spawn with arg array
child_process.execFile("convert", ["-resize", size, inputPath, outputPath])

# Java — ProcessBuilder with arg list
new ProcessBuilder("ls", "-la", userPath).start()
```

**SSTI prevention**
```
# Jinja2 — user input is data, never the template string
template = env.get_template("report.html")
template.render(username=user_input)  # safe

# Never do this
Template(user_input).render()  # VULNERABLE
```

**XXE prevention**
```
# Python — defusedxml
import defusedxml.ElementTree as ET
ET.fromstring(user_xml)

# Python — lxml with resolve_entities disabled
parser = lxml.etree.XMLParser(resolve_entities=False, no_network=True)
lxml.etree.fromstring(user_xml, parser)

# Java — DocumentBuilderFactory with DTD disabled
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);

# PHP — without LIBXML_NOENT
simplexml_load_string($xml)  # LIBXML_NOENT absent = safe
```

**LDAP escaping**
```
# Python — ldap3 escape
from ldap3.utils.conv import escape_filter_chars
safe_username = escape_filter_chars(username)
conn.search(base, f"(&(uid={safe_username})(objectClass=user))")
```

---

## Vulnerable vs. Secure Examples

### Python — SQL Injection (f-string into execute)

```python
# VULNERABLE
def get_user(request):
    username = request.GET.get('username')
    cursor.execute(f"SELECT * FROM auth_user WHERE username = '{username}'")
    return cursor.fetchone()

# SECURE
def get_user(request):
    username = request.GET.get('username')
    cursor.execute("SELECT * FROM auth_user WHERE username = %s", (username,))
    return cursor.fetchone()
```

### Python — Command Injection (shell=True)

```python
# VULNERABLE
import subprocess
def convert_image(request):
    filename = request.POST.get('filename')
    subprocess.call(f"convert {filename} output.png", shell=True)

# SECURE
import subprocess
def convert_image(request):
    filename = request.POST.get('filename')
    subprocess.run(["convert", filename, "output.png"], check=True)
```

### Python — SSTI (Jinja2 Template from user input)

```python
# VULNERABLE
from jinja2 import Template
def render_greeting(request):
    template_str = request.GET.get('template')
    return Template(template_str).render(user="World")

# SECURE
from jinja2 import Environment, FileSystemLoader
env = Environment(loader=FileSystemLoader("templates"))
def render_greeting(request):
    tmpl = env.get_template("greeting.html")
    return tmpl.render(user="World")
```

### Python — XXE (lxml without defusedxml)

```python
# VULNERABLE
from lxml import etree
def parse_xml(request):
    xml_data = request.body
    tree = etree.fromstring(xml_data)  # DTD/entity processing enabled by default
    return tree.findtext('result')

# SECURE
import defusedxml.ElementTree as ET
def parse_xml(request):
    xml_data = request.body
    tree = ET.fromstring(xml_data)
    return tree.findtext('result')
```

### Node.js — SQL Injection (template literal)

```javascript
// VULNERABLE
app.get('/user', async (req, res) => {
  const { id } = req.query;
  const [rows] = await db.query(`SELECT * FROM users WHERE id = ${id}`);
  res.json(rows);
});

// SECURE
app.get('/user', async (req, res) => {
  const { id } = req.query;
  const [rows] = await db.query('SELECT * FROM users WHERE id = ?', [id]);
  res.json(rows);
});
```

### Node.js — RCE (eval with user input)

```javascript
// VULNERABLE
app.post('/calculate', (req, res) => {
  const expr = req.body.expression;
  const result = eval(expr);  // RCE
  res.json({ result });
});

// SECURE — use a safe math library or parser
const { evaluate } = require('mathjs');
app.post('/calculate', (req, res) => {
  const expr = req.body.expression;
  const result = evaluate(expr);  // sandboxed evaluation
  res.json({ result });
});
```

### Java — SQL Injection (JDBC string concatenation)

```java
// VULNERABLE
public User findUser(String username) {
    String sql = "SELECT * FROM users WHERE username = '" + username + "'";
    return jdbcTemplate.queryForObject(sql, userRowMapper);
}

// SECURE
public User findUser(String username) {
    return jdbcTemplate.queryForObject(
        "SELECT * FROM users WHERE username = ?", userRowMapper, username
    );
}
```

### Java — XXE (DocumentBuilderFactory without DTD disabled)

```java
// VULNERABLE
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(new InputSource(new StringReader(userXml)));

// SECURE
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(new InputSource(new StringReader(userXml)));
```

### Java — EL Injection (Spring SpEL with user input)

```java
// VULNERABLE
@GetMapping("/eval")
public String evalExpression(@RequestParam String expr) {
    ExpressionParser parser = new SpelExpressionParser();
    return parser.parseExpression(expr).getValue(String.class);
}

// SECURE — never evaluate user-supplied expressions; use a fixed template
@GetMapping("/greeting")
public String greeting(@RequestParam String name) {
    return "Hello, " + HtmlUtils.htmlEscape(name);
}
```

### Ruby on Rails — SQL Injection (where string interpolation)

```ruby
# VULNERABLE
def search
  @users = User.where("name = '#{params[:name]}'")
end

# VULNERABLE: find_by_sql with interpolation
def find_user
  @user = User.find_by_sql("SELECT * FROM users WHERE email = '#{params[:email]}'")
end

# SECURE
def search
  @users = User.where("name = ?", params[:name])
  # or hash form: User.where(name: params[:name])
end
```

### Ruby — Command Injection (system() with user input)

```ruby
# VULNERABLE
def resize_image
  filename = params[:filename]
  system("convert #{filename} -resize 800x600 output.jpg")
end

# SECURE
def resize_image
  filename = params[:filename]
  system("convert", filename, "-resize", "800x600", "output.jpg")
end
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find All Injection Sites

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase where any of the six injection types could occur — SQL, NoSQL, Command/RCE, SSTI, XXE, and LDAP/EL injection. Write results to `sast/injection-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, frameworks, query/command execution patterns, and template engines.
>
> **What to search for per injection type**:
>
> **1. SQL Injection** — dynamic query construction (flag any variable embedded in a SQL string, regardless of origin):
> - String concatenation into SQL execute calls: `execute("SELECT * WHERE id = " + var)`
> - F-strings / template literals as the query argument: `execute(f"SELECT * WHERE id = {var}")`, `` db.query(`SELECT * WHERE id = ${var}`) ``
> - `%` formatting or `.format()` used to build a query string
> - `fmt.Sprintf` used to build a SQL query (Go)
> - ORM raw/unsafe methods with a dynamic string argument: `Model.objects.raw(f"...")`, `$queryRawUnsafe(var)`, `FromSqlRaw("..." + var)`, `where("col = '#{var}'")`
> - Dynamic identifiers: any variable used as table name, column name, `ORDER BY` / `GROUP BY` value inside a query string
>
> **2. NoSQL Injection** — raw user data used as query operators:
> - MongoDB `$where` with any variable: `find({ $where: var })`
> - `find(userInput)` or `findOne(userInput)` where `userInput` is parsed directly from request JSON without operator stripping
> - Elasticsearch requests where `script.source` is set from a variable
> - Redis raw `exec` / `eval` calls with user-controlled arguments
>
> **3. Command Injection / RCE** — user input reaching a shell or interpreter:
> - `subprocess.call/run/Popen` with `shell=True` and any variable in the command string
> - `os.system(var)`, `os.popen(var)`
> - `eval(var)`, `exec(var)` where `var` is not a hardcoded string
> - Node.js `child_process.exec(` `` `...${var}...` `` `)` or `exec("cmd " + var)`
> - Java `Runtime.getRuntime().exec("cmd " + var)`
> - Unsafe deserialization: `pickle.loads(data)`, `yaml.load(data)` (without `SafeLoader`), `node-serialize.unserialize(data)`, Java `ObjectInputStream.readObject()` on untrusted data
>
> **4. SSTI** — user input used as the template string itself (not as data):
> - Jinja2: `Template(var).render(...)` where `var` is not a hardcoded string
> - Twig: `$twig->createTemplate($var)`
> - Handlebars: `Handlebars.compile(var)(...)`
> - Pebble: `engine.getLiteralTemplate(var)`
> - Velocity / Freemarker: template object created from a variable string
>
> **5. XXE** — XML parse calls on user-supplied content without DTD/entity protection:
> - Python: `lxml.etree.fromstring(var)` or `etree.parse(var)` — check if `defusedxml` is used or `resolve_entities=False` is set
> - Java: `DocumentBuilderFactory.newInstance()` — check if `disallow-doctype-decl` feature is set to `true`
> - PHP: `simplexml_load_string($var)` — check if `LIBXML_NOENT` flag is present
> - C#: `XmlReader.Create(...)` — check if `DtdProcessing = DtdProcessing.Prohibit` is configured
>
> **6. LDAP & EL Injection** — user input embedded in filter strings or expression evaluators:
> - LDAP filter strings built by concatenating user input: `"(&(uid=" + var + "))"`
> - Spring SpEL: `parser.parseExpression(var).getValue(...)` where `var` is not hardcoded
> - JSP EL / OGNL / MVEL: `evaluate(var)` with user-supplied input
>
> **What to skip** (safe patterns — do not flag):
> - Static SQL strings with placeholder params passed as a separate argument list
> - ORM safe query builder methods (`.filter()`, `.where(col: val)`, `.findOne({ field: val })`)
> - `subprocess.run([...], ...)` with list args and `shell=False` (the default)
> - `child_process.execFile()` or `spawn()` with argument arrays
> - `yaml.safe_load()` — this is not the vulnerable `yaml.load()`
> - `defusedxml` usage — this disables XXE by design
> - `lxml.etree.fromstring` with a parser that has `resolve_entities=False`
>
> **Output format** — write to `sast/injection-recon.md`:
>
> ```markdown
> # Injection Recon: [Project Name]
>
> ## Summary
> Found [N] injection candidate sites: [N_sql] SQL, [N_nosql] NoSQL, [N_cmd] Command/RCE, [N_ssti] SSTI, [N_xxe] XXE, [N_ldap] LDAP/EL.
>
> ## SQL Injection Sites
>
> ### 1. [Descriptive name — e.g., "f-string in get_user query"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Function / endpoint**: [function name or route]
> - **Injection type**: SQL
> - **Query execution method**: [cursor.execute / db.query / raw / etc.]
> - **Construction pattern**: [string concat / f-string / template literal / % format / .format() / fmt.Sprintf / ORM raw]
> - **Interpolated variable(s)**: `var_name` — [brief note on apparent origin]
> - **Code snippet**:
>   ```
>   [the vulnerable construction + execution call]
>   ```
>
> [Repeat for each site]
>
> ## NoSQL Injection Sites
> [Same format, numbered continuing from SQL]
>
> ## Command / RCE Sites
> [Same format]
>
> ## SSTI Sites
> [Same format]
>
> ## XXE Sites
> [Same format]
>
> ## LDAP / EL Injection Sites
> [Same format]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/injection-recon.md`. If the recon found **zero candidate sites** across all injection types (the summary reports all zeros or the type sections are empty), **skip Phase 2 entirely**. Instead, write the following content to `sast/injection-results.md` and stop:

```markdown
# Injection Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate site.

### Phase 2: Verify — Taint Analysis (Batched)

After Phase 1 completes, read `sast/injection-recon.md` and collect all numbered candidate sites across all sections. Split them into **batches of up to 3 sites each**. Launch **one subagent per batch in parallel**. Each subagent traces user input only for its assigned sites and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/injection-recon.md` and count all numbered site sections across all type sections (SQL, NoSQL, Command/RCE, SSTI, XXE, LDAP/EL). Each numbered entry is one site.
2. Divide them into batches of up to 3. For example, 9 sites → 3 batches (sites 1-3, 4-6, 7-9).
3. For each batch, extract the full text of those site sections from the recon file, preserving their injection type label.
4. Launch all batch subagents **in parallel**, passing each one only its assigned sites.
5. Each subagent writes to `sast/injection-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these selected examples in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned injection candidate site, determine whether a user-supplied value reaches the dangerous sink. Write results to `sast/injection-batch-[N].md`.
>
> **Your assigned candidate sites** (from the recon phase):
>
> [Paste the full text of the assigned site sections here, preserving type label and original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand request entry points, middleware, and data flow.
>
> **Taint tracing — trace the interpolated variable(s) backwards to their origin**:
>
> 1. **Direct user input** — assigned directly from a request source:
>    - HTTP query params: `request.GET.get(...)`, `req.query.x`, `params[:x]`, `$_GET['x']`, `c.Query("x")`
>    - Path parameters: `request.path_params['id']`, `req.params.id`, `params[:id]`
>    - Request body / form fields: `request.POST.get(...)`, `req.body.x`, `params[:x]`, `$_POST['x']`
>    - HTTP headers: `request.headers.get(...)`, `req.headers['x']`
>    - Cookies: `request.COOKIES.get(...)`, `req.cookies.x`
>
> 2. **Indirect user input** — derived from user input through transformations or function calls. Trace the full chain:
>    - Variable assigned from a function return value → check that function's parameter origin
>    - Variable passed as a function argument → check the call site(s)
>    - Variable read from a class attribute or shared state set elsewhere → find the setter
>    - Variable conditionally assigned — check all branches
>
> 3. **Second-order input** — read from the database, but the stored value originally came from user input. Find where it was written; was it sanitized at write time?
>
> 4. **Server-side / hardcoded value** — comes from config, environment variable, hardcoded constant, or server-side logic with no user influence — NOT exploitable.
>
> **Mitigations to check** (even if user input is present, these may neutralize the risk):
> - SQL: effective parameterized binding or allowlist for identifiers
> - NoSQL: operator stripping or typed schema validation before query
> - Command: list-based subprocess with `shell=False`; fixed command with validated args
> - SSTI: user input passed as data to a fixed template, not used as the template string
> - XXE: `defusedxml`, `resolve_entities=False`, or DTD-disabling feature flags
> - LDAP: proper escaping via framework utility (`escape_filter_chars`)
> - EL: no user input ever reaches an expression evaluator
>
> Custom escaping / homegrown sanitizers are **not** equivalent to the above — still classify as Likely Vulnerable if taint is present with only custom sanitization.
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: User input demonstrably reaches the dangerous sink with no effective mitigation.
> - **Likely Vulnerable**: User input probably reaches the sink (indirect flow) or only weak mitigation (custom escaping/sanitization) is present.
> - **Not Vulnerable**: The variable is server-side only, OR an effective mitigation is verifiably in place.
> - **Needs Manual Review**: Cannot determine the variable's origin with confidence (opaque helpers, complex flows, external libraries).
>
> **Output format** — write to `sast/injection-batch-[N].md`:
>
> ```markdown
> # Injection Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Injection type**: [SQL / NoSQL / Command-RCE / SSTI / XXE / LDAP-EL]
> - **Endpoint / function**: [route or function name]
> - **Issue**: [e.g., "HTTP query param `username` flows directly into f-string SELECT query"]
> - **Taint trace**: [Step-by-step from entry point to the sink]
> - **Impact**: [What an attacker can do]
> - **Remediation**: [Specific fix for this injection type]
> - **Dynamic Test**:
>   ```
>   [curl command, sqlmap command, or manual payload. Show parameter, payload, expected signal.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Injection type**: [type]
> - **Endpoint / function**: [route or function name]
> - **Issue**: [Indirect flow or weak mitigation only]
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
> - **Injection type**: [type]
> - **Endpoint / function**: [route or function name]
> - **Reason**: [e.g., "defusedxml in use" or "list-based subprocess, no shell=True"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Injection type**: [type]
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why origin could not be determined]
> - **Suggestion**: [What to trace manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/injection-batch-*.md` file and merge them into a single `sast/injection-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/injection-batch-1.md`, `sast/injection-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving every field.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/injection-results.md` using this format:

```markdown
# Injection Analysis Results: [Project Name]

## Executive Summary
- Sites analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings by Injection Type

### SQL Injection
[All SQL findings, grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### NoSQL Injection
[All NoSQL findings]

### Command / RCE
[All Command/RCE findings]

### SSTI
[All SSTI findings]

### XXE
[All XXE findings]

### LDAP / EL Injection
[All LDAP/EL findings]
```

5. After writing `sast/injection-results.md`, **delete all intermediate files**: `sast/injection-recon.md` and all `sast/injection-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 sites per subagent**. If there are 1-3 sites total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned sites' text from the recon file, not the entire recon file.
- **Phase 1 is purely structural**: flag any dynamic variable in a dangerous sink, regardless of origin. Do not trace user input in Phase 1 — that is Phase 2's job.
- **Phase 2 is purely taint analysis**: for each assigned site, trace the variable back to its origin. If it is user-controlled, the site is a real vulnerability.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Taint can flow indirectly through middleware, helper functions, class attributes, and cross-module calls. Trace the full chain.
- Custom escaping is **not** equivalent to parameterization or proper mitigations — classify as Likely Vulnerable even if custom sanitization is present.
- For dynamic SQL identifiers (column/table names, ORDER BY), parameterization cannot help — only allowlist validation is safe. Flag any dynamic identifier without an allowlist.
- Second-order injection is easy to miss: a value stored in the DB from user input may later be used unsafely in a raw query elsewhere. Treat DB-read values as potentially tainted and trace back to where they were written.
- For XXE: the presence of a parse call alone is not sufficient — check whether DTD processing is explicitly disabled. If there is no evidence of protection, flag it.
- For deserialization RCE (pickle, yaml.load, node-serialize): any deserialization of data that could come from an untrusted source should be flagged regardless of apparent controls, as bypasses are common.
- Clean up intermediate files: delete `sast/injection-recon.md` and all `sast/injection-batch-*.md` files after `sast/injection-results.md` is written.
