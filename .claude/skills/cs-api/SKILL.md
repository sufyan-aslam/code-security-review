---
name: cs-api
description: >-
  Detect API and protocol vulnerabilities (GraphQL introspection, query depth
  DoS, per-resolver authorization gaps, batching attacks, injection via GraphQL
  args, WebSocket cross-site hijacking, missing auth on connect, per-message
  authorization, message size limits) using a three-phase approach. Requires
  sast/architecture.md. Outputs sast/api-results.md.
---

# API & Protocol Vulnerability Detection

You are performing a focused security assessment to find API and protocol vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find GraphQL and WebSocket configuration and handler sites), **batched verify** (confirm vulnerabilities in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run the analysis skill first if it doesn't.

---

## What are API & Protocol Vulnerabilities

This skill covers two distinct protocol-level vulnerability classes: GraphQL-specific weaknesses and WebSocket-specific weaknesses.

### 1. GraphQL Vulnerabilities

GraphQL's flexible query model introduces attack surfaces that REST APIs do not have.

**What GraphQL vulnerabilities ARE**:

- **Introspection enabled in production**: allows attackers to enumerate the full schema, including all types, fields, mutations, and arguments. Info/Low on its own, but escalate to High if schema reveals admin mutations, internal types, or sensitive field names.
- **No query depth limit**: enables nested-query DoS — `{ user { friends { friends { friends { id } } } } }` — each nesting level multiplies the DB queries. Medium/High on shared infrastructure.
- **No query complexity limit**: expensive resolvers (e.g., resolvers that call external APIs or aggregate large datasets) can be triggered with a single crafted query.
- **Batch query aliasing without rate limiting**: `{ a1: user(id:1) { id } a2: user(id:2) { id } ... }` — 1000 aliases in one request = 1000 DB calls, bypassing per-request rate limits.
- **Per-resolver authorization gaps (GraphQL IDOR)**: a top-level auth check on the entry point passes, but a nested resolver fetches another user's data without an ownership check. Example: `User.orders` resolver returning `Order.findAll({ userId: parent.id })` without verifying `parent.id === ctx.user.id`.
- **Injection via GraphQL arguments**: user-controlled argument interpolated directly into a SQL query, NoSQL query, shell command, or LDAP filter inside a resolver — same impact as direct injection but the source is a GraphQL argument.
- **Subscription authorization gaps**: a subscription is set up without an ownership check on the resource being subscribed to — a user subscribes to another user's order updates.

**What GraphQL vulnerabilities are NOT**:
- Introspection explicitly disabled in the server config — not a finding
- Depth limit configured (e.g., `depthLimit(7)`) — not a finding for depth DoS
- Resolver that checks `parent.id === ctx.user.id` before fetching — protected against IDOR
- Parameterized queries or ORM query builder in resolver arguments — not injection

**Prevention**:
- Disable introspection in production: `introspection: process.env.NODE_ENV !== 'production'` in Apollo; `graphene` / `strawberry` equivalent flag
- Configure depth limit (≤ 10): `graphql-depth-limit` for Node.js; custom validation rule for Python
- Configure query complexity limit: `graphql-query-complexity` for Node.js
- Cap alias count or use query cost analysis before execution
- Per-resolver ownership check: always filter DB queries by the authenticated user's ID, not by `parent.id` alone
- Parameterized queries / ORM builder in all resolvers — never interpolate `args.*` into a raw query string
- Subscription auth: verify the subscriber owns or has access to the subscribed resource at subscription setup time

### 2. WebSocket Vulnerabilities

WebSocket upgrades inherit the browser's cookie jar, making them subject to cross-site request forgery-style attacks that are impossible on regular XHR/fetch.

**What WebSocket vulnerabilities ARE**:

- **Cross-Site WebSocket Hijacking (CSWSH)**: the WebSocket upgrade handler does not validate the `Origin` header. Any page can open a WebSocket to the server using the victim's cookies. The attacker reads or manipulates the connection from a malicious origin.
- **Missing authentication on connect**: the server accepts a WebSocket connection based only on a session cookie without explicitly verifying an auth token. If `SameSite` is not set to `Strict` on the session cookie, cross-origin upgrades carry the cookie.
- **Missing per-message authorization (WebSocket IDOR)**: the user is authenticated but each incoming message's resource is not ownership-checked. Example: a `GET_ORDER` message handled with `Order.findById(msg.orderId)` without filtering by the authenticated user — any authenticated user can retrieve any order.
- **No message size limit**: the server accepts arbitrarily large WebSocket frames, enabling memory exhaustion DoS.

**What WebSocket vulnerabilities are NOT**:
- Origin header validated against a strict allowlist on every upgrade — protected against CSWSH
- Explicit token (JWT, CSRF token) required on connect in addition to the session cookie — protected
- Per-message queries filtered by `ws.user.id`: `Order.findOne({ _id: msg.orderId, userId: ws.user.id })` — protected against IDOR
- `maxPayload` configured on the WebSocket server — protected against message size DoS

**Prevention**:
- Validate `Origin` against an allowlist on every upgrade; reject connections from unexpected origins
- Require an explicit auth token (sent in the first message or as a URL parameter with a short TTL) on WS connect; close unauthenticated connections promptly
- Per-message ownership check: always include the authenticated user's ID in every DB query triggered by a WS message
- Set `maxPayload` to a reasonable limit (e.g., `1024 * 1024` = 1 MB) on the WebSocket server

---

## Vulnerable vs. Secure Examples

### GraphQL — Introspection

```javascript
// VULNERABLE: introspection enabled unconditionally
const server = new ApolloServer({ typeDefs, resolvers });

// SECURE: disabled in production
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== 'production',
});
```

### GraphQL — Depth Limit

```javascript
// VULNERABLE: no depth limit — nested query DoS possible
const server = new ApolloServer({ typeDefs, resolvers });

// SECURE: depth limit applied as a validation rule
const { depthLimit } = require('graphql-depth-limit');
const server = new ApolloServer({
  typeDefs,
  resolvers,
  validationRules: [depthLimit(7)],
});
```

### GraphQL — Per-Resolver IDOR

```javascript
// VULNERABLE: resolver uses parent.id without ownership check
const resolvers = {
  User: {
    orders: (parent, _, ctx) => Order.findAll({ userId: parent.id }),
    // attacker can query { user(id: victim_id) { orders { ... } } }
  }
};

// SECURE: resolver checks authenticated user owns the parent
const resolvers = {
  User: {
    orders: (parent, _, ctx) => {
      if (parent.id !== ctx.user.id) throw new ForbiddenError('Access denied');
      return Order.findAll({ userId: parent.id });
    }
  }
};
```

### GraphQL — Injection via Argument

```javascript
// VULNERABLE: argument interpolated into raw SQL in resolver
const resolvers = {
  Query: {
    searchProducts: (_, { name }) =>
      db.query(`SELECT * FROM products WHERE name LIKE '%${name}%'`),
  }
};

// SECURE: parameterized query
const resolvers = {
  Query: {
    searchProducts: (_, { name }) =>
      db.query('SELECT * FROM products WHERE name LIKE $1', [`%${name}%`]),
  }
};
```

### WebSocket — Cross-Site WebSocket Hijacking

```javascript
// VULNERABLE: no Origin validation on upgrade
const wss = new WebSocket.Server({ port: 8080 });
wss.on('connection', (ws, req) => {
  // no req.headers.origin check — any origin can connect
  handleConnection(ws, req);
});

// SECURE: validate Origin against allowlist
const ALLOWED_ORIGINS = new Set(['https://app.example.com']);
const wss = new WebSocket.Server({ port: 8080 });
wss.on('connection', (ws, req) => {
  if (!ALLOWED_ORIGINS.has(req.headers.origin)) {
    ws.close(1008, 'Origin not allowed');
    return;
  }
  handleConnection(ws, req);
});
```

### WebSocket — Per-Message Authorization (IDOR)

```javascript
// VULNERABLE: fetches order by ID from message without ownership check
ws.on('message', async (data) => {
  const msg = JSON.parse(data);
  if (msg.type === 'GET_ORDER') {
    const order = await Order.findById(msg.orderId);  // no userId filter
    ws.send(JSON.stringify(order));
  }
});

// SECURE: ownership check in query
ws.on('message', async (data) => {
  const msg = JSON.parse(data);
  if (msg.type === 'GET_ORDER') {
    const order = await Order.findOne({ _id: msg.orderId, userId: ws.user.id });
    if (!order) { ws.send(JSON.stringify({ error: 'Not found' })); return; }
    ws.send(JSON.stringify(order));
  }
});
```

### WebSocket — Message Size Limit

```javascript
// VULNERABLE: no maxPayload — memory exhaustion possible
const wss = new WebSocket.Server({ port: 8080 });

// SECURE: limit message size
const wss = new WebSocket.Server({ port: 8080, maxPayload: 1024 * 1024 }); // 1 MB
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find GraphQL and WebSocket Configuration and Handler Sites

Launch a subagent with the following instructions:

> **Goal**: Find all GraphQL server configuration, resolver definitions, subscription handlers, and WebSocket server setup and message handler sites. Write results to `sast/api-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand which GraphQL and WebSocket libraries are in use and where the relevant code lives.
>
> **Section 1 — GraphQL Configuration**:
>
> Find the GraphQL server setup/initialization:
> - Apollo Server: `new ApolloServer({...})` — note `introspection`, `validationRules`, `plugins` fields
> - graphene (Python): `graphene.Schema(...)`, `GraphQLView.as_view(...)` — note `graphiql` and any depth/complexity settings
> - strawberry (Python): `strawberry.Schema(...)`, `GraphQL(schema)` — note middleware and extensions
> - express-graphql: `graphqlHTTP({...})` — note `graphiql` setting
> - Hasura, PostGraphile, or other auto-generated GraphQL — note version and any configured security rules
>
> For each GraphQL server instance, note:
> - Is `introspection` explicitly disabled? (`introspection: false`, `graphiql: False`, or equivalent)
> - Are depth limits configured? (`depthLimit(N)`, `validation_rules`, or equivalent)
> - Are query complexity limits configured?
> - Is there batch request handling — is alias count or batch size capped?
>
> **Section 2 — GraphQL Resolvers**:
>
> Find resolver function definitions (in `resolvers.js`, `resolvers.ts`, `schema.py`, `*_resolver.*`, or inline in schema files):
> - For each resolver that fetches data: note what filter arguments it uses in the DB query
> - Flag resolvers that use `parent.id` or a field from the parent object as the DB filter without also checking `ctx.user.id` or equivalent
> - Flag resolvers that interpolate `args.*` values directly into raw query strings (SQL, NoSQL, shell)
>
> **Section 3 — GraphQL Subscriptions**:
>
> Find subscription resolver definitions:
> - Note what resource is subscribed to
> - Does the subscription setup check whether the authenticated user owns or has access to the subscribed resource?
>
> **Section 4 — WebSocket Server Setup**:
>
> Find WebSocket server initialization:
> - Node.js `ws` library: `new WebSocket.Server({...})` — note `maxPayload`, `verifyClient`, `handleProtocols`
> - `socket.io`: `new Server(httpServer, {...})` — note `cors` settings, `allowRequest` hook
> - Python `websockets`: `websockets.serve(handler, host, port)` — note any origin check in handler
> - Python `channels` (Django): channel routing and middleware configuration
> - Java Spring WebSocket: `@EnableWebSocket`, `registerWebSocketHandlers` — note `allowedOrigins`
>
> For each WebSocket server, note:
> - Is `Origin` header validated on upgrade? Where and how?
> - Is there a `verifyClient` or `allowRequest` callback that checks origin?
> - Is `maxPayload` (or equivalent) configured?
>
> **Section 5 — WebSocket Message Handlers**:
>
> Find WebSocket message handler functions:
> - Node.js: `ws.on('message', ...)`, `socket.on('event', ...)`, `io.on('connection', socket => socket.on(...))`
> - Python: `async def handler(websocket, path): async for message in websocket: ...`
>
> For each message handler that fetches or mutates data based on message content:
> - Does it check that the authenticated user (from the WS connection context) owns or has access to the resource referenced in the message?
> - Is there an explicit auth token check on the first message or at connection time (separate from cookie-based session)?
>
> **Output format** — write to `sast/api-recon.md`:
>
> ```markdown
> # API & Protocol Recon: [Project Name]
>
> ## Summary
> Found [N] GraphQL config sites, [M] resolvers of interest, [K] subscription handlers, [J] WebSocket server setups, [L] WebSocket message handler sites.
>
> ## GraphQL Config
>
> ### GQL-CONFIG-1. [e.g., "ApolloServer initialization in server.js"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Introspection disabled**: Yes / No / Not set (defaults to enabled)
> - **Depth limit**: Configured (value: N) / Not configured
> - **Complexity limit**: Configured / Not configured
> - **Batch/alias cap**: Configured / Not configured
> - **Code snippet**: [the server init block]
>
> ## GraphQL Resolvers
>
> ### GQL-RES-1. [e.g., "User.orders resolver — uses parent.id without ownership check"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Resolver**: [Type.field or query/mutation name]
> - **Filter used**: [e.g., "{ userId: parent.id }" — no ctx.user.id check]
> - **Injection risk**: [any args.* interpolated into raw query? Yes/No]
> - **Code snippet**: [the resolver function]
>
> ## GraphQL Subscriptions
>
> ### GQL-SUB-1. [e.g., "orderUpdated subscription — no ownership check"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Subscription**: [name]
> - **Auth check on subscribe**: Yes / No
> - **Code snippet**: [the subscription resolver]
>
> ## WebSocket Server Setup
>
> ### WS-SETUP-1. [e.g., "WebSocket.Server in ws-server.js"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Library**: ws / socket.io / websockets / channels / Spring WebSocket
> - **Origin validation**: Yes (method: ...) / No
> - **maxPayload configured**: Yes (value: N) / No
> - **Code snippet**: [the server init block]
>
> ## WebSocket Message Handlers
>
> ### WS-MSG-1. [e.g., "GET_ORDER handler — no ownership check"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Message type / event**: [GET_ORDER / message / data / etc.]
> - **Resource accessed**: [order / user / document / etc.]
> - **Ownership check present**: Yes / No
> - **Auth token check on connect**: Yes / No
> - **Code snippet**: [the handler function]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/api-recon.md`. If the recon found **zero GraphQL and zero WebSocket sites** (the summary reports all counts as 0), **skip Phase 2 entirely**. Instead, write the following content to `sast/api-results.md` and stop:

```markdown
# API & Protocol Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one site across any section.

### Phase 2: Verify — Confirm Vulnerabilities (Batched)

After Phase 1 completes, read `sast/api-recon.md` and collect all candidate sites across all sections (GQL-CONFIG-*, GQL-RES-*, GQL-SUB-*, WS-SETUP-*, WS-MSG-*). Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies only its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/api-recon.md` and count all candidates across all sections.
2. Combine them into a single ordered list and divide into batches of up to 3.
3. For each batch, extract the full text of those candidate sections from the recon file.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/api-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select only the matching examples from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned candidate, confirm whether it is a real vulnerability and classify it. Write results to `sast/api-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving the original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand the tech stack, auth model, and request lifecycle.
>
> **Verification instructions by candidate type**:
>
> **GraphQL Config (GQL-CONFIG-*)**:
> - Introspection: Is it explicitly disabled? Is there a production/development environment guard? If not disabled in production, flag as Info/Low. Escalate to High if the schema reveals admin mutations, internal identifiers, or sensitive data structures.
> - Depth limit: Is a depth limit validation rule applied? What is the maximum nesting depth? If no limit, flag as Medium (High if the service is publicly accessible and shared infrastructure).
> - Complexity limit: Similar to depth — flag absence as Medium.
> - Batch/alias: Is there a cap on the number of aliases or root fields? If not, flag as Medium.
>
> **GraphQL Resolvers (GQL-RES-*)**:
> - IDOR: Does the resolver filter by the authenticated user's ID (`ctx.user.id`, `context.user.id`, `info.context.user`)? Or does it use only `parent.id` / `args.id`? If ownership is not checked, flag as High.
> - Injection: Are `args.*` values interpolated into raw SQL, NoSQL operators, or shell commands? Classify same as equivalent injection class (SQLi = High).
>
> **GraphQL Subscriptions (GQL-SUB-*)**:
> - Does the subscription setup verify the subscriber owns the resource? If not, flag as High (subscriber can receive another user's real-time updates).
>
> **WebSocket Setup (WS-SETUP-*)**:
> - CSWSH: Is the `Origin` header validated against a strict allowlist? If not, flag as High. Note: `allowedOrigins("*")` is NOT protection.
> - Missing auth: Does the upgrade handler check an explicit token (not just rely on cookie-based session)? If only cookies and `SameSite` is not `Strict`, flag as High.
> - Message size: Is `maxPayload` (or equivalent) configured? If not, flag as Medium (DoS).
>
> **WebSocket Message Handlers (WS-MSG-*)**:
> - Per-message IDOR: Does every DB query in the handler include a filter by `ws.user.id` or equivalent? If any handler fetches a resource by ID from the message without an ownership filter, flag as High.
>
> **Vulnerable vs. secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: The issue is clearly present with no effective mitigation.
> - **Likely Vulnerable**: The issue is probably present but depends on runtime config or library behavior that cannot be fully confirmed from code.
> - **Not Vulnerable**: The protection is confirmed in code.
> - **Needs Manual Review**: Cannot confirm presence or absence of protection (e.g., auth check done in a shared helper whose implementation is opaque).
>
> **Output format** — write to `sast/api-batch-[N].md`:
>
> ```markdown
> # API & Protocol Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **Type**: GraphQL Introspection / Depth DoS / Resolver IDOR / WS CSWSH / WS IDOR / etc.
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Endpoint / handler**: [route or function name]
> - **Severity**: Critical / High / Medium / Low / Info
> - **Issue**: [precise description of what is missing or wrong]
> - **Verification**: [what was checked to confirm the vulnerability]
> - **Impact**: [what an attacker can do]
> - **Remediation**: [specific code change or configuration]
> - **Dynamic Test**:
>   ```
>   [GraphQL: example query or introspection call that demonstrates the issue.
>    WebSocket: wscat command or script that demonstrates CSWSH or IDOR.]
>   ```
>
> ### [LIKELY VULNERABLE] Descriptive name
> - **Type**: [type]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Severity**: [severity]
> - **Issue**: [description]
> - **Concern**: [why it's still a risk despite partial protection]
> - **Remediation**: [specific fix]
>
> ### [NOT VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Reason**: [e.g., "depthLimit(7) validation rule applied" or "Origin validated against ALLOWED_ORIGINS set"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Uncertainty**: [what could not be determined]
> - **Suggestion**: [what to check manually]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/api-batch-*.md` file and merge them into a single `sast/api-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/api-batch-1.md`, `sast/api-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them into one list, preserving the original classification and all detail fields.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/api-results.md` using this format:

```markdown
# API & Protocol Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings

### GraphQL

[All GraphQL findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]

### WebSocket

[All WebSocket findings grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE.]
```

5. After writing `sast/api-results.md`, **delete all intermediate files**: `sast/api-recon.md` and all `sast/api-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text from the recon file, not the entire recon file.
- **CSWSH = High**. If any page on the internet can open a WebSocket with the victim's credentials, the attacker gets full bidirectional access to the victim's session.
- **GraphQL per-resolver IDOR = High**. The GraphQL layer's flexibility makes it easy to miss ownership checks on nested resolvers that would be obvious in a REST endpoint.
- **GraphQL injection = treat same severity as equivalent injection class**. SQLi via GraphQL arg = High-Critical, same as regular SQLi.
- **Introspection = Info/Low** on its own, but escalate to High if the schema reveals sensitive internals (admin mutations, PII field names, internal service names).
- **Depth/complexity DoS = Medium** normally; **High** on shared or multitenant infrastructure where one tenant can affect others.
- **Per-message WebSocket IDOR = High** — authenticated users can access other users' data without any UI indication.
- **`allowedOrigins("*")` in Spring WebSocket or CORS config is NOT protection** — it allows all origins.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives are worse than false positives in security assessment.
- Clean up intermediate files: delete `sast/api-recon.md` and all `sast/api-batch-*.md` files after the final `sast/api-results.md` is written.
