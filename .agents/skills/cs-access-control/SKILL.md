---
name: cs-access-control
description: >-
  Detect access control vulnerabilities (IDOR, mass assignment, business logic
  flaws) using a three-phase approach: recon (find candidate endpoints and
  patterns), batched verify (check authorization and logic in parallel
  subagents, 3 candidates each), and merge. Requires sast/architecture.md.
  Outputs sast/access-control-results.md.
---

# Access Control & Business Logic Detection

You are performing a focused security assessment to find access control and business logic vulnerabilities in a codebase. This skill uses a three-phase approach with subagents: **recon** (find candidate endpoints and patterns), **batched verify** (check authorization and business logic in parallel batches of 3), and **merge** (consolidate batch reports into one file).

**Prerequisites**: `sast/architecture.md` must exist. Run cs-analysis first if it doesn't.

---

## What is Access Control & Business Logic

Access control vulnerabilities occur when an application correctly authenticates a user but fails to verify whether that user is *authorized* to perform the requested action or access the requested resource. Business logic flaws are a subset where the application's own rules — pricing, workflow sequencing, single-use limits — can be circumvented by a client that interacts with the API in an unexpected order or with unexpected values.

The core pattern: *the application trusts user-supplied identifiers, field values, or request sequences to gate access or enforce business rules, rather than deriving them from server-side authoritative state.*

### What Access Control IS

**1. IDOR (Insecure Direct Object Reference)**
- Endpoints that fetch or mutate resources by a user-supplied ID without verifying that the authenticated user owns or is authorized to access that resource:
  - `GET /api/orders/{id}` returns the order for any `id` without checking `order.user_id == current_user.id`
  - `PUT /api/documents/{id}` updates any document without an ownership check
  - `DELETE /api/messages/{id}` deletes any message regardless of sender
- Horizontal privilege escalation: user A accesses or modifies user B's resources by changing an ID parameter
- Vertical privilege escalation via IDOR: accessing another user's resource that has higher-privilege data (e.g., admin profile, invoice with PII)
- Indirect object references that are still enumerable: predictable sequential IDs (`invoice/2024-001.pdf`, `report_1.pdf`, `report_2.pdf`), enumerable filenames, or autoincrement database IDs in URLs
- UUID-keyed resources without authorization check: UUIDs reduce guessability but do not replace authorization — if the UUID is ever logged, leaked, or guessable, access is unauthorized
- IDOR via request body: `POST /api/transfer` with `{ "from_account_id": 123, "to_account_id": 456 }` where the server does not verify that `123` belongs to the authenticated user

**2. Mass Assignment**
- Model binding / ORM hydration that passes all user-supplied fields to a model without an explicit allowlist, allowing users to set protected fields:
  - `role`, `is_admin`, `is_staff`, `account_type`, `plan` — privilege escalation
  - `balance`, `credit`, `discount_rate` — financial manipulation
  - `verified`, `email_verified`, `phone_verified` — verification bypass
  - `password_hash` — direct credential takeover
- Rails `params` passed directly without `permit()`: `User.update(params[:user])` instead of `User.update(user_params)` where `user_params` uses `permit(:name, :email)`
- Django model forms or serializers without `read_only_fields` or explicit `fields` list: `UserSerializer(data=request.data)` where the serializer allows `is_staff`
- Express / Node: `Object.assign(user, req.body)` or `Model.create(req.body)` without field filtering
- Spring Boot: `@RequestBody UserDto user` where `UserDto` has no field restrictions and maps directly to the entity

**3. Business Logic Flaws**
- **Workflow step skipping**: calling a later-stage endpoint directly without completing prerequisites:
  - Calling `POST /checkout/complete` without first calling `POST /checkout/pay`
  - Calling `POST /kyc/approve` without completing the identity verification steps
  - Jumping to `GET /download/{file}` without completing a required payment step
- **Price / quantity manipulation**: the server trusts a client-supplied price, total, discount, or unit price:
  - `{ "item_id": 1, "quantity": 1, "price": 0.01 }` accepted as the billing amount
  - Negative quantity for implicit refund credit: `{ "quantity": -5 }` results in credit being added
  - Discount code applied multiple times because the server checks `is_valid` but not `is_used`
- **Status field direct write**: client can set protected status fields via API:
  - `PATCH /api/orders/{id}` accepts `{ "status": "shipped" }` from any authenticated user
  - `PUT /api/users/{id}` accepts `{ "role": "admin" }` in the request body
- **Voucher / coupon race condition**: a single-use code can be redeemed concurrently because the check and the update are not atomic:
  - `is_used` checked to be `false`, then set to `true` in a separate query — concurrent requests both see `false`
  - No database-level constraint (unique partial index, `SELECT FOR UPDATE`) prevents double redemption
- **Rate limiting absent**: no throttling on sensitive operations:
  - OTP / 2FA code verification endpoint allows unlimited guesses (6-digit OTP = 1 million possibilities)
  - Login endpoint with no lockout allows brute-force attacks
  - Payment initiation endpoint allows unlimited concurrent requests (race condition to double-spend)
- **Numeric boundary abuse**: negative amounts, zero-price, or integer overflow:
  - Transferring a negative amount to effectively subtract from another account
  - A price of `0` or `-1` accepted for premium items

### What Access Control is NOT

Do not flag these as access control vulnerabilities:

- **Query scoped to current user**: `WHERE id = ? AND user_id = ?` — the ownership check is in the query itself; the result will be empty for unauthorized access
- **Post-fetch ownership check**: fetching the object and then explicitly verifying `if obj.owner_id != current_user.id: raise 403` — this is correct authorization
- **Framework policy enforcement**: Pundit (`authorize @post`), CanCanCan (`can?(:update, @post)`), Spring Security `@PreAuthorize("@postService.isOwner(#id, authentication.name)")`, .NET `[Authorize(Policy = "ResourceOwner")]`
- **Multi-tenant scoping**: all queries automatically filtered by `tenant_id` from the authenticated session — if tenant isolation is enforced at the ORM or middleware level, it is safe
- **Explicit field allowlist on model binding**: Rails `params.require(:user).permit(:name, :email)`, Django `read_only_fields = ['is_staff', 'role']`, Express manual field whitelist — these prevent mass assignment
- **Server-side price recalculation**: the server ignores the client-supplied price and recalculates from the item's canonical price in the database — not vulnerable
- **Atomic single-use code update**: `UPDATE coupons SET is_used=true WHERE code=? AND is_used=false` followed by checking rows-affected — this is correct atomic redemption
- **UUIDs as sole protection**: note that UUID-keyed resources are NOT safe without an authorization check; however, if both a UUID and an ownership check are present, do not double-flag

### Patterns That Prevent Access Control Vulnerabilities

**IDOR prevention — scoped queries and ownership checks**
```
# Django — object fetched must belong to current user
order = get_object_or_404(Order, id=order_id, user=request.user)

# Flask — scope query to owner
document = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()

# Node.js — Mongoose scoped query
const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
if (!order) return res.status(404).json({ error: 'Not found' });

# Node.js — Prisma scoped query
const invoice = await prisma.invoice.findFirst({
  where: { id: params.id, userId: req.user.id },
});

# Rails — scope through association
@order = current_user.orders.find(params[:id])

# Spring — method security with ownership check
@PreAuthorize("@accountService.isOwner(#id, authentication.name)")
@GetMapping("/accounts/{id}")
public Account getAccount(@PathVariable Long id) { ... }

# Go — scoped database query
row := db.QueryRow("SELECT * FROM orders WHERE id = $1 AND user_id = $2", id, userID)

# Laravel — scoped Eloquent query
$order = Order::where('id', $id)->where('user_id', auth()->id())->firstOrFail();

# ASP.NET — ownership check after fetch
var order = await _db.Orders.FindAsync(id);
if (order == null || order.UserId != User.GetUserId()) return Forbid();
```

**Mass assignment prevention — explicit field allowlists**
```
# Rails — strong parameters
def user_params
  params.require(:user).permit(:name, :email, :avatar_url)
end
User.update(user_params)  # role, is_admin NOT permitted

# Django REST Framework — read_only_fields
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'name', 'email']
        read_only_fields = ['is_staff', 'role', 'balance']

# Express — explicit field allowlist
const { name, email } = req.body;  // destructure only safe fields
await User.update({ name, email }, { where: { id: req.user.id } });
```

**Business logic — server-side price, atomic coupon, rate limiting**
```
# Server-side price calculation (Node.js)
const item = await Item.findByPk(req.body.itemId);
const total = item.price * req.body.quantity;  // ignore client price

# Atomic coupon redemption (SQL)
const result = await db.query(
  "UPDATE coupons SET is_used=true, used_by=$1 WHERE code=$2 AND is_used=false",
  [userId, couponCode]
);
if (result.rowCount === 0) throw new Error("Coupon already used or invalid");

# Rails — SELECT FOR UPDATE to prevent race condition
Coupon.transaction do
  coupon = Coupon.lock.find_by(code: params[:code], is_used: false)
  raise "Invalid coupon" unless coupon
  coupon.update!(is_used: true)
end
```

---

## Vulnerable vs. Secure Examples

### IDOR — Django (no ownership check)

```python
# VULNERABLE — any authenticated user can access any order
@login_required
def get_order(request, order_id):
    order = get_object_or_404(Order, id=order_id)
    return JsonResponse(order.to_dict())

# SECURE — scoped to current user
@login_required
def get_order(request, order_id):
    order = get_object_or_404(Order, id=order_id, user=request.user)
    return JsonResponse(order.to_dict())
```

### IDOR — Flask (no ownership check)

```python
# VULNERABLE
@app.route('/documents/<int:doc_id>')
@login_required
def get_document(doc_id):
    doc = Document.query.get_or_404(doc_id)
    return jsonify(doc.to_dict())

# SECURE
@app.route('/documents/<int:doc_id>')
@login_required
def get_document(doc_id):
    doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()
    return jsonify(doc.to_dict())
```

### IDOR — Node.js / Mongoose

```javascript
// VULNERABLE
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);
});

// SECURE
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  if (!order) return res.status(404).json({ error: 'Not found' });
  res.json(order);
});
```

### IDOR — Rails (no scoping)

```ruby
# VULNERABLE
def show
  @invoice = Invoice.find(params[:id])
end

# SECURE
def show
  @invoice = current_user.invoices.find(params[:id])
end
```

### IDOR — Spring (no ownership check)

```java
// VULNERABLE
@GetMapping("/api/documents/{id}")
public Document getDocument(@PathVariable Long id) {
    return documentRepository.findById(id).orElseThrow();
}

// SECURE
@GetMapping("/api/documents/{id}")
@PreAuthorize("@documentService.isOwner(#id, authentication.name)")
public Document getDocument(@PathVariable Long id) {
    return documentRepository.findById(id).orElseThrow();
}
```

### IDOR — Go (no ownership check)

```go
// VULNERABLE
func GetOrder(c *gin.Context) {
    id := c.Param("id")
    var order Order
    db.First(&order, id)
    c.JSON(200, order)
}

// SECURE
func GetOrder(c *gin.Context) {
    id := c.Param("id")
    userID := c.MustGet("userID").(uint)
    var order Order
    if err := db.Where("id = ? AND user_id = ?", id, userID).First(&order).Error; err != nil {
        c.JSON(404, gin.H{"error": "Not found"})
        return
    }
    c.JSON(200, order)
}
```

### Mass Assignment — Rails (no strong parameters)

```ruby
# VULNERABLE — all params accepted, including role and is_admin
def update
  @user = User.find(params[:id])
  @user.update(params[:user])
end

# SECURE — strong parameters allowlist
def update
  @user = User.find(params[:id])
  @user.update(user_params)
end

private

def user_params
  params.require(:user).permit(:name, :email, :avatar_url)
end
```

### Mass Assignment — Django (serializer without read_only_fields)

```python
# VULNERABLE — is_staff and role can be set by client
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = '__all__'

# SECURE
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'username', 'email', 'first_name', 'last_name']
        read_only_fields = ['is_staff', 'is_superuser', 'role', 'balance']
```

### Mass Assignment — Node.js / Express (direct body mapping)

```javascript
// VULNERABLE — req.body.role, req.body.isAdmin accepted
app.put('/users/:id', authenticate, async (req, res) => {
  await User.update(req.body, { where: { id: req.params.id } });
  res.json({ success: true });
});

// SECURE — explicit field allowlist
app.put('/users/:id', authenticate, async (req, res) => {
  const { name, email, avatarUrl } = req.body;
  await User.update({ name, email, avatarUrl }, { where: { id: req.params.id } });
  res.json({ success: true });
});
```

### Business Logic — Price Manipulation (Node.js)

```javascript
// VULNERABLE — client-supplied price trusted
app.post('/checkout', authenticate, async (req, res) => {
  const { itemId, quantity, price } = req.body;
  const total = price * quantity;  // attacker sends price: 0.01
  await createOrder({ itemId, quantity, total });
});

// SECURE — server recalculates price
app.post('/checkout', authenticate, async (req, res) => {
  const { itemId, quantity } = req.body;
  const item = await Item.findByPk(itemId);
  const total = item.price * quantity;
  await createOrder({ itemId, quantity, total });
});
```

### Business Logic — Workflow Skip

```python
# VULNERABLE — /complete can be called without /pay
@app.route('/checkout/complete', methods=['POST'])
@login_required
def checkout_complete():
    order_id = request.json['order_id']
    order = Order.query.get(order_id)
    order.status = 'complete'
    db.session.commit()
    return jsonify({'status': 'complete'})

# SECURE — verify prerequisite status before completing
@app.route('/checkout/complete', methods=['POST'])
@login_required
def checkout_complete():
    order_id = request.json['order_id']
    order = get_object_or_404(Order, id=order_id, user=current_user)
    if order.status != 'paid':
        abort(400, 'Order must be paid before completing')
    order.status = 'complete'
    db.session.commit()
    return jsonify({'status': 'complete'})
```

---

## Execution

This skill runs in three phases using subagents. Pass the contents of `sast/architecture.md` to all subagents as context.

### Phase 1: Recon — Find Access Control and Business Logic Candidates

Launch a subagent with the following instructions:

> **Goal**: Find every location in the codebase that could harbour an IDOR, mass assignment, or business logic vulnerability. Write results to `sast/access-control-recon.md`.
>
> **Context**: You will be given the project's architecture summary. Use it to understand the framework, ORM, routing patterns, and request handling.
>
> **What to search for per category**:
>
> **1. IDOR Candidates** — resource lookups using user-supplied identifiers:
> - Route definitions with path parameters (`:id`, `<int:id>`, `{id}`, `{document_id}`) that map to database object fetches
> - ORM lookup calls using a user-supplied value: `findById(req.params.id)`, `Order.find(params[:id])`, `get_object_or_404(Model, id=id)`, `findOne({ _id: id })`, `findUnique({ where: { id } })`, `db.First(&obj, id)`, `findByPk(id)`, `FindAsync(id)`
> - Any of the above without an immediately visible ownership/authorization check (scoped query or post-fetch check)
> - Request body IDs used in mutations: `{ "account_id": X }` passed to a transfer or action without verified ownership
> - File or resource access by user-supplied path or filename without path validation and ownership check
>
> **2. Mass Assignment Candidates** — request data mapped to model without field filtering:
> - `Model.create(req.body)`, `Model.update(req.body, ...)`, `new Model(req.body)` — entire request body passed to ORM
> - `Object.assign(modelInstance, req.body)` — unfiltered merge into model object
> - Django `ModelSerializer(data=request.data)` — check if `fields = '__all__'` or if `is_staff`, `role`, `balance`, `is_admin` are not in `read_only_fields`
> - Rails `update(params[:model])` without `.permit(...)` — check if strong parameters are bypassed
> - Spring `@RequestBody EntityDto` — check if the DTO includes protected fields like `role`, `isAdmin`, `balance` without validation
> - `fromBody` binding in ASP.NET where the bound model includes sensitive fields
>
> **3. Business Logic Candidates** — workflow, pricing, status, and single-use logic:
> - Multi-step workflow endpoints: look for routes named `/confirm`, `/complete`, `/approve`, `/finalize`, `/download` that could be called out of sequence; check if they verify prerequisite state
> - Client-supplied price/total/discount: request body fields named `price`, `total`, `amount`, `discount`, `unit_price` used directly in calculations or order creation
> - Status field in request body: PATCH/PUT endpoints that accept `status`, `role`, `is_admin`, `verified`, `plan` from the client and write them directly to the model
> - Single-use code redemption: look for coupon, voucher, OTP, or invite code check-then-update patterns that are not atomic (separate `SELECT` then `UPDATE` without `SELECT FOR UPDATE` or equivalent)
> - Rate limiting: login, OTP verification, password reset, and payment endpoints — look for absence of throttle/rate-limit middleware
> - Numeric boundary: endpoints that accept `quantity`, `amount`, or `price` from the client without minimum-value validation
>
> **What to skip** (safe patterns — do not flag):
> - ORM queries that include both the user-supplied ID and the current user's ID: `find({ _id: id, userId: req.user.id })`, `where(id: id, user: current_user)`
> - Post-fetch ownership checks: `if (obj.userId !== req.user.id) return 403`
> - Framework policy calls: `authorize @resource`, `can?(:action, @resource)`, `@PreAuthorize(...)`
> - Server-side price calculation that ignores the client-supplied price field entirely
> - Atomic coupon update: `UPDATE WHERE is_used=false` with rows-affected check
>
> **Output format** — write to `sast/access-control-recon.md`:
>
> ```markdown
> # Access Control Recon: [Project Name]
>
> ## Summary
> Found [N] candidates: [N_idor] IDOR, [N_mass] Mass Assignment, [N_logic] Business Logic.
>
> ## IDOR Candidates
>
> ### 1. [Descriptive name — e.g., "Order fetch by ID without ownership check"]
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: IDOR
> - **Endpoint / function**: [route or handler name]
> - **Resource**: [what object is being fetched/mutated — Order, Document, Invoice, etc.]
> - **ID source**: [path param / query param / request body / other]
> - **Concern**: [e.g., "findById uses req.params.id with no user scope" or "no post-fetch ownership check visible"]
> - **Code snippet**:
>   ```
>   [the lookup + any visible authorization logic]
>   ```
>
> [Repeat for each candidate]
>
> ## Mass Assignment Candidates
> [Same format, numbered continuing from IDOR section]
>
> ## Business Logic Candidates
> [Same format]
> ```

### After Phase 1: Check for Candidates Before Proceeding

After Phase 1 completes, read `sast/access-control-recon.md`. If the recon found **zero candidates** across all categories (all section counts are zero or sections are empty), **skip Phase 2 entirely**. Instead, write the following content to `sast/access-control-results.md` and stop:

```markdown
# Access Control Analysis Results

No vulnerabilities found.
```

Only proceed to Phase 2 if Phase 1 found at least one candidate.

### Phase 2: Verify — Check Authorization and Business Logic (Batched)

After Phase 1 completes, read `sast/access-control-recon.md` and collect all numbered candidates across all sections. Split them into **batches of up to 3 candidates each**. Launch **one subagent per batch in parallel**. Each subagent verifies only its assigned candidates and writes results to its own batch file.

**Batching procedure** (you, the orchestrator, do this — not a subagent):

1. Read `sast/access-control-recon.md` and count all numbered candidate sections across all category sections (IDOR, Mass Assignment, Business Logic). Each numbered entry is one candidate.
2. Divide them into batches of up to 3. For example, 8 candidates → 3 batches (1-3, 4-6, 7-8).
3. For each batch, extract the full text of those candidate sections from the recon file, preserving their category label.
4. Launch all batch subagents **in parallel**, passing each one only its assigned candidates.
5. Each subagent writes to `sast/access-control-batch-N.md` where N is the 1-based batch number.
6. Identify the project's primary language/framework from `sast/architecture.md` and select **only the matching examples** from the "Vulnerable vs. Secure Examples" section above. Include these in each subagent's instructions where indicated by `[TECH-STACK EXAMPLES]` below.

Give each batch subagent the following instructions (substitute the batch-specific values):

> **Goal**: For each assigned access control candidate, determine whether the vulnerability is present. Write results to `sast/access-control-batch-[N].md`.
>
> **Your assigned candidates** (from the recon phase):
>
> [Paste the full text of the assigned candidate sections here, preserving category label and original numbering]
>
> **Context**: You will be given the project's architecture summary. Use it to understand the framework, ORM, authorization libraries, and request flow.
>
> **Verification questions per category**:
>
> **IDOR**:
> 1. Is the query scoped to the current user? Look for `AND user_id = ?`, `userId: req.user.id`, `user=request.user`, `current_user.orders.find(...)`, or equivalent in the query itself.
> 2. Is there a post-fetch ownership check? Look for `if obj.user_id != current_user.id: raise 403` or equivalent immediately after the fetch.
> 3. Is there a framework-level policy or authorization call? Look for `authorize`, `can?`, `@PreAuthorize`, `policy.authorize`, `[Authorize(Policy=...)]`.
> 4. Is the resource fetched by something other than a sequential integer ID (e.g., GUID/UUID)? UUIDs reduce guessability but do NOT replace authorization — still flag if no auth check exists, but note the reduced practical risk.
> 5. Can the same vulnerability be exploited via the request body (e.g., `account_id` in a transfer body)?
>
> **Mass Assignment**:
> 1. Is there an explicit field allowlist? Rails `permit(...)`, Django `read_only_fields` or explicit `fields` list, Express manual destructuring or filtering.
> 2. Does the DTO / serializer / form class expose protected fields (`role`, `is_admin`, `balance`, `verified`, `plan`, `password_hash`)? If so, can a client set them?
> 3. Is the entire request body passed directly to ORM `create`/`update`/`new` without filtering?
>
> **Business Logic**:
> - Workflow skip: Does the endpoint verify prerequisite state (order status, payment status, KYC status) before executing? If not, can it be called out of sequence?
> - Price manipulation: Is the price/total/discount calculated server-side from canonical data, or accepted from the client request?
> - Status direct write: Can the client set `status`, `role`, `is_admin`, or similar fields via the request body without server-side enforcement?
> - Race condition: Is the single-use check and update performed atomically (single SQL statement with rows-affected check, `SELECT FOR UPDATE`, or database-level unique constraint)? Or is it a read-then-write in separate operations?
> - Rate limiting: Is there a throttle / rate-limit middleware on the endpoint? What is the limit? Is it adequate to prevent brute-force (OTP) or race condition (payment)?
> - Numeric boundary: Are negative values, zero values, or extreme values explicitly rejected on quantity/amount fields?
>
> **Vulnerable vs. Secure examples for this project's tech stack**:
>
> [TECH-STACK EXAMPLES]
>
> **Classification**:
> - **Vulnerable**: The authorization check or business logic control is absent or demonstrably bypassable.
> - **Likely Vulnerable**: The control appears incomplete or inconsistently applied (e.g., checked in some code paths but not all; relies on client-supplied data with no server validation).
> - **Not Vulnerable**: The authorization check or business logic control is correctly and completely implemented.
> - **Needs Manual Review**: Cannot determine the presence or completeness of the control from static analysis alone (e.g., authorization enforced in a middleware layer not visible in this file, or depends on runtime configuration).
>
> **Severity guidance** (use in the Impact field):
> - IDOR on financial records, PII, or medical data = High
> - IDOR on general user data = Medium-High
> - Mass assignment of `role`, `is_admin`, `password_hash` = High
> - Mass assignment of `balance`, `plan`, `verified` = Medium-High
> - Price manipulation = High
> - Workflow bypass leading to unauthorized resource access = Medium-High
> - Race condition on single-use code = Medium
> - Missing rate limiting on OTP = Medium
> - UUID-keyed IDOR (reduced practical exploitability) = Medium (note the UUID mitigation)
>
> **Output format** — write to `sast/access-control-batch-[N].md`:
>
> ```markdown
> # Access Control Batch [N] Results
>
> ## Findings
>
> ### [VULNERABLE] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [IDOR / Mass Assignment / Business Logic]
> - **Severity**: [High / Medium-High / Medium / Low]
> - **Endpoint / function**: [route or function name]
> - **Issue**: [Specific vulnerability description]
> - **Evidence**: [Code snippet or reasoning confirming the vulnerability]
> - **Impact**: [What an attacker can do — e.g., "Any authenticated user can read, modify, or delete any other user's invoices by changing the invoice ID in the URL"]
> - **Remediation**: [Specific fix — scoped query, allowlist, server-side calculation, atomic update, etc.]
> - **Dynamic Test**:
>   ```
>   [curl command or manual test steps. Example for IDOR:
>    1. Log in as User A, get an invoice ID from a legitimate request.
>    2. Log in as User B, request GET /api/invoices/{User_A_invoice_id}.
>    3. Vulnerable if User B receives User A's invoice data.]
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
> - **Reason**: [e.g., "Query scoped to current_user.orders" or "strong parameters permit() used; role not permitted"]
>
> ### [NEEDS MANUAL REVIEW] Descriptive name
> - **File**: `path/to/file.ext` (lines X-Y)
> - **Category**: [category]
> - **Endpoint / function**: [route or function name]
> - **Uncertainty**: [Why the authorization state cannot be determined statically]
> - **Suggestion**: [What to verify — e.g., "Check if authorize_resource is called in the before_action chain"]
> ```

### Phase 3: Merge — Consolidate Batch Results

After **all** Phase 2 batch subagents complete, read every `sast/access-control-batch-*.md` file and merge them into a single `sast/access-control-results.md`. You (the orchestrator) do this directly — no subagent needed.

**Merge procedure**:

1. Read all `sast/access-control-batch-1.md`, `sast/access-control-batch-2.md`, ... files.
2. Collect all findings from each batch file and combine them, preserving every field.
3. Count totals across all batches for the executive summary.
4. Write the merged report to `sast/access-control-results.md` using this format:

```markdown
# Access Control Analysis Results: [Project Name]

## Executive Summary
- Candidates analyzed: [total across all batches]
- Vulnerable: [N]
- Likely Vulnerable: [N]
- Not Vulnerable: [N]
- Needs Manual Review: [N]

## Findings by Category

### IDOR (Insecure Direct Object Reference)
[All IDOR findings, grouped by classification: VULNERABLE first, then LIKELY VULNERABLE, then NEEDS MANUAL REVIEW, then NOT VULNERABLE. Preserve every field from the batch results exactly as written.]

### Mass Assignment
[All Mass Assignment findings]

### Business Logic
[All Business Logic findings]
```

5. After writing `sast/access-control-results.md`, **delete all intermediate files**: `sast/access-control-recon.md` and all `sast/access-control-batch-*.md` files.

---

## Important Reminders

- Read `sast/architecture.md` and pass its content to all subagents as context.
- Phase 2 must run AFTER Phase 1 completes — it depends on the recon output.
- Phase 3 must run AFTER all Phase 2 batches complete — it depends on all batch outputs.
- Batch size is **3 candidates per subagent**. If there are 1-3 candidates total, use a single subagent. If there are 10, use 4 subagents (3+3+3+1).
- Launch all batch subagents **in parallel** — do not run them sequentially.
- Each batch subagent receives only its assigned candidates' text from the recon file, not the entire recon file.
- **Phase 1 is structural discovery**: find locations where an authorization or logic check would be needed — do not attempt to determine exploitability in Phase 1.
- **Phase 2 is verification**: for each candidate, search the surrounding code for the authorization check. Check the controller, any `before_action` / middleware / interceptor chain, and any abstract base class or mixin.
- When in doubt, classify as "Needs Manual Review" rather than "Not Vulnerable". False negatives in access control assessment can have severe business and compliance consequences.
- **IDOR on financial or PII data = High severity**: even a single unfixed IDOR on invoices, payment methods, or health records can constitute a reportable data breach.
- **UUIDs reduce guessability but do not replace authorization**: always flag missing ownership checks even on UUID-keyed resources. Note the UUID mitigation in the finding and adjust severity slightly (but do not dismiss).
- **Mass assignment of `role` or `is_admin`** is a privilege escalation vulnerability and should be treated as High severity even if it seems unlikely to be exploited (it is trivially exploitable once discovered).
- For business logic: always check whether a server-side canonical price lookup replaces the client-supplied value — if the client price is used at all in calculations, flag it.
- For race conditions: a read-then-write pattern in two separate queries is vulnerable even if it looks correct in sequential testing. Flag it unless atomic DB operations or locks are used.
- Workflow bypass findings should document the full sequence: what step is skippable, what prerequisite state is not checked, and what the consequence of skipping is (unauthorized access, free goods, status manipulation).
- Clean up intermediate files: delete `sast/access-control-recon.md` and all `sast/access-control-batch-*.md` files after `sast/access-control-results.md` is written.
