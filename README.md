# Express RBAC

**Policy-based authorization middleware for Express.js**  
Define who can do what in YAML. One middleware protects your entire API, it's a central authorization gateway that sits after authentication and automatically checks every request against your access control policies. It combines **Role-Based Access Control (RBAC)** with **Attribute-Based Access Control (ABAC)** for flexible, fine-grained permissions.

**Key Features:**
- **Role-based permissions** with inheritance (admin → manager → user)
- **Attribute-based conditions** (tenant isolation, ownership checks, feature flags)
- **Policy-as-code** in human-readable YAML files
- **One middleware** protects all routes automatically
- **Built-in caching** for high performance
- **Fail-closed security** - deny by default

---

## Table of Contents

- [What is this?](#what-is-this)
- [When to use?](#when-to-use)
- [Quick Start](#quick-start)
- [How it Works](#how-it-works)
- [Policy File Reference](#policy-file-reference)
  - [Roles](#roles)
  - [Policies](#policies)
  - [Actions](#actions)
  - [Allow vs Deny](#allow-vs-deny)
  - [Priority](#priority)
- [Global Authorization](#global-authorization)
- [Route-Level Authorization](#route-level-authorization)
- [ABAC Conditions](#abac-conditions-advanced)
- [Examples](#examples)
- [API Reference](#api-reference)

---

## What is this?

**Express RBAC** is an authorization layer that answers: *"Can this user perform this action on this resource?"*

Instead of writing authorization checks in every route handler, you define policies once in YAML and apply a single middleware. The middleware automatically:
- Extracts the user's roles from `req.user`
- Maps the HTTP method to an action (GET → read, POST → write, DELETE → delete)
- Checks the request path against your policies
- Evaluates any attribute-based conditions (e.g., "user can only edit their own posts")
- Allows the request or returns 403 Forbidden

**Request Flow:**
```
Request → Authentication → Express RBAC → Your Routes
              ↓                  ↓              ↓
          Sets req.user    Checks policies   Only reached
                                ↓            if authorized
                         Allow or 403 Deny
```

**RBAC + ABAC = Complete Control:**
- **RBAC** (Role-Based): `role: editor` can `action: write` on `resource: /api/posts/**`
- **ABAC** (Attribute-Based): Add conditions like "only if user owns the post" or "only for premium users"

---

## When to use?

✅ **Use Express RBAC when you need:**
- Central access control for your entire API (not scattered `if` checks everywhere)
- Role-based permissions (admin, manager, editor, viewer, custom roles)
- Multi-tenant applications with tenant isolation
- Ownership-based access ("users can only edit their own posts")
- Feature flags based on user attributes (premium features, beta access)
- Policy-as-code that can be version-controlled and reviewed
- Automatic authorization - define policies once, protect all routes

❌ **Don't use this for:**
- Simple APIs with no access control needs
- Authentication (login, JWT verification) - use Passport.js, express-jwt, etc.
- Rate limiting - use express-rate-limit
- Input validation - use express-validator

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/yourusername/express-rbac.git
cd express-rbac
npm install
```

Or copy the `src/` folder into your project and:
```bash
npm install js-yaml minimatch
```

### 2. Create a Policy File

```yaml
# rbac-policy.yaml

roles:
  admin:
    inherits: [editor]      # Admin has all editor permissions
  editor:
    inherits: [viewer]      # Editor has all viewer permissions
  viewer: {}

policies:
  # Admin: full access to everything
  - role: admin
    resource: "**"
    action: "*"

  # Editor: can read and write articles
  - role: editor
    resource: /api/articles/**
    action: [read, write]

  # Viewer: can only read articles
  - role: viewer
    resource: /api/articles/**
    action: read
```

### 3. Use in Your App

```javascript
const express = require('express');
const rbac = require('./src');

const app = express();

// 1. Your authentication middleware (sets req.user)
app.use(authMiddleware);

// 2. Initialize RBAC
await rbac.init({
    policyPath: './rbac-policy.yaml',
    getRoles: (req) => req.user?.roles || [],
    public: ['/health', '/api/public/**']
});

// 3. Apply global authorization
app.use(rbac.authorize());

// 4. Your routes - now protected!
app.get('/api/articles', (req, res) => { ... });     // Needs 'read' permission
app.post('/api/articles', (req, res) => { ... });    // Needs 'write' permission
app.delete('/api/articles/:id', (req, res) => { ... }); // Needs 'delete' permission

app.listen(3000);
```

That's it! All requests are now authorized based on your policies.

---

## How it Works

### HTTP Method → Action Mapping

The middleware automatically maps HTTP methods to actions:

| HTTP Method | Action |
|-------------|--------|
| GET, HEAD, OPTIONS | `read` |
| POST, PUT, PATCH | `write` |
| DELETE | `delete` |

### Authorization Flow

```
1. User makes request: GET /api/articles/123
2. RBAC extracts user's roles from req.user.roles
3. RBAC maps GET → 'read' action
4. RBAC finds policies matching:
   - Role: user's roles (including inherited)
   - Resource: /api/articles/123
   - Action: read
5. If match found with effect 'allow' → next()
   If match found with effect 'deny' → 403
   If no match → 403 (fail-closed)
```

---

## Policy File Reference

### Roles

Define roles and their inheritance hierarchy:

```yaml
roles:
  super_admin: {}           # Top-level role, no inheritance
  
  admin:
    inherits: [manager]     # Admin gets all manager permissions
  
  manager:
    inherits: [employee]    # Manager gets all employee permissions
  
  employee: {}              # Base role
```

**Inheritance** means if `admin` inherits from `manager`, any policy for `manager` also applies to `admin`.

### Policies

Each policy defines who can do what on which resource:

```yaml
policies:
  - role: editor            # Which role
    resource: /api/posts/** # Which resources (glob pattern)
    action: [read, write]   # Which actions
    effect: allow           # allow (default) or deny
    priority: 0             # Higher = evaluated first
```

### Actions

Use `*` to match all actions:

```yaml
- role: admin
  resource: "**"
  action: "*"       # All actions
```

### Allow vs Deny

By default, policies **allow** access. Use `effect: deny` to explicitly block:

```yaml
policies:
  # Allow editors to write articles
  - role: editor
    resource: /api/articles/**
    action: write
    effect: allow     # This is the default

  # But deny access to archived articles
  - role: editor
    resource: /api/articles/archived/**
    action: "*"
    effect: deny      # Explicitly deny
```

### Priority

When multiple policies match, **priority** determines which wins:

```yaml
policies:
  # General allow (priority 0)
  - role: employee
    resource: /api/reports/**
    action: read
    priority: 0

  # Specific deny for sensitive reports (priority 10)
  - role: employee
    resource: /api/reports/financial/**
    action: read
    effect: deny
    priority: 10      # Higher priority = wins
```

**Priority Rules:**
1. Higher number = higher priority
2. Higher priority policies are checked first
3. At same priority: `deny` overrides `allow`
4. If no policy matches: **deny** (fail-closed security)

**When to use priority:**

```yaml
# Block suspended users from everything (high priority)
- role: "*"
  resource: "**"
  action: "*"
  effect: deny
  priority: 999
  conditions:
    "user.status":
      equals: suspended

# Allow admin access (medium priority)  
- role: admin
  resource: "**"
  action: "*"
  priority: 100

# Normal policies (default priority 0)
- role: viewer
  resource: /api/public/**
  action: read
```

---

## Global Authorization

The **recommended approach** - protect your entire API with one middleware:

```javascript
const rbac = require('./src');

// Initialize once at startup
await rbac.init({
    policyPath: './rbac-policy.yaml',
    getRoles: (req) => req.user?.roles || [],
    public: ['/health', '/login', '/api/public/**']
});

// Apply to all routes
app.use(rbac.authorize());
```

### Configuration Options

```javascript
await rbac.init({
    // Required: path to your policy YAML
    policyPath: './rbac-policy.yaml',
    
    // How to get roles from request (default: req.user.roles)
    getRoles: (req) => req.user?.roles || [],
    
    // Routes that skip authorization
    public: ['/health', '/api/public/**'],
    
    // Build context for ABAC conditions
    getContext: (req) => ({
        user: req.user,
        params: req.params,
        query: req.query
    }),
    
    // Custom deny handler
    onDeny: (req, res, reason) => {
        res.status(403).json({ error: 'Forbidden', message: reason });
    },
    
    // Enable caching (default: true)
    cache: true,
    
    // Cache TTL in ms (default: 60000)
    cacheTTL: 60000
});
```

---

## Route-Level Authorization

For specific routes that need extra checks:

```javascript
// Require specific role (bypasses policy check)
app.delete('/api/system/reset', 
    rbac.requireRole('super_admin'), 
    handler
);

// Multiple roles (OR logic)
app.get('/api/reports', 
    rbac.requireRole(['admin', 'manager']), 
    handler
);
```

---

## ABAC Conditions (Advanced)

Add attribute-based conditions to policies:

```yaml
policies:
  # Users can only edit their own profile
  - role: user
    resource: /api/users/:userId
    action: write
    conditions:
      "params.userId":
        equals: "user.id"     # Compare URL param to user's ID

  # Premium features only for premium users
  - role: user
    resource: /api/premium/**
    action: read
    conditions:
      "user.plan":
        in: [premium, enterprise]

  # Block users with too many requests
  - role: user
    resource: /api/exports/**
    action: write
    conditions:
      "user.dailyExports":
        lt: 10
```

### Available Operators

| Operator | Description | Example |
|----------|-------------|---------|
| `equals` | Exact match | `"user.id": { equals: "params.id" }` |
| `notEquals` | Not equal | `"user.status": { notEquals: "banned" }` |
| `in` | Value in list | `"user.role": { in: [admin, mod] }` |
| `notIn` | Value not in list | `"user.plan": { notIn: [free] }` |
| `gt` | Greater than | `"user.level": { gt: 5 }` |
| `gte` | Greater or equal | `"user.age": { gte: 18 }` |
| `lt` | Less than | `"user.violations": { lt: 3 }` |
| `lte` | Less or equal | `"user.requests": { lte: 100 }` |
| `contains` | String contains | `"user.email": { contains: "@company.com" }` |
| `startsWith` | String starts with | `"resource.path": { startsWith: "/admin" }` |
| `endsWith` | String ends with | `"user.email": { endsWith: ".edu" }` |
| `exists` | Field exists | `"user.verified": { exists: true }` |
| `matches` | Regex match | `"user.id": { matches: "^usr_" }` |

### Dynamic Value References

Compare values from the request context:

```yaml
conditions:
  "params.tenantId":
    equals: "user.tenantId"   # URL param must match user's tenant
```

Context paths:
- `user.*` - From req.user
- `params.*` - From req.params (URL parameters)
- `query.*` - From req.query (query string)

---

## Examples

### Run Examples

```bash
# Basic example
npm run example:basic

# Advanced example (multi-tenant, ABAC)
npm run example:advanced
```

### Basic Blog API

```yaml
# rbac-policy.yaml
roles:
  admin:
    inherits: [author]
  author:
    inherits: [reader]
  reader: {}

policies:
  - role: admin
    resource: "**"
    action: "*"

  - role: author
    resource: /api/posts/**
    action: [read, write]

  - role: reader
    resource: /api/posts/**
    action: read
```

### Multi-Tenant SaaS

```yaml
roles:
  tenant_admin:
    inherits: [member]
  member: {}

policies:
  # Tenant admin: full access within their tenant
  - role: tenant_admin
    resource: /api/tenants/:tenantId/**
    action: "*"
    conditions:
      "params.tenantId":
        equals: "user.tenantId"

  # Member: read access within their tenant
  - role: member
    resource: /api/tenants/:tenantId/**
    action: read
    conditions:
      "params.tenantId":
        equals: "user.tenantId"

  # Block cross-tenant access (high priority)
  - role: "*"
    resource: /api/tenants/:tenantId/**
    action: "*"
    effect: deny
    priority: 100
    conditions:
      "params.tenantId":
        notEquals: "user.tenantId"
```

---

## API Reference

### `rbac.init(options)`

Initialize the RBAC engine.

```javascript
await rbac.init({
    policyPath: './rbac-policy.yaml',  // Required
    getRoles: (req) => req.user?.roles || [],
    getContext: (req) => ({ user: req.user, params: req.params }),
    public: ['/health'],
    onDeny: (req, res, reason) => res.status(403).json({ error: reason }),
    cache: true,
    cacheTTL: 60000
});
```

### `rbac.authorize()`

Global authorization middleware.

```javascript
app.use(rbac.authorize());
```

### `rbac.requireRole(roles)`

Route-level role requirement.

```javascript
app.get('/admin', rbac.requireRole('admin'), handler);
app.get('/reports', rbac.requireRole(['admin', 'manager']), handler);
```

### `rbac.check(roles, action, resource, context)`

Programmatic check with detailed result.

```javascript
const result = rbac.check(['editor'], 'write', '/api/posts/123');
// { allowed: true, reason: 'Allowed' }
```

### `rbac.can(roles, action, resource, context)`

Programmatic check with boolean result.

```javascript
if (rbac.can(['admin'], 'delete', '/api/users/123')) {
    // Allow deletion
}
```

### `rbac.clearCache()`

Clear the authorization cache.

```javascript
rbac.clearCache();
```

### `rbac.reload()`

Reload policies from file.

```javascript
await rbac.reload();
```

### `RBAC.create()`

Create a new independent instance.

```javascript
const customRbac = require('./src').create();
await customRbac.init({ policyPath: './custom-policy.yaml' });
```

---

## Testing

```bash
npm test
```

---

## License

MIT
