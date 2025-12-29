/**
 * Advanced RBAC Example
 * 
 * Demonstrates full capabilities:
 * - Multi-tenant isolation
 * - ABAC conditions
 * - Role inheritance
 * - Priority-based policies
 * - Custom deny handler
 * - Audit logging
 * - Programmatic checks
 */

const express = require('express');
const path = require('path');
const rbac = require('../../src');

const app = express();
app.use(express.json());

// ============================================
// Mock Database
// ============================================
const mockDB = {
    tenants: {
        'acme': { id: 'acme', name: 'ACME Corp', plan: 'enterprise' },
        'startup': { id: 'startup', name: 'Startup Inc', plan: 'premium' },
        'free-co': { id: 'free-co', name: 'Free Company', plan: 'free' },
    },
    users: {
        'super-1': { 
            id: 'super-1', 
            name: 'Super Admin', 
            roles: ['super_admin'],
            status: 'active'
        },
        'admin-acme': { 
            id: 'admin-acme', 
            name: 'ACME Admin', 
            roles: ['tenant_admin'],
            tenantId: 'acme',
            subscription: 'enterprise',
            status: 'active'
        },
        'manager-acme': { 
            id: 'manager-acme', 
            name: 'ACME Manager', 
            roles: ['manager'],
            tenantId: 'acme',
            subscription: 'enterprise',
            status: 'active',
            dailyExports: 5
        },
        'member-acme': { 
            id: 'member-acme', 
            name: 'ACME Member', 
            roles: ['member'],
            tenantId: 'acme',
            subscription: 'enterprise',
            status: 'active',
            dailyExports: 2
        },
        'suspended-user': { 
            id: 'suspended-user', 
            name: 'Suspended User', 
            roles: ['member'],
            tenantId: 'acme',
            status: 'suspended'
        },
        'member-startup': { 
            id: 'member-startup', 
            name: 'Startup Member', 
            roles: ['member'],
            tenantId: 'startup',
            subscription: 'premium',
            status: 'active'
        },
        'member-free': { 
            id: 'member-free', 
            name: 'Free Member', 
            roles: ['member'],
            tenantId: 'free-co',
            subscription: 'free',
            status: 'active'
        },
        'guest-1': { 
            id: 'guest-1', 
            name: 'Guest User', 
            roles: ['guest'],
            status: 'active'
        },
    },
    projects: {
        'proj-1': { id: 'proj-1', name: 'Project 1', tenantId: 'acme', ownerId: 'member-acme', deleted: false },
        'proj-2': { id: 'proj-2', name: 'Project 2', tenantId: 'acme', ownerId: 'manager-acme', deleted: false },
        'proj-deleted': { id: 'proj-deleted', name: 'Deleted Project', tenantId: 'acme', ownerId: 'member-acme', deleted: true },
    }
};

// ============================================
// Audit Logger
// ============================================
const auditLog = [];

function logAccess(req, decision, policy) {
    const entry = {
        timestamp: new Date().toISOString(),
        userId: req.user?.id || 'anonymous',
        method: req.method,
        path: req.path,
        decision,
        policy: policy || null,
        ip: req.ip
    };
    auditLog.push(entry);
    
    const icon = decision === 'allowed' ? '✅' : '❌';
    console.log(`${icon} [AUDIT] ${entry.userId} ${req.method} ${req.path} -> ${decision}`);
}

// ============================================
// Authentication Middleware
// ============================================
app.use((req, res, next) => {
    const userId = req.headers['x-user-id'];
    req.user = mockDB.users[userId] || null;
    next();
});

// ============================================
// Initialize RBAC
// ============================================
async function initApp() {
    await rbac.init({
        policyPath: path.join(__dirname, 'rbac-policy.yaml'),
        
        // Extract roles from user
        getRoles: (req) => req.user?.roles || [],
        
        // Build rich context for ABAC conditions
        getContext: (req) => {
            const now = new Date();
            return {
                user: req.user || {},
                params: req.params,
                query: req.query,
                context: {
                    hour: now.getHours(),
                    dayOfWeek: now.getDay(),
                    timestamp: now.toISOString()
                },
                resource: getResourceData(req)
            };
        },
        
        // Public routes
        public: [
            '/health',
            '/api/public/**'
        ],
        
        // Cache settings
        cache: {
            enabled: true,
            ttl: 30000, // 30 seconds for demo
            max: 5000
        },
        
        // Custom deny handler with audit logging
        onDeny: (req, res, { resource, action, roles }) => {
            logAccess(req, 'denied', { resource, action, roles });
            
            res.status(403).json({
                error: 'Access Denied',
                message: `Insufficient permissions for ${action} on ${resource}`,
                code: 'AUTHORIZATION_FAILED',
                requestId: `req_${Date.now()}`,
                support: 'Contact admin for access'
            });
        }
    });

    // Log successful access
    app.use((req, res, next) => {
        if (!req.path.startsWith('/health')) {
            logAccess(req, 'allowed');
        }
        next();
    });

    // Apply authorization
    app.use(rbac.authorize());

    // ============================================
    // Routes
    // ============================================
    
    // Health check
    app.get('/health', (req, res) => res.json({ status: 'ok' }));

    // Public endpoints
    app.get('/api/public/info', (req, res) => {
        res.json({ message: 'Public information' });
    });

    // Tenant endpoints
    app.get('/api/tenants/:tenantId', (req, res) => {
        const tenant = mockDB.tenants[req.params.tenantId];
        res.json(tenant || { error: 'Not found' });
    });

    // Team management
    app.get('/api/tenants/:tenantId/teams', (req, res) => {
        res.json([{ id: 'team-1', name: 'Engineering' }]);
    });

    app.post('/api/tenants/:tenantId/teams', (req, res) => {
        res.status(201).json({ id: 'team-new', ...req.body });
    });

    // Member management
    app.get('/api/tenants/:tenantId/members', (req, res) => {
        const members = Object.values(mockDB.users)
            .filter(u => u.tenantId === req.params.tenantId);
        res.json(members);
    });

    app.get('/api/tenants/:tenantId/members/:memberId', (req, res) => {
        const member = mockDB.users[req.params.memberId];
        res.json(member || { error: 'Not found' });
    });

    app.put('/api/tenants/:tenantId/members/:memberId', (req, res) => {
        res.json({ id: req.params.memberId, ...req.body, updated: true });
    });

    // Billing (manager read, tenant_admin write)
    app.get('/api/tenants/:tenantId/billing', (req, res) => {
        res.json({ plan: 'enterprise', amount: 999, currency: 'USD' });
    });

    app.put('/api/tenants/:tenantId/billing', (req, res) => {
        res.json({ ...req.body, updated: true });
    });

    // Projects with ownership
    app.get('/api/tenants/:tenantId/projects', (req, res) => {
        const projects = Object.values(mockDB.projects)
            .filter(p => p.tenantId === req.params.tenantId && !p.deleted);
        res.json(projects);
    });

    app.post('/api/tenants/:tenantId/projects', (req, res) => {
        res.status(201).json({ 
            id: 'proj-new', 
            ...req.body,
            tenantId: req.params.tenantId,
            ownerId: req.user?.id 
        });
    });

    // Premium features: Analytics
    app.get('/api/tenants/:tenantId/analytics', (req, res) => {
        res.json({ 
            views: 12500, 
            users: 350, 
            revenue: 45000,
            note: 'Premium feature'
        });
    });

    // Enterprise features: Advanced reports
    app.get('/api/tenants/:tenantId/reports/advanced/revenue', (req, res) => {
        res.json({ 
            report: 'Advanced Revenue Report',
            data: { q1: 10000, q2: 15000, q3: 20000 },
            note: 'Enterprise only'
        });
    });

    // Exports with rate limiting
    app.post('/api/tenants/:tenantId/exports', (req, res) => {
        res.status(201).json({ 
            exportId: `exp_${Date.now()}`,
            status: 'processing',
            note: 'Limited to 10/day'
        });
    });

    // Sensitive data (business hours only)
    app.get('/api/tenants/:tenantId/sensitive/data', (req, res) => {
        res.json({ 
            data: 'Sensitive information',
            accessedAt: new Date().toISOString(),
            note: 'Business hours only (9-18)'
        });
    });

    // Programmatic authorization demo
    app.get('/api/tenants/:tenantId/dashboard', async (req, res) => {
        const dashboard = {
            tenant: mockDB.tenants[req.params.tenantId]
        };

        // Check what features user can access
        const context = {
            user: req.user,
            params: req.params
        };

        if (await rbac.can(req.user?.roles, 'read', `/api/tenants/${req.params.tenantId}/analytics`, context)) {
            dashboard.analytics = { views: 12500, users: 350 };
        }

        if (await rbac.can(req.user?.roles, 'read', `/api/tenants/${req.params.tenantId}/billing`, context)) {
            dashboard.billing = { plan: 'enterprise', nextBilling: '2024-02-01' };
        }

        if (await rbac.can(req.user?.roles, 'write', `/api/tenants/${req.params.tenantId}/teams`, context)) {
            dashboard.canManageTeams = true;
        }

        res.json(dashboard);
    });

    // Audit log (super admin only)
    app.get('/api/admin/audit', (req, res) => {
        res.json(auditLog.slice(-100));
    });

    // ============================================
    // Start Server
    // ============================================
    const PORT = process.env.PORT || 3001;
    app.listen(PORT, () => {
        console.log(`
🚀 Advanced RBAC Example Server
   
   Server running on http://localhost:${PORT}

   Test scenarios:
   
   ═══════════════════════════════════════════════
   SUPER ADMIN (full system access)
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/admin/audit -H "x-user-id: super-1"
   curl http://localhost:${PORT}/api/tenants/acme -H "x-user-id: super-1"
   curl http://localhost:${PORT}/api/tenants/startup -H "x-user-id: super-1"

   ═══════════════════════════════════════════════
   TENANT ADMIN (full tenant access)
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/tenants/acme -H "x-user-id: admin-acme"
   curl http://localhost:${PORT}/api/tenants/startup -H "x-user-id: admin-acme"  # 403 (wrong tenant)
   curl -X PUT http://localhost:${PORT}/api/tenants/acme/billing -H "x-user-id: admin-acme" -H "Content-Type: application/json" -d '{"plan":"enterprise"}'

   ═══════════════════════════════════════════════
   MANAGER (team management)
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/tenants/acme/teams -H "x-user-id: manager-acme"
   curl -X POST http://localhost:${PORT}/api/tenants/acme/teams -H "x-user-id: manager-acme" -H "Content-Type: application/json" -d '{"name":"New Team"}'
   curl http://localhost:${PORT}/api/tenants/acme/billing -H "x-user-id: manager-acme"  # read OK
   curl -X PUT http://localhost:${PORT}/api/tenants/acme/billing -H "x-user-id: manager-acme"  # 403 (write denied)

   ═══════════════════════════════════════════════
   MEMBER (standard access)
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/tenants/acme/dashboard -H "x-user-id: member-acme"
   
   # Own profile (read + write)
   curl http://localhost:${PORT}/api/tenants/acme/members/member-acme -H "x-user-id: member-acme"
   curl -X PUT http://localhost:${PORT}/api/tenants/acme/members/member-acme -H "x-user-id: member-acme" -H "Content-Type: application/json" -d '{"name":"Updated"}'
   
   # Other's profile (read only)
   curl http://localhost:${PORT}/api/tenants/acme/members/manager-acme -H "x-user-id: member-acme"
   curl -X PUT http://localhost:${PORT}/api/tenants/acme/members/manager-acme -H "x-user-id: member-acme"  # 403

   ═══════════════════════════════════════════════
   SUBSCRIPTION TIERS
   ═══════════════════════════════════════════════
   # Enterprise user - analytics OK
   curl http://localhost:${PORT}/api/tenants/acme/analytics -H "x-user-id: member-acme"
   
   # Premium user - analytics OK
   curl http://localhost:${PORT}/api/tenants/startup/analytics -H "x-user-id: member-startup"
   
   # Free user - analytics 403
   curl http://localhost:${PORT}/api/tenants/free-co/analytics -H "x-user-id: member-free"
   
   # Advanced reports - Enterprise only
   curl http://localhost:${PORT}/api/tenants/acme/reports/advanced/revenue -H "x-user-id: member-acme"
   curl http://localhost:${PORT}/api/tenants/startup/reports/advanced/revenue -H "x-user-id: member-startup"  # 403

   ═══════════════════════════════════════════════
   SUSPENDED USER
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/tenants/acme -H "x-user-id: suspended-user"  # 403

   ═══════════════════════════════════════════════
   GUEST USER
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/public/info -H "x-user-id: guest-1"
   curl http://localhost:${PORT}/api/tenants/acme -H "x-user-id: guest-1"  # 403

   ═══════════════════════════════════════════════
   CROSS-TENANT ISOLATION
   ═══════════════════════════════════════════════
   curl http://localhost:${PORT}/api/tenants/acme -H "x-user-id: member-startup"  # 403
   curl http://localhost:${PORT}/api/tenants/startup -H "x-user-id: member-acme"  # 403
        `);
    });
}

// Helper to get resource data for conditions
function getResourceData(req) {
    // Extract project data if accessing project
    const projectMatch = req.path.match(/\/projects\/([^\/]+)/);
    if (projectMatch) {
        return mockDB.projects[projectMatch[1]] || {};
    }
    return {};
}

initApp().catch(console.error);
