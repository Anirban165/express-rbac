/**
 * Basic RBAC Example
 * 
 * Demonstrates minimal setup with role-based access control.
 * Perfect for simple applications with static roles.
 */

const express = require('express');
const path = require('path');
const rbac = require('../../src');

const app = express();
app.use(express.json());

// ============================================
// STEP 1: Mock Authentication Middleware
// ============================================
// In production, replace with your JWT/session auth
app.use((req, res, next) => {
    // Simulate different users based on header
    const userId = req.headers['x-user-id'];
    
    const users = {
        'admin-1': { id: 'admin-1', name: 'Admin User', roles: ['admin'] },
        'editor-1': { id: 'editor-1', name: 'Editor User', roles: ['editor'] },
        'viewer-1': { id: 'viewer-1', name: 'Viewer User', roles: ['viewer'] },
    };
    
    req.user = users[userId] || null;
    next();
});

// ============================================
// STEP 2: Initialize RBAC
// ============================================
async function initApp() {
    await rbac.init({
        policyPath: path.join(__dirname, 'rbac-policy.yaml'),
        
        // Extract roles from authenticated user
        getRoles: (req) => req.user?.roles || [],
        
        // Public routes that skip authorization
        public: [
            '/api/public/**',
            '/health'
        ]
    });

    // ============================================
    // STEP 3: Apply Authorization Middleware
    // ============================================
    // This is the central authorization layer
    app.use(rbac.authorize());

    // ============================================
    // Routes
    // ============================================
    
    // Public routes (no auth required)
    app.get('/health', (req, res) => {
        res.json({ status: 'ok' });
    });

    app.get('/api/public/info', (req, res) => {
        res.json({ message: 'This is public information' });
    });

    // Protected routes
    app.get('/api/articles', (req, res) => {
        res.json([
            { id: 1, title: 'First Article' },
            { id: 2, title: 'Second Article' }
        ]);
    });

    app.get('/api/articles/:id', (req, res) => {
        res.json({ id: req.params.id, title: 'Sample Article' });
    });

    app.post('/api/articles', (req, res) => {
        res.status(201).json({ id: 3, ...req.body });
    });

    app.put('/api/articles/:id', (req, res) => {
        res.json({ id: req.params.id, ...req.body });
    });

    app.delete('/api/articles/:id', (req, res) => {
        res.json({ deleted: true, id: req.params.id });
    });

    // ============================================
    // Start Server
    // ============================================
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`
🚀 Basic RBAC Example Server
   
   Server running on http://localhost:${PORT}

   Test commands:
   
   # Health check (public)
   curl http://localhost:${PORT}/health
   
   # Public endpoint (no auth)
   curl http://localhost:${PORT}/api/public/info
   
   # As Viewer (read only)
   curl http://localhost:${PORT}/api/articles -H "x-user-id: viewer-1"
   curl -X POST http://localhost:${PORT}/api/articles -H "x-user-id: viewer-1"  # 403
   
   # As Editor (read + write)
   curl http://localhost:${PORT}/api/articles -H "x-user-id: editor-1"
   curl -X POST http://localhost:${PORT}/api/articles -H "x-user-id: editor-1" -H "Content-Type: application/json" -d '{"title":"New"}'
   curl -X DELETE http://localhost:${PORT}/api/articles/1 -H "x-user-id: editor-1"  # 403
   
   # As Admin (full access)
   curl -X DELETE http://localhost:${PORT}/api/articles/1 -H "x-user-id: admin-1"
   
   # No auth (403)
   curl http://localhost:${PORT}/api/articles
        `);
    });
}

initApp().catch(console.error);
