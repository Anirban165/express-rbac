'use strict';

/**
 * RBAC Authorization Gateway
 * 
 * A central authorization middleware for Express applications.
 * Supports role-based access control (RBAC) with attribute-based conditions (ABAC).
 * 
 * @author Anirban
 * @license MIT
 */

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');
const { minimatch } = require('minimatch');

// ═══════════════════════════════════════════════════════════════════════════════
// CONSTANTS
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Maps HTTP methods to CRUD actions
 * - GET, HEAD, OPTIONS → read
 * - POST, PUT, PATCH → write  
 * - DELETE → delete
 */
const HTTP_TO_ACTION = Object.freeze({
    GET: 'read',
    HEAD: 'read',
    OPTIONS: 'read',
    POST: 'write',
    PUT: 'write',
    PATCH: 'write',
    DELETE: 'delete'
});

/**
 * Condition operators for ABAC (Attribute-Based Access Control)
 * Used to compare field values in policy conditions
 */
const OPERATORS = Object.freeze({
    equals:     (a, b) => a === b,
    notEquals:  (a, b) => a !== b,
    in:         (a, b) => Array.isArray(b) && b.includes(a),
    notIn:      (a, b) => !Array.isArray(b) || !b.includes(a),
    gt:         (a, b) => Number(a) > Number(b),
    gte:        (a, b) => Number(a) >= Number(b),
    lt:         (a, b) => Number(a) < Number(b),
    lte:        (a, b) => Number(a) <= Number(b),
    contains:   (a, b) => typeof a === 'string' && a.includes(b),
    startsWith: (a, b) => typeof a === 'string' && a.startsWith(b),
    endsWith:   (a, b) => typeof a === 'string' && a.endsWith(b),
    exists:     (a) => a !== null && a !== undefined,
    matches:    (a, b) => { try { return new RegExp(b).test(String(a)); } catch { return false; } }
});

// ═══════════════════════════════════════════════════════════════════════════════
// RBAC CLASS
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Role-Based Access Control Engine
 * 
 * Central authorization gateway that sits after authentication middleware.
 * Automatically authorizes all requests based on policies defined in YAML.
 * 
 * @example
 * // Initialize
 * const rbac = require('@anirban/rbac');
 * await rbac.init({ policyPath: './rbac-policy.yaml' });
 * 
 * // Use as global middleware (recommended)
 * app.use(rbac.authorize());
 */
class RBAC {
    
    // ───────────────────────────────────────────────────────────────────────────
    // Constructor
    // ───────────────────────────────────────────────────────────────────────────
    
    constructor() {
        this._policies = [];
        this._roles = {};
        this._cache = new Map();
        this._cacheTimestamps = new Map();
        this._config = null;
        this._initialized = false;
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Initialization
    // ───────────────────────────────────────────────────────────────────────────

    /**
     * Initialize the RBAC engine with configuration
     * 
     * @param {Object} options - Configuration options
     * @param {string} options.policyPath - Path to YAML policy file (required)
     * @param {Function} [options.getRoles] - Function to extract roles from request
     * @param {Function} [options.getContext] - Function to build context for ABAC
     * @param {string[]} [options.public] - Array of public paths (no auth required)
     * @param {Function} [options.onDeny] - Custom handler when access is denied
     * @param {boolean} [options.cache] - Enable caching (default: true)
     * @param {number} [options.cacheTTL] - Cache TTL in ms (default: 60000)
     * @returns {Promise<RBAC>} - Returns this instance for chaining
     * 
     * @example
     * await rbac.init({
     *     policyPath: './rbac-policy.yaml',
     *     getRoles: (req) => req.user?.roles || [],
     *     public: ['/health', '/api/public/**']
     * });
     */
    async init(options = {}) {
        // Validate required options
        if (!options.policyPath) {
            throw new Error('policyPath is required');
        }

        // Set configuration with defaults
        this._config = {
            policyPath: options.policyPath,
            getRoles: options.getRoles || this._defaultGetRoles,
            getContext: options.getContext || this._defaultGetContext,
            public: options.public || [],
            onDeny: options.onDeny || this._defaultOnDeny,
            cache: options.cache !== false,
            cacheTTL: options.cacheTTL || 60000
        };

        // Load policy file
        await this._loadPolicies();
        
        this._initialized = true;
        return this;
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Core Authorization Methods
    // ───────────────────────────────────────────────────────────────────────────

    /**
     * Check if access is allowed (detailed result)
     * 
     * @param {string|string[]} roles - User's role(s)
     * @param {string} action - Action: 'read', 'write', 'delete'
     * @param {string} resource - Resource path (e.g., '/api/articles')
     * @param {Object} [context] - Context for ABAC conditions
     * @returns {{ allowed: boolean, reason: string }}
     * 
     * @example
     * const result = rbac.check(['editor'], 'write', '/api/articles');
     * // { allowed: true, reason: 'Allowed' }
     */
    check(roles, action, resource, context = null) {
        const roleArray = this._normalizeRoles(roles);
        
        // Validation
        if (!roleArray.length) return { allowed: false, reason: 'No roles provided' };
        if (!action) return { allowed: false, reason: 'No action specified' };
        if (!resource) return { allowed: false, reason: 'No resource specified' };

        // Check cache (skip when context is provided for dynamic checks)
        const cacheKey = context ? null : `${roleArray.sort().join(',')}|${action}|${resource}`;
        if (cacheKey) {
            const cached = this._getFromCache(cacheKey);
            if (cached !== undefined) {
                return { allowed: cached, reason: cached ? 'Allowed (cached)' : 'Denied (cached)' };
            }
        }

        // Find matching policies
        const matches = this._findMatchingPolicies(roleArray, action, resource, context);

        // No match = deny (fail-closed security model)
        if (!matches.length) {
            if (cacheKey) this._setCache(cacheKey, false);
            return { allowed: false, reason: `No matching policy for ${action} on ${resource}` };
        }

        // Resolve by priority - higher priority wins
        const allowed = this._resolveByPriority(matches);
        
        if (cacheKey) this._setCache(cacheKey, allowed);
        return { allowed, reason: allowed ? 'Allowed' : 'Denied by policy' };
    }

    /**
     * Check if access is allowed (boolean result)
     * 
     * @param {string|string[]} roles - User's role(s)
     * @param {string} action - Action: 'read', 'write', 'delete'
     * @param {string} resource - Resource path
     * @param {Object} [context] - Context for ABAC conditions
     * @returns {boolean}
     * 
     * @example
     * if (rbac.can(['admin'], 'delete', '/api/users/123')) {
     *     // Allow deletion
     * }
     */
    can(roles, action, resource, context = null) {
        return this.check(roles, action, resource, context).allowed;
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Express Middleware
    // ───────────────────────────────────────────────────────────────────────────

    /**
     * Global authorization middleware
     * 
     * Use this as the central authorization layer after authentication.
     * It automatically checks every request against your policies.
     * 
     * @returns {Function} Express middleware
     * 
     * @example
     * // Apply after authentication
     * app.use(authMiddleware);     // Sets req.user
     * app.use(rbac.authorize());   // Checks authorization
     * 
     * // All routes below are now protected
     * app.get('/api/articles', handler);
     */
    authorize() {
        this._ensureInitialized();

        return (req, res, next) => {
            try {
                // Skip public paths
                if (this._isPublicPath(req.path)) {
                    return next();
                }

                // Get user roles
                const roles = this._config.getRoles(req);
                if (!roles || !roles.length) {
                    return this._config.onDeny(req, res, 'No roles assigned');
                }

                // Map HTTP method to action
                const action = HTTP_TO_ACTION[req.method] || 'read';
                
                // Build context for ABAC
                const context = this._config.getContext(req);

                // Check authorization
                const result = this.check(roles, action, req.path, context);

                if (result.allowed) {
                    return next();
                }

                return this._config.onDeny(req, res, result.reason);
            } catch (err) {
                console.error('[RBAC] Error:', err.message);
                return res.status(500).json({ error: 'Authorization check failed' });
            }
        };
    }

    /**
     * Route-level role requirement
     * 
     * Use when you need to require specific roles for a route,
     * regardless of what the policy says.
     * 
     * @param {string|string[]} requiredRoles - Role(s) required
     * @returns {Function} Express middleware
     * 
     * @example
     * // Only admin can access this route
     * app.delete('/api/system/reset', rbac.requireRole('admin'), handler);
     * 
     * // Multiple roles (OR logic)
     * app.get('/api/reports', rbac.requireRole(['admin', 'manager']), handler);
     */
    requireRole(requiredRoles) {
        this._ensureInitialized();
        const required = Array.isArray(requiredRoles) ? requiredRoles : [requiredRoles];

        return (req, res, next) => {
            try {
                const userRoles = this._config.getRoles(req);
                const effectiveRoles = this._resolveInheritance(userRoles);

                // Check if user has any of the required roles
                const hasRole = required.some(role => effectiveRoles.has(role));
                
                if (hasRole) {
                    return next();
                }

                return this._config.onDeny(req, res, `Required role: ${required.join(' or ')}`);
            } catch (err) {
                console.error('[RBAC] Error:', err.message);
                return res.status(500).json({ error: 'Authorization check failed' });
            }
        };
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Utility Methods
    // ───────────────────────────────────────────────────────────────────────────

    /**
     * Clear the authorization cache
     * Call this when policies or roles change
     */
    clearCache() {
        this._cache.clear();
        this._cacheTimestamps.clear();
    }

    /**
     * Reload policies from file
     * Useful for hot-reloading policies without restart
     */
    async reload() {
        this.clearCache();
        await this._loadPolicies();
    }

    /**
     * Create a new independent RBAC instance
     * Use when you need multiple policy sets
     * 
     * @returns {RBAC} New RBAC instance
     */
    static create() {
        return new RBAC();
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Private Methods - Policy Loading
    // ───────────────────────────────────────────────────────────────────────────

    async _loadPolicies() {
        const policyPath = path.resolve(this._config.policyPath);
        
        if (!fs.existsSync(policyPath)) {
            throw new Error(`Policy file not found: ${policyPath}`);
        }

        const content = fs.readFileSync(policyPath, 'utf8');
        const config = yaml.load(content);

        if (!config || typeof config !== 'object') {
            throw new Error('Invalid policy file format');
        }

        // Parse roles with inheritance
        this._roles = {};
        for (const [name, def] of Object.entries(config.roles || {})) {
            this._roles[name] = {
                inherits: Array.isArray(def?.inherits) ? def.inherits : []
            };
        }

        // Parse policies
        this._policies = (config.policies || []).map(p => this._parsePolicy(p));
    }

    _parsePolicy(p) {
        const resource = p.resource || '*';
        const action = p.action || '*';
        
        // Parse conditions from YAML object to internal format
        const conditions = [];
        if (p.conditions && typeof p.conditions === 'object' && !Array.isArray(p.conditions)) {
            for (const [field, ops] of Object.entries(p.conditions)) {
                for (const [operator, value] of Object.entries(ops)) {
                    conditions.push({ field, operator, value });
                }
            }
        }
        
        return {
            role: String(p.role || '*'),
            resource: Array.isArray(resource) ? resource : [resource],
            action: Array.isArray(action) ? action : [action],
            effect: p.effect === 'deny' ? 'deny' : 'allow',
            priority: Number(p.priority) || 0,
            conditions
        };
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Private Methods - Authorization Logic
    // ───────────────────────────────────────────────────────────────────────────

    _findMatchingPolicies(roles, action, resource, context) {
        const effectiveRoles = this._resolveInheritance(roles);
        const matches = [];

        for (const policy of this._policies) {
            // Check role match (including '*' wildcard)
            if (policy.role !== '*' && !effectiveRoles.has(policy.role)) continue;

            // Check resource match
            if (!this._matchResource(resource, policy.resource)) continue;

            // Check action match
            if (!policy.action.includes('*') && !policy.action.includes(action)) continue;

            // Check ABAC conditions
            if (!this._checkConditions(policy.conditions, context)) continue;

            matches.push(policy);
        }

        return matches;
    }

    _resolveByPriority(matches) {
        // Sort by priority (highest first)
        matches.sort((a, b) => b.priority - a.priority);
        
        // Get all policies at the highest priority level
        const topPriority = matches[0].priority;
        const topMatches = matches.filter(p => p.priority === topPriority);

        // Deny-overrides: if any deny at top priority, deny access
        const hasDeny = topMatches.some(p => p.effect === 'deny');
        const hasAllow = topMatches.some(p => p.effect === 'allow');

        return !hasDeny && hasAllow;
    }

    _resolveInheritance(roleNames) {
        const resolved = new Set();
        const stack = [...this._normalizeRoles(roleNames)];

        while (stack.length) {
            const name = stack.pop();
            if (!name || resolved.has(name)) continue;
            
            resolved.add(name);
            const role = this._roles[name];
            if (role?.inherits) {
                stack.push(...role.inherits);
            }
        }

        return resolved;
    }

    _matchResource(path, patterns) {
        return patterns.some(pattern => {
            if (pattern === '*' || pattern === '**') return true;
            if (pattern === path) return true;
            
            // Transform /path/** to match both /path and /path/...
            let p = pattern;
            if (p.endsWith('/**')) {
                p = p.slice(0, -3) + '{,/**}';
            }
            
            try {
                return minimatch(path, p);
            } catch {
                return false;
            }
        });
    }

    _checkConditions(conditions, context) {
        if (!conditions.length) return true;
        if (!context) return false;

        return conditions.every(({ field, operator, value }) => {
            const op = OPERATORS[operator];
            if (!op) return false;
            
            const fieldValue = this._getNestedValue(context, field);
            const compareValue = this._resolveContextValue(value, context);
            
            return op(fieldValue, compareValue);
        });
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Private Methods - Helpers
    // ───────────────────────────────────────────────────────────────────────────

    _normalizeRoles(roles) {
        if (Array.isArray(roles)) return roles;
        if (roles) return [roles];
        return [];
    }

    _getNestedValue(obj, path) {
        if (!obj || !path) return undefined;
        return String(path).split('.').reduce((o, k) => o?.[k], obj);
    }

    _resolveContextValue(value, context) {
        // If value looks like a path (e.g., "user.tenantId"), resolve it
        if (typeof value === 'string' && value.includes('.') && !value.includes(' ')) {
            const resolved = this._getNestedValue(context, value);
            return resolved !== undefined ? resolved : value;
        }
        return value;
    }

    _isPublicPath(reqPath) {
        return this._config.public.some(pattern => {
            if (pattern.includes('*')) {
                return minimatch(reqPath, pattern.endsWith('/**') 
                    ? pattern.slice(0, -3) + '{,/**}' 
                    : pattern);
            }
            return pattern === reqPath;
        });
    }

    _ensureInitialized() {
        if (!this._initialized) {
            throw new Error('RBAC not initialized. Call init() first.');
        }
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Private Methods - Default Handlers
    // ───────────────────────────────────────────────────────────────────────────

    _defaultGetRoles(req) {
        return req.user?.roles || [];
    }

    _defaultGetContext(req) {
        return {
            user: req.user || {},
            params: req.params || {},
            query: req.query || {}
        };
    }

    _defaultOnDeny(req, res, reason) {
        res.status(403).json({
            error: 'Forbidden',
            message: process.env.NODE_ENV === 'production' ? 'Access denied' : reason
        });
    }

    // ───────────────────────────────────────────────────────────────────────────
    // Private Methods - Cache
    // ───────────────────────────────────────────────────────────────────────────

    _getFromCache(key) {
        if (!this._config.cache) return undefined;
        
        const timestamp = this._cacheTimestamps.get(key);
        if (timestamp && Date.now() - timestamp > this._config.cacheTTL) {
            this._cache.delete(key);
            this._cacheTimestamps.delete(key);
            return undefined;
        }
        
        return this._cache.get(key);
    }

    _setCache(key, value) {
        if (!this._config.cache) return;
        
        // Prevent memory leak
        if (this._cache.size > 10000) {
            const firstKey = this._cache.keys().next().value;
            this._cache.delete(firstKey);
            this._cacheTimestamps.delete(firstKey);
        }
        
        this._cache.set(key, value);
        this._cacheTimestamps.set(key, Date.now());
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// EXPORTS
// ═══════════════════════════════════════════════════════════════════════════════

// Singleton instance for simple usage
const rbac = new RBAC();
rbac.create = RBAC.create;

module.exports = rbac;
module.exports.RBAC = RBAC;
module.exports.create = RBAC.create;
module.exports.HTTP_TO_ACTION = HTTP_TO_ACTION;
module.exports.OPERATORS = OPERATORS;
