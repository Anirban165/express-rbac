/**
 * RBAC Engine Tests
 * 
 * Run: npm test
 */

const assert = require('assert');
const path = require('path');
const fs = require('fs');

// We'll create a fresh instance for each test
let RBAC;

// Test utilities
const passed = [];
const failed = [];

function test(name, fn) {
    try {
        fn();
        passed.push(name);
        console.log(`  ✅ ${name}`);
    } catch (err) {
        failed.push({ name, error: err });
        console.log(`  ❌ ${name}`);
        console.log(`     ${err.message}`);
    }
}

async function testAsync(name, fn) {
    try {
        await fn();
        passed.push(name);
        console.log(`  ✅ ${name}`);
    } catch (err) {
        failed.push({ name, error: err });
        console.log(`  ❌ ${name}`);
        console.log(`     ${err.message}`);
    }
}

function describe(name, fn) {
    console.log(`\n📦 ${name}`);
    fn();
}

async function describeAsync(name, fn) {
    console.log(`\n📦 ${name}`);
    await fn();
}

// ============================================
// Test Fixtures
// ============================================
const testPolicyPath = path.join(__dirname, 'fixtures', 'test-policy.yaml');

const testPolicyYaml = `
roles:
  admin:
    inherits: [editor]
  editor:
    inherits: [viewer]
  viewer: {}
  suspended: {}

policies:
  - role: admin
    resource: "**"
    action: "*"
    priority: 100

  - role: editor
    resource: /api/articles/**
    action: [read, write]

  - role: viewer
    resource: /api/articles/**
    action: read

  - role: viewer
    resource: /api/public/**
    action: read

  - role: "*"
    resource: "**"
    action: "*"
    effect: deny
    priority: 999
    conditions:
      "user.status":
        equals: suspended

  - role: editor
    resource: /api/premium/**
    action: read
    conditions:
      "user.plan":
        in: [premium, enterprise]
`;

// Setup test fixtures
function setupFixtures() {
    const fixturesDir = path.join(__dirname, 'fixtures');
    if (!fs.existsSync(fixturesDir)) {
        fs.mkdirSync(fixturesDir, { recursive: true });
    }
    fs.writeFileSync(testPolicyPath, testPolicyYaml);
}

function cleanupFixtures() {
    try {
        fs.unlinkSync(testPolicyPath);
        fs.rmdirSync(path.join(__dirname, 'fixtures'));
    } catch (e) {
        // Ignore cleanup errors
    }
}

// ============================================
// Run Tests
// ============================================
async function runTests() {
    console.log('\n🧪 RBAC Engine Test Suite\n');
    console.log('='.repeat(50));

    setupFixtures();

    // Fresh require for each test run
    delete require.cache[require.resolve('../src')];
    RBAC = require('../src');

    // ==========================================
    // Initialization Tests
    // ==========================================
    await describeAsync('Initialization', async () => {
        await testAsync('should initialize with policy file', async () => {
            const rbac = RBAC.create();
            await rbac.init({ policyPath: testPolicyPath });
            assert.ok(rbac, 'RBAC instance should exist');
        });

        await testAsync('should throw on missing policy file', async () => {
            const rbac = RBAC.create();
            let threw = false;
            try {
                await rbac.init({ policyPath: '/nonexistent/path.yaml' });
            } catch (e) {
                threw = true;
            }
            assert.ok(threw, 'Should throw on missing file');
        });

        await testAsync('should use default options', async () => {
            const rbac = RBAC.create();
            await rbac.init({ policyPath: testPolicyPath });
            assert.ok(rbac, 'Should initialize with defaults');
        });
    });

    // ==========================================
    // Role Inheritance Tests
    // ==========================================
    await describeAsync('Role Inheritance', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('admin should have editor permissions via inheritance', async () => {
            const result = await rbac.check(['admin'], 'write', '/api/articles/1');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('admin should have viewer permissions via inheritance', async () => {
            const result = await rbac.check(['admin'], 'read', '/api/public/info');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('editor should have viewer permissions via inheritance', async () => {
            const result = await rbac.check(['editor'], 'read', '/api/public/info');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('viewer should not have editor permissions', async () => {
            const result = await rbac.check(['viewer'], 'write', '/api/articles/1');
            assert.strictEqual(result.allowed, false);
        });
    });

    // ==========================================
    // Permission Tests
    // ==========================================
    await describeAsync('Permissions', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('admin should have full access', async () => {
            const result = await rbac.check(['admin'], 'delete', '/api/anything');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('editor should read articles', async () => {
            const result = await rbac.check(['editor'], 'read', '/api/articles/123');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('editor should write articles', async () => {
            const result = await rbac.check(['editor'], 'write', '/api/articles/123');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('editor should not delete articles', async () => {
            const result = await rbac.check(['editor'], 'delete', '/api/articles/123');
            assert.strictEqual(result.allowed, false);
        });

        await testAsync('viewer should read articles', async () => {
            const result = await rbac.check(['viewer'], 'read', '/api/articles/123');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('viewer should not write articles', async () => {
            const result = await rbac.check(['viewer'], 'write', '/api/articles/123');
            assert.strictEqual(result.allowed, false);
        });

        await testAsync('no roles should be denied', async () => {
            const result = await rbac.check([], 'read', '/api/articles/123');
            assert.strictEqual(result.allowed, false);
        });
    });

    // ==========================================
    // Glob Pattern Tests
    // ==========================================
    await describeAsync('Glob Patterns', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('should match /api/articles/**', async () => {
            const result = await rbac.check(['viewer'], 'read', '/api/articles/nested/path');
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('should not match different base path', async () => {
            const result = await rbac.check(['viewer'], 'read', '/api/users/1');
            assert.strictEqual(result.allowed, false);
        });

        await testAsync('admin ** should match everything', async () => {
            const result = await rbac.check(['admin'], 'read', '/any/path/here');
            assert.strictEqual(result.allowed, true);
        });
    });

    // ==========================================
    // ABAC Condition Tests
    // ==========================================
    await describeAsync('ABAC Conditions', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('should deny suspended user', async () => {
            const context = { user: { status: 'suspended' } };
            const result = await rbac.check(['viewer'], 'read', '/api/articles/1', context);
            assert.strictEqual(result.allowed, false);
        });

        await testAsync('should allow active user', async () => {
            const context = { user: { status: 'active' } };
            const result = await rbac.check(['viewer'], 'read', '/api/articles/1', context);
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('should check "in" condition - premium plan', async () => {
            const context = { user: { plan: 'premium' } };
            const result = await rbac.check(['editor'], 'read', '/api/premium/features', context);
            assert.strictEqual(result.allowed, true);
        });

        await testAsync('should check "in" condition - free plan denied', async () => {
            const context = { user: { plan: 'free' } };
            const result = await rbac.check(['editor'], 'read', '/api/premium/features', context);
            assert.strictEqual(result.allowed, false);
        });
    });

    // ==========================================
    // Priority Tests
    // ==========================================
    await describeAsync('Priority & Deny Override', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('high priority deny should override allow', async () => {
            const context = { user: { status: 'suspended' } };
            // Admin normally has full access, but suspended should be denied
            const result = await rbac.check(['admin'], 'read', '/api/articles/1', context);
            assert.strictEqual(result.allowed, false);
        });
    });

    // ==========================================
    // can() API Tests
    // ==========================================
    await describeAsync('can() API', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: false
        });

        await testAsync('can() should return boolean true', async () => {
            const result = await rbac.can(['admin'], 'read', '/api/articles/1');
            assert.strictEqual(result, true);
        });

        await testAsync('can() should return boolean false', async () => {
            const result = await rbac.can(['viewer'], 'write', '/api/articles/1');
            assert.strictEqual(result, false);
        });
    });

    // ==========================================
    // Middleware Tests
    // ==========================================
    await describeAsync('Middleware', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            getRoles: (req) => req.user?.roles || [],
            public: ['/health', '/api/public/**'],
            cache: false
        });

        await testAsync('authorize() should return middleware function', async () => {
            const middleware = rbac.authorize();
            assert.strictEqual(typeof middleware, 'function');
        });

        await testAsync('requireRole() should return middleware function', async () => {
            const middleware = rbac.requireRole('admin');
            assert.strictEqual(typeof middleware, 'function');
        });

        await testAsync('authorize() should allow public routes', async () => {
            const middleware = rbac.authorize();
            let nextCalled = false;
            const req = { method: 'GET', path: '/health', user: null };
            const res = {};
            const next = () => { nextCalled = true; };
            
            await middleware(req, res, next);
            assert.strictEqual(nextCalled, true);
        });

        await testAsync('authorize() should deny unauthorized access', async () => {
            const middleware = rbac.authorize();
            let statusCode = 0;
            const req = { method: 'GET', path: '/api/articles', user: null };
            const res = {
                status: (code) => {
                    statusCode = code;
                    return { json: () => {} };
                }
            };
            const next = () => {};
            
            await middleware(req, res, next);
            assert.strictEqual(statusCode, 403);
        });

        await testAsync('authorize() should allow authorized access', async () => {
            const middleware = rbac.authorize();
            let nextCalled = false;
            const req = { method: 'GET', path: '/api/articles', user: { roles: ['viewer'] } };
            const res = {};
            const next = () => { nextCalled = true; };
            
            await middleware(req, res, next);
            assert.strictEqual(nextCalled, true);
        });
    });

    // ==========================================
    // HTTP Method Mapping Tests
    // ==========================================
    await describeAsync('HTTP Method Mapping', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            getRoles: (req) => req.user?.roles || [],
            cache: false
        });

        await testAsync('GET should map to read action', async () => {
            const middleware = rbac.authorize();
            let nextCalled = false;
            const req = { method: 'GET', path: '/api/articles', user: { roles: ['viewer'] } };
            const res = {};
            const next = () => { nextCalled = true; };
            
            await middleware(req, res, next);
            assert.strictEqual(nextCalled, true, 'GET should be allowed for viewer');
        });

        await testAsync('POST should map to write action', async () => {
            const middleware = rbac.authorize();
            let statusCode = 0;
            const req = { method: 'POST', path: '/api/articles', user: { roles: ['viewer'] } };
            const res = {
                status: (code) => {
                    statusCode = code;
                    return { json: () => {} };
                }
            };
            const next = () => {};
            
            await middleware(req, res, next);
            assert.strictEqual(statusCode, 403, 'POST should be denied for viewer');
        });

        await testAsync('DELETE should map to delete action', async () => {
            const middleware = rbac.authorize();
            let statusCode = 0;
            const req = { method: 'DELETE', path: '/api/articles/1', user: { roles: ['editor'] } };
            const res = {
                status: (code) => {
                    statusCode = code;
                    return { json: () => {} };
                }
            };
            const next = () => {};
            
            await middleware(req, res, next);
            assert.strictEqual(statusCode, 403, 'DELETE should be denied for editor');
        });
    });

    // ==========================================
    // Cache Tests
    // ==========================================
    await describeAsync('Cache', async () => {
        const rbac = RBAC.create();
        await rbac.init({ 
            policyPath: testPolicyPath,
            cache: true,
            cacheTTL: 60000
        });

        await testAsync('should cache authorization results', async () => {
            // First call - cache miss
            const result1 = await rbac.check(['viewer'], 'read', '/api/articles/1');
            // Second call - should use cache
            const result2 = await rbac.check(['viewer'], 'read', '/api/articles/1');
            
            assert.strictEqual(result1.allowed, result2.allowed);
        });

        await testAsync('clearCache() should work', async () => {
            rbac.clearCache();
            // Should not throw
            const result = await rbac.check(['viewer'], 'read', '/api/articles/1');
            assert.strictEqual(result.allowed, true);
        });
    });

    // ==========================================
    // Singleton Tests
    // ==========================================
    await describeAsync('Singleton Pattern', async () => {
        test('default export should be singleton', () => {
            const rbac1 = require('../src');
            const rbac2 = require('../src');
            assert.strictEqual(rbac1, rbac2);
        });

        test('create() should return new instance', () => {
            const rbac1 = RBAC.create();
            const rbac2 = RBAC.create();
            assert.notStrictEqual(rbac1, rbac2);
        });
    });

    // ==========================================
    // Cleanup & Report
    // ==========================================
    cleanupFixtures();

    console.log('\n' + '='.repeat(50));
    console.log(`\n📊 Results: ${passed.length} passed, ${failed.length} failed\n`);

    if (failed.length > 0) {
        console.log('Failed tests:');
        failed.forEach(({ name, error }) => {
            console.log(`  - ${name}: ${error.message}`);
        });
        process.exit(1);
    }

    console.log('✅ All tests passed!\n');
}

runTests().catch(err => {
    console.error('Test runner error:', err);
    process.exit(1);
});
