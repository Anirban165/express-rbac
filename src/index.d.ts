/**
 * RBAC Gateway - TypeScript Definitions
 */

import { Request, Response, RequestHandler } from 'express';

/**
 * Configuration options for RBAC initialization
 */
export interface RBACOptions {
    /** Path to YAML policy file (required) */
    policyPath: string;
    
    /** Extract roles from request. Default: (req) => req.user?.roles || [] */
    getRoles?: (req: Request) => string[];
    
    /** Build context for ABAC conditions */
    getContext?: (req: Request) => Record<string, any>;
    
    /** Glob patterns for public routes (no auth required) */
    public?: string[];
    
    /** Custom deny handler */
    onDeny?: (req: Request, res: Response, reason: string) => void;
    
    /** Enable caching. Default: true */
    cache?: boolean;
    
    /** Cache TTL in milliseconds. Default: 60000 */
    cacheTTL?: number;
}

/**
 * Result of authorization check
 */
export interface CheckResult {
    /** Whether access is allowed */
    allowed: boolean;
    /** Reason for the decision */
    reason: string;
}

/**
 * RBAC Engine class
 */
export class RBAC {
    /**
     * Initialize the RBAC engine
     */
    init(options: RBACOptions): Promise<RBAC>;

    /**
     * Global authorization middleware
     */
    authorize(): RequestHandler;

    /**
     * Route-level role requirement
     */
    requireRole(roles: string | string[]): RequestHandler;

    /**
     * Check authorization (detailed result)
     */
    check(
        roles: string | string[],
        action: string,
        resource: string,
        context?: Record<string, any>
    ): CheckResult;

    /**
     * Check authorization (boolean result)
     */
    can(
        roles: string | string[],
        action: string,
        resource: string,
        context?: Record<string, any>
    ): boolean;

    /**
     * Clear authorization cache
     */
    clearCache(): void;

    /**
     * Reload policies from file
     */
    reload(): Promise<void>;

    /**
     * Create new independent instance
     */
    static create(): RBAC;
}

/** HTTP method to action mapping */
export const HTTP_TO_ACTION: Readonly<{
    GET: 'read';
    HEAD: 'read';
    OPTIONS: 'read';
    POST: 'write';
    PUT: 'write';
    PATCH: 'write';
    DELETE: 'delete';
}>;

/** ABAC condition operators */
export const OPERATORS: Readonly<Record<string, (a: any, b: any) => boolean>>;

/** Create new RBAC instance */
export function create(): RBAC;

declare const rbac: RBAC & { create: typeof RBAC.create };
export default rbac;
