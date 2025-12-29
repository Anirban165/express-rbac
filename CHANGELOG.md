# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2024-01-XX

### Added

- Initial release
- Role-Based Access Control (RBAC) with role inheritance
- Attribute-Based Access Control (ABAC) with 14 operators
- Express middleware integration (`authorize()`, `role()`, `guard()`)
- YAML policy file support
- Glob pattern matching for resources
- Built-in LRU cache with configurable TTL
- HTTP method to action mapping (GET→read, POST/PUT/PATCH→write, DELETE→delete)
- Priority-based policy conflict resolution
- Deny-overrides at same priority level
- Custom deny handler support
- Programmatic authorization checks (`can()`, `check()`)
- Public route configuration
- Fail-closed security model (deny by default)
- Multi-instance support via `create()`
- TypeScript type definitions

### Security

- Fail-closed design: unknown requests are denied
- No implicit permissions: only explicit policies grant access
- Deny overrides: at equal priority, deny wins over allow
