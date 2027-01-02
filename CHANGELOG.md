# Changelog

## [0.11.0](https://github.com/sinemacula/laravel-authorization/compare/v0.10.2...v0.11.0) (2027-01-02)


### Features

* check a role grant to a grantee that does not exist yet ([#329](https://github.com/sinemacula/laravel-authorization/issues/329)) ([48efba9](https://github.com/sinemacula/laravel-authorization/commit/48efba9bffb5044549a581ba53f6546b5e9f2824))

## [0.10.2](https://github.com/sinemacula/laravel-authorization/compare/v0.10.1...v0.10.2) (2027-01-01)


### Bug Fixes

* try a delegated change again when a role moves before it is locked ([#326](https://github.com/sinemacula/laravel-authorization/issues/326)) ([c313e5f](https://github.com/sinemacula/laravel-authorization/commit/c313e5fddb91b202cbc41f4f260ebb4ceeac2cc2))


### Performance Improvements

* read less to decide a delegated grant or sync ([#327](https://github.com/sinemacula/laravel-authorization/issues/327)) ([1f790a7](https://github.com/sinemacula/laravel-authorization/commit/1f790a7e374fb4cbe116c018d1c15baf2eba5a51))

## [0.10.1](https://github.com/sinemacula/laravel-authorization/compare/v0.10.0...v0.10.1) (2026-12-31)


### Bug Fixes

* write nothing when only a role's version is set ([#324](https://github.com/sinemacula/laravel-authorization/issues/324)) ([c026401](https://github.com/sinemacula/laravel-authorization/commit/c026401302e23185e75ba0ab893929d255ed4a1b))

## [0.10.0](https://github.com/sinemacula/laravel-authorization/compare/v0.9.0...v0.10.0) (2026-12-30)


### Features

* say when a removal followed from a grantee's deletion ([#320](https://github.com/sinemacula/laravel-authorization/issues/320)) ([24bc5fa](https://github.com/sinemacula/laravel-authorization/commit/24bc5fa40a0f6a4023b58e22672199221ffd9400))

## [0.9.0](https://github.com/sinemacula/laravel-authorization/compare/v0.8.1...v0.9.0) (2026-12-30)


### Features

* let a delegated role sync swap a grantee's role ([#319](https://github.com/sinemacula/laravel-authorization/issues/319)) ([80fde85](https://github.com/sinemacula/laravel-authorization/commit/80fde85005304a58ab936301a73a1ef5eef56a0f))


### Performance Improvements

* ask the tenant tree about each tenant once per sync ([#316](https://github.com/sinemacula/laravel-authorization/issues/316)) ([ee80faa](https://github.com/sinemacula/laravel-authorization/commit/ee80faa76b8d0a5f0ca0a11e5d81c0e0e2f4e3ed))
* read the tenant columns' collations in one query ([#317](https://github.com/sinemacula/laravel-authorization/issues/317)) ([fdad354](https://github.com/sinemacula/laravel-authorization/commit/fdad35452203ace0f1e78dc9d79115f05963fb4b))

## [0.8.1](https://github.com/sinemacula/laravel-authorization/compare/v0.8.0...v0.8.1) (2026-12-30)


### Performance Improvements

* compile an authorized query with fewer reads ([#314](https://github.com/sinemacula/laravel-authorization/issues/314)) ([6f09277](https://github.com/sinemacula/laravel-authorization/commit/6f092777abffa560da5f01b385b22a339d37a6c1))
* sync grants and role permissions at a constant query count ([#313](https://github.com/sinemacula/laravel-authorization/issues/313)) ([90fb11f](https://github.com/sinemacula/laravel-authorization/commit/90fb11fb2c5cf776cc6980921cffc2bf5efce3e8))

## [0.8.0](https://github.com/sinemacula/laravel-authorization/compare/v0.7.0...v0.8.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* `RoleDefinition` takes a `key` in place of `id`, and a hook's grant target is a `GrantedTarget`. Give each role already synced under a UUID its `catalogue_key` before the first sync.

### Features

* identify declared roles by a key instead of a UUID ([3ce060f](https://github.com/sinemacula/laravel-authorization/commit/3ce060ffc079753be90ceb04d1742bc7ced254bc))

## [0.7.0](https://github.com/sinemacula/laravel-authorization/compare/v0.6.1...v0.7.0) (2026-12-26)


### Features

* give roles an optional display name ([#305](https://github.com/sinemacula/laravel-authorization/issues/305)) ([a3c77db](https://github.com/sinemacula/laravel-authorization/commit/a3c77dba281d89dcac21f31e5b29a47d35345b4a))
* list the actions a fresh authentication would open ([#304](https://github.com/sinemacula/laravel-authorization/issues/304)) ([ce7adaa](https://github.com/sinemacula/laravel-authorization/commit/ce7adaac58bd511d49453d5d15f6c139c1903e27))
* list the role grants of many grantees at once ([#306](https://github.com/sinemacula/laravel-authorization/issues/306)) ([6709395](https://github.com/sinemacula/laravel-authorization/commit/670939553bcaf22a60718a34740cc434f9a57b75))
* version a role's definition and refuse outdated changes ([#308](https://github.com/sinemacula/laravel-authorization/issues/308)) ([d493aa9](https://github.com/sinemacula/laravel-authorization/commit/d493aa9fdd8e8ae9bd88b0dfa851938e72c9bdba))

## [0.6.1](https://github.com/sinemacula/laravel-authorization/compare/v0.6.0...v0.6.1) (2026-12-24)


### Bug Fixes

* skip the tenant tree contract's bulk check for a tree without bulk ancestors ([#302](https://github.com/sinemacula/laravel-authorization/issues/302)) ([316bc19](https://github.com/sinemacula/laravel-authorization/commit/316bc19ffb03c4cccd9dca12677b62ede0a637d0))

## [0.6.0](https://github.com/sinemacula/laravel-authorization/compare/v0.5.0...v0.6.0) (2026-12-23)


### Features

* answer whether many subjects hold an action anywhere in a tenant's subtree ([#300](https://github.com/sinemacula/laravel-authorization/issues/300)) ([37acdda](https://github.com/sinemacula/laravel-authorization/commit/37acdda791dbf6abfe2014f0e79f742a8103f8b2))

## [0.5.0](https://github.com/sinemacula/laravel-authorization/compare/v0.4.1...v0.5.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* require authentication per action, however the permission was granted ([#296](https://github.com/sinemacula/laravel-authorization/issues/296))

### Features

* require authentication per action, however the permission was granted ([#296](https://github.com/sinemacula/laravel-authorization/issues/296)) ([7de5c77](https://github.com/sinemacula/laravel-authorization/commit/7de5c7702b03ac02a93ab052d50855b5017272cd))


### Bug Fixes

* resolve the findings PHPStan 2.4 reports ([64964cb](https://github.com/sinemacula/laravel-authorization/commit/64964cb89fee4b8a376d96e2d734e29c0a45afb8))

## [0.4.1](https://github.com/sinemacula/laravel-authorization/compare/v0.4.0...v0.4.1) (2026-12-20)


### Bug Fixes

* stop a failed after-commit bump leaving a revoked grant cached ([#294](https://github.com/sinemacula/laravel-authorization/issues/294)) ([3ad609d](https://github.com/sinemacula/laravel-authorization/commit/3ad609d143f16044d963737204c296d58fe78e10))

## [0.4.0](https://github.com/sinemacula/laravel-authorization/compare/v0.3.0...v0.4.0) (2026-12-18)


### Features

* let an application refuse a grant removal before it is written ([#291](https://github.com/sinemacula/laravel-authorization/issues/291)) ([06043ab](https://github.com/sinemacula/laravel-authorization/commit/06043ab2d33af71b0595da54d635f0530b261465))

## [0.3.0](https://github.com/sinemacula/laravel-authorization/compare/v0.2.1...v0.3.0) (2026-12-10)


### Features

* decide which of the principals given may take an action in a scope ([#287](https://github.com/sinemacula/laravel-authorization/issues/287)) ([18a3665](https://github.com/sinemacula/laravel-authorization/commit/18a3665263fac6bb3370c76df47a411a8c5c27e9))

## [0.2.1](https://github.com/sinemacula/laravel-authorization/compare/v0.2.0...v0.2.1) (2026-12-06)


### Bug Fixes

* write nothing when a write bumps no version keys ([#277](https://github.com/sinemacula/laravel-authorization/issues/277)) ([b726285](https://github.com/sinemacula/laravel-authorization/commit/b726285df4fed2f7c3f054b5e738711bd2ed714f))

## [0.2.0](https://github.com/sinemacula/laravel-authorization/compare/v0.1.0...v0.2.0) (2026-12-01)


### Features

* add an optional lifetime for the cache's version tokens ([#268](https://github.com/sinemacula/laravel-authorization/issues/268)) ([3fc7968](https://github.com/sinemacula/laravel-authorization/commit/3fc79681d6e4431b0627ed60b665640bdb226bc6))
* let holders of a configured role manage its grants ([#270](https://github.com/sinemacula/laravel-authorization/issues/270)) ([d5cdb84](https://github.com/sinemacula/laravel-authorization/commit/d5cdb846a97a107ec3ad397b7c2fd362a8b74531))
* limit where a declared role may be granted and to whom ([#276](https://github.com/sinemacula/laravel-authorization/issues/276)) ([169b9f8](https://github.com/sinemacula/laravel-authorization/commit/169b9f8820e2664011f314a0b6e74076b6f26a44))
* return the grantees reaching or within a tenant as a query to nest ([#274](https://github.com/sinemacula/laravel-authorization/issues/274)) ([65fe95b](https://github.com/sinemacula/laravel-authorization/commit/65fe95b3b9b99e16b4cba606bd1bc51645841d71))
* sync declared platform system roles with authorization:sync ([#273](https://github.com/sinemacula/laravel-authorization/issues/273)) ([32bb7be](https://github.com/sinemacula/laravel-authorization/commit/32bb7be893f4112e506aeacac7dc4cb059d0b040))


### Bug Fixes

* accept a string cast on a tenant column that holds text ([#272](https://github.com/sinemacula/laravel-authorization/issues/272)) ([712be44](https://github.com/sinemacula/laravel-authorization/commit/712be44508e7ca14eaef87079ec9686f88d25d7a))
* do not take a wildcard listener for a model's retrieved hook ([#275](https://github.com/sinemacula/laravel-authorization/issues/275)) ([35233cc](https://github.com/sinemacula/laravel-authorization/commit/35233cca91db16a896ca89cc9e544cc770b452cb))

## 0.1.0 (2026-11-21)

First release. Role-based access control and IAM-style policy evaluation for Laravel: roles and permissions granted to
any Eloquent model, policy documents that allow or deny actions on resources under conditions, and one evaluator that
combines them.

### Features

* roles and permissions granted in a tenant, optionally limited to an application, with expiry, and reaching the tenants below through a tenant tree
* policy documents in an operator-first language, attached to roles, resources or grantees and validated on write
* one evaluator that decides every check in stages, where a deny always wins, capped by permission boundaries, session policies and tenant guardrails
* decisions with a reason and a trace, explained from code or the console
* Laravel Gate integration through one hook, with `cannot`, `any` and `all`, a trait for policy classes, middleware and Blade directives
* batch checks, `permissionsFor()` and Eloquent query scopes limited to the rows a subject may see
* conditions over a namespaced context built from trusted sources, and attributes from declared providers
* permissions that require a level of authentication, decided through a requirement checker
* delegated administration, decided by what a change hands out and to whom
* break-glass access that is activated, surrendered and revoked, with events for each step
* mutually exclusive roles, refused on every write
* management services for every write, with change events after commit that name the actor
* access reviews that list grant routes, page, stream and export as JSON Lines, with optional usage tracking
* a versioned resolution cache, and per-request state reset between units of work
* pruning of expired grants, a permission catalogue sync command and an import from Spatie's permission tables
* `authorization:check`, settings validated fail closed, a table name prefix, a fake tenant tree and test assertions
