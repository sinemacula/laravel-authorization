# Effective Permissions

A UI needs the actions a subject may take in a scope, to show or hide its controls. This note explains
`permissionsFor()`, which lists them, `heldPermissionsFor()`, which lists the same actions with the authentication
requirements each decision read, and `attainablePermissionsFor()`, which adds the actions lacking only an
authentication: the scope they list in, what makes a listing exact, why every action is decided
through the one decision path rather than by computing allows less denies, and why a listing records nothing. It also
explains the inverse, `PrincipalAccess::allowedAmong()`, which answers which of the principals a caller gives may take
one action in a scope.

## Invariants

1. **Exact.** `permissionsFor($subject, $scope, $context)` returns the actions
   `PermissionCatalogue::definitions()` declares (the package's own permissions, the cases of the configured enums and
   the definitions of the configured providers), each name once, in the catalogue's order, for which
   `check($action, $scope->resource, $context)` would allow, in the scope, about the subject, under the same state. An
   action listed that the same check then denies is a bug. Nothing is inferred from wildcard grants, `not_actions` or
   stored permission names: an action the catalogue does not declare is never listed.

2. **One decision path.** The actions are decided as one batch through `CheckBatch`, the path `checkMany()`
   takes: the same pipeline `decide()`, admission stages, `ResourceScope` and policy evaluator, over what the checks
   share read once. There is no second evaluator: denies, conditions, guardrails, boundaries, session caps (a `capped()`
   manager's included), a `withPolicies()` override and authentication requirements are weighed exactly as `check()`
   weighs them. An action whose check would be `insufficient_authentication` is not listed, and one whose check would
   throw makes the listing throw the same exception, failing closed.

3. **The scope.** `Support\AuthorizationScope` names the tenant (a `Reference`, or null for the platform), the
   application (or null for none) and an optional resource in any form `check()` takes. `current()` captures the
   request's tenant and application as the resolvers report them, `platform()` names no tenant and `tenant()` names
   one; null never means "inherit". The scope is applied with `TenantScope::within()`, so the checks see it as the
   ambient grant scope, and the subject's tenant and application are replaced by it (`subjectIn()`), so `subject.tenant`
   reads it too. The request's scope is restored in `finally`, even when a check throws. A scope already in place
   (the same tenant and application, decided in the tenant rather than below it), such as `current()`, is not entered
   again, so the resolution cache's memo is neither set aside nor emptied. The scope is held in place instead
   (`TenantScope::pinned()`), so forgetting the request's decisions meanwhile does not move it; the request's tenant is
   then resolved again, and the memo emptied, once the listing returns. Another scope is entered inside a resolution
   cache batch that sets the request's memo aside and puts it back once the scope is restored, unless a write emptied
   the cache meanwhile (`ResolutionCache::batch(..., isAside: true)`).

4. **Admission still applies.** The resource's own tenant goes through `ResourceScope` as for `check()`: a resource
   below the scope's tenant is decided in its own tenant, one outside it at platform scope only when a platform-wide
   grant admits it, else as `tenant_scope`. Naming a resource never replaces the scope's tenant.

5. **The subject.** A resolved `Subject` is used as it is, its identity, guard and session kept. Any other object
   is named as `for()` names it (`currentSubject()->withSubject()`), so it has no session and meets no authentication
   requirement. Null is the manager's current subject, exactly as `check()` takes it: the request's on the facade, the
   named one on `Authorization::for($user)`, and a guest, allowed nothing, on `Authorization::forUser(null)` or when the
   request has none. The subject is resolved before the scope is entered. On a manager from `for()` of a `Subject`
   naming a tenant or an application, the listing's scope still wins: it is listed in the scope given, as it is
   inside `AuthorizationScope::within()`, never in the one the subject names.

6. **Introspection records nothing.** The batch is made with both `isDispatching` and `isStoring` false, two
   switches on the shared path rather than a copy of the decision loop: it stores no last decision and dispatches no
   `DecisionEvaluated`; `AuthorizationFailed` is never dispatched since nothing is authorized. A listing is exempt from
   break-glass reporting too: an action it lists through a break-glass activation is reported by no event. A
   preview's listing is the one exception: its batch dispatches without storing, so each action's `DecisionEvaluated`
   is dispatched while `events.decisions.previews` is on, naming both parties, and an allow that used break-glass
   whatever the settings, with `usedBreakGlass` set, and none of them is stored (see [Preview](preview.md)).

7. **Held permissions.** `heldPermissionsFor()` takes the same arguments and lists through the same path, so it lists
   the same actions, in the same order, and refuses, throws and records alike. Each is a `HeldPermission` naming every
   part of every authentication requirement its decision read (`Decision::$requirementsRead`), once each, sorted,
   whether the requirement was met or decided the answer or not. An entry naming none is unconditional; one naming any
   may depend on the session's authentication state.

8. **Generic and resource-specific listings differ.** A listing with no resource answers the resource-less check, so an
   allow limited by `resources` or by a resource's attributes does not list its action; a listing for one resource
   answers for that resource. A row's controls take the resource-specific listing.

9. **The consistency boundary.** A listing is a snapshot of the state while it is decided, with the bulk checks'
   boundary (see `bulk-checks.md`). State may change between rendering and the request, so the server still authorizes
   every action when it is taken.

10. **The catalogue.** The catalogue is read from code on each call and touches no database. The configuration is read
    after boot, so an entry of `authorization.permission_enums` or `authorization.permission_providers` the boot
    validation would refuse is refused with `InvalidAuthorizationConfigException` when the catalogue is read, and
    nothing is listed; a definition the catalogue refuses (an invalid name, an empty guard, a name declared twice for a
    guard with different metadata, a provider returning something else) throws `InvalidPermissionCatalogueException`,
    so nothing is listed. A provider that throws makes the listing throw what it throws.

11. **The principals allowed.** `Services\PrincipalAccess::allowedAmong($principals, $action, $scope, $context)` returns
    each principal given for which `AuthorizationScope::within()` around
    `Authorization::forUser($principal)->check($action, $scope->resource, $context)` would allow, the original objects,
    keyed and ordered as given, a principal given twice returned twice. Each principal becomes the subject as the bound
    `SubjectResolver::forUser()` makes it, its identity, guard, session and credential scopes with it, and is decided
    through `decideQuietly()`, `check()`'s own path with nothing stored, dispatched or tracked, so grants reaching the
    tenant from an ancestor or the platform, denies, boundaries, guardrails, expiry, break-glass and authentication
    requirements count exactly as a check counts them; `insufficient_authentication` is no allow. Nothing enumerates the
    sources of an allow: the caller chooses the principals, so the answer is exact however the policy store, the policy
    resolver and the identity directory are bound, and a principal not given is never considered.

12. **Bounded and lazy, not a snapshot.** The result is a generator. The principals are read and decided a chunk of
    `authorization.bulk.chunk_size` at a time, each chunk inside the scope and a resolution cache batch set aside
    (`ResolutionCache::batch(..., isAside: true)`), so the roles, policies and guardrails the chunk's principals share
    are read once for it, what the chunk resolved is dropped once it is decided, the request's memo is put back, and the
    scope is restored before the chunk's principals are yielded, so the caller's code never runs inside it. A call made
    inside a batch already open keeps what it resolves until that batch closes, and a principal with no key, a model not
    yet saved, is held by the resolution cache for the rest of the request or job, as one any check decides is. Each
    principal is decided as the state stood when its chunk was, not as of one instant, and a check that throws throws
    from the iteration after the earlier chunks' principals were yielded. Asking refuses at once, before anything is
    iterated, while the package is not healthy.

13. **The context of a job.** Decided from a queued job or a console command, the checks see the context `check()` sees
    there: the `request` namespace is absent, so every `request.*` key is missing and a condition on one does not match
    unless it uses `_if_exists`; `environment.time` is the job's `now()`; and the caller's `$context` lands under
    `input` alone. Nothing lets a caller supply a trusted value, since parity with `check()` is the contract.

14. **Attainable permissions.** `attainablePermissionsFor()` takes the same arguments and lists, through the same path
    and in the same order, each action whose decision is an allow or `insufficient_authentication`, as an
    `AttainablePermission` with the decision's `requirements`, none for an allow. Any other denial is left out. It
    reports real decisions only: none is made as if a requirement were met, since an exact answer would need every
    policy evaluated under an authentication the session does not have. So an entry with requirements says that nothing
    but an authentication refuses the action now, not that it will be allowed. It is refused on a preview, whose target
    has no session, so unlike the other listings it never records or dispatches.

15. **A trusted service.** It tells a caller what other principals may do, so its answers are never shown to a user who
    may not see them, and they are no proof of authorization: the action is still authorized when it is taken.

## Success Path

`Authorization::permissionsFor($user, AuthorizationScope::tenant($account, 'admin'))` reads the catalogue, names the
user as `for()` would, and enters the account's scope on the admin application. It decides one `CheckInput` per declared
action, with no resource, as one batch that records nothing: the subject's grants, roles, policies, boundary and caps
and the guardrails are read once for the scope, and each action is decided through the pipeline. Given a resource, it is
told once, in the scope, and every action is decided on that one `ResourceReference`, so its tenant, attached policies
and attributes are read once for the listing: `CheckBatch` keeps a reference several checks share, and what its
attribute provider answered, values or failure, until the last of them is decided, across chunks too. The actions
allowed are returned in the catalogue's order, the request's scope is restored, and the last decision is the one the
request recorded before.

## Failure / Edge Cases

- **A failing attribute provider.** With a resource whose provider fails, the provider is asked once, and only when an
  action's check reads `resource`; that action throws `AttributeProviderFailed`, nothing is listed and the scope is
  restored. An action whose check never reads `resource` does not see the failure.
- **A catalogue that cannot be read.** It throws `InvalidPermissionCatalogueException` before any action is decided.
- **A name for two guards.** It is listed once, where it is first declared.
- **No catalogue.** The package's own permissions are always declared, so a subject allowed none of them lists nothing.
- **Many actions.** Each action is decided in a chunk of `authorization.bulk.chunk_size`, as `checkMany()` decides.

## Implementation Anchors

- `Concerns\ListsPermissions::permissionsFor()`, `heldPermissionsFor()` and `attainablePermissionsFor()`, on
  `AuthorizationManager` -- the subject, the catalogue's actions, the scope entered and the batch.
- `Evaluation\HeldPermission` -- an action with the requirements its decision read, and `isUnconditional()`.
- `Evaluation\AttainablePermission` -- an action with the requirements its decision found unmet, and `isAllowed()`.
- `Support\AuthorizationScope` -- the named constructors, `withResource()`, `within()` (which pins a scope already in
  place and sets the memo aside for another, through `ResolutionCache::batch()`) and `subjectIn()`.
- `Evaluation\CheckBatch` -- `isDispatching` and `isStoring`, the switches introspection turns off, and the shared
  reference's attributes kept until its last check.
- `Context\ResourceAttributeBatch` -- one item per shared reference, its bulk or single answer kept for every check.
- `Cache\ResolutionMemo::aside()` -- the request's memo set aside and put back around another scope.
- `Support\PermissionCatalogue::definitions()` -- the actions, refusing a malformed enum or provider list with
  `InvalidAuthorizationConfigException`.
- `Concerns\HasPermissions::permissionsFor()` and `heldPermissionsFor()`, and the facade's docblock -- the delegates.
- `Services\PrincipalAccess::allowedAmong()` and `Concerns\ListsPermissions::decideQuietly()` -- the principals given,
  decided a chunk at a time through `check()`'s path with nothing recorded.

## Authoritative Tests

- `Integration\PermissionsFor\ParityPropertyTest` -- generated catalogues, grants, roles, boundaries, guardrails, caps,
  overrides, conditions, requirements, subjects and scopes, each listing compared with a fresh `check()` in the same
  scope, its exceptions included, and the last decision and events left untouched, with cold and warm caches (seeded by
  `AUTHZ_PARITY_SEED`, `AUTHZ_PARITY_RUNS` runs).
- `Feature\PermissionsFor\AuthorizationManagerTest` -- grants, roles and denies, null as the manager's subject and the
  guest, a `Subject` and a model, another tenant, an application, a resource of another tenant and of a descendant, a
  resource-specific listing, the context, recording nothing, a failing provider restoring the scope, a throwing
  permission provider, an unreadable catalogue, the catalogue's order and bad enum entries.
- `Feature\PermissionsFor\ListsPermissionsTest` -- held permissions: unconditional and conditional entries, a
  requirement guarding a deny or a cap, requirements named once and sorted, both listings alike, and a preview's
  listing; attainable permissions: a statement's and a mandatory requirement, other denials left out, a requirement met
  leading to a deny or to another requirement, the subject's session, and a preview refused.
- `Feature\Services\PrincipalAccessTest` -- a subtree grant from an ancestor, a platform-wide grant, a deny, a boundary,
  an expired grant, break-glass, an unmet authentication requirement, a context condition, an identity's grant through
  the resolver, machines with and without credential scopes, a guardrail and `request.ip` outside a request, each
  compared with `forUser()` and `check()`; keys, order, repeats and laziness; nothing recorded; the scope restored and a
  chunk's resolutions dropped; the refusals.
- `Integration\PrincipalAccess\ParityPropertyTest` -- over the escalation property's random scenarios, every action of
  the catalogue at the platform and in every tenant, the principals allowed compared with a `check()` of each (seeded by
  `AUTHZ_PARITY_SEED`, `AUTHZ_PARITY_RUNS` runs).
- `PermissionsForQueryBudgetTest` -- fifty actions cost the queries five cost, with and without a resource, and with a
  condition reading `resource.*` through plain and bulk providers on a `ResourceReference` and a model;
  `attainablePermissionsFor()` costs the queries `permissionsFor()` costs; a listing in
  the current scope, and the check after it, cost no query once the request's memo is warm.
- `Unit\Support\AuthorizationScopeTest`, `Feature\Evaluation\CheckBatchTest`, `PermissionCatalogueTest` and
  `HasPermissionsTest` -- the scope, the recording switches, the refused entries and the delegates.

## Change Triggers

- Listing anything the catalogue does not declare, or computing a listing from allows and denies, breaks invariant 1.
- A listing that records or reports a decision breaks invariant 6.
- A held permission naming fewer requirements than its decision read breaks invariant 7: an entry naming none could
  then depend on the session.
- An enumeration method on `Contracts\ActionCatalogue`, so a custom catalogue's actions could be listed, would widen
  invariant 1's source and must keep it exact.
- Enumerating candidate principals from the grant tables, or filtering the input in SQL first, would make
  `allowedAmong()` exact only under the default bindings and must provably keep every principal that could be allowed
  (invariant 11).
