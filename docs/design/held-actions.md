# Held Actions

`Services\HeldActionQuery::anyWithin()` answers whether each of many subjects holds any of a list of actions anywhere in
a tenant's subtree, at a query count that does not grow with what it is asked. This note explains what counts as held and
how one statement finds it.

## Invariants

1. **Held, not allowed.** A route from a grant to an action counts by what is stored. Denies, boundaries, guardrails,
   conditions, resources and authentication requirements are never read, so the answer can be true where every check
   denies. It is false only where no grant could give the action.

2. **One tenant for the whole route.** A route counts only where a check could use all of it: some tenant of the subtree
   where every grant on it holds and every role and permission on it is visible, for one application. A policy applies
   wherever it is attached, whoever owns it, as in a check. A row naming half a tenant holds nowhere.

3. **Pairwise scopes.** Each part of a route holds in one tenant or in a subtree. In a tree, two such scopes are apart or
   one lies within the other, so all the parts share a tenant exactly when every two of them do. The statement compares
   scopes in pairs, and reads only the ancestors of the tenants asked about or named by a route, never a subtree.

4. **The tree in bulk.** `Contracts\TenantTree` answers one tenant at a time, so the query needs
   `Contracts\BulkTenantTree`, whose `ancestorsOf()` is nested whole. A tree without it is refused rather than read tenant
   by tenant, which would let the query count grow. The contract is separate, so existing trees keep working elsewhere.

5. **Two queries at most.** One statement finds the permissions held that could cover an action, a second the policies
   held by the pairs still open, each with its document, so a policy replaced by another between two reads is never
   missed. PHP matches names and statements by the rules a check uses (`HeldPermissions` and
   `Reviews\Support\ActionStatements`). A permission replaced by a policy between the two queries can be missed, unless
   the caller holds a repeatable-read transaction.

6. **Every pair answered.** A subject whose grants cannot be read, an unreadable policy, a tree without the bulk contract
   and more than `MAX_PAIRS` pairs each throw. SQLite joins at most 500 selects in one statement, two for each pair.

7. **The ancestors on MySQL.** They are read in the collation and length the package stores a tenant in, and asked with
   the `subquery(materialization)` hint. Without all three, MySQL may scan every ancestor for every route, depending on
   its table statistics.

8. **Role cycles.** A check refuses a cycle it sees (`RoleHierarchyCycleException`), and the role service never writes
   one. Here a stored cycle only ends the walk, so what its roles give is not reliable until it is repaired.

## Implementation Anchors

- `Services\HeldActionQuery` -- the pairs, the limits and the matching.
- `Support\HeldRoutes` and `Support\HeldScopes` -- the statements, and the pairwise comparison of scopes.
- `Database\CommonTables` and `Database\ReferenceAsStored` -- the common table expressions of one statement, and how
  MySQL reads the asked references and the tree's.
- `Contracts\BulkTenantTree`, `Resolvers\FlatTenantTree` and `Testing\FakeTenantTree` -- the bulk ancestors.

## Authoritative Tests

- `Feature\Services\HeldActionQueryTest` -- each kind of route, the scopes, the refusals and the write connection.
- `Integration\HeldActions\ParityPropertyTest` -- random grants, trees and applications, compared with the package's own
  resolution in every tenant of the subtree.
- `Performance\HeldActionQueryBudgetTest` -- the query count and the time of a hundred pairs over thousands of tenants.
- `Testing\Concerns\TenantTreeContract` -- `ancestorsOf()` against `ancestors()`.
