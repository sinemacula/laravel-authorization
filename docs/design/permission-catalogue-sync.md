# Permission Catalogue Sync

The application declares its platform permissions in code: the cases of string-backed enums implementing
`PermissionEnum`, and the definitions returned by classes implementing `PermissionProvider`. `authorization:sync`
writes that catalogue to the `permissions` table on deploy, with the permissions the package declares for its own
services. Booting the package never touches the database, and reads the enums and providers only to check that the
actions named by `authorization.session.scopes` or `authorization.events.decisions.sensitive_actions` are declared,
when either names one. This note documents what the sync changes, what it only reports, and how it fails.

## Invariants

1. **Booting never touches the database.** The service provider registers the Gate hook and validates the configured
   classes, but never queries or writes a table, nor reads an enum or a provider for the hook, which reads the
   catalogue on the first Gate check, so `config:cache`, `route:cache` and `migrate` run on a fresh database with
   enums and providers configured. `authorization:sync` is the only path that writes the catalogue.

2. **An enum case's value is the permission name.** `PermissionEnum` extends `\BackedEnum`, so a unit enum cannot
   implement it, and the config validation refuses, at boot, an enum backed by integers. Callers read `->value`.

3. **Names follow the package's name rules.** Every declared name is checked against the configured permission model's
   rule (letters, digits and `_ - : . *`, at most 191 characters) when the catalogue is read. A name that breaks it
   fails the sync before anything is written.

4. **Stale rows are reported, not removed.** A platform permission that no enum or provider declares is listed as
   `stale` and left alone, because it may have been declared once, written outside the services or declared by a
   provider that is not installed in every environment. Only `--prune` deletes stale rows. There is no deprecation
   column: a permission is either in the catalogue or reported as stale. A stale row keeps the grants already made of
   it, but cannot be granted again (invariant 9).

5. **System rows are never changed.** A system row refuses every edit and delete without an explicit override
   (`forceSystem()`). When one is stale, or declared with a different description or category, the sync lists it as
   `protected` and leaves it as it is, with or without `--prune`.

6. **Only platform rows take part.** The sync reads the rows whose tenant columns are null, bypassing the tenant scope.
   Tenant-owned permissions are never read, listed or changed, even when one shares a declared name.

7. **Every write goes through the configured model, in one transaction.** Additions, updates and deletions use the
   class in `authorization.models.permission`, so its observers and events run, and happen inside one transaction on
   the package's connection (`authorization.connection`, else the default), as one operation whose events are
   dispatched once it commits. A failure part-way rolls back every write and dispatches nothing.

8. **The package's own permissions are always declared.** `Support\PackagePermissions`, the package's own provider,
   comes first in every catalogue, whatever the application configures: the administration actions of delegated
   administration (see [Delegated administration](delegated-administration.md)), `authorization:role.grant`,
   `authorization:guardrail.manage`, the right `GuardrailService` checks, and the rest, each guard-agnostic and under
   the `authorization` category. The sync adds and updates them as any declared permission, so they can be
   granted, and the policy validator accepts a pattern covering any of them, so a policy naming them validates. The
   action catalogue the validator asks (`DeclaredActionCatalogue`) leaves them out, so it holds the application's
   declarations alone, and with none a policy needing any other action is still refused because nothing is declared.
   The Gate asks the package about them as about every declared permission. An application declaration of the
   same name, also guard-agnostic, is merged with it as any duplicate is, and refused when its description or category
   differ.

9. **Only declared permissions are created or granted.** `PermissionService::create()` and `rename()`, every
   permission grant and sync of `RoleService` and `GrantService`, and so `authorization:migrate-spatie`, refuse a name
   that covers no declared permission with `UndeclaredPermissionException`, before anything is decided or written.
   Declared is decided by `DeclaredPermissions`, the rule a policy's action patterns are held to: the name is one of
   the package's own or covers an action of the bound `ActionCatalogue`, so a wildcard such as `posts:*` must cover at
   least one. A tenant-owned permission must name a declared one too, so a tenant keeps its own copy of a declared
   permission rather than inventing one. The sync writes declared permissions alone, so it is never refused; a row it
   reports as stale stays, with its grants, until it is revoked, synced away or pruned, but granting it, or listing it
   in a sync, is refused.

## Declaring the Catalogue

```php
use SineMacula\Laravel\Authorization\Attributes\Permission as PermissionMeta;
use SineMacula\Laravel\Authorization\Contracts\PermissionEnum;

enum ApplicationPermission: string implements PermissionEnum
{
    #[PermissionMeta(description: 'View applications', category: 'Applications', guards: ['web', 'api'])]
    case VIEW = 'applications:view';

    #[PermissionMeta(description: 'Edit applications', category: 'Applications')]
    case EDIT = 'applications:edit';

    case EXPORT = 'applications:export';
}
```

A case without `guards` declares one guard-agnostic permission (a null `guard`); a list declares one permission per
guard; an empty list declares nothing and is refused, as is a guard that is not a non-empty string (`null` included). An
attribute that cannot be instantiated, because it is repeated or given an argument of the wrong type, is refused too. A
case without the attribute is a guard-agnostic permission with no description or category. The attribute shares its
short name with the permission model, so applications alias it.

A provider returns `PermissionDefinition` objects, each a name, description, category and guard:

```php
use SineMacula\Laravel\Authorization\Contracts\PermissionProvider;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;

final class BillingPermissions implements PermissionProvider
{
    public function permissions(): array
    {
        return [
            new PermissionDefinition(name: 'billing:view', description: 'View invoices', category: 'Billing'),
        ];
    }
}
```

Providers are resolved through the container, so they can take dependencies. A provider's permissions are answered
through the Gate like an enum's, since the Gate hook reads the catalogue (see [Gate Authority](gate-authority.md)),
and listed by `permissionsFor()` like an enum's, since it lists the catalogue (see
[Effective Permissions](effective-permissions.md)). A permission declared twice for the same guard is kept once when
both declarations agree, and refused when their description or category differ. The configuration is read when the
catalogue is, after boot, so both lists are checked again as boot checks them before anything is read or resolved: an
entry of `authorization.permission_enums` or `authorization.permission_providers` that boot would refuse is refused
with `InvalidAuthorizationConfigException`, never skipped.

## Sync Command

```text
authorization:sync
    [--dry-run]                   Report what would change without writing
    [--format=table|json]         Output format (default: table)
    [--prune]                     Delete stale permissions that are not marked system
    [--actor={morphType}:{key}]   The actor the events record; none for system work
```

`--actor` names a row that must exist, and is only recorded: the sync is trusted work, and decides nothing as the
actor.

Run it in the deployment, after the migrations:

```bash
php artisan migrate --force
php artisan authorization:sync
```

### Algorithm

1. Refuse an unknown `--format`, then validate the configuration as boot does.
2. Read the catalogue (`PermissionCatalogue`): every case of every configured enum, through `PermissionMetadataReader`,
   then every provider's definitions, checking names and guards and merging duplicates.
3. Open a transaction on the package's connection, as one operation, and load the platform rows.
4. Build the diff (`PermissionDiffBuilder`), matching on name and guard:
    - **add**: declared, with no row.
    - **update**: declared, with a row whose description or category differs.
    - **stale**: a row no enum or provider declares, not marked system. Listed as **prune** under `--prune`.
    - **protected**: a system row that is stale, or declared with a different description or category.
    - **unchanged**: declared, with a row that already matches.
5. With `role_providers` set, read and check the declared roles (`RoleCatalogue`) before the transaction, and build
   the role diff (`RoleDiffBuilder`) after the permission diff; see [Declared roles](#declared-roles).
6. Unless this is a dry run, insert the additions, update the differing rows and, under `--prune`, delete the stale
   rows, each through the model, then write the declared roles (`RoleCatalogueWriter`).
7. Commit, dispatching the operation's events, then list every row with its action, ordered by action, then name,
   then guard (guard-agnostic first).

The JSON output carries `dry_run`, `prune`, a `summary` with a count for each of the six actions, and `permissions`, one
entry per row with its `action`, `name`, `guard`, `description` and `category`, then `role_summary` and `roles`, one
entry per role with its `action`, `key` (null for an undeclared role without one), `id` (null for one to add), `name`,
`guard`, `rank`, `description`, `placement`, `grantees`, and the names of the permissions it is to be granted (`grant`)
and revoked (`revoke`).

### Exit Codes

| Code | Meaning                                                                                                  |
|------|----------------------------------------------------------------------------------------------------------|
| 0    | Success, including a dry run that finds nothing to add, update or prune                                  |
| 1    | `--dry-run` found something to add, update or (under `--prune`) prune, so CI can detect drift            |
| 2    | A fatal error: an invalid catalogue or configuration, a declared role the stored roles conflict with, an |
|      | unknown format, or a failed write (rolled back)                                                          |

A stale row is drift only under `--prune`, since without it the sync would leave the row alone; run
`--dry-run --prune` in CI to fail on stale rows too.

## Failure / Edge Cases

- A name outside the name rules, an empty guard list, a guard that is not a non-empty string, a `#[Permission]`
  attribute that cannot be instantiated, a provider returning anything but definitions, or a conflicting duplicate
  fails with exit code 2 and an error naming the enum case or provider at fault. Nothing is written.
- A write that fails part-way (a database error, or an observer or model event listener that throws) rolls back the
  whole transaction, dispatches nothing and exits with 2.
- Pruning deletes the row through the model; the grants of that permission go with it through the foreign keys. The
  deletion is reported by the model's `Permission\Deleted` event, which names every grantee that held the permission
  directly and every role that carried it.
- The sync never changes a row's name, guard, system flag or tenant columns. Renaming a case adds a new permission and
  reports the old one as stale.

## Declared roles

Classes implementing `RoleProvider`, listed in `authorization.role_providers`, declare the platform's built-in roles as
`RoleDefinition`s: a stable key, a name, the names of the declared permissions the role carries directly,
and an optional guard, rank, description and grant limits. With none configured the sync reads and lists no roles.

1. **Every declaration is checked before anything is written.** A valid key, a valid role name, a guard that is
   null or non-empty, no key or name and guard declared twice, and every permission declared under the role's guard or
   guard-agnostic. A failure is `InvalidRoleCatalogueException`, exit code 2.
2. **The key is the identity.** It is stored in `catalogue_key`, unique, null for any other role, and the row's id is
   generated. A declaration with no row of its key creates a platform system role with it; one whose
   row's name, rank, description or grant limits differ updates the row in place, so a declaration renamed in code
   renames the role.
3. **The sync never adopts a role.** A declaration whose key belongs to a tenant's role or to a role that is not a system
   role, whose guard differs from its row's, whose name and guard another platform role holds, or whose name a tenant
   role holds for an overlapping guard (which the role observer would refuse) fails the sync before anything is written.
   Adopting a role, or changing a role's guard, is a migration of the application's own.
4. **A declared role carries exactly the declared permissions, forever.** A missing one is granted, an expiring or
   expired grant made permanent, and one the declaration leaves out revoked. Permissions are compared by name and guard,
   so a dry run compares them before the catalogue is written. The declared roles' rows, and the permissions they carry,
   are read under a row lock, so they hold until the sync commits. Inherited permissions, parents, policies and the
   role's grants to its holders are left alone.
5. **Undeclared system roles are reported, never changed.** A platform system role no provider declares is listed as
   `undeclared`, with or without `--prune`, and is not drift: the sync cannot tell a role declared once from one made by
   hand.
6. **Every change is an override.** A declared role is a system role, so each change to it, its permissions included,
   goes through `forceSystem()` and is reported with `SystemOverrideUsed`, in the sync's operation. A role that matches
   is not written and dispatches nothing.
7. **A grant limit is never set over a grant that breaks it.** A declaration's `placement` (`any`, `platform`, `tenant`
   or `root_tenant`, a tenant the bound tree gives no ancestors) and `grantees` (`any` or `non_machine`) are stored on
   the role and weighed on every grant, sync and break-glass activation of it, trusted or delegated, against the row as
   stored (see [Delegated administration](delegated-administration.md)). The sync never revokes a grant: a change of
   limits that a live grant, or an unexpired activation, of the role breaks fails the sync with exit code 2, naming
   them, before anything is written; revoke them first. Those grants are read under a row lock, and a grant reads the
   limits under a shared lock, so neither is made past the other.

8. **Only the sync writes a key.** It is given as the role is created and never changes. The role observer refuses any
   other save that adds, changes or clears one, or that stops a role with a key being a system role, `forceSystem()`
   included (`CatalogueKeys`). Writes that fire no model events are not checked, as with system protection.
9. **A conflicting sync runs again.** A lock on rows that do not exist yet does not hold two first syncs apart, so one
   can lose to a unique index or a deadlock. The whole transaction, reads included, is then run again, three tries in
   all, and finds the other's rows. Inside a transaction the application opened, it is not.
10. **Key lookups are not cached.** A loaded role carries its key, and any number of keys is one query on a unique
    index; a cached one could name a role deleted and synced again under another id.

## Implementation Anchors

- Contract: `src/Contracts/PermissionEnum.php`, `src/Contracts/PermissionProvider.php`
- Attribute: `src/Attributes/Permission.php`
- Definition: `src/Support/PermissionDefinition.php`
- Reader: `src/Support/PermissionMetadataReader.php`
- Catalogue: `src/Support/PermissionCatalogue.php`; the package's own permissions: `src/Support/PackagePermissions.php`
- Policy actions: `src/Support/DeclaredActionCatalogue.php`, the declared names a policy's `actions` and `not_actions`
  patterns must match when it is written
- Declared rule: `src/Support/DeclaredPermissions.php`, held by policies and by every permission the services create,
  rename or grant; refusal: `src/Exceptions/UndeclaredPermissionException.php`
- Diff: `src/Console/Support/PermissionDiffBuilder.php`, `src/Console/Support/PermissionDiff.php`
- Declared roles: `src/Contracts/RoleProvider.php`, `src/Support/RoleDefinition.php`, `src/Support/RoleCatalogue.php`,
  `src/Console/Support/RoleDiffBuilder.php`, `src/Console/Support/RoleDiff.php`, `src/Console/Support/RoleChange.php`,
  `src/Console/Support/RoleCatalogueWriter.php`, `src/Exceptions/InvalidRoleCatalogueException.php`
- Role keys: `src/Support/CatalogueKey.php`, `src/Services/Support/CatalogueKeys.php`,
  `src/Exceptions/CatalogueKeyProtectedException.php`
- Grant limits: `src/Enums/GrantPlacement.php`, `src/Enums/GranteeKind.php`, `src/Support/GrantLimits.php`,
  `src/Console/Support/RoleLimitConflicts.php`, `src/Exceptions/RoleGrantLimitException.php`
- Command: `src/Console/SyncPermissionsCommand.php`
- Exception: `src/Exceptions/InvalidPermissionCatalogueException.php`
- Actor option: `src/Console/Support/ActorOption.php`
- Boot validation: `src/Config/ConfigValidator.php`

## Authoritative Tests

- `tests/Feature/SyncPermissionsCommandTest.php`: additions, updates, stale reports, pruning with observers, protected
  system rows, tenant rows, dry-run exit codes, JSON, invalid names and formats, the configured model and connection,
  rollback, and the one operation and its `--actor`.
- `tests/Feature/PermissionCatalogueTest.php`, `tests/Feature/PermissionDiffBuilderTest.php`,
  `tests/Unit/Support/PackagePermissionsTest.php`.
- `tests/Unit/Support/PermissionMetadataReaderTest.php`, `tests/Unit/Support/PermissionDefinitionTest.php`.
- `tests/Feature/NoDatabaseAtBootTest.php`: booting with an enum and a provider and no tables runs no query.
- `tests/Feature/DeclaredPermissionsTest.php`, and the undeclared-name tests of `PermissionServiceTest`,
  `RoleServiceTest`, `GrantServiceTest`, `MigrateSpatieCommandTest` and `DelegatedDefinitionsTest`.
- `tests/Feature/ConfigValidatorTest.php`: enums backed by integers are refused at boot.
- `tests/Feature/RoleCatalogueTest.php`, `tests/Feature/RoleDiffBuilderTest.php`,
  `tests/Feature/RoleCatalogueWriterTest.php`, and the role tests of `SyncPermissionsCommandTest`.
- `tests/Unit/Support/CatalogueKeyTest.php`, `tests/Feature/Services/CatalogueKeysTest.php`, and
  `tests/Integration/Catalogue/ConcurrentSyncTest.php`, which races two first syncs on MySQL and PostgreSQL.
- `tests/Feature/Support/GrantLimitsTest.php`, `tests/Feature/RoleLimitConflictsTest.php`, and the grant limit tests of
  `GrantServiceTest`, `BreakGlassServiceTest` and `OperationConstraintsTest`.

## Change Triggers

Update this note when any of the following changes:

- The `#[Permission]` attribute, `PermissionDefinition` or `RoleDefinition` gains or loses a field.
- An action is added or changes meaning, or the exit codes change.
- Pruning moves to the services, or the treatment of system or tenant-owned rows changes.
- A permission nothing declares becomes creatable or grantable, or the declared rule changes.
- The sync gains or loses a flag.
