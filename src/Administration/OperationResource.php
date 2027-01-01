<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Contracts\AuthorizableResource;
use SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\DocumentDigest;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\PolicyDocument;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResourceReference;

/**
 * The resource a delegated administration check is about: one change a
 * management service is to make, named by what it changes, so the decision of
 * its action is the decision of that change.
 *
 * It names the administration action, the record acted on (a role, permission
 * or policy), the grantee (an identity, a principal, a role, or the resource a
 * resource policy is attached to), the intended tenant, whether a grant reaches
 * the tenants below it, the application, the expiry and the proposed change,
 * and whether the change can only narrow what anyone may do (see `Narrowing`).
 * The grantee, the record, the scope and the expiry are also held as values,
 * for the administration stage to weigh (see `OperationConstraints`). A service
 * builds one for each change it makes, and a screen that builds the same one,
 * through the same named constructor, and checks it through the same acting
 * context, gets the same decision.
 *
 * Its reference is a record of type `authorization:operation` whose id is the
 * id of the operation the service runs, which every event of the write shares,
 * so a decision is correlated with the write it allowed (`proposed` for one a
 * screen builds), and whose tenant is the scope of what the change changes,
 * never the tenant the request is in: a change in a tenant is decided in that
 * tenant's scope, and one in a tenant outside the actor's scope, an ancestor's
 * included, is denied as `tenant_scope`, as any resource of that tenant is; a
 * change with no tenant, to a platform-wide grant, a platform role or a
 * platform-owned record, is decided at platform scope, where only a
 * platform-wide grant of the action counts (see `ResourceScope`). A
 * definition's tenant is its owner's. Nothing is ever attached to one
 * operation, so only the policies attached to the operation type are read for
 * it (see `ResourcePolicyResolver`). The reference hands the resource on as its
 * source, so the package's attribute provider (see `OperationAttributes`)
 * offers its attributes to policies under `resource`, and the constraints of
 * the operation (see `OperationConstraints`) read it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class OperationResource implements AuthorizableResource
{
    /** @var string The morph type of every operation resource. */
    public const string TYPE = 'authorization:operation';

    /** @var string The id of an operation resource no service runs, such as one a screen builds. */
    public const string PROPOSED = 'proposed';

    /** @var \SineMacula\Laravel\Authorization\Administration\OperationChange|null The grant or removal the change makes, as values; null for a change to a definition. */
    public ?OperationChange $change;

    /** @var \SineMacula\Laravel\Authorization\Administration\DefinitionChange|null The change to a definition the change makes, as values; null for a grant or a removal. */
    public ?DefinitionChange $definition;

    /**
     * Create a new operation resource.
     *
     * @param  string  $action
     * @param  bool  $isNarrowing
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  array<string, mixed>  $attributes
     * @param  \SineMacula\Laravel\Authorization\Administration\DefinitionChange|\SineMacula\Laravel\Authorization\Administration\OperationChange|null  $made
     * @param  string  $id
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $impersonator
     */
    private function __construct(

        /** The administration action the change is decided under. */
        public string $action,

        /** Whether the change can only narrow what anyone may do. */
        public bool $isNarrowing,

        /** The intended tenant, or the owner of a definition; null for the platform. */
        public ?Reference $tenant,

        /** What the change names, as policies read it under `resource`. */
        private array $attributes,

        /** The grant or removal the change makes, or the change to a definition, as values. */
        private DefinitionChange|OperationChange|null $made = null,

        /** The id of the operation that makes the change, or `proposed`. */
        public string $id = self::PROPOSED,

        /** Who is impersonating the actor making the change, or null when no one is. */
        public ?Reference $impersonator = null,
    ) {
        $this->change     = $made instanceof OperationChange ? $made : null;
        $this->definition = $made instanceof DefinitionChange ? $made : null;
    }

    /**
     * Return the operation resource of a grant, an attachment or a boundary
     * set: the target (a role, permission or policy) handed to the grantee in
     * the scope, until the expiry or forever. It may widen what the grantee may
     * do, so it never only narrows, unless it only shortens or narrows a grant
     * the grantee holds live in the scope (see `Narrowing::isShortening()`),
     * which is not read when the caller has just read that it holds none. A
     * sync names the role grants it also revokes, which the grantee's rank is
     * weighed without.
     *
     * @param  string  $action
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Illuminate\Database\Eloquent\Model  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  bool  $isHeld
     * @param  \SineMacula\Laravel\Authorization\Administration\RevokedGrants|null  $revoked
     * @return self
     */
    public static function grant(
        string $action,
        Model|Reference $grantee,
        Model $target,
        GrantScope $scope,
        ?\DateTimeInterface $expiresAt = null,
        bool $isHeld = true,
        ?RevokedGrants $revoked = null,
    ): self {
        $reference  = Reference::of($grantee);
        $change     = new OperationChange($reference, $target, $scope, $expiresAt, revoked: $revoked);
        $attributes = [...self::grantAttributes($reference, $target, $scope), 'expires_at' => $change->expiresAt?->format(\DATE_ATOM)];

        return new self($action, $isHeld && Narrowing::isShortening($action, $change), $scope->tenant, $attributes, $change);
    }

    /**
     * Return the operation resource of a role grant to a grantee that does not
     * exist yet, such as the member an invitation will create, named by the
     * morph type or class it will have. It is decided as a grant to a grantee
     * of that type holding nothing: no `grantee_id` is offered to policies, and
     * the rank weighed is the one the role gives. It is only ever checked; no
     * service takes it, and an allow is no authority for a later grant.
     *
     * @param  string  $granteeType
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  \DateTimeInterface|null  $expiresAt
     * @return self
     *
     * @throws \InvalidArgumentException
     */
    public static function grantRoleToNewGrantee(string $granteeType, Role $role, GrantScope $scope, ?\DateTimeInterface $expiresAt = null): self
    {
        $grantee    = new ProspectiveGrantee($granteeType);
        $change     = new OperationChange($grantee, $role, $scope, $expiresAt);
        $attributes = [...self::grantAttributes($grantee, $role, $scope), 'expires_at' => $change->expiresAt?->format(\DATE_ATOM)];

        return new self(PackagePermissions::ROLE_GRANT, false, $scope->tenant, $attributes, $change);
    }

    /**
     * Return the operation resource of a revocation, a detach or a boundary
     * removal: the target taken from the grantee in the scope. Whether it can
     * only narrow is judged from the action and the target (see `Narrowing`).
     *
     * @param  string  $action
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Illuminate\Database\Eloquent\Model  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @return self
     */
    public static function revoke(string $action, Model|Reference $grantee, Model $target, GrantScope $scope): self
    {
        $reference = Reference::of($grantee);
        $change    = new OperationChange($reference, $target, $scope);

        return new self($action, Narrowing::isNarrowing($action, $target), $scope->tenant, self::grantAttributes($reference, $target, $scope), $change);
    }

    /**
     * Return the operation resource of a change a call asks for that changes
     * nothing: a target the grantee holds live that a sync keeps, or, with no
     * target, a call that finds nothing to change, such as a removal of what
     * the grantee does not hold. It writes nothing, so it only narrows, and is
     * decided on its action alone, so an actor that may not take the action is
     * refused whether or not the grantee holds anything. A sync names the role
     * grants it also revokes, as for a grant.
     *
     * @param  string  $action
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Illuminate\Database\Eloquent\Model|null  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  \SineMacula\Laravel\Authorization\Administration\RevokedGrants|null  $revoked
     * @return self
     */
    public static function unchanged(string $action, Model|Reference $grantee, ?Model $target, GrantScope $scope, ?RevokedGrants $revoked = null): self
    {
        $reference = Reference::of($grantee);
        $change    = new OperationChange($reference, $target, $scope, null, true, $revoked);

        return new self($action, true, $scope->tenant, [...self::grantAttributes($reference, $target, $scope), 'unchanged' => true], $change);
    }

    /**
     * Return the operation resource of a break-glass activation of the role for
     * the grantee in the scope until the expiry, under
     * `authorization:break-glass.activate` or `.grant`, or of its end, under
     * `.revoke`, which can only narrow. It names what a grant of the role
     * names, so the right is decided in the activation's tenant and
     * application, and the stage weighs no rank, self or possession rule for it
     * (see `OperationConstraints`).
     *
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  \DateTimeInterface|null  $expiresAt
     * @return self
     */
    public static function breakGlass(string $action, Reference $grantee, Role $role, GrantScope $scope, ?\DateTimeInterface $expiresAt = null): self
    {
        $change     = new OperationChange($grantee, $role, $scope, $expiresAt);
        $attributes = [...self::grantAttributes($grantee, $role, $scope), 'expires_at' => $change->expiresAt?->format(\DATE_ATOM)];

        return new self($action, $action === PackagePermissions::BREAK_GLASS_REVOKE, $scope->tenant, $attributes, $change);
    }

    /**
     * Return the operation resource of a change to a definition: creating,
     * renaming, updating, re-parenting or deleting a role, permission or
     * policy, with the proposed change, each value a scalar or null, and, for a
     * policy given a new document, that document as it would be stored. It is
     * decided in the tenant that owns the record, as read before the change,
     * and is weighed by what it changes (see `DefinitionConstraints`), so it is
     * never marked as only narrowing.
     *
     * @param  string  $action
     * @param  \Illuminate\Database\Eloquent\Model  $record
     * @param  array<string, bool|float|int|string|null>  $change
     * @param  array<string, mixed>|null  $document
     * @return self
     */
    public static function definition(string $action, Model $record, array $change = [], ?array $document = null): self
    {
        return new self($action, false, Reference::tenantOf($record), [...self::targetAttributes($record), 'change' => $change], new DefinitionChange($record, $change, $document));
    }

    /**
     * Return the operation resource of a pair of mutually exclusive roles
     * declared or removed, under `authorization:role-exclusion.declare` or
     * `.remove`: a change to the pair as a definition, owned, and so decided,
     * where the role given is, the role whose owner is the pair's (see
     * `Services\RoleExclusionService`), naming the other role, as stored, among
     * the proposed changes, by its key under `excluded` and its name under
     * `excluded_role`. It is weighed by the owner rule and by the rank and
     * administered-scope rules of a role definition (see `ExcludedRoles`), so
     * it is never marked as only narrowing. A screen that builds the same pair
     * here gets the decision the service makes.
     *
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $excluded
     * @return self
     */
    public static function exclusion(string $action, Role $role, Role $excluded): self
    {
        $change = ['excluded' => $excluded->id, 'excluded_role' => $excluded->name];

        return new self($action, false, Reference::tenantOf($role), [...self::targetAttributes($role), 'change' => $change], new DefinitionChange($role, $change, null, $excluded));
    }

    /**
     * Return the operation resource of a policy given a new document, as the
     * policy service decides it: a rewrite under `authorization:policy.update`,
     * or the action given, such as `authorization:policy.create`. The document,
     * a JSON object or its decoded array, is read as it would be stored:
     * decoded, and named as the policy is, the new name among the proposed
     * changes or else the policy's own, unless it names itself (see
     * `PolicyDocument::named()`). The stage weighs that document (see
     * `PolicyRewrite`), and policies read its digest (see `DocumentDigest`)
     * under `resource.change.digest`, the digest the policy events report and
     * the grantable right of the rewritten policy is decided on; a document
     * that cannot be read is offered as none, with a null digest, and refused.
     *
     * A screen that builds a rewrite here, with the document it will submit and
     * the changes it proposes alongside it, gets the decision the service gives
     * the same rewrite.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $policy
     * @param  mixed  $document
     * @param  array<string, bool|float|int|string|null>  $change
     * @param  string  $action
     * @return self
     */
    public static function rewrite(Model $policy, mixed $document, array $change = [], string $action = PackagePermissions::POLICY_UPDATE): self
    {
        [$named, $digest] = self::storedForm($document, $change['name'] ?? $policy->getAttribute('name'));

        return self::definition($action, $policy, [...$change, 'digest' => $digest], $named);
    }

    /**
     * Return this operation resource as the operation with the id makes it,
     * while the impersonator, when there is one, impersonates its actor.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $impersonator
     * @param  string|null  $id
     * @return self
     */
    public function actedBy(?Reference $impersonator, ?string $id = null): self
    {
        return new self($this->action, $this->isNarrowing, $this->tenant, $this->attributes, $this->made, $id ?? $this->id, $impersonator);
    }

    /**
     * Return the descriptor of the delegation of a permission this change
     * proposes, as the explicit grantable right is decided on: the same
     * operation, named by the same attributes, the grantee and the reach
     * included, under `authorization:permission.grantable`, naming the
     * permission given, such as one a granted role carries, or the change's
     * own. The administration stage never weighs a descriptor, so a screen
     * asking about it gets the decision the stage asks for.
     *
     * @param  \Illuminate\Database\Eloquent\Model|null  $permission
     * @return self
     */
    public function grantable(?Model $permission = null): self
    {
        return $this->descriptor(PackagePermissions::PERMISSION_GRANTABLE, $permission === null ? [] : self::targetAttributes($permission));
    }

    /**
     * Return the descriptor of the delegation of a policy this change proposes,
     * as `authorization:policy.grantable` is decided on: the same operation,
     * naming the policy and the digest of its document (see `DocumentDigest`),
     * so a right a policy allows for one document, by a condition on
     * `resource.digest`, never covers the policy rewritten.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Policy  $policy
     * @param  string  $digest
     * @return self
     */
    public function policyGrantable(Policy $policy, string $digest): self
    {
        return $this->descriptor(PackagePermissions::POLICY_GRANTABLE, [...self::targetAttributes($policy), 'digest' => $digest]);
    }

    /**
     * Determine whether this is the descriptor of a delegation a grantable
     * right is decided on, which the administration stage never weighs.
     *
     * @return bool
     */
    public function isDescriptor(): bool
    {
        return \in_array($this->action, [PackagePermissions::PERMISSION_GRANTABLE, PackagePermissions::POLICY_GRANTABLE], true);
    }

    /**
     * Determine whether the change changes nothing, as a call that finds
     * nothing to change, or a sync that keeps a row held live, asks for.
     *
     * @return bool
     */
    public function isUnchanged(): bool
    {
        return $this->change->isUnchanged ?? false;
    }

    /**
     * Return what the change names, nested by key, as the package's attribute
     * provider offers it under `resource`; a key with no value is left out.
     *
     * @return array<string, mixed>
     */
    public function attributes(): array
    {
        $impersonator = $this->impersonator === null ? [] : ['impersonator_type' => $this->impersonator->type, 'impersonator_id' => $this->impersonator->id];

        $attributes = [
            'action'       => $this->action,
            'narrowing'    => $this->isNarrowing,
            'impersonated' => $this->impersonator !== null,
            ...$impersonator,
            ...$this->attributes,
        ];

        return \array_filter($attributes, static fn (mixed $value): bool => $value !== null && $value !== []);
    }

    /**
     * Return the reference to the operation: a record of the operation type,
     * keyed by the operation's id, in the intended tenant, handing this
     * resource on as its source.
     *
     * @return \SineMacula\Laravel\Authorization\Support\ResourceReference
     */
    #[\Override]
    public function toResourceReference(): ResourceReference
    {
        return new ResourceReference(self::TYPE . ':' . $this->id, self::TYPE, $this->id, $this->tenant, null, $this);
    }

    /**
     * Return the descriptor of the delegation under the grantable right, the
     * same operation with the attributes given in place of its own.
     *
     * @param  string  $right
     * @param  array<string, mixed>  $attributes
     * @return self
     */
    private function descriptor(string $right, array $attributes): self
    {
        $named = [...$this->attributes, ...$attributes, 'unchanged' => null];

        return new self($right, false, $this->tenant, $named, $this->made, $this->id, $this->impersonator);
    }

    /**
     * Return the document as it would be stored, decoded and given the name
     * unless it names itself, and its digest: both null when it cannot be read,
     * and the digest alone when it cannot be encoded.
     *
     * @param  mixed  $document
     * @param  mixed  $name
     * @return array{array<string, mixed>|null, string|null}
     */
    private static function storedForm(mixed $document, mixed $name): array
    {
        try {
            $named = PolicyDocument::named(PolicyDocument::decode($document, ''), $name);
        } catch (InvalidPolicyDocumentException) {
            return [null, null];
        }

        try {
            return [$named, DocumentDigest::of($named)->digest];
        } catch (\JsonException) {
            return [$named, null];
        }
    }

    /**
     * Return what a grant or a removal names: the target, when there is one,
     * the grantee, with no key for one that does not exist yet, and the scope's
     * application and reach.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\ProspectiveGrantee|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Illuminate\Database\Eloquent\Model|null  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @return array<string, mixed>
     */
    private static function grantAttributes(ProspectiveGrantee|Reference $grantee, ?Model $target, GrantScope $scope): array
    {
        return [
            ...($target === null ? [] : self::targetAttributes($target)),
            'grantee_type' => $grantee->type,
            'grantee_id'   => $grantee instanceof Reference ? $grantee->id : null,
            'application'  => $scope->application,
            'subtree'      => $scope->includeSubtree,
        ];
    }

    /**
     * Return what names the record acted on: its type and key, when it has one,
     * and its name under its kind, `role`, `permission` or `policy`.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $record
     * @return array<string, mixed>
     */
    private static function targetAttributes(Model $record): array
    {
        $key  = $record->getKey();
        $name = $record->getAttribute('name');
        $kind = match (true) {
            $record instanceof Role       => 'role',
            $record instanceof Permission => 'permission',
            $record instanceof Policy     => 'policy',
            default                       => null,
        };

        return [
            'target_type' => $record->getMorphClass(),
            'target_id'   => \is_scalar($key) && $key !== '' ? (string) $key : null,
            ...($kind === null || !\is_string($name) ? [] : [$kind => $name]),
        ];
    }
}
