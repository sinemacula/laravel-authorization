<?php

declare(strict_types = 1);

namespace Tests\Feature\Reviews;

use Illuminate\Container\Container;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\FurtherChecks;
use SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage;
use SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome;
use SineMacula\Laravel\Authorization\Evaluation\HeldPermission;
use SineMacula\Laravel\Authorization\Evaluation\RequirementFreshness;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResult;
use SineMacula\Laravel\Authorization\Evaluation\TraceEntry;
use SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement;
use SineMacula\Laravel\Authorization\Events\AuthorizationFailed;
use SineMacula\Laravel\Authorization\Exceptions\AuthorizationException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;
use SineMacula\Laravel\Authorization\Reviews\Enums\ReviewKind;
use SineMacula\Laravel\Authorization\Reviews\ReviewAdmission;
use SineMacula\Laravel\Authorization\Reviews\ReviewQuery;
use SineMacula\Laravel\Authorization\Reviews\ReviewResource;
use SineMacula\Laravel\Authorization\Reviews\ReviewScope;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResourceReference;
use Tests\Concerns\CatchesRefusals;
use Tests\Concerns\PreviewsSubjects;
use Tests\Concerns\ReviewsAccess;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubRequirementChecker;
use Tests\TestCase;

/**
 * Feature tests for the admission of an access review: the right is decided as
 * the reviewer, through ordinary `check()`, on the review resource in the
 * reviewed scope; a review across a reach is refused when anything could limit
 * the right anywhere in it; a refusal discloses nothing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(ReviewAdmission::class)]
final class ReviewAdmissionTest extends TestCase
{
    use CatchesRefusals, PreviewsSubjects, ReviewsAccess {
        ReviewsAccess::permission insteadof PreviewsSubjects;
        PreviewsSubjects::permission as previewPermission;
    }

    /**
     * A review of one tenant needs the right there: granted in the tenant it is
     * admitted, granted in another it is refused, whichever tenant the reviewer
     * is in.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReviewOfATenantNeedsTheRightThere(): void
    {
        $this->tree();

        $reviewer = self::reviewer('reviewer', self::tenant('acct1'));

        $this->signIn($reviewer, 'session-1', self::tenant('acct2'));

        $query = ReviewQuery::holders(self::role('reviewed'), ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::none()));

        self::assertSame([], self::reviews()->review($query, ActingContext::current())->rows);

        $other = ReviewQuery::holders(self::role('other'), ReviewScope::appliesIn(self::tenant('acct2'), ApplicationSelector::none()));

        self::assertRefusedAs(DecisionReason::NO_MATCH, static fn (): mixed => self::reviews()->review($other, ActingContext::current()));
    }

    /**
     * A review rooted within a tenant needs a right that reaches below it: a
     * grant at the tenant's node alone is refused, at the administration stage.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReviewOfASubtreeNeedsARightReachingBelow(): void
    {
        $this->tree();

        $subtree = self::reviewer('subtree', self::tenant('org1'));
        $node    = self::reviewer('node', self::tenant('org1'), false);
        $query   = ReviewQuery::holders(self::role('reviewed'), ReviewScope::rootedWithin(self::tenant('org1')));

        $this->signIn($subtree);

        self::assertSame([], self::reviews()->review($query, ActingContext::current())->rows);

        $this->signIn($node);

        $refusal = self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static fn (): mixed => self::reviews()->review($query, ActingContext::current()));
        $trace   = $refusal->getDecision()->trace ?? [];

        self::assertSame(DecisionStage::ADMINISTRATION, $refusal->getDecision()?->stage);

        // The refusal keeps the trace of the allow it refuses, then its own
        // step.
        self::assertGreaterThan(1, \count($trace));
        self::assertEquals(new TraceEntry(DecisionStage::ADMINISTRATION, TraceOutcome::REFUSED, cap: DecisionReason::ADMINISTRATION_SCOPE->value), \end($trace));
        self::assertNotSame(DecisionStage::ADMINISTRATION, $trace[0]->stage);
    }

    /**
     * A deny in one child tenant refuses a review across a reach that holds it,
     * the platform's or the parent's subtree, while a review of a sibling is
     * admitted.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChildTenantsDenyBlocksABroadReview(): void
    {
        $this->tree();

        $reviewer = self::reviewer('reviewer', null);
        $role     = self::role('no-reviews');

        self::grants()->attachPolicy($role, self::denying());
        self::grants()->grantRole($reviewer, $role, tenant: self::tenant('team1'));

        $this->signIn($reviewer);

        $reviewed = self::role('reviewed');
        $review   = static fn (ReviewScope $scope): mixed => self::reviews()->review(ReviewQuery::holders($reviewed, $scope), ActingContext::current());

        self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static fn (): mixed => $review(ReviewScope::everywhere()));
        self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static fn (): mixed => $review(ReviewScope::appliesIn(null, ApplicationSelector::any())));
        self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static fn (): mixed => $review(ReviewScope::rootedWithin(self::tenant('org1'))));
        self::assertRefusedAs(DecisionReason::EXPLICIT_DENY, static fn (): mixed => $review(ReviewScope::appliesIn(self::tenant('team1'), ApplicationSelector::none())));

        self::assertSame([], $review(ReviewScope::rootedWithin(self::tenant('acct2')))->rows);
        self::assertSame([], $review(ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::none()))->rows);
    }

    /**
     * A tenant's reviewer, in that tenant, is refused every review above it,
     * while an organisation's right reaching below admits reviews of a child
     * tenant and one held at the organisation's node alone does not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATenantsRightReachesNoReviewAboveIt(): void
    {
        $this->tree();

        $reviewed = self::role('reviewed');
        $account  = ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::none());
        $review   = static fn (ReviewScope $scope): mixed => self::reviews()->review(ReviewQuery::holders($reviewed, $scope), ActingContext::current());

        $this->signIn(self::reviewer('account', self::tenant('acct1')), 'session-1', self::tenant('acct1'));

        self::assertRefusedAs(DecisionReason::NO_MATCH, static fn (): mixed => $review(ReviewScope::rootedWithin(self::tenant('org1'))));
        self::assertRefusedAs(DecisionReason::NO_MATCH, static fn (): mixed => $review(ReviewScope::appliesIn(null, ApplicationSelector::none())));
        self::assertRefusedAs(DecisionReason::NO_MATCH, static fn (): mixed => $review(ReviewScope::everywhere()));

        $this->signIn(self::reviewer('organisation', self::tenant('org1')));

        self::assertSame([], $review($account)->rows);
        self::assertSame([], $review(ReviewScope::rootedWithin(self::tenant('acct1')))->rows);

        $this->signIn(self::reviewer('node', self::tenant('org1'), false));

        self::assertRefusedAs(DecisionReason::NO_MATCH, static fn (): mixed => $review($account));
    }

    /**
     * No rank rule applies to a review: a junior auditor holding the right
     * through its role lists the holders of the most senior role.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAJuniorReviewerListsTheHoldersOfASeniorRole(): void
    {
        $auditor = self::identity('auditor');
        $junior  = self::role('auditor');
        $owner   = self::role('owner');
        $holder  = self::identity('holder');

        $junior->forceFill(['rank' => 9])->save();
        $owner->forceFill(['rank' => 0])->save();
        $junior->givePermissionTo(self::right());

        self::grants()->grantRole($auditor, $junior);
        self::grants()->grantRole($holder, $owner);

        $this->signIn($auditor);

        self::assertFalse($auditor->canActOn($holder));

        $rows = self::reviews()->review(ReviewQuery::holders($owner, ReviewScope::everywhere()), ActingContext::current())->rows;

        self::assertSame(['holder'], \array_map(static fn ($row): string => $row->subject->id, $rows));
    }

    /**
     * A session cap that does not cover the right refuses the review, and so
     * does a step-up the right needs and the session has not met, as an
     * authorization exception carrying the decision.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testSessionCapsAndStepUpApply(): void
    {
        $reviewer = self::reviewer('reviewer', null);
        $query    = ReviewQuery::holders(self::role('reviewed'), ReviewScope::everywhere());

        $this->signIn($reviewer);

        self::assertRefusedAs(DecisionReason::SESSION_POLICY, static fn (): mixed => self::reviews()->review($query, ActingContext::current()->capped(['posts:*'])));
        self::assertSame([], self::reviews()->review($query, ActingContext::current()->capped(['authorization:review.*']))->rows);

        $stepped = StubGrantee::query()->create(['id' => 'stepped']);

        self::attachStatements($stepped, 'stepped-up-review', [self::requiring(PackagePermissions::REVIEW_READ)]);

        $manager = $this->signIn($stepped, 'session-1', null, null, new StubRequirementChecker(RequirementResult::unmet(['multifactor'])));
        $refusal = self::assertRefusedAs(DecisionReason::INSUFFICIENT_AUTHENTICATION, static fn (): mixed => self::reviews()->review($query, ActingContext::current()));

        self::assertSame(AuthorizationException::class, $refusal::class);

        // The decision that asked for the step-up is carried, its stage and
        // requirements with it, never a stand-in.
        self::assertNotNull($refusal->getDecision());
        self::assertSame($manager->lastDecision(), $refusal->getDecision());
        self::assertNotSame(DecisionStage::SESSION, $refusal->getDecision()->stage);
        self::assertNotSame([], $refusal->getDecision()->requirements);
    }

    /**
     * A policy restricts who may review what by the review resource's
     * attributes: here, every review but one of an actor's grants. Across a
     * reach, such a deny could limit the right, so it refuses every review.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPolicyRestrictsReviewsByTheirAttributes(): void
    {
        $reviewer = self::reviewer('reviewer', null);

        self::attachStatements(
            $reviewer,
            'no-actor-reviews',
            [['effect' => 'deny', 'actions' => [PackagePermissions::REVIEW_READ], 'conditions' => ['eq' => ['resource.query' => 'granted_by']]]],
        );

        $this->signIn($reviewer);

        $here = ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::none());

        self::assertSame([], self::reviews()->review(ReviewQuery::holders(self::role('reviewed'), $here), ActingContext::current())->rows);
        self::assertRefusedAs(DecisionReason::EXPLICIT_DENY, static fn (): mixed => self::reviews()->review(ReviewQuery::grantedBy($reviewer, $here), ActingContext::current()));

        // Across a reach, a deny that could limit the right refuses,
        // conditional or not.
        self::assertRefusedAs(
            DecisionReason::ADMINISTRATION_SCOPE,
            static fn (): mixed => self::reviews()->review(ReviewQuery::holders(self::role('other'), ReviewScope::everywhere()), ActingContext::current()),
        );
    }

    /**
     * A refusal is recorded and reported as any refused check is, with the one
     * generic line, and discloses nothing of the review: no row, count,
     * truncation or completeness.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARefusalIsReportedAndDisclosesNothing(): void
    {
        Event::fake([AuthorizationFailed::class]);

        $reviewer = StubGrantee::query()->create(['id' => 'nobody']);
        $holder   = self::identity('holder');
        $role     = self::role('reviewed');

        self::grants()->grantRole($holder, $role);

        $manager = $this->signIn($reviewer);
        $refusal = self::assertRefusedAs(
            DecisionReason::NO_MATCH,
            static fn (): mixed => self::reviews()->review(ReviewQuery::holders($role, ReviewScope::everywhere()), ActingContext::current()),
        );

        Event::assertDispatched(AuthorizationFailed::class, static fn (AuthorizationFailed $event): bool => $event->action === PackagePermissions::REVIEW_READ);

        self::assertSame($manager->lastDecision(), $refusal->getDecision());
        self::assertStringNotContainsString('holder', $refusal->getMessage());
        self::assertStringNotContainsString(Reference::of($role)->id, $refusal->getMessage());
        self::assertSame([], \array_values(\array_filter(\get_object_vars($refusal), static fn (mixed $value): bool => \is_array($value) && $value !== [])));
    }

    /**
     * An admitted review in a tenant shows the inherited origins that apply
     * there, a platform grant and a parent's grant reaching below, but never
     * enumerates the holders in other tenants those origins also reach, nor a
     * child's or a sibling's.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testScopedDisclosureNeverReachesOtherTenants(): void
    {
        $this->tree();

        $role = self::role('reviewed');

        self::grants()->grantRole(self::identity('platform'), $role);
        self::grants()->grantRole(self::identity('parent'), $role, tenant: self::tenant('org1'));
        self::grants()->grantRole(self::identity('own'), $role, tenant: self::tenant('acct1'));
        self::grants()->grantRole(self::identity('child'), $role, tenant: self::tenant('team1'));
        self::grants()->grantRole(self::identity('sibling'), $role, tenant: self::tenant('acct2'));
        self::grants()->grantRole(self::identity('elsewhere'), $role, tenant: self::tenant('org2'));

        $this->signIn(self::reviewer('reviewer', self::tenant('acct1')));

        $rows = self::reviews()->review(ReviewQuery::holders($role, ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::none())), ActingContext::current())->rows;

        self::assertEqualsCanonicalizing(['platform', 'parent', 'own'], \array_map(static fn ($row): string => $row->subject->id, $rows));
    }

    /**
     * An export right is weighed across the reach as the read right is.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheExportRightIsWeighedAcrossTheReach(): void
    {
        $this->tree();

        $reviewer = StubGrantee::query()->create(['id' => 'exporter']);

        self::grants()->grantPermission($reviewer, self::permission(PackagePermissions::REVIEW_EXPORT), tenant: self::tenant('org1'), includeSubtree: false);

        $this->signIn($reviewer);

        $resource = ReviewResource::of(ReviewQuery::holders(self::role('reviewed'), ReviewScope::rootedWithin(self::tenant('org1'))));

        self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static function () use ($resource): void {
            ReviewAdmission::admit(ActingContext::current(), $resource, PackagePermissions::REVIEW_EXPORT);
        });
    }

    /**
     * Several rights are decided together, each in turn, and the first one not
     * allowed refuses the review: an export needs both the read right and the
     * export right; naming none decides the read right alone.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testSeveralRightsAreDecidedTogether(): void
    {
        $resource = ReviewResource::of(ReviewQuery::holders(self::role('reviewed'), ReviewScope::everywhere()));
        $reader   = self::reviewer('reader', null);

        $this->signIn($reader);

        ReviewAdmission::admit(ActingContext::current(), $resource);
        ReviewAdmission::admit(ActingContext::current(), $resource, PackagePermissions::REVIEW_READ);

        self::assertRefusedAs(DecisionReason::NO_MATCH, static function () use ($resource): void {
            ReviewAdmission::admit(ActingContext::current(), $resource, PackagePermissions::REVIEW_READ, PackagePermissions::REVIEW_EXPORT);
        });

        $exporter = StubGrantee::query()->create(['id' => 'exporter']);

        self::grants()->grantPermission($exporter, self::permission(PackagePermissions::REVIEW_EXPORT));

        $manager = $this->signIn($exporter);

        self::assertRefusedAs(DecisionReason::NO_MATCH, static function () use ($resource): void {
            ReviewAdmission::admit(ActingContext::current(), $resource, PackagePermissions::REVIEW_READ, PackagePermissions::REVIEW_EXPORT);
        });

        self::grants()->grantPermission($exporter, self::right());

        ReviewAdmission::admit(ActingContext::current(), $resource, PackagePermissions::REVIEW_READ, PackagePermissions::REVIEW_EXPORT);

        self::assertTrue($manager->lastDecision()?->isAllowed());
    }

    /**
     * A review of any application in one tenant is weighed across every
     * application there: a deny held for one application refuses it, though a
     * decision with no application never reads that deny, while a review of
     * none is admitted and a review of that application is denied outright.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReviewOfAnyApplicationIsWeighedAcrossApplications(): void
    {
        $this->tree();

        $reviewer = self::reviewer('reviewer', self::tenant('acct1'));
        $role     = self::role('reviewed');

        self::grants()->attachPolicy($reviewer, self::denying(), tenant: self::tenant('acct1'), application: 'billing');
        self::grants()->grantRole(self::identity('holder'), $role, tenant: self::tenant('acct1'), application: 'billing');

        $this->signIn($reviewer);

        $review = static fn (ApplicationSelector $application): mixed => self::reviews()->review(
            ReviewQuery::holders($role, ReviewScope::appliesIn(self::tenant('acct1'), $application)),
            ActingContext::current(),
        );

        self::assertRefusedAs(DecisionReason::EXPLICIT_DENY, static fn (): mixed => $review(ApplicationSelector::named('billing')));
        self::assertRefusedAs(DecisionReason::ADMINISTRATION_SCOPE, static fn (): mixed => $review(ApplicationSelector::any()));
        self::assertSame([], $review(ApplicationSelector::none())->rows);
        self::assertSame([], $review(ApplicationSelector::named('web'))->rows);
    }

    /**
     * A review of any application in one tenant with nothing held for one
     * application that could limit the right is admitted, and lists the grants
     * of every application there.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReviewOfAnyApplicationIsAdmittedWhenNothingLimitsIt(): void
    {
        $this->tree();

        $reviewer = self::reviewer('reviewer', self::tenant('acct1'));
        $role     = self::role('reviewed');

        self::grants()->grantRole(self::identity('holder'), $role, tenant: self::tenant('acct1'), application: 'billing');

        $this->signIn($reviewer);

        $rows = self::reviews()->review(ReviewQuery::holders($role, ReviewScope::appliesIn(self::tenant('acct1'), ApplicationSelector::any())), ActingContext::current())->rows;

        self::assertSame(['holder'], \array_map(static fn ($row): string => $row->subject->id, $rows));
    }

    /**
     * A review while someone impersonates the reviewer is refused as
     * `administration.impersonating`, after the trace of the allow it refuses,
     * unless the reviewer is also allowed to act while impersonated; the
     * resource names the impersonator to policies.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnImpersonatedReviewerIsWeighed(): void
    {
        $reviewer     = self::reviewer('reviewer', null);
        $impersonator = self::identity('impersonator');
        $query        = ReviewQuery::holders(self::role('reviewed'), ReviewScope::appliesIn(null, ApplicationSelector::none()));

        $this->signIn($reviewer);

        self::assertSame([], self::reviews()->review($query, ActingContext::current())->rows);

        $refusal = self::assertRefusedAs(
            DecisionReason::ADMINISTRATION_IMPERSONATING,
            static fn (): mixed => self::reviews()->review($query, ActingContext::current()->impersonatedBy($impersonator)),
        );
        $trace = $refusal->getDecision()->trace ?? [];

        self::assertSame(DecisionStage::ADMINISTRATION, $refusal->getDecision()?->stage);
        self::assertEquals(new TraceEntry(DecisionStage::ADMINISTRATION, TraceOutcome::REFUSED, cap: DecisionReason::ADMINISTRATION_IMPERSONATING->value), \end($trace));

        self::attachStatements($reviewer, 'impersonated-reviews', [[
            'effect'     => 'allow',
            'actions'    => [PackagePermissions::ADMINISTRATION_IMPERSONATED],
            'conditions' => ['eq' => ['resource.impersonator_id' => 'impersonator', 'resource.type' => ReviewResource::TYPE]],
        ]]);

        self::assertSame([], self::reviews()->review($query, ActingContext::current()->impersonatedBy($impersonator))->rows);
        self::assertRefusedAs(
            DecisionReason::ADMINISTRATION_IMPERSONATING,
            static fn (): mixed => self::reviews()->review($query, ActingContext::current()->impersonatedBy(self::identity('someone-else'))),
        );
    }

    /**
     * The impersonated right is weighed across the review's whole reach, as the
     * review right is: a reviewer allowed it platform-wide, but holding a role
     * in one child tenant whose policy denies it, is refused a review reaching
     * that tenant while impersonated, everywhere or of a parent's subtree,
     * while a review of a sibling's subtree is admitted, and a review no one
     * impersonates is admitted everywhere.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheImpersonatedRightIsWeighedAcrossTheReach(): void
    {
        $this->tree();

        $reviewer     = self::reviewer('reviewer', null);
        $impersonator = self::identity('impersonator');
        $role         = self::role('no-impersonation');
        $deny         = ['effect' => 'deny', 'actions' => [PackagePermissions::ADMINISTRATION_IMPERSONATED]];

        self::grants()->grantPermission($reviewer, self::previewPermission(PackagePermissions::ADMINISTRATION_IMPERSONATED));
        self::grants()->attachPolicy($role, Policy::query()->create(['name' => 'no-impersonation', 'document' => ['statements' => [$deny]]]));
        self::grants()->grantRole($reviewer, $role, tenant: self::tenant('team1'));

        $this->signIn($reviewer);

        $reviewed = self::role('reviewed');
        $acting   = ActingContext::current()->impersonatedBy($impersonator);
        $review   = static fn (ReviewScope $scope): mixed => self::reviews()->review(ReviewQuery::holders($reviewed, $scope), $acting);

        self::assertRefusedAs(DecisionReason::ADMINISTRATION_IMPERSONATING, static fn (): mixed => $review(ReviewScope::everywhere()));
        self::assertRefusedAs(DecisionReason::ADMINISTRATION_IMPERSONATING, static fn (): mixed => $review(ReviewScope::rootedWithin(self::tenant('org1'))));
        self::assertSame([], $review(ReviewScope::rootedWithin(self::tenant('acct2')))->rows);
        self::assertSame([], self::reviews()->review(ReviewQuery::holders($reviewed, ReviewScope::everywhere()), ActingContext::current())->rows);
    }

    /**
     * The impersonated right of a review of any application in one tenant is
     * weighed across every application there, as the review right is: a deny of
     * it held for one application refuses the review while impersonated, though
     * a decision with no application never reads that deny, while a review of
     * no application is admitted.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheImpersonatedRightIsWeighedAcrossApplications(): void
    {
        $this->tree();

        $reviewer = self::reviewer('reviewer', self::tenant('acct1'));
        $deny     = ['effect' => 'deny', 'actions' => [PackagePermissions::ADMINISTRATION_IMPERSONATED]];
        $policy   = Policy::query()->create(['name' => 'no-impersonation', 'document' => ['statements' => [$deny]]]);

        self::grants()->grantPermission($reviewer, self::previewPermission(PackagePermissions::ADMINISTRATION_IMPERSONATED), tenant: self::tenant('acct1'));
        self::grants()->attachPolicy($reviewer, $policy, tenant: self::tenant('acct1'), application: 'billing');

        $this->signIn($reviewer);

        $role   = self::role('reviewed');
        $acting = ActingContext::current()->impersonatedBy(self::identity('impersonator'));
        $review = static fn (ApplicationSelector $application): mixed => self::reviews()->review(
            ReviewQuery::holders($role, ReviewScope::appliesIn(self::tenant('acct1'), $application)),
            $acting,
        );

        self::assertRefusedAs(DecisionReason::ADMINISTRATION_IMPERSONATING, static fn (): mixed => $review(ApplicationSelector::any()));
        self::assertSame([], $review(ApplicationSelector::none())->rows);
    }

    /**
     * An authentication requirement the impersonated right needs is read by the
     * review's admission, so it is part of the review right's decision: while
     * it is met, the right is listed as conditional on it, and its check may be
     * reused no longer than the requirement stays met; while it is not, the
     * right is not listed, and its check is refused as insufficient
     * authentication, naming the impersonated right.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARequirementTheImpersonatedRightNeedsIsCarried(): void
    {
        $reviewer = self::reviewer('reviewer', null);
        $until    = new \DateTimeImmutable('+1 hour');
        $query    = ReviewQuery::holders(self::role('reviewed'), ReviewScope::appliesIn(null, ApplicationSelector::none()));
        $review   = ReviewResource::of($query)->actedBy(Reference::of(self::identity('impersonator')));
        $scope    = AuthorizationScope::current()->withResource($review);

        self::attachStatements($reviewer, 'impersonated-reviews', [[
            'effect'     => 'allow',
            'actions'    => [PackagePermissions::ADMINISTRATION_IMPERSONATED],
            'conditions' => ['eq' => ['resource.type' => ReviewResource::TYPE], 'authentication_requirement' => ['authentication' => ['multifactor' => []]]],
        ]]);

        $manager = $this->signIn($reviewer, checker: new StubRequirementChecker(RequirementResult::met($until)));
        $listed  = $manager->heldPermissionsFor(null, $scope);
        $held    = \array_column(\array_map(static fn (HeldPermission $permission): array => [$permission->action, $permission->requirements], $listed), 1, 0);

        self::assertSame(['multifactor'], $held[PackagePermissions::REVIEW_READ] ?? null);
        self::assertTrue($manager->check(PackagePermissions::REVIEW_READ, $review)->isAllowed());
        self::assertSame(['multifactor'], $manager->lastDecision()?->requirementsRead);
        self::assertEquals($until, $manager->lastDecision()->freshness?->metUntil);

        $unmet = $this->signIn($reviewer, checker: new StubRequirementChecker(RequirementResult::unmet(['multifactor'])));
        $check = $unmet->check(PackagePermissions::REVIEW_READ, $review);

        self::assertNotContains(PackagePermissions::REVIEW_READ, $unmet->permissionsFor(null, $scope));
        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $check->reason);
        self::assertSame(PackagePermissions::ADMINISTRATION_IMPERSONATED, ($check->requirements[0] ?? null)?->action);
        self::assertSame(['multifactor'], $check->requirementsRead);
    }

    /**
     * Only an allowed review right, or one that needs a step-up, on a review
     * resource is weighed: any other resource, or none, leaves the decision as
     * it is, a refusal keeps the freshness of the decision it refuses and the
     * requirements it read, and a step-up the reach refuses anyway is refused
     * for the reach.
     *
     * @return void
     */
    public function testOnlyAReviewResourceIsWeighed(): void
    {
        $fresh  = new RequirementFreshness('session-1');
        $allow  = Decision::allow(DecisionStage::ALLOW)->withFreshness($fresh, ['multifactor']);
        $deny   = static fn (): Decision => Decision::deny(DecisionReason::NO_MATCH, DecisionStage::ALLOW);
        $checks = new FurtherChecks(new Subject(new \stdClass), $deny, static fn (): null => null);
        $review = (new ReviewResource(ReviewKind::EXPIRING, ReviewScope::everywhere()))->toResourceReference();

        self::assertSame($allow, ReviewAdmission::weigh($allow, PackagePermissions::REVIEW_READ, null, $checks));
        self::assertSame($allow, ReviewAdmission::weigh($allow, PackagePermissions::REVIEW_READ, ResourceReference::record('post', '1'), $checks));
        self::assertSame($allow, ReviewAdmission::weigh($allow, 'posts:read', $review, $checks));

        $weighed = ReviewAdmission::weigh($allow, PackagePermissions::REVIEW_READ, $review, $checks);

        self::assertSame(DecisionReason::ADMINISTRATION_SCOPE, $weighed->reason);
        self::assertSame($fresh, $weighed->freshness);
        self::assertSame(['multifactor'], $weighed->requirementsRead);
        $unmet  = new UnmetRequirement(new AuthenticationRequirement(['multifactor' => null]), ['multifactor'], PackagePermissions::REVIEW_READ);
        $stepUp = Decision::insufficientAuthentication(DecisionStage::AUTHENTICATION, [], [$unmet]);

        self::assertSame(DecisionReason::ADMINISTRATION_SCOPE, ReviewAdmission::weigh($stepUp, PackagePermissions::REVIEW_READ, $review, $checks)->reason);
    }

    /**
     * With no authorization manager bound, a review is refused as an unresolved
     * subject, never admitted.
     *
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     */
    public function testWithoutAManagerAReviewIsRefused(): void
    {
        $reviewer  = StubGrantee::query()->create(['id' => 'reviewer']);
        $actor     = ActingContext::for(new Subject($reviewer, $reviewer));
        $resource  = ReviewResource::of(ReviewQuery::holders(self::role('reviewed'), ReviewScope::everywhere()));
        $container = Container::getInstance();

        Container::setInstance(new Container);

        try {
            ReviewAdmission::admit($actor, $resource);

            self::fail('A review was admitted with no manager bound.');
        } catch (AuthorizationException $exception) {
            self::assertSame(DecisionReason::SUBJECT_UNRESOLVED, $exception->getReason());
            self::assertSame(DecisionStage::SUBJECT, $exception->getDecision()?->stage);
        } finally {
            Container::setInstance($container);
        }
    }

    /**
     * Return a new identity with the id, granted the review right in the
     * tenant, or platform-wide for none, reaching below it unless told not to.
     *
     * @param  string  $id
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  bool  $isSubtree
     * @return \Tests\Feature\Stubs\StubGrantee
     *
     * @throws \Throwable
     */
    private static function reviewer(string $id, ?Reference $tenant, bool $isSubtree = true): StubGrantee
    {
        $reviewer = StubGrantee::query()->create(['id' => $id]);

        self::grants()->grantPermission($reviewer, self::right(), tenant: $tenant, includeSubtree: $isSubtree);

        return $reviewer;
    }

    /**
     * Return the review right, created on first use.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Permission
     */
    private static function right(): Permission
    {
        return self::previewPermission(PackagePermissions::REVIEW_READ);
    }

    /**
     * Return a stored policy denying the review right.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Policy
     */
    private static function denying(): Policy
    {
        /** @var \SineMacula\Laravel\Authorization\Models\Policy */
        return Policy::query()->create(['name' => 'no-reviews', 'document' => ['statements' => [['effect' => 'deny', 'actions' => [PackagePermissions::REVIEW_READ]]]]]);
    }

    /**
     * Assert the callback is refused with an authorization exception of the
     * reason, and return it.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason  $reason
     * @param  \Closure(): mixed  $callback
     * @return \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     */
    private static function assertRefusedAs(DecisionReason $reason, \Closure $callback): AuthorizationException
    {
        $refusal = self::refusalOf($callback);

        self::assertInstanceOf(AuthorizationException::class, $refusal);
        self::assertSame($reason, $refusal->getReason());

        return $refusal;
    }
}
