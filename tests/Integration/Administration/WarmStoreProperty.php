<?php

declare(strict_types = 1);

namespace Tests\Integration\Administration;

use SineMacula\Laravel\Authorization\Exceptions\AuthorizationException;

/**
 * Over the random scenarios of delegated administration, each run twice,
 * without a persistent store and with one that earlier requests have read
 * through, every operation commits in both or is refused in both for the same
 * reason, leaving each subject the same permissions.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
abstract class WarmStoreProperty extends EscalationPropertyCase
{
    /**
     * A warm persistent store leaves every operation's outcome, and what each
     * subject may then do, as the database alone decides them.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAWarmStoreDecidesAsTheDatabaseDoes(): void
    {
        foreach (self::seeds() as $seed) {
            $cold = $this->inScenario($seed, $this->outcomes(...));
            $warm = $this->inScenario($seed, $this->outcomes(...), 'array');

            self::assertSame($cold, $warm, "A warm store changed what an operation decided; seed {$seed}.");
        }
    }

    /**
     * Build the scenario and make its operations, each after a request has
     * listed every subject's permissions, and return whether each committed, or
     * what refused it, and what every subject may do after them.
     *
     * @param  \Tests\Integration\Administration\EscalationScenario  $scenario
     * @return array{list<string>, array<string, array<string, list<string>>>}
     *
     * @throws \Throwable
     */
    private function outcomes(EscalationScenario $scenario): array
    {
        $scenario->build();

        $outcomes = [];

        for ($index = 0; $index < self::OPERATIONS; $index++) {
            [$description, , , $call] = $scenario->operation();

            $this->listings($scenario);
            $this->forgetState();

            $refusal    = self::refusalOf($call);
            $outcomes[] = $description . match (true) {
                $refusal === null                          => ' committed',
                $refusal instanceof AuthorizationException => ' refused for ' . $refusal->getReason()->value,
                default                                    => ' refused by ' . $refusal::class,
            };
        }

        return [$outcomes, $this->listings($scenario)];
    }
}
