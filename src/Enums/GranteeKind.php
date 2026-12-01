<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Enums;

/**
 * Which grantees a declared role may be granted to.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
enum GranteeKind: string
{
    /** Any grantee. */
    case ANY = 'any';

    /** A grantee that is not an `AuthorizableMachine`. */
    case NON_MACHINE = 'non_machine';
}
