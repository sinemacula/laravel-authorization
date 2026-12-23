<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Database;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;
use Illuminate\Database\Query\Grammars\MariaDbGrammar;
use Illuminate\Database\Query\Grammars\MySqlGrammar;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * Part of a reference that comes from outside the package's tables, a bound
 * value or another table's column, read on MySQL in the collation and length
 * the package stores one in (see `ExactReferences`), so the two compare byte
 * for byte and through a key. The other databases read it as it is.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class ReferenceAsStored implements Expression
{
    /**
     * Create a new part of a reference.
     *
     * @param  string|null  $column
     */
    public function __construct(

        /** The column, or null for a value the caller binds. */
        private ?string $column = null,
    ) {}

    /**
     * Return the part as the grammar's database compares it.
     *
     * @param  \Illuminate\Database\Grammar  $grammar
     * @return string
     */
    #[\Override]
    public function getValue(Grammar $grammar): string
    {
        $part = $this->column === null ? '?' : $grammar->wrap($this->column);

        if (!$grammar instanceof MySqlGrammar || $grammar instanceof MariaDbGrammar) {
            return $part;
        }

        // Never null, as MySQL hashes a list of columns that may be null apart.
        return \sprintf('coalesce(cast(%s as char(%d) character set %s) collate %s, \'\')', $part, Reference::MAX_BYTES, ExactReferences::CHARSET, ExactReferences::COLLATION);
    }
}
