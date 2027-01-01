<?php
/**
 * Limit interpretation helpers (FREEMIUM §3, two-tier model).
 *
 * `EntitlementService::limit()` returns null to mean UNLIMITED. That
 * is a deliberate value, not "missing" — consumers must never
 * substitute a default for it, or a paid edition silently inherits the
 * Free cap. These helpers are the one place that distinction is
 * encoded, so the whole codebase reads it the same way.
 *
 * @package Dfence\Licensing
 */

declare(strict_types=1);

namespace Dfence\Licensing;

final class Limits {

	/** True when the edition imposes no ceiling for this limit key. */
	public static function isUnlimited( ?int $value ): bool {
		return null === $value;
	}

	/**
	 * Numeric ceiling for loops/comparisons where "no ceiling" must
	 * still be a number. PHP_INT_MAX is safe for the integer
	 * comparisons used here (rule counts, condition counts, depths).
	 */
	public static function ceiling( ?int $value ): int {
		return $value ?? PHP_INT_MAX;
	}
}
