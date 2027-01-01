<?php
/**
 * Time seam for deterministic tests (AGENTS.md: inject time).
 *
 * @package Dfence\Support
 */

declare(strict_types=1);

namespace Dfence\Support;

interface Clock {

	/** Unix timestamp (seconds). */
	public function now(): int;
}
