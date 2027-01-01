<?php
/**
 * @package Dfence\Support
 */

declare(strict_types=1);

namespace Dfence\Support;

final class SystemClock implements Clock {

	public function now(): int {
		return time();
	}
}
