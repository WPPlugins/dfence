<?php
/**
 * Detector output: bounded, redacted signals.
 * Signal detail carries pattern LABELS only (e.g. "script_tag"),
 * never the matched payload text — signals flow into logs/trace.
 *
 * @package Dfence\Detection
 */

declare(strict_types=1);

namespace Dfence\Detection;

final class DetectionResult {

	/** @var array<int, array{id: string, weight: int, detail: string}> */
	private array $signals = [];

	public function add( string $id, int $weight, string $detail = '' ): void {
		if ( count( $this->signals ) >= 20 ) {
			return;
		}
		$this->signals[] = [
			'id'     => $id,
			'weight' => max( 0, $weight ),
			'detail' => substr( $detail, 0, 64 ),
		];
	}

	/** @return array<int, array{id: string, weight: int, detail: string}> */
	public function signals(): array {
		return $this->signals;
	}

	public function has( string $id ): bool {
		foreach ( $this->signals as $signal ) {
			if ( $signal['id'] === $id ) {
				return true;
			}
		}
		return false;
	}

	/** @return array<string, mixed> Signal-id => detail map for Decision/logging. */
	public function toSignalMap(): array {
		$out = [];
		foreach ( $this->signals as $signal ) {
			$out[ $signal['id'] ] = [
				'weight' => $signal['weight'],
				'detail' => $signal['detail'],
			];
		}
		return $out;
	}

	/** Total raw weight before scorer normalization. */
	public function totalWeight(): int {
		$total = 0;
		foreach ( $this->signals as $signal ) {
			$total += $signal['weight'];
		}
		return $total;
	}
}
