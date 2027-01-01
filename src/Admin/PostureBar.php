<?php
/**
 * Sticky posture bar (UI-UX §1): mode, engine health, and the
 * safe-mode escape — visible on EVERY Dfence admin screen.
 * This is the recovery path; it is never hidden behind a menu.
 *
 * @package Dfence\Admin
 */

declare(strict_types=1);

namespace Dfence\Admin;

use Dfence\Core\Bootstrap;

final class PostureBar {

	public function __construct(
		private readonly Bootstrap $bootstrap,
	) {}

	public function render(): void {
		$control = $this->bootstrap->emergencyControl();
		$now     = time(); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- display only.
		$mode    = $control->mode( $now );
		$storage = $this->bootstrap->rateLimiter()->storage();
		$policyVer = (int) ( $this->bootstrap->settings()['policy_version'] ?? 1 );

		$modeLabel = match ( $mode ) {
			'safe'        => __( 'Safe mode — enforcement off', 'dfence' ),
			'enforcement' => $control->strictActive( $now )
				? sprintf(
					/* translators: %s: human-readable remaining duration. */
					__( 'Strict until %s', 'dfence' ),
					esc_html( human_time_diff( $now, $now + $control->strictRemainingSeconds( $now ) ) )
				)
				: __( 'Enforcement on', 'dfence' ),
			default       => __( 'Monitor only', 'dfence' ),
		};
		$dotClass = match ( $mode ) {
			'safe'        => ' sp-dot-safe',
			'enforcement' => ' sp-dot-enforce',
			default       => '',
		};
		echo '<div class="sp-posture" role="region" aria-label="' . esc_attr__( 'Dfence posture', 'dfence' ) . '">';
		echo '<a class="sp-posture-mark" href="' . esc_url( admin_url( 'admin.php?page=dfence' ) ) . '" style="text-decoration:none">Dfence</a> ';
		echo '<span class="sp-posture-mode"><span class="sp-dot' . esc_attr( $dotClass ) . '" aria-hidden="true"></span>' . esc_html( $modeLabel ) . '</span> ';
		echo '<span class="sp-posture-meta">' . esc_html( sprintf(
			/* translators: 1: storage backend name, 2: policy version. */
			__( 'storage %1$s · policy v%2$d', 'dfence' ),
			(string) $storage->name(),
			$policyVer
		) ) . '</span> ';
		echo '<span class="sp-posture-spacer"></span>';
		// Safe-mode escape: one Tab stop from anywhere in the shell.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
		wp_nonce_field( 'dfence_emergency' );
		echo '<input type="hidden" name="action" value="dfence_emergency">';
		echo '<input type="hidden" name="sp_mode" value="safe">';
		echo '<button class="button" type="submit">' . esc_html__( 'Disable enforcement (safe mode)', 'dfence' ) . '</button>';
		echo '</form>';
		echo '</div>';
	}
}
