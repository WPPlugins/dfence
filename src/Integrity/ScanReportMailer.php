<?php
/**
 * Scan-finding email (Pro).
 *
 * After each completed file-integrity scan, findings that were not in
 * the previous run are mailed to the report recipient (at most once
 * per 15 minutes, so a flapping check cannot flood the inbox). The
 * message lists paths and statuses only — never file contents.
 *
 * @package Dfence\Integrity
 */

declare(strict_types=1);

namespace Dfence\Integrity;

use Dfence\Licensing\EntitlementService;
use Dfence\Support\Clock;

final class ScanReportMailer {

	public const SETTING_ENABLED = 'file_scan_alerts_enabled';

	private const THROTTLE_KEY = 'dfence_scan_alert_last';
	private const THROTTLE_SEC = 900;
	private const MAX_LIST     = 50;

	/** @var callable(string, string, string): bool */
	private $mailer;

	/**
	 * @param null|callable(string, string, string): bool $mailer
	 */
	public function __construct(
		private readonly EntitlementService $entitlements,
		private readonly Clock $clock,
		?callable $mailer = null,
	) {
		$this->mailer = $mailer ?? static function ( string $to, string $subject, string $body ): bool {
			if ( ! function_exists( 'wp_mail' ) ) {
				return false;
			}
			return (bool) wp_mail( $to, $subject, $body ); // phpcs:ignore WordPress.WP.AlternativeFunctions.wp_mail_wp_mail -- scan alert to the admin.
		};
	}

	/**
	 * Mail any *new* findings from a completed scan.
	 *
	 * @param array<string, mixed> $settings
	 * @param array<int, array{path:string, status:string, detail:string}> $newFindings
	 * @param int $checked Files checked in the run.
	 * @return array{sent: bool, reason: string}
	 */
	public function notify( array $settings, array $newFindings, int $checked ): array {
		if ( ! $this->entitlements->can( 'integrity.scan' ) ) {
			return [ 'sent' => false, 'reason' => 'pro_only' ];
		}
		if ( empty( $settings[ self::SETTING_ENABLED ] ) ) {
			return [ 'sent' => false, 'reason' => 'disabled' ];
		}
		if ( [] === $newFindings ) {
			return [ 'sent' => false, 'reason' => 'no_new_findings' ];
		}

		$now = $this->clock->now();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- cron/manual context, no request input involved.
		$last = function_exists( 'get_transient' ) ? (int) get_transient( self::THROTTLE_KEY ) : 0;
		if ( $last > 0 && ( $now - $last ) < self::THROTTLE_SEC ) {
			return [ 'sent' => false, 'reason' => 'throttled' ];
		}

		$recipient = $this->recipient( $settings );
		if ( '' === $recipient ) {
			return [ 'sent' => false, 'reason' => 'no_recipient' ];
		}

		$subject = 'Dfence file-integrity scan — ' . count( $newFindings ) . ' new finding(s)';
		$lines   = [
			'The latest file-integrity scan checked ' . $checked . ' file(s) and found '
				. count( $newFindings ) . ' new finding(s) (not present in the previous scan):',
			'',
		];
		$shown = 0;
		foreach ( $newFindings as $f ) {
			if ( $shown >= self::MAX_LIST ) {
				$lines[] = ' … and ' . ( count( $newFindings ) - self::MAX_LIST ) . ' more (see Settings for the full list).';
				break;
			}
			$lines[] = ' - ' . $f['status'] . ': ' . $f['path'] . ' (' . $f['detail'] . ')';
			$shown++;
		}
		$lines[] = '';
		$lines[] = 'Review in Dfence Settings → File-integrity scan: '
			. ( function_exists( 'admin_url' ) ? admin_url( 'admin.php?page=dfence-settings' ) : 'wp-admin' );
		$lines[] = 'Further scan alerts are suppressed for at least 15 minutes.';
		$lines[] = 'Generated from stored Dfence scan findings only.';

		$sent = (bool) ( $this->mailer )( $recipient, $subject, implode( "\n", $lines ) );
		if ( function_exists( 'set_transient' ) ) {
			set_transient( self::THROTTLE_KEY, $now, self::THROTTLE_SEC );
		}

		return [ 'sent' => $sent, 'reason' => $sent ? 'sent' : 'mail_failed' ];
	}

	/** @param array<string, mixed> $settings */
	private function recipient( array $settings ): string {
		$to = isset( $settings['report_recipient'] ) && is_string( $settings['report_recipient'] ) && '' !== trim( $settings['report_recipient'] )
			? trim( $settings['report_recipient'] )
			: 'admin';
		if ( 'admin' === $to ) {
			$to = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'admin_email' ) : '';
		}
		return ( '' !== $to && false !== filter_var( $to, FILTER_VALIDATE_EMAIL ) ) ? $to : '';
	}
}
