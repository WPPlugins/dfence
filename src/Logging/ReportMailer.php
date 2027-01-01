<?php
/**
 * Scheduled email reports (FREEMIUM §3.5, Pro).
 *
 * Sends a plain-text summary of the previous day's recorded events
 * to the site admin (or a configured recipient). Derived from stored
 * events only; no request data leaves the site except the summary
 * itself (counts, top paths/reasons). Recipients and cadence come
 * from settings and are clamped here; without wp_mail the report
 * degrades to a no-op (returns [sent => false]).
 *
 * @package Dfence\Logging
 */

declare(strict_types=1);

namespace Dfence\Logging;

use Dfence\Licensing\EntitlementService;
use Dfence\Support\Clock;

final class ReportMailer {

	/** @var callable(string, string, string): bool */
	private $mailer;

	/**
	 * @param null|callable(string, string, string): bool $mailer (to, subject, body) => sent
	 */
	public function __construct(
		private readonly EventRepository $events,
		private readonly AggregateRepository $aggregates,
		private readonly EntitlementService $entitlements,
		private readonly Clock $clock,
		?callable $mailer = null,
	) {
		$this->mailer = $mailer ?? static function ( string $to, string $subject, string $body ): bool {
			if ( ! function_exists( 'wp_mail' ) ) {
				return false;
			}
			return (bool) wp_mail( $to, $subject, $body ); // phpcs:ignore WordPress.WP.AlternativeFunctions.wp_mail_wp_mail -- scheduled report to the admin.
		};
	}

	public function enabled(): bool {
		return $this->entitlements->can( 'analytics.scheduled_reports' );
	}

	/**
	 * Build and send the report for the previous UTC day.
	 *
	 * @param array<string, mixed> $settings Admin settings (report_email, report_recipient).
	 * @return array{sent: bool, reason: string, subject: string}
	 */
	public function sendDaily( array $settings ): array {
		$now       = $this->clock->now();
		$yesterday = gmdate( 'Y-m-d', $now - 86400 ); // phpcs:ignore WordPress.DateTime.CurrentTimeMigration -- UTC report day.

		if ( ! $this->enabled() ) {
			return [ 'sent' => false, 'reason' => 'pro_only', 'subject' => '' ];
		}

		// Off by default: no email leaves the site until the admin opts in
		// (Guideline 7 — no automatic external contact without consent).
		if ( empty( $settings['report_opt_in'] ) ) {
			return [ 'sent' => false, 'reason' => 'not_opted_in', 'subject' => '' ];
		}

		$recipient = isset( $settings['report_recipient'] ) && is_string( $settings['report_recipient'] ) && '' !== trim( $settings['report_recipient'] )
			? trim( $settings['report_recipient'] )
			: 'admin';
		if ( 'admin' === $recipient ) {
			$recipient = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'admin_email' ) : '';
		}
		if ( '' === $recipient || false === filter_var( $recipient, FILTER_VALIDATE_EMAIL ) ) {
			return [ 'sent' => false, 'reason' => 'no_recipient', 'subject' => '' ];
		}

		// Prefer the durable daily aggregate (survives event purge);
		// fall back to live events while they still exist (M12 fix —
		// previously the aggregate path was documented but unused).
		$from = $yesterday . ' 00:00:00';
		$to   = $yesterday . ' 23:59:59';
		$aggRow = $this->aggregates->forDay( $yesterday );
		if ( null !== $aggRow ) {
			$counts = [
				'allow'                 => (int) ( $aggRow['allowed'] ?? 0 ),
				'challenge'             => (int) ( $aggRow['challenged'] ?? 0 ),
				'block'                 => (int) ( $aggRow['blocked'] ?? 0 ),
				'rate_limit'            => (int) ( $aggRow['rate_limited'] ?? 0 ),
				'temporary_restrict'    => (int) ( $aggRow['temporary_restrict'] ?? 0 ),
				'monitor'               => (int) ( $aggRow['monitored'] ?? 0 ),
			];
			$total = (int) ( $aggRow['total'] ?? array_sum( $counts ) );
		} else {
			$counts = $this->events->countsByActionBetween( $from, $to );
			$total  = array_sum( $counts );
		}

		$subject = 'Dfence daily report — ' . $yesterday;
		$lines   = [
			'Dfence traffic summary for ' . $yesterday . ' (UTC).',
			'',
			'Requests recorded: ' . $total,
			'Allowed: ' . ( $counts['allow'] ?? 0 ),
			'Challenged: ' . ( $counts['challenge'] ?? 0 ),
			'Blocked: ' . ( $counts['block'] ?? 0 ),
			'Rate limited: ' . ( $counts['rate_limit'] ?? 0 ),
			'Temporarily restricted: ' . ( $counts['temporary_restrict'] ?? 0 ),
			'Monitored (dry-run): ' . ( $counts['monitor'] ?? 0 ),
			'',
		];
		$tops = $this->events->topPaths( 5, $from );
		if ( [] !== $tops ) {
			$lines[] = 'Top targeted paths:';
			foreach ( $tops as $row ) {
				$lines[] = ' - ' . $row['n'] . '× ' . $row['path'];
			}
			$lines[] = '';
		}
		$lines[] = 'Manage at: ' . ( function_exists( 'admin_url' ) ? admin_url( 'admin.php?page=dfence' ) : 'wp-admin' );
		$lines[] = 'This report is generated from stored Dfence events only.';

		$sent = (bool) ( $this->mailer )( $recipient, $subject, implode( "\n", $lines ) );
		return [ 'sent' => $sent, 'reason' => $sent ? 'sent' : 'mail_failed', 'subject' => $subject ];
	}
}
