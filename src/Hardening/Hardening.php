<?php
/**
 * Hardening module (Pro): independent, reversible toggles.
 *
 * Every control is opt-in, documented and instantly reversible:
 *  - disable XML-RPC (and pingback methods)
 *  - block user enumeration (numeric ?author scans, REST users list)
 *  - disable the plugin/theme file editor
 *  - send baseline security headers
 *  - refuse PHP execution inside uploads (Apache .htaccess)
 *
 * None of these touch request inspection; they are WordPress-level
 * hardening, gated on the Pro entitlement and never enabled by default.
 * The filesystem toggle only ever manages its own marked block.
 *
 * @package Dfence\Hardening
 */

declare(strict_types=1);

namespace Dfence\Hardening;

use Dfence\Core\Bootstrap;

final class Hardening {

	public const KEY = 'hardening';

	private const MARKER_START = '# BEGIN Dfence hardening';
	private const MARKER_END   = '# END Dfence hardening';

	/** @var string[] */
	public const TOGGLES = [ 'xmlrpc', 'user_enum', 'file_editor', 'headers', 'uploads_php' ];

	public function __construct(
		private readonly Bootstrap $bootstrap,
	) {}

	/** @param array<string, mixed> $settings */
	public static function isOn( array $settings, string $key ): bool {
		$state = $settings[ self::KEY ] ?? [];
		return is_array( $state ) && ! empty( $state[ $key ] );
	}

	/** @return array<string, string> Header name => value. */
	public static function securityHeaders(): array {
		return [
			'X-Content-Type-Options' => 'nosniff',
			'Referrer-Policy'        => 'strict-origin-when-cross-origin',
			'X-Frame-Options'        => 'SAMEORIGIN',
		];
	}

	/**
	 * A numeric ?author= scan by a logged-out visitor.
	 *
	 * @param array<string, mixed> $query
	 */
	public static function isUserEnumProbe( array $query, bool $loggedIn ): bool {
		if ( $loggedIn ) {
			return false;
		}
		if ( ! isset( $query['author'] ) || ! is_scalar( $query['author'] ) ) {
			return false;
		}
		return (bool) preg_match( '/^\d+$/', (string) $query['author'] );
	}

	public function register(): void {
		$settings = $this->bootstrap->settings();
		$allowed  = $this->bootstrap->entitlements()->can( 'hardening.module' );
		if ( ! $allowed ) {
			return;
		}

		if ( self::isOn( $settings, 'xmlrpc' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter(
				'xmlrpc_methods',
				static function ( array $methods ): array {
					unset( $methods['pingback.ping'], $methods['pingback.extendedPing'] );
					return $methods;
				}
			);
			// Core's xmlrpc_enabled only disables method execution; the
			// endpoint still answers system.listMethods. Reject the
			// request outright so "disabled" means disabled.
			add_action(
				'init',
				static function (): void {
					if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
						return;
					}
					status_header( 403 );
					nocache_headers();
					header( 'Content-Type: text/plain; charset=utf-8' );
					echo 'XML-RPC is disabled on this site.';
					exit;
				},
				0
			);
		}

		if ( self::isOn( $settings, 'user_enum' ) ) {
			add_action( 'template_redirect', [ $this, 'blockAuthorScan' ], 1 );
			add_filter( 'rest_pre_dispatch', [ $this, 'blockRestUsers' ], 10, 3 );
		}

		if ( self::isOn( $settings, 'file_editor' ) ) {
			add_action(
				'plugins_loaded',
				static function (): void {
					if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
						define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant; the name IS the API.
					}
				},
				1
			);
		}

		if ( self::isOn( $settings, 'headers' ) ) {
			add_action( 'send_headers', [ $this, 'sendSecurityHeaders' ] );
		}
	}

	public function blockAuthorScan(): void {
		if ( ! self::isUserEnumProbe( $_GET, is_user_logged_in() ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only probe check.
			return;
		}
		status_header( 404 );
		nocache_headers();
		wp_die(
			esc_html__( 'Not found.', 'dfence' ),
			esc_html__( 'Not found', 'dfence' ),
			[ 'response' => 404 ]
		);
	}

	/**
	 * @param mixed $result
	 * @param mixed $server
	 * @param mixed $request
	 * @return mixed
	 */
	public function blockRestUsers( $result, $server, $request ) {
		if ( is_user_logged_in() || ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $result;
		}
		$route = (string) $request->get_route();
		if ( '/wp/v2/users' === $route || str_starts_with( $route, '/wp/v2/users/' ) ) {
			return new \WP_Error( 'rest_forbidden', __( 'User listing requires authentication.', 'dfence' ), [ 'status' => 401 ] );
		}
		return $result;
	}

	public function sendSecurityHeaders(): void {
		foreach ( self::securityHeaders() as $name => $value ) {
			if ( ! headers_sent() ) {
				header( $name . ': ' . $value );
			}
		}
	}

	/**
	 * The uploads PHP block is offered as copyable server configuration,
	 * not written to disk: uploads/.htaccess is a shared file outside the
	 * plugin's own storage, and WordPress.org guidelines forbid plugins
	 * writing there (Guideline 5 / file-modification rules).
	 */
	public static function uploadsHtaccess(): string {
		return self::MARKER_START . "\n"
			. "<FilesMatch \"\\.(?i:php|phtml|php3|php4|php5|php7|php8|phps)$\">\n"
			. "\tRequire all denied\n"
			. "</FilesMatch>\n"
			. self::MARKER_END . "\n";
	}
}
