<?php
/**
 * Self-contained PSR-4 autoloader for the plugin runtime.
 *
 * Why this exists: shipping Composer's generated files is not safe in
 * a distributed plugin — `vendor/composer/autoload_files.php` can
 * reference dev-only packages (it did: myclabs/deep-copy), which
 * fatals on customer sites. The runtime has zero third-party
 * dependencies, so a 20-line PSR-4 loader is enough and cannot
 * drift. `vendor/autoload.php` remains the dev/test loader.
 *
 * Mapping: Dfence\Foo\Bar -> src/Foo/Bar.php
 *
 * @package Dfence
 */

declare(strict_types=1);

// Direct-access guard; define DFENCE_AUTOLOAD_STANDALONE to load
// this file outside WordPress (WP-CLI loads have ABSPATH defined).
if ( ! defined( 'ABSPATH' ) ) {
	if ( ! defined( 'DFENCE_AUTOLOAD_STANDALONE' ) ) {
		exit;
	}
}

spl_autoload_register(
	static function ( string $class_name ): void {
		$prefix = 'Dfence\\';
		if ( 0 !== strncmp( $class_name, $prefix, strlen( $prefix ) ) ) {
			return;
		}
		$relative = substr( $class_name, strlen( $prefix ) );
		if ( 1 !== preg_match( '/^[A-Za-z0-9_]+(?:\\\\[A-Za-z0-9_]+)*$/', $relative ) ) {
			return;
		}
		$file = __DIR__ . '/../src/' . str_replace( '\\', '/', $relative ) . '.php';
		if ( is_file( $file ) ) {
			require_once $file;
		}
	}
);
