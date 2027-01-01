<?php
/**
 * Plugin Name:       Dfence
 * Plugin URI:        https://www.appsly.net/plugins/dfence/
 * Description:       Adaptive WordPress security & bot protection: request inspection, Smart Rules, rate limiting, and browser challenges. Monitor-only by default — never blocks legitimate visitors by surprise.
 * Version:           0.9.3
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Shafat Mahmud Khan
 * Author URI:        https://itsmeshafat.com
 * Author Email:      hello@itsmeshafat.com
 * License:           GPL-2.0+
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       dfence
 * Domain Path:       /languages
 *
 * @package Dfence
 */

defined( 'ABSPATH' ) || exit;

define( 'DFENCE_VERSION', '0.9.3' );
define( 'DFENCE_FILE', __FILE__ );
define( 'DFENCE_DIR', plugin_dir_path( __FILE__ ) );

// Runtime autoloader ships with the plugin and has zero third-party
// dependencies (vendor/ is dev/test only; Composer's generated files
// can reference dev packages and must never be the production loader).
require_once DFENCE_DIR . 'includes/autoload.php';

// WordPress.org build: the Freemius SDK is not bundled
// (Guideline 8 — no self-updating). dfence_fs() returns
// null; nothing in this build depends on it.
function dfence_fs() {
	return null;
}

if ( class_exists( \Dfence\Core\Plugin::class ) ) {
	\Dfence\Core\Plugin::instance()->boot();
}
