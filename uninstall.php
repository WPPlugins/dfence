<?php
/**
 * Uninstall entry point for the WordPress.org build.
 *
 * Cleanup lives in Dfence\Core\Uninstaller so the Freemius
 * deployment (which forbids uninstall.php) can run the same logic from
 * the SDK's after_uninstall event.
 *
 * @package Dfence
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/includes/autoload.php';

\Dfence\Core\Uninstaller::run();
