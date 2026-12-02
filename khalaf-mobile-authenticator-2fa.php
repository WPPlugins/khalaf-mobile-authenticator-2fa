<?php
/**
 * Plugin Name:       KHALAF Mobile Authenticator & 2FA
 * Description:       Secure Two-Factor Authentication (2FA) via Mobile Authenticator apps (Google Authenticator, Microsoft Authenticator, 2FAS) and Email OTP verification code fallback.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            khalaf22
 * Author URI:        https://profiles.wordpress.org/khalaf22/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       khalaf-mobile-authenticator-2fa
 * Domain Path:       /languages
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Plugin constants.
define( 'TWO_FA_KHALAF_VERSION', '1.0.0' );
define( 'TWO_FA_KHALAF_FILE', __FILE__ );
define( 'TWO_FA_KHALAF_DIR', plugin_dir_path( __FILE__ ) );
define( 'TWO_FA_KHALAF_URL', plugin_dir_url( __FILE__ ) );

// Autoload classes.
require_once TWO_FA_KHALAF_DIR . 'includes/class-totp.php';
require_once TWO_FA_KHALAF_DIR . 'includes/class-2fa-core.php';
require_once TWO_FA_KHALAF_DIR . 'includes/class-2fa-login.php';
require_once TWO_FA_KHALAF_DIR . 'includes/class-2fa-admin.php';
require_once TWO_FA_KHALAF_DIR . 'includes/class-2fa-settings.php';

// Bootstrap.
add_action( 'plugins_loaded', array( 'Two_FA_Khalaf_Login', 'init' ) );
add_action( 'plugins_loaded', array( 'Two_FA_Khalaf_Admin', 'init' ) );
add_action( 'plugins_loaded', array( 'Two_FA_Khalaf_Settings', 'init' ) );

// Activation hook.
register_activation_hook( __FILE__, 'two_fa_khalaf_activate' );

/**
 * Plugin activation callback.
 *
 * Checks minimum PHP / WP versions and sets a default option.
 */
function two_fa_khalaf_activate() {
	if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
		deactivate_plugins( plugin_basename( __FILE__ ) );
		wp_die(
			esc_html__( 'KHALAF Mobile Authenticator & 2FA requires PHP 7.4 or higher.', 'khalaf-mobile-authenticator-2fa' ),
			esc_html__( 'Plugin Activation Error', 'khalaf-mobile-authenticator-2fa' ),
			array( 'back_link' => true )
		);
	}

	if ( version_compare( get_bloginfo( 'version' ), '5.8', '<' ) ) {
		deactivate_plugins( plugin_basename( __FILE__ ) );
		wp_die(
			esc_html__( 'KHALAF Mobile Authenticator & 2FA requires WordPress 5.8 or higher.', 'khalaf-mobile-authenticator-2fa' ),
			esc_html__( 'Plugin Activation Error', 'khalaf-mobile-authenticator-2fa' ),
			array( 'back_link' => true )
		);
	}

	// Store plugin version for future migrations.
	add_option( 'two_fa_khalaf_version', TWO_FA_KHALAF_VERSION, '', 'no' );

	// Record the Primary Administrator who activated the plugin.
	$activating_user_id = get_current_user_id();
	if ( $activating_user_id ) {
		add_option( 'two_fa_khalaf_primary_admin', $activating_user_id, '', 'no' );
	}
}

// Deactivation hook — remove transients, keep user data.
register_deactivation_hook( __FILE__, 'two_fa_khalaf_deactivate' );

/**
 * Plugin deactivation callback.
 */
function two_fa_khalaf_deactivate() {
	// Remove any pending session tokens and email OTPs stored as transients.
	global $wpdb;
	// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk transient cleanup; no caching needed.
	$wpdb->query(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_two\_fa\_khalaf\_%' OR option_name LIKE '_transient_timeout_two\_fa\_khalaf\_%'"
	);
	// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
}
