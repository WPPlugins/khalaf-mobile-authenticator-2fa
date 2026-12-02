<?php
/**
 * Uninstall routine — removes all plugin data when the plugin is deleted.
 *
 * Only runs when the user explicitly deletes the plugin from the WP admin.
 * Deactivation alone does NOT trigger this file.
 *
 * @package Two_FA_Khalaf
 */

// Safety check: only run in proper uninstall context.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

// Remove user meta for all users.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional direct delete on uninstall; no caching needed for one-time cleanup.
$wpdb->delete( $wpdb->usermeta, array( 'meta_key' => '_two_fa_khalaf_secret' ) );         // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
$wpdb->delete( $wpdb->usermeta, array( 'meta_key' => '_two_fa_khalaf_enabled' ) );        // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
$wpdb->delete( $wpdb->usermeta, array( 'meta_key' => '_two_fa_khalaf_backup_codes' ) );   // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
$wpdb->delete( $wpdb->usermeta, array( 'meta_key' => '_two_fa_khalaf_last_totp_step' ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

// Remove plugin options.
delete_option( 'two_fa_khalaf_version' );
delete_option( 'two_fa_khalaf_options' );
delete_option( 'two_fa_khalaf_primary_admin' );
delete_option( 'two_fa_khalaf_deactivation_requests' );
delete_option( 'two_fa_khalaf_delegated_admins' );

// Remove transients (pending secrets + session tokens + flash messages).
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Intentional bulk transient cleanup on plugin uninstall.
$wpdb->query(
	"DELETE FROM {$wpdb->options}
	WHERE option_name LIKE '_transient_two\_fa\_khalaf\_%'
	   OR option_name LIKE '_transient_timeout_two\_fa\_khalaf\_%'"
);
// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
