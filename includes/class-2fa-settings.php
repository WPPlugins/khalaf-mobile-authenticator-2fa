<?php
/**
 * 2FA Khalaf — Admin Settings & Management Hub.
 *
 * Provides:
 * - WordPress Admin Menu (Dashicon Shield).
 * - Multi-tab settings interface (pure JS switching with localStorage persistence).
 * - Global enable/disable switch.
 * - Enforcement for all administrators with individual exclusions.
 * - Role-based 2FA enforcement.
 * - Brute-force & security limits.
 * - Authenticator App download cards with direct links.
 * - User 2FA audit overview.
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Two_FA_Khalaf_Settings
 */
class Two_FA_Khalaf_Settings {

	/**
	 * Option name in wp_options for settings.
	 */
	const OPTION_NAME = 'two_fa_khalaf_options';

	/**
	 * Option name for pending 2FA deactivation requests.
	 */
	const OPTION_DEACTIVATION_REQUESTS = 'two_fa_khalaf_deactivation_requests';

	/**
	 * Option name for delegated 2FA administrators (co-controllers).
	 */
	const OPTION_DELEGATED_ADMINS = 'two_fa_khalaf_delegated_admins';

	/**
	 * Register hooks.
	 */
	public static function init() {
		// Admin menu pages.
		add_action( 'admin_menu', array( __CLASS__, 'register_admin_menus' ), 20 );

		// Save settings handler via admin-post.php.
		add_action( 'admin_post_two_fa_khalaf_save_settings', array( __CLASS__, 'handle_save_settings' ) );

		// Save delegated 2FA officers handler via admin-post.php.
		add_action( 'admin_post_two_fa_khalaf_save_delegates', array( __CLASS__, 'handle_save_delegates' ) );

		// Approve/Reject 2FA deactivation request handlers.
		add_action( 'admin_post_two_fa_khalaf_approve_disable_request', array( __CLASS__, 'handle_approve_disable_request' ) );
		add_action( 'admin_post_two_fa_khalaf_reject_disable_request',  array( __CLASS__, 'handle_reject_disable_request' ) );

		// Transfer Primary Administrator status to another administrator.
		add_action( 'admin_post_two_fa_khalaf_transfer_primary', array( __CLASS__, 'handle_transfer_primary' ) );
	}

	/**
	 * Register main Admin Menu and submenus.
	 */
	public static function register_admin_menus() {
		$pending_requests = self::get_deactivation_requests();
		$req_count        = count( $pending_requests );
		$badge_html       = '';
		if ( $req_count > 0 && current_user_can( 'manage_options' ) && self::has_supreme_authority( get_current_user_id() ) ) {
			/* translators: %d: Number of pending deactivation requests */
			$badge_html = sprintf( ' <span class="update-plugins count-%1$d"><span class="plugin-count">%1$d</span></span>', $req_count );
		}

		// Top-level menu page: 2FA Khalaf (points to personal 2FA setup).
		add_menu_page(
			__( 'My 2FA Security', 'khalaf-mobile-authenticator-2fa' ),
			__( '2FA Khalaf', 'khalaf-mobile-authenticator-2fa' ) . $badge_html,
			'read',
			'two-fa-khalaf',
			array( 'Two_FA_Khalaf_Admin', 'render_dedicated_page' ),
			'dashicons-shield',
			80
		);

		// First submenu: My 2FA Security (personal user setup).
		add_submenu_page(
			'two-fa-khalaf',
			__( 'My 2FA Security', 'khalaf-mobile-authenticator-2fa' ),
			__( 'My 2FA Security', 'khalaf-mobile-authenticator-2fa' ),
			'read',
			'two-fa-khalaf',
			array( 'Two_FA_Khalaf_Admin', 'render_dedicated_page' )
		);

		// Second submenu: Settings (underneath).
		add_submenu_page(
			'two-fa-khalaf',
			__( '2FA Khalaf Settings', 'khalaf-mobile-authenticator-2fa' ),
			__( 'Settings', 'khalaf-mobile-authenticator-2fa' ) . $badge_html,
			'manage_options',
			'two-fa-khalaf-settings',
			array( __CLASS__, 'render_settings_page' )
		);
	}

	/**
	 * Default plugin options.
	 *
	 * @return array
	 */
	public static function get_defaults() {
		return array(
			'enabled'               => '1',
			'enforce_admins'        => '0',
			'excluded_admins'       => array(),
			'enforced_roles'        => array(),
			'issuer_name'           => get_bloginfo( 'name' ),
			'allow_backup_codes'    => '1',
			'allow_email_codes'     => '1',
			'allow_email_otp'       => '1',
			'rate_limiting_enabled' => '1',
			'max_attempts'          => 3,
			'lockout_minutes'       => 5,
			'block_app_passwords'   => '1',
		);
	}

	/**
	 * Whether rate limiting / brute-force lockout is enabled.
	 *
	 * @return bool
	 */
	public static function is_rate_limiting_enabled() {
		return '1' === (string) self::get_option( 'rate_limiting_enabled', '1' );
	}

	/**
	 * Whether Application Passwords should be blocked for 2FA-enabled accounts.
	 *
	 * @return bool
	 */
	public static function is_app_passwords_blocked() {
		return '1' === (string) self::get_option( 'block_app_passwords', '1' );
	}

	/**
	 * Get the ID of the Primary Administrator.
	 *
	 * Defaults to the recorded activating user, or user ID 1, or the first administrator.
	 *
	 * @return int Primary admin user ID.
	 */
	public static function get_primary_admin_id() {
		$primary_id = (int) get_option( 'two_fa_khalaf_primary_admin', 0 );
		if ( $primary_id && get_userdata( $primary_id ) ) {
			return $primary_id;
		}

		// Fallback: look for the first user with administrator role.
		$admins = get_users(
			array(
				'role'    => 'administrator',
				'number'  => 1,
				'orderby' => 'ID',
				'order'   => 'ASC',
			)
		);
		if ( ! empty( $admins ) ) {
			$primary_id = (int) $admins[0]->ID;
			update_option( 'two_fa_khalaf_primary_admin', $primary_id );
			return $primary_id;
		}

		return 1;
	}

	/**
	 * Check if a given user ID is the Primary Administrator.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function is_primary_admin( $user_id ) {
		return ( (int) $user_id === self::get_primary_admin_id() );
	}

	/**
	 * Get IDs of all delegated 2FA administrators (co-controllers).
	 *
	 * @return int[] Array of user IDs.
	 */
	public static function get_delegated_admin_ids() {
		$ids = get_option( self::OPTION_DELEGATED_ADMINS, array() );
		if ( ! is_array( $ids ) ) {
			return array();
		}
		$primary_id = self::get_primary_admin_id();
		$clean_ids  = array();
		foreach ( $ids as $id ) {
			$int_id = (int) $id;
			if ( $int_id > 0 && $int_id !== $primary_id && get_userdata( $int_id ) ) {
				$clean_ids[] = $int_id;
			}
		}
		return array_values( array_unique( $clean_ids ) );
	}

	/**
	 * Check if a user is a delegated 2FA administrator.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function is_delegated_admin( $user_id ) {
		return in_array( (int) $user_id, self::get_delegated_admin_ids(), true );
	}

	/**
	 * Check if a user possesses supreme 2FA authority.
	 *
	 * Returns true if user is the Primary Administrator OR an Authorized Co-Controller.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function has_supreme_authority( $user_id ) {
		return self::is_primary_admin( $user_id ) || self::is_delegated_admin( $user_id );
	}

	/**
	 * Update delegated 2FA administrators.
	 *
	 * Can only be persisted by the Primary Administrator.
	 *
	 * @param int[] $user_ids Array of user IDs.
	 * @return bool
	 */
	public static function set_delegated_admins( array $user_ids ) {
		$primary_id = self::get_primary_admin_id();
		$clean_ids  = array();
		foreach ( $user_ids as $id ) {
			$int_id = (int) $id;
			if ( $int_id > 0 && $int_id !== $primary_id && get_userdata( $int_id ) ) {
				$clean_ids[] = $int_id;
			}
		}
		return update_option( self::OPTION_DELEGATED_ADMINS, array_values( array_unique( $clean_ids ) ), false );
	}

	/**
	 * Manually transfer Primary Administrator status to another existing
	 * administrator. Without this, the role can only ever change via the
	 * silent activation-time record or the "first administrator by ID"
	 * fallback in get_primary_admin_id() — neither of which the site owner
	 * can control directly.
	 *
	 * @param int $new_primary_id User ID of the new Primary Administrator.
	 * @return bool True on success.
	 */
	public static function transfer_primary_admin( $new_primary_id ) {
		$new_primary_id = (int) $new_primary_id;
		$user           = get_userdata( $new_primary_id );

		if ( ! $user || ! in_array( 'administrator', (array) $user->roles, true ) ) {
			return false;
		}

		return update_option( 'two_fa_khalaf_primary_admin', $new_primary_id );
	}

	/**
	 * Handle the "Transfer Primary Administrator" form submission.
	 * Only the CURRENT Primary Administrator may transfer the role.
	 */
	public static function handle_transfer_primary() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$current_user_id = get_current_user_id();

		if ( ! self::is_primary_admin( $current_user_id ) ) {
			wp_die(
				esc_html__( 'Security Violation: Only the current Primary Administrator can transfer this role.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		check_admin_referer( 'two_fa_khalaf_transfer_primary', 'two_fa_khalaf_transfer_nonce' );

		$new_primary_id = isset( $_POST['two_fa_new_primary_admin'] ) ? absint( wp_unslash( $_POST['two_fa_new_primary_admin'] ) ) : 0;

		if ( $new_primary_id === $current_user_id ) {
			set_transient( 'two_fa_khalaf_settings_notice', __( 'You are already the Primary Administrator.', 'khalaf-mobile-authenticator-2fa' ), 30 );
			wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
			exit;
		}

		if ( ! self::transfer_primary_admin( $new_primary_id ) ) {
			set_transient( 'two_fa_khalaf_settings_notice', __( 'Transfer failed: the selected user must be an existing administrator.', 'khalaf-mobile-authenticator-2fa' ), 30 );
			wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
			exit;
		}

		// Fold the outgoing Primary Administrator into the delegated officers
		// list so they retain 2FA governance visibility instead of losing it
		// outright the moment they transfer the role.
		$delegated   = self::get_delegated_admin_ids();
		$delegated[] = $current_user_id;
		self::set_delegated_admins( $delegated );

		set_transient( 'two_fa_khalaf_settings_notice', __( 'Primary Administrator role transferred successfully.', 'khalaf-mobile-authenticator-2fa' ), 30 );
		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
		exit;
	}

	/**
	 * Get all pending 2FA deactivation requests.
	 *
	 * @return array Array of requests keyed by user ID: [ user_id => [ 'user_id' => ..., 'requested_at' => ..., 'reason' => ... ] ]
	 */
	public static function get_deactivation_requests() {
		$requests = get_option( self::OPTION_DEACTIVATION_REQUESTS, array() );
		return is_array( $requests ) ? $requests : array();
	}

	/**
	 * Get deactivation request for a specific user.
	 *
	 * @param int $user_id User ID.
	 * @return array|null Request data array or null.
	 */
	public static function get_user_deactivation_request( $user_id ) {
		$requests = self::get_deactivation_requests();
		return isset( $requests[ $user_id ] ) ? $requests[ $user_id ] : null;
	}

	/**
	 * Submit a 2FA deactivation request for a user.
	 *
	 * @param int    $user_id User ID.
	 * @param string $reason  Optional reason for deactivation.
	 * @return bool
	 */
	public static function add_deactivation_request( $user_id, $reason = '' ) {
		$requests             = self::get_deactivation_requests();
		$requests[ $user_id ] = array(
			'user_id'      => (int) $user_id,
			'requested_at' => time(),
			'reason'       => sanitize_textarea_field( $reason ),
		);
		return update_option( self::OPTION_DEACTIVATION_REQUESTS, $requests, false );
	}

	/**
	 * Delete a deactivation request (approved, rejected, or cancelled).
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function delete_deactivation_request( $user_id ) {
		$requests = self::get_deactivation_requests();
		if ( isset( $requests[ $user_id ] ) ) {
			unset( $requests[ $user_id ] );
			return update_option( self::OPTION_DEACTIVATION_REQUESTS, $requests, false );
		}
		return true;
	}

	/**
	 * Get all options merged with defaults.
	 *
	 * @return array
	 */
	public static function get_options() {
		$saved = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return wp_parse_args( $saved, self::get_defaults() );
	}

	/**
	 * Get a specific option value.
	 *
	 * @param string $key     Option key.
	 * @param mixed  $default Fallback default.
	 * @return mixed
	 */
	public static function get_option( $key, $default = null ) {
		$options = self::get_options();
		if ( array_key_exists( $key, $options ) ) {
			return $options[ $key ];
		}
		return $default;
	}

	/**
	 * Whether 2FA is globally enabled on the site.
	 *
	 * @return bool
	 */
	public static function is_globally_enabled() {
		return '1' === (string) self::get_option( 'enabled', '1' );
	}

	/**
	 * Whether 2FA is enforced by policy for a given user.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	public static function is_enforced_for_user( $user_id ) {
		if ( ! self::is_globally_enabled() ) {
			return false;
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return false;
		}

		$options = self::get_options();

		// Check Administrator policy.
		if ( in_array( 'administrator', (array) $user->roles, true ) ) {
			if ( ! empty( $options['enforce_admins'] ) && '1' === (string) $options['enforce_admins'] ) {
				$excluded = ! empty( $options['excluded_admins'] ) && is_array( $options['excluded_admins'] )
					? array_map( 'absint', $options['excluded_admins'] )
					: array();

				// If user is specifically excluded, do not enforce.
				if ( in_array( (int) $user_id, $excluded, true ) ) {
					return false;
				}

				return true;
			}
		}

		// Check role policies.
		$enforced_roles = ! empty( $options['enforced_roles'] ) && is_array( $options['enforced_roles'] )
			? $options['enforced_roles']
			: array();

		foreach ( (array) $user->roles as $role ) {
			if ( in_array( $role, $enforced_roles, true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Handle saving settings form submission.
	 */
	public static function handle_save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage 2FA settings.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_settings_save', 'two_fa_khalaf_settings_nonce' );

		$previous_options = self::get_options();

		// Sanitize inputs.
		$enabled               = isset( $_POST['two_fa_enabled'] ) && '1' === $_POST['two_fa_enabled'] ? '1' : '0';
		$enforce_admins        = isset( $_POST['two_fa_enforce_admins'] ) && '1' === $_POST['two_fa_enforce_admins'] ? '1' : '0';
		$allow_backup_codes    = isset( $_POST['two_fa_allow_backup_codes'] ) && '1' === $_POST['two_fa_allow_backup_codes'] ? '1' : '0';
		$allow_email_codes     = isset( $_POST['two_fa_allow_email_codes'] ) && '1' === $_POST['two_fa_allow_email_codes'] ? '1' : '0';
		$allow_email_otp       = isset( $_POST['two_fa_allow_email_otp'] ) && '1' === $_POST['two_fa_allow_email_otp'] ? '1' : '0';
		$rate_limiting_enabled = isset( $_POST['two_fa_rate_limiting_enabled'] ) && '1' === $_POST['two_fa_rate_limiting_enabled'] ? '1' : '0';
		$block_app_passwords   = isset( $_POST['two_fa_block_app_passwords'] ) && '1' === $_POST['two_fa_block_app_passwords'] ? '1' : '0';

		$issuer_name = isset( $_POST['two_fa_issuer_name'] )
			? sanitize_text_field( wp_unslash( $_POST['two_fa_issuer_name'] ) )
			: get_bloginfo( 'name' );

		$max_attempts = isset( $_POST['two_fa_max_attempts'] )
			? max( 1, min( 10, absint( wp_unslash( $_POST['two_fa_max_attempts'] ) ) ) )
			: 3;

		$lockout_minutes = isset( $_POST['two_fa_lockout_minutes'] )
			? max( 1, min( 120, absint( wp_unslash( $_POST['two_fa_lockout_minutes'] ) ) ) )
			: 5;

		// Excluded administrators array.
		$excluded_admins = array();
		if ( ! empty( $_POST['two_fa_excluded_admins'] ) && is_array( $_POST['two_fa_excluded_admins'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized with absint.
			$excluded_admins = array_map( 'absint', wp_unslash( $_POST['two_fa_excluded_admins'] ) );
		}

		// Enforced roles array.
		$enforced_roles = array();
		if ( ! empty( $_POST['two_fa_enforced_roles'] ) && is_array( $_POST['two_fa_enforced_roles'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized with sanitize_key.
			$enforced_roles = array_map( 'sanitize_key', wp_unslash( $_POST['two_fa_enforced_roles'] ) );
		}

		$options = array(
			'enabled'               => $enabled,
			'enforce_admins'        => $enforce_admins,
			'excluded_admins'       => array_values( array_unique( $excluded_admins ) ),
			'enforced_roles'        => array_values( array_unique( $enforced_roles ) ),
			'issuer_name'           => $issuer_name ? $issuer_name : get_bloginfo( 'name' ),
			'allow_backup_codes'    => $allow_backup_codes,
			'allow_email_codes'     => $allow_email_codes,
			'allow_email_otp'       => $allow_email_otp,
			'rate_limiting_enabled' => $rate_limiting_enabled,
			'max_attempts'          => $max_attempts,
			'lockout_minutes'       => $lockout_minutes,
			'block_app_passwords'   => $block_app_passwords,
		);

		// Compensating control: admin_init lets an enforced-but-unconfigured
		// administrator reach this action on purpose (blocking manage_options
		// users out of their own settings would be a worse failure mode).
		// So instead of blocking, alert the Primary Administrator whenever
		// such a user weakens enforcement — global toggle, admin enforcement
		// toggle, or self-exclusion — so it can't happen silently.
		$current_user_id     = get_current_user_id();
		$self_unconfigured   = ! Two_FA_Khalaf_Core::is_enabled( $current_user_id );
		$newly_excluded_self = in_array( $current_user_id, $excluded_admins, true )
			&& ! in_array( $current_user_id, (array) $previous_options['excluded_admins'], true );
		$enforcement_weakened = (
			( '0' === $enabled && '1' === (string) $previous_options['enabled'] ) ||
			( '0' === $enforce_admins && '1' === (string) $previous_options['enforce_admins'] ) ||
			$newly_excluded_self
		);

		if ( $self_unconfigured && $enforcement_weakened ) {
			self::alert_primary_admin_of_enforcement_change( $current_user_id );
		}

		update_option( self::OPTION_NAME, $options );

		set_transient( 'two_fa_khalaf_settings_notice', __( 'Settings saved successfully.', 'khalaf-mobile-authenticator-2fa' ), 30 );

		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings' ) );
		exit;
	}

	/**
	 * Email the Primary Administrator when an administrator who has not yet
	 * configured 2FA on their own account weakens the enforcement policy
	 * that was supposed to make them configure it.
	 *
	 * @param int $actor_id User who changed the settings.
	 */
	private static function alert_primary_admin_of_enforcement_change( $actor_id ) {
		$primary_id = self::get_primary_admin_id();

		// The Primary Administrator already holds supreme authority over
		// this policy — no need to alert them about their own change.
		if ( $primary_id === $actor_id ) {
			return;
		}

		$primary = get_userdata( $primary_id );
		$actor   = get_userdata( $actor_id );
		if ( ! $primary || ! $actor ) {
			return;
		}

		$site_name = get_bloginfo( 'name' );

		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] 2FA enforcement settings were relaxed by an unconfigured administrator', 'khalaf-mobile-authenticator-2fa' ), $site_name );

		$body = sprintf(
			/* translators: 1: actor display name, 2: date/time */
			__( '%1$s changed two-factor authentication enforcement settings on %2$s before setting up 2FA on their own account. Please review the 2FA settings to confirm this was intentional.', 'khalaf-mobile-authenticator-2fa' ),
			$actor->display_name,
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) )
		);

		wp_mail( $primary->user_email, $subject, $body );
	}

	/**
	 * Handle saving delegated 2FA administrators (Primary Admin only).
	 */
	public static function handle_save_delegates() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_save_delegates', 'two_fa_khalaf_delegates_nonce' );

		$current_user_id = get_current_user_id();

		// Strictly verify caller is the Primary Administrator.
		if ( ! self::is_primary_admin( $current_user_id ) ) {
			wp_die(
				esc_html__( 'Security Violation: Only the Primary Administrator can appoint or remove Authorized 2FA Security Officers.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		$delegated_admins = array();
		if ( ! empty( $_POST['two_fa_delegated_admins'] ) && is_array( $_POST['two_fa_delegated_admins'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized with absint.
			$delegated_admins = array_map( 'absint', wp_unslash( $_POST['two_fa_delegated_admins'] ) );
		}

		self::set_delegated_admins( $delegated_admins );

		set_transient( 'two_fa_khalaf_settings_notice', __( 'Authorized 2FA Security Officers list updated successfully.', 'khalaf-mobile-authenticator-2fa' ), 30 );

		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
		exit;
	}

	/**
	 * Handle approval of a 2FA deactivation request.
	 *
	 * Permitted for the Primary Administrator and Authorized 2FA Security Officers.
	 * Self-approval is strictly forbidden under all circumstances.
	 */
	public static function handle_approve_disable_request() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$current_user_id = get_current_user_id();

		// Strictly verify the caller has supreme 2FA authority (Primary Admin or Delegated Co-Controller).
		if ( ! self::has_supreme_authority( $current_user_id ) ) {
			wp_die(
				esc_html__( 'Security Violation: Only the Primary Administrator or Authorized 2FA Security Officers have permission to approve 2FA deactivation requests.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		$target_user_id = isset( $_POST['target_user_id'] ) ? absint( wp_unslash( $_POST['target_user_id'] ) ) : 0;
		check_admin_referer( 'two_fa_khalaf_approve_disable_' . $target_user_id, 'two_fa_khalaf_request_nonce' );

		// Strictly forbid self-approval!
		if ( $target_user_id === $current_user_id ) {
			wp_die(
				esc_html__( 'Security Violation: You cannot approve your own 2FA deactivation request.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Forbidden Action', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		if ( $target_user_id ) {
			// Disable 2FA for the target user.
			Two_FA_Khalaf_Core::disable( $target_user_id );
			self::delete_deactivation_request( $target_user_id );

			if ( class_exists( 'Two_FA_Khalaf_Admin' ) ) {
				Two_FA_Khalaf_Admin::notify_2fa_disabled_by_admin( $target_user_id, $current_user_id );
			}

			$target_user = get_userdata( $target_user_id );
			$user_name   = $target_user ? $target_user->display_name : '#' . $target_user_id;

			/* translators: %s: User display name */
			set_transient( 'two_fa_khalaf_settings_notice', sprintf( __( '2FA deactivation request for %s has been APPROVED. 2FA is now disabled for their account.', 'khalaf-mobile-authenticator-2fa' ), $user_name ), 30 );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
		exit;
	}

	/**
	 * Handle rejection of a 2FA deactivation request.
	 *
	 * Permitted for the Primary Administrator and Authorized 2FA Security Officers.
	 * Self-action is forbidden.
	 */
	public static function handle_reject_disable_request() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$current_user_id = get_current_user_id();

		// Strictly verify the caller has supreme 2FA authority (Primary Admin or Delegated Co-Controller).
		if ( ! self::has_supreme_authority( $current_user_id ) ) {
			wp_die(
				esc_html__( 'Security Violation: Only the Primary Administrator or Authorized 2FA Security Officers have permission to reject 2FA deactivation requests.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		$target_user_id = isset( $_POST['target_user_id'] ) ? absint( wp_unslash( $_POST['target_user_id'] ) ) : 0;
		check_admin_referer( 'two_fa_khalaf_reject_disable_' . $target_user_id, 'two_fa_khalaf_request_nonce' );

		// Strictly forbid self-rejection here.
		if ( $target_user_id === $current_user_id ) {
			wp_die(
				esc_html__( 'Security Violation: You cannot act on your own request here. Use the Cancel button on your personal 2FA page instead.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Forbidden Action', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		if ( $target_user_id ) {
			self::delete_deactivation_request( $target_user_id );

			$target_user = get_userdata( $target_user_id );
			$user_name   = $target_user ? $target_user->display_name : '#' . $target_user_id;

			/* translators: %s: User display name */
			set_transient( 'two_fa_khalaf_settings_notice', sprintf( __( '2FA deactivation request for %s has been REJECTED. 2FA remains active on their account.', 'khalaf-mobile-authenticator-2fa' ), $user_name ), 30 );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' ) );
		exit;
	}

	/**
	 * Render the full settings page with pure JavaScript tabs.
	 */
	public static function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$options       = self::get_options();
		$post_url      = admin_url( 'admin-post.php' );
		$notice        = get_transient( 'two_fa_khalaf_settings_notice' );
		if ( $notice ) {
			delete_transient( 'two_fa_khalaf_settings_notice' );
		}

		// Fetch all administrators for the exclusion list.
		$admin_users = get_users(
			array(
				'role'    => 'administrator',
				'orderby' => 'display_name',
				'order'   => 'ASC',
			)
		);

		// Get all editable WordPress roles.
		$wp_roles = wp_roles()->roles;

		// Fetch summary of users and governance for the audit tab.
		$total_users         = count_users();
		$pending_requests    = self::get_deactivation_requests();
		$pending_req_num     = count( $pending_requests );
		$primary_admin_id    = self::get_primary_admin_id();
		$primary_admin_user  = get_userdata( $primary_admin_id );
		$delegated_admin_ids = self::get_delegated_admin_ids();
		$is_caller_primary   = self::is_primary_admin( get_current_user_id() );
		?>
		<div class="wrap two-fa-settings-wrap">
			<div class="two-fa-header-bar">
				<h1>
					<span class="dashicons dashicons-shield"></span>
					<?php esc_html_e( '2FA Khalaf — Security Settings & Policies', 'khalaf-mobile-authenticator-2fa' ); ?>
				</h1>
				<span class="two-fa-version-tag"><?php echo esc_html( 'v' . TWO_FA_KHALAF_VERSION ); ?></span>
			</div>

			<?php if ( $notice ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php echo esc_html( $notice ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( '1' === (string) $options['enforce_admins'] || ! empty( $options['enforced_roles'] ) ) : ?>
				<div class="notice notice-warning inline" style="border-left: 4px solid #d63638; background: #fcf0f1; padding: 14px 18px; margin: 14px 0; display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;">
					<p style="margin: 0; font-size: 13.5px; color: #1d2327;">
						<span class="dashicons dashicons-warning" style="color: #d63638; vertical-align: text-bottom;"></span>
						<strong><?php esc_html_e( 'Mandatory 2FA Enforcement is ACTIVE:', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
						<?php esc_html_e( 'All enforced users without 2FA enabled (except the Plugins screen for administrators) are restricted to the 2FA Setup page until they configure 2FA.', 'khalaf-mobile-authenticator-2fa' ); ?>
					</p>
					<a href="#tab-enforcement" class="button button-secondary two-fa-go-enforcement" style="white-space: nowrap;">
						<?php esc_html_e( 'Go to Enforcement Settings', 'khalaf-mobile-authenticator-2fa' ); ?>
					</a>
				</div>
			<?php endif; ?>

			<!-- Pure JavaScript Tab Navigation -->
			<nav class="nav-tab-wrapper two-fa-tab-nav" role="tablist">
				<a href="#tab-general" class="nav-tab nav-tab-active" data-tab="tab-general" role="tab" aria-selected="true">
					<span class="dashicons dashicons-admin-settings"></span>
					<?php esc_html_e( 'General Settings', 'khalaf-mobile-authenticator-2fa' ); ?>
				</a>
				<a href="#tab-enforcement" class="nav-tab" data-tab="tab-enforcement" role="tab" aria-selected="false">
					<span class="dashicons dashicons-groups"></span>
					<?php esc_html_e( 'Enforcement & Exclusions', 'khalaf-mobile-authenticator-2fa' ); ?>
				</a>
				<a href="#tab-security" class="nav-tab" data-tab="tab-security" role="tab" aria-selected="false">
					<span class="dashicons dashicons-lock"></span>
					<?php esc_html_e( 'Security & Lockout', 'khalaf-mobile-authenticator-2fa' ); ?>
				</a>
				<a href="#tab-apps" class="nav-tab" data-tab="tab-apps" role="tab" aria-selected="false">
					<span class="dashicons dashicons-smartphone"></span>
					<?php esc_html_e( 'Authenticator Apps', 'khalaf-mobile-authenticator-2fa' ); ?>
				</a>
				<a href="#tab-users" class="nav-tab" data-tab="tab-users" role="tab" aria-selected="false">
					<span class="dashicons dashicons-admin-users"></span>
					<?php esc_html_e( 'Users & Requests', 'khalaf-mobile-authenticator-2fa' ); ?>
					<?php if ( $pending_req_num > 0 ) : ?>
						<span class="two-fa-tab-badge"><?php echo absint( $pending_req_num ); ?></span>
					<?php endif; ?>
				</a>
			</nav>

			<form method="post" action="<?php echo esc_url( $post_url ); ?>" id="two-fa-settings-form">
				<input type="hidden" name="action" value="two_fa_khalaf_save_settings" />
				<?php wp_nonce_field( 'two_fa_khalaf_settings_save', 'two_fa_khalaf_settings_nonce' ); ?>

				<!-- TAB 1: General Settings -->
				<div id="tab-general" class="two-fa-tab-pane two-fa-tab-pane--active" role="tabpanel">
					<div class="two-fa-card">
						<h2><?php esc_html_e( 'Global 2FA Status', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Enable or disable two-factor authentication site-wide without deactivating the plugin.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><?php esc_html_e( 'Enable 2FA Sitewide', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_enabled"
											value="1"
											<?php checked( '1', $options['enabled'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Turn 2FA protection on across the entire website', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label for="two_fa_issuer_name"><?php esc_html_e( 'Issuer / App Name', 'khalaf-mobile-authenticator-2fa' ); ?></label>
								</th>
								<td>
									<input
										type="text"
										name="two_fa_issuer_name"
										id="two_fa_issuer_name"
										value="<?php echo esc_attr( $options['issuer_name'] ); ?>"
										class="regular-text"
									/>
									<p class="description">
										<?php esc_html_e( 'The site name that appears next to the OTP code inside users’ Google Authenticator apps.', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
								</td>
							</tr>
						</table>

						<hr />

						<h2><?php esc_html_e( 'Backup Codes Preferences', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><?php esc_html_e( 'Allow Backup Codes', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_allow_backup_codes"
											value="1"
											<?php checked( '1', $options['allow_backup_codes'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Generate 8 single-use recovery codes for emergency login', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Email Delivery of Codes', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_allow_email_codes"
											value="1"
											<?php checked( '1', $options['allow_email_codes'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Allow users to email their backup codes directly to their account email', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Email OTP Fallback', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_allow_email_otp"
											value="1"
											<?php checked( '1', $options['allow_email_otp'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<strong><?php esc_html_e( 'Enable Email Verification Code Fallback', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
									</span>
									<p class="description">
										<?php esc_html_e( 'When enabled, users who lose access to their mobile authenticator app can click "Send Code to Email" during login to receive a temporary 6-digit verification code (valid for 5 minutes).', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
								</td>
							</tr>
						</table>
					</div>

					<div class="two-fa-submit-bar">
						<button type="submit" class="button button-primary button-large">
							<span class="dashicons dashicons-saved" style="margin-top:4px;"></span>
							<?php esc_html_e( 'Save All Settings', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</div>
				</div>

				<!-- TAB 2: Enforcement & Exclusions -->
				<div id="tab-enforcement" class="two-fa-tab-pane" role="tabpanel" style="display:none;">
					<div class="two-fa-card">
						<h2><?php esc_html_e( 'Administrator 2FA Policy', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Enforce 2FA on all administrators to protect privileged access to your site. You can exempt specific accounts (e.g. emergency recovery or API service accounts).', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><?php esc_html_e( 'Enforce on All Admins', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											id="two-fa-enforce-admins-toggle"
											name="two_fa_enforce_admins"
											value="1"
											<?php checked( '1', $options['enforce_admins'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Require every Administrator to configure 2FA upon login', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
									<div class="notice notice-warning inline" style="border-left: 4px solid #d63638; background: #fcf0f1; padding: 10px 14px; margin: 12px 0 0;">
										<p style="margin: 0; font-size: 13px; color: #50575e;">
											<span class="dashicons dashicons-warning" style="color: #d63638; vertical-align: text-bottom;"></span>
											<strong><?php esc_html_e( 'Warning:', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
											<?php esc_html_e( 'When enforcement is active, affected users without 2FA enabled will be restricted to the 2FA Setup page (except Settings for admins and the Plugins screen for users who can activate plugins) until they complete setup.', 'khalaf-mobile-authenticator-2fa' ); ?>
										</p>
									</div>
									<div id="two-fa-enforce-live-warning" class="notice notice-error inline" style="display:none; border-left: 4px solid #d63638; background: #fff8e5; padding: 10px 14px; margin: 8px 0 0;">
										<p style="margin: 0; font-size: 13px; color: #1d2327;">
											<strong><?php esc_html_e( 'You are about to enable mandatory 2FA enforcement!', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
											<?php esc_html_e( 'Make sure you have configured and tested 2FA on your own account before saving.', 'khalaf-mobile-authenticator-2fa' ); ?>
										</p>
									</div>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Excluded Administrators', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<p class="description" style="margin-bottom:10px;">
										<?php esc_html_e( 'Select any administrators that should be exempt from mandatory 2FA:', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
									<div class="two-fa-bulk-actions">
										<button type="button" class="button button-secondary two-fa-select-all" data-target="two_fa_excluded_admins[]">
											<span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Select All', 'khalaf-mobile-authenticator-2fa' ); ?>
										</button>
										<button type="button" class="button button-secondary two-fa-deselect-all" data-target="two_fa_excluded_admins[]">
											<span class="dashicons dashicons-dismiss"></span> <?php esc_html_e( 'Deselect All', 'khalaf-mobile-authenticator-2fa' ); ?>
										</button>
									</div>
									<div class="two-fa-user-checkbox-list">
										<?php
										$current_user_id = get_current_user_id();
										foreach ( $admin_users as $admin ) :
											$is_excluded = in_array( (int) $admin->ID, (array) $options['excluded_admins'], true );
											$is_you      = ( (int) $admin->ID === $current_user_id );
											?>
											<label class="two-fa-user-item">
												<input
													type="checkbox"
													name="two_fa_excluded_admins[]"
													value="<?php echo absint( $admin->ID ); ?>"
													<?php checked( $is_excluded ); ?>
												/>
												<strong><?php echo esc_html( $admin->display_name ); ?></strong>
												<span class="two-fa-user-login">(<?php echo esc_html( $admin->user_login ); ?> &bull; <?php echo esc_html( $admin->user_email ); ?>)</span>
												<?php if ( $is_you ) : ?>
													<span class="two-fa-badge-self"><?php esc_html_e( 'You', 'khalaf-mobile-authenticator-2fa' ); ?></span>
												<?php endif; ?>
											</label>
										<?php endforeach; ?>
									</div>
								</td>
							</tr>
						</table>

						<hr />

						<h2><?php esc_html_e( 'Role-Based Enforcement', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Optionally mandate 2FA for other user roles on the website.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><?php esc_html_e( 'Enforce on Roles', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<div class="two-fa-bulk-actions">
										<button type="button" class="button button-secondary two-fa-select-all" data-target="two_fa_enforced_roles[]">
											<span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Select All', 'khalaf-mobile-authenticator-2fa' ); ?>
										</button>
										<button type="button" class="button button-secondary two-fa-deselect-all" data-target="two_fa_enforced_roles[]">
											<span class="dashicons dashicons-dismiss"></span> <?php esc_html_e( 'Deselect All', 'khalaf-mobile-authenticator-2fa' ); ?>
										</button>
									</div>

									<div class="two-fa-role-grid">
										<?php
										foreach ( $wp_roles as $role_key => $role_data ) :
											if ( 'administrator' === $role_key ) {
												continue; // Handled separately above.
											}
											$role_checked = in_array( $role_key, (array) $options['enforced_roles'], true );
											?>
											<label class="two-fa-role-card">
												<input
													type="checkbox"
													name="two_fa_enforced_roles[]"
													value="<?php echo esc_attr( $role_key ); ?>"
													<?php checked( $role_checked ); ?>
												/>
												<strong><?php echo esc_html( translate_user_role( $role_data['name'] ) ); ?></strong>
												<code><?php echo esc_html( $role_key ); ?></code>
											</label>
										<?php endforeach; ?>
									</div>
								</td>
							</tr>
						</table>
					</div>

					<div class="two-fa-submit-bar">
						<button type="submit" class="button button-primary button-large">
							<span class="dashicons dashicons-saved" style="margin-top:4px;"></span>
							<?php esc_html_e( 'Save All Settings', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</div>
				</div>

				<!-- TAB 3: Security & Lockout -->
				<div id="tab-security" class="two-fa-tab-pane" role="tabpanel" style="display:none;">
					<div class="two-fa-card">
						<h2><?php esc_html_e( 'Brute-Force Attack Prevention', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Automatically locks out an account after consecutive invalid OTP code entries to prevent automated dictionary guessing.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<table class="form-table" role="presentation">
							<tr>
								<th scope="row"><?php esc_html_e( 'Rate Limiting & Lockout', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_rate_limiting_enabled"
											value="1"
											<?php checked( '1', $options['rate_limiting_enabled'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Enable brute-force lockout protection (temporarily lock out repeated failed attempts)', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
									<p class="description" style="color:#b32d2e; margin-top:8px; font-weight:500;">
										<span class="dashicons dashicons-warning" style="vertical-align:text-bottom; font-size:16px;"></span>
										<?php esc_html_e( 'Security Notice: Keeping this enabled is strongly recommended. Disabling it leaves 6-digit verification codes vulnerable to automated brute-force attacks.', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label for="two_fa_max_attempts"><?php esc_html_e( 'Max Failed Attempts', 'khalaf-mobile-authenticator-2fa' ); ?></label>
								</th>
								<td>
									<input
										type="number"
										name="two_fa_max_attempts"
										id="two_fa_max_attempts"
										value="<?php echo absint( $options['max_attempts'] ); ?>"
										min="1"
										max="10"
										class="small-text"
									/>
									<span class="description"><?php esc_html_e( 'failed attempts before triggering lockout (recommended: 3)', 'khalaf-mobile-authenticator-2fa' ); ?></span>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label for="two_fa_lockout_minutes"><?php esc_html_e( 'Lockout Duration', 'khalaf-mobile-authenticator-2fa' ); ?></label>
								</th>
								<td>
									<input
										type="number"
										name="two_fa_lockout_minutes"
										id="two_fa_lockout_minutes"
										value="<?php echo absint( $options['lockout_minutes'] ); ?>"
										min="1"
										max="120"
										class="small-text"
									/>
									<span class="description"><?php esc_html_e( 'minutes to lock out the user before allowing another attempt (recommended: 5)', 'khalaf-mobile-authenticator-2fa' ); ?></span>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'Application Passwords', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								<td>
									<label class="two-fa-toggle-switch">
										<input
											type="checkbox"
											name="two_fa_block_app_passwords"
											value="1"
											<?php checked( '1', $options['block_app_passwords'] ); ?>
										/>
										<span class="two-fa-slider"></span>
									</label>
									<span class="two-fa-toggle-label">
										<?php esc_html_e( 'Block Application Passwords for 2FA users (Recommended)', 'khalaf-mobile-authenticator-2fa' ); ?>
									</span>
									<p class="description" style="margin-top:6px;">
										<?php esc_html_e( 'Prevents users with 2FA enabled or enforced from generating or authenticating with WordPress Application Passwords, closing any potential REST API or XML-RPC bypasses.', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
								</td>
							</tr>
						</table>
					</div>

					<div class="two-fa-submit-bar">
						<button type="submit" class="button button-primary button-large">
							<span class="dashicons dashicons-saved" style="margin-top:4px;"></span>
							<?php esc_html_e( 'Save All Settings', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</div>
				</div>
			</form>

			<!-- TAB 4: Authenticator Apps Download Center -->
			<div id="tab-apps" class="two-fa-tab-pane" role="tabpanel" style="display:none;">
					<div class="two-fa-card">
						<h2><?php esc_html_e( 'Recommended Authenticator Apps', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Users can scan the QR code using any RFC 6238 compliant TOTP application. Direct links for your users to download on Android & iOS:', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<div class="two-fa-apps-showcase">
							<!-- Google Authenticator -->
							<div class="two-fa-app-card">
								<div class="two-fa-app-icon two-fa-app-icon--google">
									<span class="dashicons dashicons-smartphone" style="font-size:36px;width:36px;height:36px;color:#2563eb;"></span>
								</div>
								<div class="two-fa-app-info">
									<h3><?php esc_html_e( 'Google Authenticator', 'khalaf-mobile-authenticator-2fa' ); ?></h3>
									<p><?php esc_html_e( 'The industry standard TOTP app. Simple, fast, and supports cloud sync.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
									<div class="two-fa-store-buttons">
										<a
											href="https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F4F1; <?php esc_html_e( 'Google Play (Android)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
										<a
											href="https://apps.apple.com/app/google-authenticator/id388497605"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F34E; <?php esc_html_e( 'App Store (iPhone/iPad)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
									</div>
								</div>
							</div>

							<!-- Microsoft Authenticator -->
							<div class="two-fa-app-card">
								<div class="two-fa-app-icon two-fa-app-icon--ms">
									<span class="dashicons dashicons-shield" style="font-size:36px;width:36px;height:36px;color:#0284c7;"></span>
								</div>
								<div class="two-fa-app-info">
									<h3><?php esc_html_e( 'Microsoft Authenticator', 'khalaf-mobile-authenticator-2fa' ); ?></h3>
									<p><?php esc_html_e( 'Secure and versatile with cloud backup and enterprise features.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
									<div class="two-fa-store-buttons">
										<a
											href="https://play.google.com/store/apps/details?id=com.azure.authenticator"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F4F1; <?php esc_html_e( 'Google Play (Android)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
										<a
											href="https://apps.apple.com/app/microsoft-authenticator/id983156458"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F34E; <?php esc_html_e( 'App Store (iPhone/iPad)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
									</div>
								</div>
							</div>

							<!-- 2FAS Auth -->
							<div class="two-fa-app-card">
								<div class="two-fa-app-icon two-fa-app-icon--twfas">
									<span class="dashicons dashicons-lock" style="font-size:36px;width:36px;height:36px;color:#e11d48;"></span>
								</div>
								<div class="two-fa-app-info">
									<h3><?php esc_html_e( '2FAS Authenticator', 'khalaf-mobile-authenticator-2fa' ); ?></h3>
									<p><?php esc_html_e( 'Open-source, privacy-friendly with encrypted iCloud/Google Drive backup.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
									<div class="two-fa-store-buttons">
										<a
											href="https://play.google.com/store/apps/details?id=com.twofasapp"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F4F1; <?php esc_html_e( 'Google Play (Android)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
										<a
											href="https://apps.apple.com/app/2fas-auth/id1217793794"
											target="_blank"
											rel="noopener noreferrer"
											class="button two-fa-btn-store"
										>
											&#x1F34E; <?php esc_html_e( 'App Store (iPhone/iPad)', 'khalaf-mobile-authenticator-2fa' ); ?>
										</a>
									</div>
								</div>
							</div>
						</div>
					</div>
				</div>

				<!-- TAB 5: Users Overview Audit & Requests -->
				<div id="tab-users" class="two-fa-tab-pane" role="tabpanel" style="display:none;">

					<!-- Card 1: Pending 2FA Deactivation Requests -->
					<div class="two-fa-card">
						<h2>
							<span class="dashicons dashicons-clipboard"></span>
							<?php esc_html_e( 'Pending 2FA Deactivation Requests', 'khalaf-mobile-authenticator-2fa' ); ?>
							<?php if ( $pending_req_num > 0 ) : ?>
								<span class="two-fa-tab-badge"><?php echo absint( $pending_req_num ); ?></span>
							<?php endif; ?>
						</h2>
						<p class="description">
							<?php esc_html_e( 'Users who have requested to disable their two-factor authentication. As Primary Administrator or Authorized 2FA Security Officer, you can review, approve, or reject each request. 2FA remains strictly active until approved.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<?php if ( ! empty( $pending_requests ) ) : ?>
							<table class="wp-list-table widefat fixed striped" style="margin: 14px 0 10px;">
								<thead>
									<tr>
										<th><?php esc_html_e( 'User', 'khalaf-mobile-authenticator-2fa' ); ?></th>
										<th><?php esc_html_e( 'Requested At', 'khalaf-mobile-authenticator-2fa' ); ?></th>
										<th><?php esc_html_e( 'Reason Stated', 'khalaf-mobile-authenticator-2fa' ); ?></th>
										<th style="width: 220px;"><?php esc_html_e( 'Actions', 'khalaf-mobile-authenticator-2fa' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php
									foreach ( $pending_requests as $req_uid => $req_data ) :
										$req_user = get_userdata( $req_uid );
										if ( ! $req_user ) {
											continue;
										}
										$req_time_str = wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $req_data['requested_at'] );
										?>
										<tr>
											<td>
												<strong><?php echo esc_html( $req_user->display_name ); ?></strong>
												<br />
												<span class="description"><?php echo esc_html( $req_user->user_email ); ?></span>
											</td>
											<td><?php echo esc_html( $req_time_str ); ?></td>
											<td>
												<?php if ( ! empty( $req_data['reason'] ) ) : ?>
													<em><?php echo esc_html( $req_data['reason'] ); ?></em>
												<?php else : ?>
													<span class="description"><?php esc_html_e( 'No reason provided', 'khalaf-mobile-authenticator-2fa' ); ?></span>
												<?php endif; ?>
											</td>
											<td>
												<?php
												$current_uid     = get_current_user_id();
												$has_supreme     = self::has_supreme_authority( $current_uid );
												$is_self_request = ( (int) $req_uid === $current_uid );

												if ( $is_self_request ) :
													?>
													<span class="description" style="color:#d63638; font-weight:600;">
														<span class="dashicons dashicons-clock" style="font-size:16px; width:16px; height:16px; vertical-align:text-top; color:#d63638;"></span>
														<?php esc_html_e( 'Your request is awaiting review by another authorized administrator.', 'khalaf-mobile-authenticator-2fa' ); ?>
													</span>
													<br />
													<a href="<?php echo esc_url( Two_FA_Khalaf_Admin::page_url( $req_uid ) ); ?>" class="button button-small" style="margin-top:5px;">
														<?php esc_html_e( 'Cancel Request on My 2FA Page', 'khalaf-mobile-authenticator-2fa' ); ?>
													</a>
												<?php
												elseif ( $has_supreme ) :
													$req_user_name = $req_user->display_name;

													/* translators: %s: User display name */
													$approve_confirm = sprintf( __( 'Are you sure you want to APPROVE disabling 2FA for %s?', 'khalaf-mobile-authenticator-2fa' ), $req_user_name );

													/* translators: %s: User display name */
													$reject_confirm = sprintf( __( 'Are you sure you want to REJECT the 2FA deactivation request for %s?', 'khalaf-mobile-authenticator-2fa' ), $req_user_name );
													?>
													<div style="display: flex; gap: 6px; align-items: center;">
														<form method="post" action="<?php echo esc_url( $post_url ); ?>" style="display:inline;">
															<input type="hidden" name="action" value="two_fa_khalaf_approve_disable_request" />
															<input type="hidden" name="target_user_id" value="<?php echo absint( $req_uid ); ?>" />
															<?php wp_nonce_field( 'two_fa_khalaf_approve_disable_' . $req_uid, 'two_fa_khalaf_request_nonce' ); ?>
															<button
																type="submit"
																class="button button-small"
																style="background:#00a32a; border-color:#008a20; color:#fff;"
																data-confirm="<?php echo esc_attr( $approve_confirm ); ?>"
															>
																&#x2714; <?php esc_html_e( 'Approve', 'khalaf-mobile-authenticator-2fa' ); ?>
															</button>
														</form>
														<form method="post" action="<?php echo esc_url( $post_url ); ?>" style="display:inline;">
															<input type="hidden" name="action" value="two_fa_khalaf_reject_disable_request" />
															<input type="hidden" name="target_user_id" value="<?php echo absint( $req_uid ); ?>" />
															<?php wp_nonce_field( 'two_fa_khalaf_reject_disable_' . $req_uid, 'two_fa_khalaf_request_nonce' ); ?>
															<button
																type="submit"
																class="button button-small button-secondary"
																data-confirm="<?php echo esc_attr( $reject_confirm ); ?>"
															>
																&#x2716; <?php esc_html_e( 'Reject', 'khalaf-mobile-authenticator-2fa' ); ?>
															</button>
														</form>
													</div>
												<?php else : ?>
													<span class="description" style="color:#646970;">
														<span class="dashicons dashicons-shield" style="font-size:16px; width:16px; height:16px; vertical-align:text-top;"></span>
														<?php esc_html_e( 'Only the Primary Administrator and Authorized 2FA Officers can approve or reject requests.', 'khalaf-mobile-authenticator-2fa' ); ?>
													</span>
												<?php endif; ?>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						<?php else : ?>
							<p style="color: #646970; font-style: italic; margin: 12px 0 0;">
								&#x2705; <?php esc_html_e( 'No pending 2FA deactivation requests.', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
						<?php endif; ?>
					</div>

					<!-- Card 2: Supreme 2FA Governance & Delegated Officers -->
					<div class="two-fa-card" style="border-left: 4px solid #135e96;">
						<h2>
							<span class="dashicons dashicons-admin-network" style="color: #135e96;"></span>
							<?php esc_html_e( 'Supreme 2FA Governance & Delegated Officers', 'khalaf-mobile-authenticator-2fa' ); ?>
						</h2>
						<p class="description">
							<?php esc_html_e( 'The Primary Administrator (who activated this security system) holds supreme authority. They can authorize secondary administrators as "2FA Security Officers" to share high-level powers (reviewing, approving, or rejecting deactivation requests). For strict security, self-approval is permanently blocked for everyone.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<div style="background: #f0f6fc; border: 1px solid #c8d7e1; border-radius: 4px; padding: 12px 16px; margin: 14px 0 18px;">
							<p style="margin: 0; font-size: 13.5px; color: #1d2327;">
								<strong><?php esc_html_e( 'Primary Administrator (Supreme Controller):', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
								<?php if ( $primary_admin_user ) : ?>
									<span style="color: #135e96; font-weight: 700; margin: 0 4px;"><?php echo esc_html( $primary_admin_user->display_name ); ?></span>
									<span class="description">(<?php echo esc_html( $primary_admin_user->user_email ); ?>)</span>
									<span class="two-fa-badge-primary-admin"><?php esc_html_e( 'Primary Admin', 'khalaf-mobile-authenticator-2fa' ); ?></span>
								<?php else : ?>
									<span class="description"><?php esc_html_e( 'User ID 1', 'khalaf-mobile-authenticator-2fa' ); ?></span>
								<?php endif; ?>
							</p>
						</div>

						<?php if ( $is_caller_primary ) : ?>
							<form method="post" action="<?php echo esc_url( $post_url ); ?>">
								<input type="hidden" name="action" value="two_fa_khalaf_save_delegates" />
								<?php wp_nonce_field( 'two_fa_khalaf_save_delegates', 'two_fa_khalaf_delegates_nonce' ); ?>

								<h4 style="margin: 16px 0 8px; font-size: 14px;"><?php esc_html_e( 'Delegate Supreme 2FA Authority to Secondary Administrators', 'khalaf-mobile-authenticator-2fa' ); ?></h4>
								<p class="description" style="margin-bottom: 12px;">
									<?php esc_html_e( 'Select which administrators have authorization to approve/reject deactivation requests and enforce security policies alongside you.', 'khalaf-mobile-authenticator-2fa' ); ?>
								</p>

								<?php
								$other_admins = array_filter(
									$admin_users,
									function ( $adm ) use ( $primary_admin_id ) {
										return (int) $adm->ID !== (int) $primary_admin_id;
									}
								);
								?>

								<?php if ( ! empty( $other_admins ) ) : ?>
									<div class="two-fa-admin-checklist" style="max-height: 200px; overflow-y: auto; border: 1px solid #ccd0d4; padding: 12px 16px; background: #fff; border-radius: 4px; margin-bottom: 16px;">
										<?php foreach ( $other_admins as $adm ) : ?>
											<?php $is_checked = in_array( (int) $adm->ID, $delegated_admin_ids, true ); ?>
											<label style="display: block; margin-bottom: 8px; cursor: pointer;">
												<input
													type="checkbox"
													name="two_fa_delegated_admins[]"
													value="<?php echo absint( $adm->ID ); ?>"
													<?php checked( $is_checked ); ?>
												/>
												<strong><?php echo esc_html( $adm->display_name ); ?></strong>
												<span class="description">(<?php echo esc_html( $adm->user_email ); ?>)</span>
												<?php if ( $is_checked ) : ?>
													<span class="two-fa-badge-delegated-admin"><?php esc_html_e( '2FA Officer', 'khalaf-mobile-authenticator-2fa' ); ?></span>
												<?php endif; ?>
											</label>
										<?php endforeach; ?>
									</div>
									<button type="submit" class="button button-primary">
										<span class="dashicons dashicons-saved" style="margin-top: 3px;"></span>
										<?php esc_html_e( 'Save Delegated Officers', 'khalaf-mobile-authenticator-2fa' ); ?>
									</button>
								<?php else : ?>
									<p class="description" style="font-style: italic; margin-bottom: 16px;">
										<?php esc_html_e( 'No other administrators found on this site.', 'khalaf-mobile-authenticator-2fa' ); ?>
									</p>
								<?php endif; ?>
							</form>

							<?php if ( ! empty( $other_admins ) ) : ?>
								<hr style="margin: 20px 0;" />
								<h4 style="margin: 0 0 8px; font-size: 14px; color: #b32d2e;"><?php esc_html_e( 'Transfer Primary Administrator Role', 'khalaf-mobile-authenticator-2fa' ); ?></h4>
								<p class="description" style="margin-bottom: 12px;">
									<?php esc_html_e( 'Hand supreme 2FA authority to another administrator — for example if you are leaving this role. You will automatically become a Delegated Officer afterward. This cannot be undone by you; only the new Primary Administrator can transfer it further.', 'khalaf-mobile-authenticator-2fa' ); ?>
								</p>
								<form method="post" action="<?php echo esc_url( $post_url ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Transfer Primary Administrator status? You will lose supreme 2FA authority immediately.', 'khalaf-mobile-authenticator-2fa' ) ); ?>');">
									<input type="hidden" name="action" value="two_fa_khalaf_transfer_primary" />
									<?php wp_nonce_field( 'two_fa_khalaf_transfer_primary', 'two_fa_khalaf_transfer_nonce' ); ?>
									<select name="two_fa_new_primary_admin" required>
										<option value=""><?php esc_html_e( '— Select new Primary Administrator —', 'khalaf-mobile-authenticator-2fa' ); ?></option>
										<?php foreach ( $other_admins as $adm ) : ?>
											<option value="<?php echo absint( $adm->ID ); ?>">
												<?php echo esc_html( $adm->display_name . ' (' . $adm->user_email . ')' ); ?>
											</option>
										<?php endforeach; ?>
									</select>
									<button type="submit" class="button button-link-delete">
										<?php esc_html_e( 'Transfer Role', 'khalaf-mobile-authenticator-2fa' ); ?>
									</button>
								</form>
							<?php endif; ?>
						<?php else : ?>
							<h4 style="margin: 16px 0 8px; font-size: 14px;"><?php esc_html_e( 'Authorized 2FA Security Officers', 'khalaf-mobile-authenticator-2fa' ); ?></h4>
							<?php if ( ! empty( $delegated_admin_ids ) ) : ?>
								<ul style="list-style: disc; margin: 8px 0 16px 20px;">
									<?php
									foreach ( $delegated_admin_ids as $del_id ) :
										$del_user = get_userdata( $del_id );
										if ( ! $del_user ) {
											continue;
										}
										?>
										<li style="margin-bottom: 4px;">
											<strong><?php echo esc_html( $del_user->display_name ); ?></strong>
											<span class="description">(<?php echo esc_html( $del_user->user_email ); ?>)</span>
											<span class="two-fa-badge-delegated-admin"><?php esc_html_e( '2FA Officer', 'khalaf-mobile-authenticator-2fa' ); ?></span>
										</li>
									<?php endforeach; ?>
								</ul>
							<?php else : ?>
								<p class="description" style="font-style: italic; margin-bottom: 16px;">
									<?php esc_html_e( 'No co-administrators have been delegated supreme authority yet.', 'khalaf-mobile-authenticator-2fa' ); ?>
								</p>
							<?php endif; ?>
							<p class="description" style="color: #646970;">
								<span class="dashicons dashicons-lock" style="font-size: 15px; width: 15px; height: 15px; vertical-align: text-top;"></span>
								<?php esc_html_e( 'Only the Primary Administrator can appoint or remove Authorized 2FA Security Officers.', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
						<?php endif; ?>
					</div>

					<!-- Card 3: Administrator Security Status -->
					<div class="two-fa-card">
						<h2>
							<span class="dashicons dashicons-admin-users"></span>
							<?php esc_html_e( 'Administrator Security Status', 'khalaf-mobile-authenticator-2fa' ); ?>
						</h2>
						<p class="description">
							<?php esc_html_e( 'Overview of site administrators, their governance role, and their two-factor authentication configuration.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>

						<table class="wp-list-table widefat fixed striped" style="margin-top: 14px;">
							<thead>
								<tr>
									<th><?php esc_html_e( 'User', 'khalaf-mobile-authenticator-2fa' ); ?></th>
									<th><?php esc_html_e( 'Email', 'khalaf-mobile-authenticator-2fa' ); ?></th>
									<th><?php esc_html_e( '2FA Status', 'khalaf-mobile-authenticator-2fa' ); ?></th>
									<th><?php esc_html_e( 'Remaining Backup Codes', 'khalaf-mobile-authenticator-2fa' ); ?></th>
									<th><?php esc_html_e( 'Action', 'khalaf-mobile-authenticator-2fa' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php
								foreach ( $admin_users as $admin ) :
									$user_2fa_enabled = Two_FA_Khalaf_Core::is_enabled( $admin->ID );
									$backup_left      = Two_FA_Khalaf_Core::remaining_backup_codes( $admin->ID );
									$is_self          = ( (int) $admin->ID === get_current_user_id() );
									$is_primary       = self::is_primary_admin( $admin->ID );
									$is_delegated     = in_array( (int) $admin->ID, $delegated_admin_ids, true );
									$manage_url       = Two_FA_Khalaf_Admin::page_url( $admin->ID );
									?>
									<tr>
										<td>
											<strong><?php echo esc_html( $admin->display_name ); ?></strong>
											<?php if ( $is_self ) : ?>
												<span class="two-fa-badge-self"><?php esc_html_e( 'You', 'khalaf-mobile-authenticator-2fa' ); ?></span>
											<?php endif; ?>
											<?php if ( $is_primary ) : ?>
												<span class="two-fa-badge-primary-admin"><?php esc_html_e( 'Primary Admin', 'khalaf-mobile-authenticator-2fa' ); ?></span>
											<?php elseif ( $is_delegated ) : ?>
												<span class="two-fa-badge-delegated-admin"><?php esc_html_e( '2FA Officer', 'khalaf-mobile-authenticator-2fa' ); ?></span>
											<?php endif; ?>
											<br />
											<span class="description"><?php echo esc_html( $admin->user_login ); ?></span>
										</td>
										<td><?php echo esc_html( $admin->user_email ); ?></td>
										<td>
											<?php if ( $user_2fa_enabled ) : ?>
												<span class="two-fa-badge two-fa-badge--enabled">&#x2705; <?php esc_html_e( 'Enabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
											<?php else : ?>
												<span class="two-fa-badge two-fa-badge--disabled">&#x1F513; <?php esc_html_e( 'Disabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
											<?php endif; ?>
										</td>
										<td>
											<?php echo $user_2fa_enabled ? esc_html( $backup_left ) : '&mdash;'; ?>
										</td>
										<td>
											<a href="<?php echo esc_url( $manage_url ); ?>" class="button button-small">
												<?php esc_html_e( 'Manage 2FA', 'khalaf-mobile-authenticator-2fa' ); ?>
											</a>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</div>
		</div>
		<?php
	}
}
