<?php
/**
 * Admin Profile UI — shows 2FA status on profile page only.
 * All setup actions (enable/disable/regen) are handled on a dedicated page.
 *
 * SECURITY NOTE: Setting up 2FA (scanning the QR code / entering the OTP to
 * enable, regenerating backup codes, emailing backup codes) reveals secret
 * material — the TOTP secret or plain-text backup codes. That material must
 * only ever be handed to the account owner. A user with `edit_user`
 * capability over another account (e.g. an administrator) is allowed to
 * view that account's 2FA *status* and to *disable* 2FA for account
 * recovery, but is never allowed to complete the enable flow, regenerate
 * backup codes, or trigger the "email codes" action on someone else's
 * behalf — doing so would let them silently obtain a persistent, covert
 * way back into that account.
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Two_FA_Khalaf_Admin
 */
class Two_FA_Khalaf_Admin {

	/**
	 * Register hooks.
	 */
	public static function init() {
		// Status badge + link on profile page.
		add_action( 'show_user_profile', array( __CLASS__, 'render_profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'render_profile_section' ) );

		// Register the dedicated 2FA management page (hidden from menu).
		add_action( 'admin_menu', array( __CLASS__, 'register_page' ) );

		// Handle form submissions on the dedicated page.
		add_action( 'admin_post_two_fa_khalaf_enable',                 array( __CLASS__, 'handle_enable' ) );
		add_action( 'admin_post_two_fa_khalaf_disable',                array( __CLASS__, 'handle_disable' ) );
		add_action( 'admin_post_two_fa_khalaf_regen_backup',           array( __CLASS__, 'handle_regen_backup' ) );
		add_action( 'admin_post_two_fa_khalaf_email_codes',            array( __CLASS__, 'handle_email_codes' ) );
		add_action( 'admin_post_two_fa_khalaf_request_disable',        array( __CLASS__, 'handle_request_disable' ) );
		add_action( 'admin_post_two_fa_khalaf_cancel_disable_request', array( __CLASS__, 'handle_cancel_disable_request' ) );

		// Enqueue assets only on our dedicated page.
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
	}

	// -------------------------------------------------------------------------
	// Menu / Page registration
	// -------------------------------------------------------------------------

	/**
	 * Register the dedicated 2FA page (hidden — not shown in any menu).
	 */
	public static function register_page() {
		// If the settings class is active, it handles menu registration.
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			return;
		}

		add_submenu_page(
			'',                    // No parent — hidden from menu.
			__( 'Two-Factor Authentication', 'khalaf-mobile-authenticator-2fa' ),
			__( '2FA', 'khalaf-mobile-authenticator-2fa' ),
			'read',
			'two-fa-khalaf',
			array( __CLASS__, 'render_dedicated_page' )
		);
	}

	/**
	 * URL of the dedicated 2FA management page for a given user.
	 *
	 * @param int $user_id User ID.
	 * @return string Admin URL.
	 */
	public static function page_url( $user_id = 0 ) {
		$args = array( 'page' => 'two-fa-khalaf' );
		if ( $user_id ) {
			$args['user_id'] = $user_id;
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	// -------------------------------------------------------------------------
	// Assets
	// -------------------------------------------------------------------------

	/**
	 * Enqueue CSS + JS only on our plugin pages.
	 *
	 * @param string $hook Current admin page hook.
	 */
	public static function enqueue_assets( $hook ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only screen check.
		$current_page   = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$is_plugin_page = in_array( $current_page, array( 'two-fa-khalaf', 'two-fa-khalaf-settings' ), true );

		$allowed_hooks = array(
			'admin_page_two-fa-khalaf',
			'admin_page_two-fa-khalaf-settings',
			'toplevel_page_two-fa-khalaf',
			'toplevel_page_two-fa-khalaf-settings',
			'two-fa-khalaf_page_two-fa-khalaf',
			'two-fa-khalaf_page_two-fa-khalaf-settings',
			'two-fa-khalaf-settings_page_two-fa-khalaf',
		);

		if ( ! $is_plugin_page && ! in_array( $hook, $allowed_hooks, true ) ) {
			return;
		}

		wp_enqueue_style(
			'two-fa-khalaf-admin',
			TWO_FA_KHALAF_URL . 'assets/css/2fa-admin.css',
			array(),
			TWO_FA_KHALAF_VERSION
		);

		wp_enqueue_script(
			'two-fa-khalaf-qrcode',
			TWO_FA_KHALAF_URL . 'assets/js/qrcode.min.js',
			array(),
			TWO_FA_KHALAF_VERSION,
			true
		);

		wp_enqueue_script(
			'two-fa-khalaf-admin',
			TWO_FA_KHALAF_URL . 'assets/js/2fa-admin.js',
			array( 'two-fa-khalaf-qrcode' ),
			TWO_FA_KHALAF_VERSION,
			true
		);

		// Pass localized data to JS for local QR generation and enforcement warnings.
		$user_id      = self::get_target_user_id();
		$otpauth_uri  = '';
		if ( $user_id && $user_id === get_current_user_id() && ! Two_FA_Khalaf_Core::is_enabled( $user_id ) ) {
			$user           = get_userdata( $user_id );
			$pending_secret = Two_FA_Khalaf_Core::get_pending_secret( $user_id );
			$default_name   = get_bloginfo( 'name' );
			$issuer         = class_exists( 'Two_FA_Khalaf_Settings' )
				? sanitize_text_field( Two_FA_Khalaf_Settings::get_option( 'issuer_name', $default_name ) )
				: sanitize_text_field( $default_name );

			$otpauth_uri = ( $user && $pending_secret )
				? Two_FA_Khalaf_TOTP::get_otpauth_uri( $pending_secret, $user->user_email, $issuer )
				: '';
		}

		wp_localize_script(
			'two-fa-khalaf-admin',
			'twoFaKhalaf',
			array(
				'otpauthUri'    => $otpauth_uri,
				'qrUnavailable' => __( 'QR code unavailable — use the manual key below.', 'khalaf-mobile-authenticator-2fa' ),
				'enforceConfirm' => __( 'WARNING: Enabling mandatory 2FA enforcement will immediately restrict all affected users (except the Plugins screen for administrators) to the 2FA setup page until they configure 2FA. Make sure you have tested 2FA on your own account first. Continue?', 'khalaf-mobile-authenticator-2fa' ),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Profile page — status badge only
	// -------------------------------------------------------------------------

	/**
	 * Render a simple status badge + "Manage" link on the WP profile page.
	 *
	 * @param WP_User $user Currently displayed user.
	 */
	public static function render_profile_section( $user ) {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}

		$is_enabled = Two_FA_Khalaf_Core::is_enabled( $user->ID );
		$manage_url = self::page_url( $user->ID );
		?>
		<h2 id="two-fa-khalaf"><?php esc_html_e( 'Two-Factor Authentication (2FA)', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Status', 'khalaf-mobile-authenticator-2fa' ); ?></th>
				<td>
					<?php if ( $is_enabled ) : ?>
						<span class="two-fa-badge two-fa-badge--enabled">&#x2705; <?php esc_html_e( 'Enabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
					<?php else : ?>
						<span class="two-fa-badge two-fa-badge--disabled">&#x1F513; <?php esc_html_e( 'Disabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
					<?php endif; ?>
					&nbsp;
					<a href="<?php echo esc_url( $manage_url ); ?>" class="button button-secondary">
						<?php esc_html_e( 'Manage 2FA →', 'khalaf-mobile-authenticator-2fa' ); ?>
					</a>
				</td>
			</tr>
		</table>
		<?php
	}

	// -------------------------------------------------------------------------
	// Dedicated page renderer
	// -------------------------------------------------------------------------

	/**
	 * Render the full 2FA management page (separate from profile.php).
	 */
	public static function render_dedicated_page() {
		$user_id = self::get_target_user_id();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'Invalid user.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$is_self      = ( $user_id === get_current_user_id() );
		$user         = get_userdata( $user_id );
		$is_enabled   = Two_FA_Khalaf_Core::is_enabled( $user_id );
		$backup_count = Two_FA_Khalaf_Core::remaining_backup_codes( $user_id );
		$post_url     = admin_url( 'admin-post.php' );

		// Flash messages.
		$flash = get_transient( 'two_fa_khalaf_flash_' . get_current_user_id() );
		if ( $flash ) {
			delete_transient( 'two_fa_khalaf_flash_' . get_current_user_id() );
		}

		// Back link.
		$back_url = $is_self
			? admin_url( 'profile.php#two-fa-khalaf' )
			: admin_url( 'user-edit.php?user_id=' . $user_id . '#two-fa-khalaf' );
		?>
		<div class="wrap two-fa-khalaf-page">
			<h1><?php esc_html_e( 'Two-Factor Authentication (2FA)', 'khalaf-mobile-authenticator-2fa' ); ?></h1>
			<p>
				<a href="<?php echo esc_url( $back_url ); ?>">&larr; <?php esc_html_e( 'Back to Profile', 'khalaf-mobile-authenticator-2fa' ); ?></a>
			</p>

			<?php if ( $flash ) : ?>
				<?php if ( $is_self && ! empty( $flash['backup_codes'] ) ) :
						// Store codes temporarily for the email action (5 min TTL).
						set_transient( 'two_fa_khalaf_email_codes_' . $user_id, $flash['backup_codes'], 5 * MINUTE_IN_SECONDS );
						$codes_json = wp_json_encode( $flash['backup_codes'] );
						$site_name  = get_bloginfo( 'name' );
					?>
					<div class="notice notice-warning two-fa-backup-notice">
						<p><strong><?php esc_html_e( 'Save these backup codes in a safe place. They will not be shown again.', 'khalaf-mobile-authenticator-2fa' ); ?></strong></p>
						<ul class="two-fa-backup-list">
							<?php foreach ( $flash['backup_codes'] as $code ) : ?>
								<li><code><?php echo esc_html( $code ); ?></code></li>
							<?php endforeach; ?>
						</ul>
						<div class="two-fa-backup-actions">
							<?php /* Download button — handled entirely in JS, no server round-trip */ ?>
							<button
								type="button"
								class="button two-fa-download-btn"
								data-codes="<?php echo esc_attr( $codes_json ); ?>"
								data-site="<?php echo esc_attr( $site_name ); ?>"
							>
								&#x2B07; <?php esc_html_e( 'Download Codes (.txt)', 'khalaf-mobile-authenticator-2fa' ); ?>
							</button>

							<?php
							$allow_email = class_exists( 'Two_FA_Khalaf_Settings' )
								? '1' === (string) Two_FA_Khalaf_Settings::get_option( 'allow_email_codes', '1' )
								: true;
							if ( $allow_email ) :
							?>
								<?php /* Email button — posts to admin-post.php, reads codes from transient */ ?>
								<form method="post" action="<?php echo esc_url( $post_url ); ?>" style="display:inline-flex;margin:0;">
									<input type="hidden" name="action" value="two_fa_khalaf_email_codes" />
									<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
									<?php wp_nonce_field( 'two_fa_khalaf_email_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
									<button type="submit" class="button">
										&#x2709; <?php esc_html_e( 'Send to My Email', 'khalaf-mobile-authenticator-2fa' ); ?>
									</button>
								</form>
							<?php endif; ?>
						</div>
					</div>
				<?php endif; ?>
				<?php if ( ! empty( $flash['notice'] ) ) : ?>
					<div class="notice notice-success is-dismissible"><p><?php echo esc_html( $flash['notice'] ); ?></p></div>
				<?php endif; ?>
				<?php if ( ! empty( $flash['error'] ) ) : ?>
					<div class="notice notice-error is-dismissible"><p><?php echo esc_html( $flash['error'] ); ?></p></div>
				<?php endif; ?>
			<?php endif; ?>

			<div class="two-fa-khalaf-card">

				<p class="two-fa-status-row">
					<strong><?php esc_html_e( 'Status:', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
					<?php if ( $is_enabled ) : ?>
						<span class="two-fa-badge two-fa-badge--enabled">&#x2705; <?php esc_html_e( 'Enabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
					<?php else : ?>
						<span class="two-fa-badge two-fa-badge--disabled">&#x1F513; <?php esc_html_e( 'Disabled', 'khalaf-mobile-authenticator-2fa' ); ?></span>
					<?php endif; ?>
				</p>

				<?php if ( ! $is_self ) : ?>

					<?php // Anyone other than the account owner only ever gets a read-only view, plus a recovery "Disable" action. Never the setup screen, secret, QR code, or backup codes. ?>
					<hr />
					<?php if ( $is_enabled ) : ?>
						<?php
						$is_target_primary = class_exists( 'Two_FA_Khalaf_Settings' ) && Two_FA_Khalaf_Settings::is_primary_admin( $user_id );
						if ( $is_target_primary ) :
						?>
							<p>
								<?php esc_html_e( 'This account belongs to the Primary Administrator. Only the Primary Administrator can disable two-factor authentication on this account.', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
						<?php else : ?>
							<p>
								<?php esc_html_e( 'Two-factor authentication is managed by the account owner. As an administrator you can disable it for account-recovery purposes, but you cannot view or regenerate this user\'s secret or backup codes.', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
							<h2><?php esc_html_e( 'Disable 2FA (account recovery)', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
							<p><?php esc_html_e( 'Use this only if the account owner has lost access to their authenticator app and backup codes.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
							<form method="post" action="<?php echo esc_url( $post_url ); ?>">
								<input type="hidden" name="action" value="two_fa_khalaf_disable" />
								<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
								<?php wp_nonce_field( 'two_fa_khalaf_disable_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
								<button type="submit" class="button button-link-delete">
									<?php esc_html_e( 'Disable Two-Factor Authentication', 'khalaf-mobile-authenticator-2fa' ); ?>
								</button>
							</form>
						<?php endif; ?>
					<?php else : ?>
						<p>
							<?php esc_html_e( 'This user has not set up two-factor authentication yet. Only the account owner can enable it for their own account.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>
					<?php endif; ?>

				<?php elseif ( $is_enabled ) : ?>
					<?php
					$allow_backup = class_exists( 'Two_FA_Khalaf_Settings' )
						? '1' === (string) Two_FA_Khalaf_Settings::get_option( 'allow_backup_codes', '1' )
						: true;
					if ( $allow_backup ) :
					?>
					<hr />

					<h2><?php esc_html_e( 'Backup Codes', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
					<p>
						<?php
						/* translators: %d: Number of remaining backup codes */
						echo esc_html( sprintf( __( '%d backup codes remaining.', 'khalaf-mobile-authenticator-2fa' ), $backup_count ) );
						?>
					</p>
					<form method="post" action="<?php echo esc_url( $post_url ); ?>">
						<input type="hidden" name="action" value="two_fa_khalaf_regen_backup" />
						<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
						<?php wp_nonce_field( 'two_fa_khalaf_regen_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
						<button type="submit" class="button">
							<?php esc_html_e( 'Regenerate Backup Codes', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</form>
					<?php endif; ?>

					<hr />

					<?php
					$is_primary_admin = class_exists( 'Two_FA_Khalaf_Settings' )
						? Two_FA_Khalaf_Settings::is_primary_admin( $user_id )
						: true;

					$user_disable_request = class_exists( 'Two_FA_Khalaf_Settings' )
						? Two_FA_Khalaf_Settings::get_user_deactivation_request( $user_id )
						: null;

					if ( $is_primary_admin ) :
					?>
						<h2><?php esc_html_e( 'Disable 2FA', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p><?php esc_html_e( 'As Primary Administrator, you can disable two-factor authentication directly on your own account.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
						<form method="post" action="<?php echo esc_url( $post_url ); ?>">
							<input type="hidden" name="action" value="two_fa_khalaf_disable" />
							<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
							<?php wp_nonce_field( 'two_fa_khalaf_disable_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
							<button type="submit" class="button button-link-delete" data-confirm="<?php echo esc_attr__( 'Are you sure you want to disable 2FA for your account? This will remove all two-factor protection.', 'khalaf-mobile-authenticator-2fa' ); ?>">
								<?php esc_html_e( 'Disable Two-Factor Authentication', 'khalaf-mobile-authenticator-2fa' ); ?>
							</button>
						</form>

					<?php elseif ( $user_disable_request ) : ?>
						<h2><?php esc_html_e( '2FA Deactivation Request', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<div class="notice notice-warning inline" style="padding: 14px 16px; margin: 12px 0; border-left-color: #dba617;">
							<p style="font-size: 14px; font-weight: 600; margin: 0 0 6px;">
								<span class="dashicons dashicons-clock" style="vertical-align:middle; color:#dba617;"></span>
								<?php esc_html_e( 'Deactivation Request Pending Admin Review', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
							<p style="margin: 0 0 8px;">
								<?php
								/* translators: %s: Formatted date and time when the request was submitted */
								echo esc_html( sprintf( __( 'You submitted a request to disable 2FA on %s. It is awaiting review and approval by the Primary Administrator.', 'khalaf-mobile-authenticator-2fa' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $user_disable_request['requested_at'] ) ) );
								?>
							</p>
							<?php if ( ! empty( $user_disable_request['reason'] ) ) : ?>
								<p style="margin: 0 0 8px; color:#50575e;">
									<strong><?php esc_html_e( 'Reason stated:', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
									<em><?php echo esc_html( $user_disable_request['reason'] ); ?></em>
								</p>
							<?php endif; ?>
							<p style="margin: 0 0 12px; font-size: 12.5px; color: #646970;">
								<?php esc_html_e( 'Note: Two-factor authentication remains 100% active and mandatory on your account until approved.', 'khalaf-mobile-authenticator-2fa' ); ?>
							</p>
							<form method="post" action="<?php echo esc_url( $post_url ); ?>">
								<input type="hidden" name="action" value="two_fa_khalaf_cancel_disable_request" />
								<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
								<?php wp_nonce_field( 'two_fa_khalaf_cancel_disable_request_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
								<button type="submit" class="button button-secondary">
									<?php esc_html_e( 'Cancel Deactivation Request', 'khalaf-mobile-authenticator-2fa' ); ?>
								</button>
							</form>
						</div>

					<?php else : ?>
						<h2><?php esc_html_e( 'Request 2FA Deactivation', 'khalaf-mobile-authenticator-2fa' ); ?></h2>
						<p class="description">
							<?php esc_html_e( 'Because two-factor authentication is required by site policy, disabling it requires approval from the Primary Administrator.', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>
						<form method="post" action="<?php echo esc_url( $post_url ); ?>" style="margin-top: 12px;">
							<input type="hidden" name="action" value="two_fa_khalaf_request_disable" />
							<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
							<?php wp_nonce_field( 'two_fa_khalaf_request_disable_' . $user_id, 'two_fa_khalaf_nonce' ); ?>
							<p>
								<label for="two_fa_disable_reason"><strong><?php esc_html_e( 'Reason for deactivation (optional):', 'khalaf-mobile-authenticator-2fa' ); ?></strong></label><br />
								<textarea name="two_fa_disable_reason" id="two_fa_disable_reason" rows="3" style="width:100%; max-width:540px;" placeholder="<?php esc_attr_e( 'e.g. Lost device, switching authenticator, emergency access...', 'khalaf-mobile-authenticator-2fa' ); ?>"></textarea>
							</p>
							<button type="submit" class="button button-secondary" data-confirm="<?php echo esc_attr__( 'Submit request to Primary Administrator to disable 2FA on your account?', 'khalaf-mobile-authenticator-2fa' ); ?>">
								<span class="dashicons dashicons-email" style="margin-top:4px;"></span>
								<?php esc_html_e( 'Submit Deactivation Request to Admin', 'khalaf-mobile-authenticator-2fa' ); ?>
							</button>
						</form>
					<?php endif; ?>

				<?php else : ?>
					<hr />
					<h2><?php esc_html_e( 'Setup Guide', 'khalaf-mobile-authenticator-2fa' ); ?></h2>

					<div class="two-fa-apps-banner">
						<div class="two-fa-apps-banner-header">
							<span class="dashicons dashicons-smartphone"></span>
							<strong><?php esc_html_e( 'Need an authenticator app? Download one directly:', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
						</div>
						<div class="two-fa-apps-banner-links">
							<a href="https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2" target="_blank" rel="noopener noreferrer" class="two-fa-app-chip">
								<span class="dashicons dashicons-smartphone" style="font-size:16px;width:16px;height:16px;vertical-align:text-bottom;margin-right:4px;"></span> Google Authenticator
							</a>
							<a href="https://play.google.com/store/apps/details?id=com.azure.authenticator" target="_blank" rel="noopener noreferrer" class="two-fa-app-chip">
								<span class="dashicons dashicons-shield" style="font-size:16px;width:16px;height:16px;vertical-align:text-bottom;margin-right:4px;"></span> Microsoft Authenticator
							</a>
							<a href="https://play.google.com/store/apps/details?id=com.twofasapp" target="_blank" rel="noopener noreferrer" class="two-fa-app-chip">
								<span class="dashicons dashicons-lock" style="font-size:16px;width:16px;height:16px;vertical-align:text-bottom;margin-right:4px;"></span> 2FAS Authenticator
							</a>
						</div>
					</div>

					<ol class="two-fa-steps">
						<li><?php esc_html_e( 'Install Google Authenticator, Microsoft Authenticator, or any TOTP app on your phone.', 'khalaf-mobile-authenticator-2fa' ); ?></li>
						<li><?php esc_html_e( 'Scan the QR code below, or enter the secret key manually.', 'khalaf-mobile-authenticator-2fa' ); ?></li>
						<li><?php esc_html_e( 'Enter the 6-digit code shown in your app and click Verify & Enable.', 'khalaf-mobile-authenticator-2fa' ); ?></li>
					</ol>

					<div class="two-fa-qr-wrap" id="two-fa-qr-wrap">
						<div
							id="two-fa-qr-canvas"
							class="two-fa-qr-canvas"
							role="img"
							aria-label="<?php esc_attr_e( '2FA QR Code', 'khalaf-mobile-authenticator-2fa' ); ?>"
						></div>
						<noscript>
							<p><?php esc_html_e( 'Enable JavaScript to display the QR code, or use the manual key below.', 'khalaf-mobile-authenticator-2fa' ); ?></p>
						</noscript>
					</div>

					<p class="two-fa-secret-label"><?php esc_html_e( 'Manual entry key:', 'khalaf-mobile-authenticator-2fa' ); ?></p>
					<div class="two-fa-secret-wrap">
						<code id="two-fa-secret-key" class="two-fa-secret"><?php echo esc_html( Two_FA_Khalaf_Core::get_pending_secret( $user_id ) ); ?></code>
						<button type="button" class="button two-fa-copy-btn" data-target="two-fa-secret-key">
							<?php esc_html_e( 'Copy', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</div>

					<form method="post" action="<?php echo esc_url( $post_url ); ?>" class="two-fa-verify-form">
						<input type="hidden" name="action" value="two_fa_khalaf_enable" />
						<input type="hidden" name="two_fa_khalaf_user_id" value="<?php echo absint( $user_id ); ?>" />
						<?php wp_nonce_field( 'two_fa_khalaf_enable_' . $user_id, 'two_fa_khalaf_nonce' ); ?>

						<label for="two_fa_khalaf_otp" class="two-fa-otp-label">
							<?php esc_html_e( 'Verification Code', 'khalaf-mobile-authenticator-2fa' ); ?>
						</label>
						<br />
						<input
							type="text"
							name="two_fa_khalaf_otp"
							id="two_fa_khalaf_otp"
							class="regular-text"
							maxlength="6"
							autocomplete="one-time-code"
							inputmode="numeric"
							placeholder="123456"
							autofocus
							required
						/>
						<br /><br />
						<button type="submit" class="button button-primary button-large">
							<?php esc_html_e( 'Verify & Enable', 'khalaf-mobile-authenticator-2fa' ); ?>
						</button>
					</form>
				<?php endif; ?>

			</div><!-- .two-fa-khalaf-card -->
		</div><!-- .wrap -->
		<?php
	}

	// -------------------------------------------------------------------------
	// Form handlers (via admin-post.php)
	// -------------------------------------------------------------------------

	/** Handle Enable form. Owner-only — see class docblock. */
	public static function handle_enable() {
		$user_id = self::get_posted_user_id_for_self_only_action();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'You can only enable two-factor authentication for your own account.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_enable_' . $user_id, 'two_fa_khalaf_nonce' );

		$otp    = isset( $_POST['two_fa_khalaf_otp'] ) ? sanitize_text_field( wp_unslash( $_POST['two_fa_khalaf_otp'] ) ) : '';
		$secret = Two_FA_Khalaf_Core::get_pending_secret( $user_id );

		if ( ! $secret ) {
			self::set_flash( $user_id, array( 'error' => __( 'Session expired. Please refresh and try again.', 'khalaf-mobile-authenticator-2fa' ) ) );
			self::redirect_to_2fa_page( $user_id );
		}

		if ( Two_FA_Khalaf_Core::is_locked_out( $user_id ) ) {
			$minutes = max( 1, (int) ceil( Two_FA_Khalaf_Core::get_lockout_remaining( $user_id ) / 60 ) );
			self::set_flash( $user_id, array(
				'error' => sprintf(
					/* translators: %d: Minutes until lockout expires. */
					_n( 'Too many failed attempts. Please wait %d minute.', 'Too many failed attempts. Please wait %d minutes.', $minutes, 'khalaf-mobile-authenticator-2fa' ),
					$minutes
				),
			) );
			self::redirect_to_2fa_page( $user_id );
		}

		if ( ! Two_FA_Khalaf_Core::verify_setup_code( $user_id, $secret, $otp ) ) {
			self::set_flash( $user_id, array( 'error' => __( 'Invalid verification code. Please try again.', 'khalaf-mobile-authenticator-2fa' ) ) );
			self::redirect_to_2fa_page( $user_id );
		}

		$backup_codes = Two_FA_Khalaf_Core::enable( $user_id, $secret );
		self::set_flash( $user_id, array(
			'backup_codes' => $backup_codes,
			'notice'       => __( '2FA enabled successfully! Save your backup codes below.', 'khalaf-mobile-authenticator-2fa' ),
		) );
		self::redirect_to_2fa_page( $user_id );
	}

	/**
	 * Handle Disable form.
	 *
	 * Two distinct cases, matched to what the UI actually offers (see
	 * render_dedicated_page()):
	 *
	 * 1. SELF-disable bypasses the request/approval workflow entirely, so
	 *    it stays restricted to the Primary Administrator. Everyone else
	 *    must go through handle_request_disable() / admin approval.
	 * 2. Disabling ANOTHER user's 2FA (account recovery) is allowed for
	 *    anyone with `edit_user` capability over the target account —
	 *    already enforced by get_posted_user_id() below — so an
	 *    administrator can recover a user who lost their authenticator and
	 *    all backup codes. Disabling reveals no secret material — it only
	 *    turns 2FA off — so this is safe to keep available to admins,
	 *    unlike enable/regen/email above.
	 */
	public static function handle_disable() {
		$user_id = self::get_posted_user_id();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'Invalid request.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_disable_' . $user_id, 'two_fa_khalaf_nonce' );

		$current_uid = get_current_user_id();
		$is_self     = ( $user_id === $current_uid );

		if ( ! $is_self && class_exists( 'Two_FA_Khalaf_Settings' ) && Two_FA_Khalaf_Settings::is_primary_admin( $user_id ) ) {
			wp_die(
				esc_html__( 'Only the Primary Administrator can disable 2FA on the Primary Administrator account.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		if ( $is_self && class_exists( 'Two_FA_Khalaf_Settings' ) && ! Two_FA_Khalaf_Settings::is_primary_admin( $current_uid ) ) {
			wp_die(
				esc_html__( 'Only the Primary Administrator can disable 2FA directly on their own account. Please submit a deactivation request.', 'khalaf-mobile-authenticator-2fa' ),
				esc_html__( 'Access Denied', 'khalaf-mobile-authenticator-2fa' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		Two_FA_Khalaf_Core::disable( $user_id );

		// Notify the account owner when someone ELSE disabled their 2FA, so
		// a compromised admin can't silently strip this protection.
		if ( ! $is_self ) {
			self::notify_2fa_disabled_by_admin( $user_id, $current_uid );
		}

		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			Two_FA_Khalaf_Settings::delete_deactivation_request( $user_id );
		}

		if ( $is_self ) {
			self::set_flash( $user_id, array( 'notice' => __( '2FA has been disabled for your account.', 'khalaf-mobile-authenticator-2fa' ) ) );
		} else {
			$target = get_userdata( $user_id );
			self::set_flash(
				$current_uid,
				array(
					'notice' => sprintf(
						/* translators: %s: user display name */
						__( '2FA has been disabled for %s.', 'khalaf-mobile-authenticator-2fa' ),
						$target ? $target->display_name : '#' . $user_id
					),
				)
			);
		}
		self::redirect_to_2fa_page( $user_id );
	}

	/**
	 * Handle user's submission to request 2FA deactivation.
	 */
	public static function handle_request_disable() {
		$user_id = self::get_posted_user_id_for_self_only_action();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'You can only request 2FA deactivation for your own account.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_request_disable_' . $user_id, 'two_fa_khalaf_nonce' );

		$reason = isset( $_POST['two_fa_disable_reason'] )
			? sanitize_textarea_field( wp_unslash( $_POST['two_fa_disable_reason'] ) )
			: '';

		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			Two_FA_Khalaf_Settings::add_deactivation_request( $user_id, $reason );
			self::set_flash( $user_id, array( 'notice' => __( 'Your 2FA deactivation request has been submitted to the Primary Administrator for review.', 'khalaf-mobile-authenticator-2fa' ) ) );
		}

		self::redirect_to_2fa_page( $user_id );
	}

	/**
	 * Handle user cancelling their pending 2FA deactivation request.
	 */
	public static function handle_cancel_disable_request() {
		$user_id = self::get_posted_user_id_for_self_only_action();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'Invalid request.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_cancel_disable_request_' . $user_id, 'two_fa_khalaf_nonce' );

		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			Two_FA_Khalaf_Settings::delete_deactivation_request( $user_id );
			self::set_flash( $user_id, array( 'notice' => __( 'Your 2FA deactivation request has been cancelled.', 'khalaf-mobile-authenticator-2fa' ) ) );
		}

		self::redirect_to_2fa_page( $user_id );
	}

	/** Handle Regen Backup Codes form. Owner-only — see class docblock. */
	public static function handle_regen_backup() {
		$user_id = self::get_posted_user_id_for_self_only_action();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'You can only regenerate backup codes for your own account.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		if ( class_exists( 'Two_FA_Khalaf_Settings' ) && '1' !== (string) Two_FA_Khalaf_Settings::get_option( 'allow_backup_codes', '1' ) ) {
			wp_die( esc_html__( 'Backup codes generation is disabled by the administrator.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_regen_' . $user_id, 'two_fa_khalaf_nonce' );
		if ( Two_FA_Khalaf_Core::is_enabled( $user_id ) ) {
			$codes = Two_FA_Khalaf_Core::generate_backup_codes( $user_id );
			self::set_flash( $user_id, array( 'backup_codes' => $codes ) );
		}
		self::redirect_to_2fa_page( $user_id );
	}

	/** Handle Send to Email form — emails backup codes via wp_mail(). Owner-only — see class docblock. */
	public static function handle_email_codes() {
		$user_id = self::get_posted_user_id_for_self_only_action();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'You can only email backup codes for your own account.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		if ( class_exists( 'Two_FA_Khalaf_Settings' ) && '1' !== (string) Two_FA_Khalaf_Settings::get_option( 'allow_email_codes', '1' ) ) {
			wp_die( esc_html__( 'Email delivery of backup codes is disabled by the administrator.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		check_admin_referer( 'two_fa_khalaf_email_' . $user_id, 'two_fa_khalaf_nonce' );

		// Retrieve codes from the short-lived transient (set when codes were displayed).
		$codes = get_transient( 'two_fa_khalaf_email_codes_' . $user_id );

		if ( empty( $codes ) || ! is_array( $codes ) ) {
			self::set_flash(
				$user_id,
				array( 'error' => __( 'Backup codes have expired. Please regenerate a new set.', 'khalaf-mobile-authenticator-2fa' ) )
			);
			self::redirect_to_2fa_page( $user_id );
		}

		$user      = get_userdata( $user_id );
		$site_name = get_bloginfo( 'name' );
		$to        = $user->user_email;

		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your 2FA Backup Codes', 'khalaf-mobile-authenticator-2fa' ), $site_name );

		// Build the email body.
		$body  = sprintf(
			/* translators: %s: site name */
			__( 'Your two-factor authentication backup codes for %s:', 'khalaf-mobile-authenticator-2fa' ),
			$site_name
		) . "\n\n";

		foreach ( $codes as $i => $code ) {
			$body .= ( $i + 1 ) . '. ' . $code . "\n";
		}

		$body .= "\n" . str_repeat( '-', 40 ) . "\n";
		$body .= __( 'Each code can only be used once.', 'khalaf-mobile-authenticator-2fa' ) . "\n";
		$body .= __( 'Store these codes in a safe place and do not share them.', 'khalaf-mobile-authenticator-2fa' ) . "\n";
		$body .= str_repeat( '-', 40 ) . "\n";
		$body .= sprintf(
			/* translators: %s: site URL */
			__( 'Sent from: %s', 'khalaf-mobile-authenticator-2fa' ),
			home_url()
		);

		$sent = wp_mail( $to, $subject, $body );

		// Consume the transient regardless of result.
		delete_transient( 'two_fa_khalaf_email_codes_' . $user_id );

		if ( $sent ) {
			self::set_flash(
				$user_id,
				array(
					'notice' => sprintf(
						/* translators: %s: email address */
						__( 'Backup codes sent to %s.', 'khalaf-mobile-authenticator-2fa' ),
						$to
					),
				)
			);
		} else {
			self::set_flash(
				$user_id,
				array( 'error' => __( 'Failed to send email. Please download the codes instead.', 'khalaf-mobile-authenticator-2fa' ) )
			);
		}

		self::redirect_to_2fa_page( $user_id );
	}

	// -------------------------------------------------------------------------
	// Helpers
	// -------------------------------------------------------------------------

	/**
	 * Get target user ID from GET (for page display) or current user as fallback.
	 *
	 * Note: this only gates whether the *page* can be viewed at all
	 * (status + recovery disable). It does NOT by itself authorize the
	 * secret-revealing actions — see get_posted_user_id_for_self_only_action().
	 *
	 * @return int|false
	 */
	private static function get_target_user_id() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display param; no data modification.
		$user_id = isset( $_GET['user_id'] ) ? absint( wp_unslash( $_GET['user_id'] ) ) : get_current_user_id();

		if ( ! $user_id || ! current_user_can( 'edit_user', $user_id ) ) {
			return false;
		}

		return $user_id;
	}

	/**
	 * Get target user ID from POST and verify capabilities, for actions
	 * that are safe for an admin to perform on someone else's account
	 * (currently only: disable).
	 *
	 * @return int|false
	 */
	private static function get_posted_user_id() {
		if ( ! is_user_logged_in() ) {
			return false;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified by each calling handler (check_admin_referer) before calling get_authorized_target_user_id().
		$user_id = isset( $_POST['two_fa_khalaf_user_id'] ) ? absint( wp_unslash( $_POST['two_fa_khalaf_user_id'] ) ) : 0;
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( ! $user_id || ! current_user_can( 'edit_user', $user_id ) ) {
			return false;
		}

		return $user_id;
	}

	/**
	 * Get target user ID from POST for actions that reveal secret material
	 * (enable, regenerate backup codes, email backup codes). These are
	 * restricted to the account owner ONLY, regardless of `edit_user`
	 * capability, so no one else can obtain a working credential for the
	 * account. See class docblock for rationale.
	 *
	 * @return int|false
	 */
	private static function get_posted_user_id_for_self_only_action() {
		$user_id = self::get_posted_user_id();

		if ( ! $user_id || $user_id !== get_current_user_id() ) {
			return false;
		}

		return $user_id;
	}

	/**
	 * Email the account owner when someone OTHER than themselves disables
	 * their 2FA (admin account-recovery, or an approved deactivation
	 * request). Without this, a compromised Primary Admin account could
	 * silently strip 2FA from any account with no trace visible to the
	 * affected user.
	 *
	 * @param int $user_id  Account whose 2FA was disabled.
	 * @param int $actor_id User who performed the action.
	 */
	public static function notify_2fa_disabled_by_admin( $user_id, $actor_id ) {
		$user  = get_userdata( $user_id );
		$actor = get_userdata( $actor_id );
		if ( ! $user || ! $actor ) {
			return;
		}

		$site_name = get_bloginfo( 'name' );

		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Two-factor authentication was disabled on your account', 'khalaf-mobile-authenticator-2fa' ), $site_name );

		$body = sprintf(
			/* translators: 1: actor display name, 2: date/time, 3: site name */
			__( "Two-factor authentication on your account was disabled by %1\$s on %2\$s.\n\nIf you did not expect this, please contact your site administrator immediately.\n\n— %3\$s", 'khalaf-mobile-authenticator-2fa' ),
			$actor->display_name,
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
			$site_name
		);

		wp_mail( $user->user_email, $subject, $body );
	}

	/**
	 * Store a flash message (max 120 seconds).
	 *
	 * @param int   $user_id User ID.
	 * @param array $data    Flash data.
	 */
	private static function set_flash( $user_id, $data ) {
		set_transient( 'two_fa_khalaf_flash_' . $user_id, $data, 120 );
	}

	/**
	 * Redirect back to the dedicated 2FA page and exit.
	 *
	 * @param int $user_id User ID.
	 */
	private static function redirect_to_2fa_page( $user_id ) {
		wp_safe_redirect( self::page_url( $user_id ) );
		exit;
	}
}
