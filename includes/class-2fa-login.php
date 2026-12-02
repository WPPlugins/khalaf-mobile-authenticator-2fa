<?php
/**
 * Login Flow — intercepts WP login and inserts the OTP verification step.
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Two_FA_Khalaf_Login
 *
 * Hooks into WordPress authentication to inject the 2FA OTP step.
 */
class Two_FA_Khalaf_Login {

	/**
	 * Cookie name for temporary encrypted interim login session.
	 */
	const COOKIE_NAME = 'two_fa_khalaf_session';

	/**
	 * Register hooks.
	 */
	public static function init() {
		// Intercept successful password authentication.
		add_filter( 'authenticate', array( __CLASS__, 'intercept_authentication' ), 30, 3 );

		// Handle OTP form submission.
		add_action( 'login_form_two_fa_khalaf', array( __CLASS__, 'handle_otp_page' ) );

		// Add OTP page to login flow.
		add_action( 'login_init', array( __CLASS__, 'maybe_show_otp_page' ) );

		// Enqueue scripts and styles for OTP login screen.
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'enqueue_login_assets' ) );

		// Clear interim login session cookie on logout.
		add_action( 'wp_logout', array( __CLASS__, 'clear_login_session_cookie' ) );

		// Redirect enforced users to setup page after login.
		add_filter( 'login_redirect', array( __CLASS__, 'handle_enforcement_redirect' ), 10, 3 );

		// Display persistent admin notice if 2FA is required for current user.
		add_action( 'admin_notices', array( __CLASS__, 'show_enforcement_notice' ) );

		// Strictly lock down the rest of WP admin until enforced 2FA is configured.
		add_action( 'admin_init', array( __CLASS__, 'enforce_admin_access_restriction' ) );

		// Block Application Passwords for users who have 2FA enabled or enforced.
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'filter_application_passwords_availability' ), 10, 2 );
	}

	/**
	 * Whether the current request is happening outside the interactive
	 * wp-login.php browser flow (REST, XML-RPC, WP-CLI, cron, etc.).
	 *
	 * wp_safe_redirect() + exit() only make sense for a browser hitting
	 * wp-login.php. Redirecting inside a REST/XML-RPC/cron request would
	 * corrupt the response instead of cleanly failing the request, and
	 * silently sending a redirect to an API client is confusing. In these
	 * contexts we instead return a WP_Error so the request fails cleanly.
	 *
	 * @return bool
	 */
	private static function is_non_interactive_context() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return true;
		}

		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}

		if ( wp_doing_ajax() || wp_doing_cron() ) {
			return true;
		}

		return false;
	}

	/**
	 * Intercept authentication after password is verified.
	 *
	 * If 2FA is enabled for the user, we:
	 * 1. Create a session token.
	 * 2. Redirect to the OTP step instead of completing login.
	 *
	 * In non-interactive contexts (REST API / Application Passwords,
	 * XML-RPC, WP-CLI, cron) we cannot show an OTP page, so we fail the
	 * authentication outright with a clear WP_Error instead of redirecting.
	 *
	 * @param WP_User|WP_Error|null $user     Authenticated user object.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function intercept_authentication( $user, $username, $password ) {
		// Only act on successful password authentication.
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		// Check global 2FA toggle.
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) && ! Two_FA_Khalaf_Settings::is_globally_enabled() ) {
			return $user;
		}

		$is_user_enabled = Two_FA_Khalaf_Core::is_enabled( $user->ID );
		$is_enforced     = class_exists( 'Two_FA_Khalaf_Settings' ) && Two_FA_Khalaf_Settings::is_enforced_for_user( $user->ID );

		// If 2FA is not enabled for this user:
		if ( ! $is_user_enabled ) {
			if ( $is_enforced ) {
				// Non-interactive requests cannot complete browser setup.
				if ( self::is_non_interactive_context() ) {
					return new WP_Error(
						'two_fa_khalaf_setup_required',
						esc_html__( 'Two-factor authentication is mandatory for your role. Please log in through the website to configure it.', 'khalaf-mobile-authenticator-2fa' )
					);
				}

				// Mark user to be redirected to the 2FA setup screen upon login.
				set_transient( 'two_fa_khalaf_enforce_prompt_' . $user->ID, '1', 120 );
			}
			return $user;
		}

		// Non-interactive callers (REST/Application Passwords, XML-RPC,
		// WP-CLI, cron) can't complete an OTP challenge in a browser —
		// fail cleanly instead of redirecting.
		if ( self::is_non_interactive_context() ) {
			return new WP_Error(
				'two_fa_khalaf_required',
				esc_html__( 'Two-factor authentication is enabled for this account. This authentication method does not support 2FA challenges; please log in through the website instead.', 'khalaf-mobile-authenticator-2fa' )
			);
		}

		// Create a session token and store in secure HttpOnly cookie.
		$token       = Two_FA_Khalaf_Core::create_session_token( $user->ID );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only redirect param; no data modification.
		$redirect_to = isset( $_REQUEST['redirect_to'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['redirect_to'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only flag.
		$rememberme  = isset( $_REQUEST['rememberme'] ) && in_array( sanitize_key( wp_unslash( $_REQUEST['rememberme'] ) ), array( '1', 'forever' ), true );

		self::set_login_session_cookie( $user->ID, $token, $redirect_to, $rememberme );

		// Clean redirect without exposing session token or user ID in the URL.
		$redirect = add_query_arg( 'action', 'two_fa_khalaf', wp_login_url() );

		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Store interim 2FA login session in an HMAC-signed HttpOnly cookie.
	 *
	 * Eliminates exposure of session tokens and user IDs in GET query strings,
	 * protecting them from server access logs, browser history, and Referer headers.
	 *
	 * @param int    $user_id     WordPress user ID.
	 * @param string $token       32-byte hex session token.
	 * @param string $redirect_to Optional redirect URL.
	 * @param bool   $rememberme  Optional rememberme flag.
	 */
	public static function set_login_session_cookie( $user_id, $token, $redirect_to = '', $rememberme = false ) {
		$payload = wp_json_encode(
			array(
				'uid'         => (int) $user_id,
				'token'       => (string) $token,
				'redirect_to' => (string) $redirect_to,
				'rememberme'  => $rememberme ? 1 : 0,
				'time'        => time(),
			)
		);

		$hmac         = hash_hmac( 'sha256', $payload, wp_salt( 'auth' ) );
		$cookie_value = base64_encode( $payload . ':::' . $hmac );

		$cookie_path   = defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/';
		$cookie_domain = defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '';

		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				$cookie_value,
				array(
					'expires'  => time() + Two_FA_Khalaf_Core::SESSION_TTL,
					'path'     => $cookie_path,
					'domain'   => $cookie_domain,
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}

		$_COOKIE[ self::COOKIE_NAME ] = $cookie_value;
	}

	/**
	 * Retrieve and verify the interim 2FA login session from the HttpOnly cookie.
	 *
	 * @return array|null Session array or null if missing/invalid/tampered.
	 */
	public static function get_login_session_cookie() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Cookie is verified cryptographically via HMAC and server-side transient.
		if ( empty( $_COOKIE[ self::COOKIE_NAME ] ) || ! is_string( $_COOKIE[ self::COOKIE_NAME ] ) ) {
			return null;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw cookie needed for base64 decode and cryptographic verification.
		$raw     = wp_unslash( $_COOKIE[ self::COOKIE_NAME ] );
		$decoded = base64_decode( $raw, true );
		if ( false === $decoded || false === strpos( $decoded, ':::' ) ) {
			return null;
		}

		$parts = explode( ':::', $decoded, 2 );
		if ( 2 !== count( $parts ) ) {
			return null;
		}

		$payload       = $parts[0];
		$received_hmac = $parts[1];
		$expected_hmac = hash_hmac( 'sha256', $payload, wp_salt( 'auth' ) );

		if ( ! hash_equals( $expected_hmac, $received_hmac ) ) {
			return null;
		}

		$data = json_decode( $payload, true );
		if ( ! is_array( $data ) || empty( $data['uid'] ) || empty( $data['token'] ) ) {
			return null;
		}

		return $data;
	}

	/**
	 * Clear the interim 2FA login session cookie.
	 */
	public static function clear_login_session_cookie() {
		$cookie_path   = defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/';
		$cookie_domain = defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '';

		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				'',
				array(
					'expires'  => time() - 3600,
					'path'     => $cookie_path,
					'domain'   => $cookie_domain,
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}

		unset( $_COOKIE[ self::COOKIE_NAME ] );
	}

	/**
	 * Enqueue styles and scripts for the 2FA OTP login step.
	 */
	public static function enqueue_login_assets() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only action check.
		$action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';
		if ( 'two_fa_khalaf' !== $action ) {
			return;
		}

		wp_enqueue_style( 'dashicons' );
		wp_enqueue_style(
			'two-fa-khalaf-login',
			TWO_FA_KHALAF_URL . 'assets/css/2fa-login.css',
			array( 'dashicons' ),
			TWO_FA_KHALAF_VERSION
		);

		// Determine if lockout script is needed.
		$session   = self::get_login_session_cookie();
		$is_locked = false;
		if ( $session && ! empty( $session['uid'] ) ) {
			$is_locked = Two_FA_Khalaf_Core::is_locked_out( (int) $session['uid'] );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only query arg check.
		$error_type = isset( $_GET['2fa_error'] ) ? sanitize_key( wp_unslash( $_GET['2fa_error'] ) ) : '';

		if ( $is_locked || 'locked' === $error_type ) {
			wp_enqueue_script(
				'two-fa-khalaf-login',
				TWO_FA_KHALAF_URL . 'assets/js/2fa-login.js',
				array(),
				TWO_FA_KHALAF_VERSION,
				true
			);

			wp_localize_script(
				'two-fa-khalaf-login',
				'twoFaLoginSettings',
				array(
					'reloadUrl' => esc_url_raw( remove_query_arg( '2fa_error' ) ),
					'retryText' => __( 'Try Again Now', 'khalaf-mobile-authenticator-2fa' ),
				)
			);
		}
	}

	/**
	 * Show the OTP entry page when action=two_fa_khalaf.
	 */
	public static function maybe_show_otp_page() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Action checked, not a state-changing form.
		$action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';

		if ( 'two_fa_khalaf' !== $action ) {
			return;
		}

		// No GET-parameter fallback here on purpose: the HMAC-signed HttpOnly
		// cookie exists specifically so the session token never appears in a
		// URL (server access logs, browser history, Referer headers). If the
		// cookie is missing, fail closed back to the login form rather than
		// reopening that exposure via $_GET.
		$session = self::get_login_session_cookie();

		if ( ! $session ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		$token       = $session['token'];
		$claimed_uid = (int) $session['uid'];
		$redirect_to = ! empty( $session['redirect_to'] ) ? esc_url_raw( $session['redirect_to'] ) : admin_url();
		$rememberme  = ! empty( $session['rememberme'] );

		$user_id = Two_FA_Khalaf_Core::validate_session_token( $claimed_uid, $token );

		if ( ! $user_id ) {
			self::clear_login_session_cookie();
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		self::render_otp_page( $token, $redirect_to, $rememberme, $user_id );
		exit;
	}

	/**
	 * Handle OTP form submission (POST to login page with action=two_fa_khalaf).
	 */
	public static function handle_otp_page() {
		$request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'POST' !== $request_method ) {
			return;
		}

		// Verify nonce.
		check_admin_referer( 'two_fa_khalaf_otp', 'two_fa_khalaf_nonce' );

		// Token/uid/redirect_to/rememberme all come from the HMAC-signed
		// cookie only — never from POST body values, which an attacker
		// could set arbitrarily. Only the OTP itself is read from POST.
		$session = self::get_login_session_cookie();
		if ( ! $session ) {
			wp_safe_redirect( add_query_arg( 'login', 'expired', wp_login_url() ) );
			exit;
		}

		$token       = $session['token'];
		$claimed_uid = (int) $session['uid'];
		$otp         = '';
		if ( isset( $_POST['two_fa_otp'] ) ) {
			$otp = sanitize_text_field( wp_unslash( $_POST['two_fa_otp'] ) );
		} elseif ( isset( $_POST['two_fa_khalaf_otp'] ) ) {
			$otp = sanitize_text_field( wp_unslash( $_POST['two_fa_khalaf_otp'] ) );
		}

		$user_id = Two_FA_Khalaf_Core::validate_session_token( $claimed_uid, $token );

		if ( ! $user_id ) {
			self::clear_login_session_cookie();
			wp_safe_redirect( add_query_arg( 'login', 'expired', wp_login_url() ) );
			exit;
		}

		$redirect_to = ! empty( $session['redirect_to'] ) ? esc_url_raw( $session['redirect_to'] ) : admin_url();
		$rememberme  = ! empty( $session['rememberme'] );

		// Check lockout before attempting verification or email send.
		if ( Two_FA_Khalaf_Core::is_locked_out( $user_id ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'action'    => 'two_fa_khalaf',
						'2fa_error' => 'locked',
					),
					wp_login_url()
				)
			);
			exit;
		}

		$email_action = isset( $_POST['two_fa_action'] ) ? sanitize_key( wp_unslash( $_POST['two_fa_action'] ) ) : '';

		// Handle Email OTP Fallback request.
		if ( 'send_email' === $email_action ) {
			if ( ! Two_FA_Khalaf_Core::is_email_otp_enabled() ) {
				wp_safe_redirect(
					add_query_arg(
						array(
							'action'    => 'two_fa_khalaf',
							'2fa_error' => 'email_disabled',
						),
						wp_login_url()
					)
				);
				exit;
			}

			if ( ! Two_FA_Khalaf_Core::can_resend_email_otp( $user_id ) ) {
				wp_safe_redirect(
					add_query_arg(
						array(
							'action'    => 'two_fa_khalaf',
							'2fa_error' => 'email_cooldown',
						),
						wp_login_url()
					)
				);
				exit;
			}

			$send_result = Two_FA_Khalaf_Core::send_email_otp( $user_id );
			if ( is_wp_error( $send_result ) ) {
				wp_safe_redirect(
					add_query_arg(
						array(
							'action'    => 'two_fa_khalaf',
							'2fa_error' => 'email_failed',
						),
						wp_login_url()
					)
				);
				exit;
			}

			wp_safe_redirect(
				add_query_arg(
					array(
						'action'  => 'two_fa_khalaf',
						'2fa_msg' => 'email_sent',
					),
					wp_login_url()
				)
			);
			exit;
		}

		if ( Two_FA_Khalaf_Core::verify_code( $user_id, $otp ) ) {
			// OTP is valid — consume token, clear interim cookie, and complete login.
			Two_FA_Khalaf_Core::delete_session_token( $user_id );
			self::clear_login_session_cookie();

			$user = get_user_by( 'id', $user_id );
			if ( $user ) {
				wp_set_auth_cookie( $user_id, $rememberme );
				do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Invoking WordPress core hook, not registering a custom one.
				wp_safe_redirect( $redirect_to ? $redirect_to : admin_url() );
				exit;
			}
		}

		// Invalid OTP — show error without leaking token in URL.
		$error_type = Two_FA_Khalaf_Core::is_locked_out( $user_id ) ? 'locked' : 'invalid';
		wp_safe_redirect(
			add_query_arg(
				array(
					'action'    => 'two_fa_khalaf',
					'2fa_error' => $error_type,
				),
				wp_login_url()
			)
		);
		exit;
	}

	/**
	 * Render the OTP entry page using the standard WP login layout.
	 *
	 * @param string $token       Session token.
	 * @param string $redirect_to Redirect URL after login.
	 * @param bool   $rememberme  Whether to set a persistent auth cookie.
	 * @param int    $user_id     User ID this OTP challenge belongs to.
	 */
	private static function render_otp_page( $token, $redirect_to, $rememberme, $user_id ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display-only flag.
		$error_type = isset( $_GET['2fa_error'] ) ? sanitize_key( wp_unslash( $_GET['2fa_error'] ) ) : '';

		// Catch the case where the user reloads the page directly while already locked out.
		$is_locked = Two_FA_Khalaf_Core::is_locked_out( $user_id );
		if ( '' === $error_type && $is_locked ) {
			$error_type = 'locked';
		}

		$wp_error = null;
		if ( ! $is_locked && $error_type && 'locked' !== $error_type ) {
			if ( 'email_failed' === $error_type ) {
				$wp_error = new WP_Error( 'email_failed', esc_html__( 'Failed to send the code to your email. Please try your authenticator app or backup code.', 'khalaf-mobile-authenticator-2fa' ) );
			} elseif ( 'email_cooldown' === $error_type ) {
				$wp_error = new WP_Error( 'email_cooldown', esc_html__( 'Please wait 60 seconds before requesting another email code.', 'khalaf-mobile-authenticator-2fa' ) );
			} elseif ( 'email_disabled' === $error_type ) {
				$wp_error = new WP_Error( 'email_disabled', esc_html__( 'Email code verification is not enabled.', 'khalaf-mobile-authenticator-2fa' ) );
			} else {
				$wp_error = new WP_Error( 'invalid_otp', esc_html__( 'Invalid code. Please try again.', 'khalaf-mobile-authenticator-2fa' ) );
			}
		}

		login_header(
			esc_html__( 'Two-Factor Authentication', 'khalaf-mobile-authenticator-2fa' ),
			'',
			$wp_error
		);

		// Show success message if email was sent.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice flag.
		$msg = isset( $_GET['2fa_msg'] ) ? sanitize_key( wp_unslash( $_GET['2fa_msg'] ) ) : '';
		if ( 'email_sent' === $msg ) {
			$masked  = Two_FA_Khalaf_Core::get_masked_email( $user_id );
			$message = sprintf(
				/* translators: %s: masked email address */
				esc_html__( 'A 6-digit verification code has been sent to %s. It is valid for 5 minutes.', 'khalaf-mobile-authenticator-2fa' ),
				'<strong>' . esc_html( $masked ) . '</strong>'
			);
			printf(
				'<p class="message two-fa-notice-success">%s</p>',
				wp_kses( $message, array( 'strong' => array() ) )
			);
		}
		?>

		<?php if ( $is_locked || 'locked' === $error_type ) :
			$remaining_sec = Two_FA_Khalaf_Core::get_lockout_remaining( $user_id );
			$minutes       = (int) floor( $remaining_sec / 60 );
			$seconds       = (int) ( $remaining_sec % 60 );
			$time_display  = sprintf( '%02d:%02d', $minutes, $seconds );
		?>
			<!-- Lockout Card: Form is hidden completely to prevent repeated attempts -->
			<div class="two-fa-lockout-box" id="two-fa-lockout-box">
				<div class="two-fa-lockout-icon-circle">
					<span class="dashicons dashicons-lock"></span>
				</div>
				<h3><?php esc_html_e( 'Too Many Failed Attempts', 'khalaf-mobile-authenticator-2fa' ); ?></h3>
				<p class="two-fa-lockout-subtext">
					<?php esc_html_e( 'Verification has been temporarily suspended to protect this account from brute-force attacks.', 'khalaf-mobile-authenticator-2fa' ); ?>
				</p>

				<div class="two-fa-lockout-timer-pill">
					<span class="dashicons dashicons-clock"></span>
					<span><?php esc_html_e( 'Please wait:', 'khalaf-mobile-authenticator-2fa' ); ?></span>
					<strong id="two-fa-countdown" data-remaining="<?php echo absint( $remaining_sec ); ?>"><?php echo esc_html( $time_display ); ?></strong>
				</div>

				<p class="two-fa-lockout-footer-note">
					<?php esc_html_e( 'The verification form has been locked. You can resume and enter your code once the countdown reaches zero.', 'khalaf-mobile-authenticator-2fa' ); ?>
				</p>

				<p class="two-fa-lockout-back">
					<a href="<?php echo esc_url( wp_login_url() ); ?>" class="button button-secondary">
						&larr; <?php esc_html_e( 'Back to Login', 'khalaf-mobile-authenticator-2fa' ); ?>
					</a>
				</p>
			</div>

		<?php else : ?>

			<!-- Normal Verification Form -->
			<form method="post" action="<?php echo esc_url( wp_login_url() ); ?>">
				<input type="hidden" name="action" value="two_fa_khalaf" />
				<?php wp_nonce_field( 'two_fa_khalaf_otp', 'two_fa_khalaf_nonce' ); ?>
				<?php // $token, $redirect_to and $rememberme are re-read from the signed cookie on submit — no need to echo them into the page. ?>

				<p class="two-fa-intro">
					<?php esc_html_e( 'Enter the 6-digit code from your authenticator app, or one of your backup codes.', 'khalaf-mobile-authenticator-2fa' ); ?>
				</p>

				<p>
					<label for="two_fa_otp"><?php esc_html_e( 'Authentication Code', 'khalaf-mobile-authenticator-2fa' ); ?></label>
					<input
						type="text"
						name="two_fa_otp"
						id="two_fa_otp"
						class="input"
						value=""
						size="20"
						autocomplete="one-time-code"
						inputmode="numeric"
						pattern="[0-9A-Za-z\-]{5,12}"
						autofocus
						required
						placeholder="123456"
					/>
				</p>

				<p class="submit">
					<input
						type="submit"
						name="wp-submit"
						id="wp-submit"
						class="button button-primary button-large"
						value="<?php esc_attr_e( 'Verify', 'khalaf-mobile-authenticator-2fa' ); ?>"
					/>
				</p>

				<?php if ( Two_FA_Khalaf_Core::is_email_otp_enabled() ) :
					$masked_email = Two_FA_Khalaf_Core::get_masked_email( $user_id );
					$can_resend   = Two_FA_Khalaf_Core::can_resend_email_otp( $user_id );
				?>
					<div class="two-fa-email-fallback-wrap">
						<hr class="two-fa-divider" />
						<p class="two-fa-fallback-text">
							<span class="dashicons dashicons-email-alt"></span>
							<?php esc_html_e( 'Lost access to your authenticator app?', 'khalaf-mobile-authenticator-2fa' ); ?>
						</p>
						<button
							type="submit"
							name="two_fa_action"
							value="send_email"
							class="button button-secondary two-fa-email-btn"
							formnovalidate
							<?php disabled( ! $can_resend ); ?>
						>
							<?php
							if ( $can_resend ) {
								/* translators: %s: masked email address */
								printf( esc_html__( 'Send Code to Email (%s)', 'khalaf-mobile-authenticator-2fa' ), esc_html( $masked_email ) );
							} else {
								$sec_left = Two_FA_Khalaf_Core::get_email_resend_remaining( $user_id );
								/* translators: %d: seconds remaining */
								printf( esc_html__( 'Resend code in %ds', 'khalaf-mobile-authenticator-2fa' ), absint( $sec_left ) );
							}
							?>
						</button>
					</div>
				<?php endif; ?>
			</form>

		<?php endif; ?>
		<?php
		login_footer();
	}

	/**
	 * Redirect users whose role requires 2FA directly to their setup page upon login.
	 *
	 * @param string           $redirect_to           Default redirect URL.
	 * @param string           $requested_redirect_to Requested redirect URL.
	 * @param WP_User|WP_Error $user                  Authenticated user object.
	 * @return string
	 */
	public static function handle_enforcement_redirect( $redirect_to, $requested_redirect_to, $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $redirect_to;
		}

		if ( get_transient( 'two_fa_khalaf_enforce_prompt_' . $user->ID ) ) {
			delete_transient( 'two_fa_khalaf_enforce_prompt_' . $user->ID );
			return admin_url( 'admin.php?page=two-fa-khalaf' );
		}

		return $redirect_to;
	}

	/**
	 * Display a prominent admin notice if 2FA is mandatory for the current user but not yet set up.
	 */
	public static function show_enforcement_notice() {
		if ( ! is_user_logged_in() ) {
			return;
		}

		$user_id = get_current_user_id();

		// If current user has supreme 2FA authority (Primary Admin or Co-Controller), notify them if there are pending deactivation requests.
		if ( current_user_can( 'manage_options' ) && class_exists( 'Two_FA_Khalaf_Settings' ) && Two_FA_Khalaf_Settings::has_supreme_authority( $user_id ) ) {
			$pending_requests = Two_FA_Khalaf_Settings::get_deactivation_requests();
			$req_count        = count( $pending_requests );
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only screen check.
			$curr_screen = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
			if ( $req_count > 0 && 'two-fa-khalaf-settings' !== $curr_screen ) {
				$settings_url = admin_url( 'admin.php?page=two-fa-khalaf-settings#tab-users' );
				?>
				<div class="notice notice-warning is-dismissible" style="border-left-color: #dba617; padding: 12px 16px;">
					<p style="font-size: 13.5px; margin: 0 0 6px;">
						<span class="dashicons dashicons-clipboard" style="vertical-align:text-bottom; color:#dba617;"></span>
						<strong>
							<?php
							/* translators: %d: Number of pending deactivation requests */
							echo esc_html( sprintf( _n( '2FA Security Notice: %d user has requested to disable two-factor authentication.', '2FA Security Notice: %d users have requested to disable two-factor authentication.', $req_count, 'khalaf-mobile-authenticator-2fa' ), $req_count ) );
							?>
						</strong>
					</p>
					<p style="margin: 0;">
						<a href="<?php echo esc_url( $settings_url ); ?>" class="button button-secondary">
							<?php esc_html_e( 'Review Requests in Settings →', 'khalaf-mobile-authenticator-2fa' ); ?>
						</a>
					</p>
				</div>
				<?php
			}
		}

		// Don't show if user already has 2FA enabled.
		if ( Two_FA_Khalaf_Core::is_enabled( $user_id ) ) {
			return;
		}

		// Don't show if policy does not mandate 2FA for this user.
		if ( ! class_exists( 'Two_FA_Khalaf_Settings' ) || ! Two_FA_Khalaf_Settings::is_enforced_for_user( $user_id ) ) {
			return;
		}

		// Don't show on 2FA setup screen or settings screen to avoid redundancy.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only screen check.
		$current_page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( in_array( $current_page, array( 'two-fa-khalaf', 'two-fa-khalaf-settings' ), true ) ) {
			return;
		}

		$setup_url = admin_url( 'admin.php?page=two-fa-khalaf' );
		?>
		<div class="notice notice-error two-fa-enforcement-banner" style="border-left: 4px solid #d63638; background: #fff; box-shadow: 0 1px 4px rgba(0,0,0,0.08); padding: 16px 20px; margin: 16px 0; display: flex; align-items: center; justify-content: space-between; gap: 20px; flex-wrap: wrap;">
			<div>
				<h3 style="margin: 0 0 6px; font-size: 15px; display: flex; align-items: center; gap: 8px; color: #1d2327;">
					<span class="dashicons dashicons-shield-alt" style="color: #d63638; font-size: 22px; width: 22px; height: 22px;"></span>
					<strong><?php esc_html_e( 'Action Required: Two-Factor Authentication is Mandatory', 'khalaf-mobile-authenticator-2fa' ); ?></strong>
				</h3>
				<p style="margin: 0; font-size: 13.5px; color: #50575e;">
					<?php esc_html_e( 'Your administrator requires you to configure two-factor authentication (2FA) on your account to safeguard website security. Please complete setup now.', 'khalaf-mobile-authenticator-2fa' ); ?>
				</p>
			</div>
			<div>
				<a href="<?php echo esc_url( $setup_url ); ?>" class="button button-primary button-hero" style="white-space: nowrap;">
					<?php esc_html_e( 'Configure 2FA Now →', 'khalaf-mobile-authenticator-2fa' ); ?>
				</a>
			</div>
		</div>
		<?php
	}

	/**
	 * Strictly enforce 2FA setup by blocking access to the rest of WP admin
	 * until the user configures 2FA for their account.
	 */
	public static function enforce_admin_access_restriction() {
		if ( wp_doing_ajax() || self::is_non_interactive_context() || ( defined( 'WP_SANDBOX_SCRAPING' ) && WP_SANDBOX_SCRAPING ) ) {
			return;
		}

		if ( ! is_user_logged_in() ) {
			return;
		}

		$user_id = get_current_user_id();

		// If 2FA is already enabled, allow normal access.
		if ( Two_FA_Khalaf_Core::is_enabled( $user_id ) ) {
			return;
		}

		// If policy does not enforce 2FA on this user, allow normal access.
		if ( ! class_exists( 'Two_FA_Khalaf_Settings' ) || ! Two_FA_Khalaf_Settings::is_enforced_for_user( $user_id ) ) {
			return;
		}

		// Never lock users with activate_plugins capability out of Plugins screen.
		if ( isset( $GLOBALS['pagenow'] ) && 'plugins.php' === $GLOBALS['pagenow'] && current_user_can( 'activate_plugins' ) ) {
			return;
		}

		// Allow the 2FA setup screen itself.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only page check.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( 'two-fa-khalaf' === $page ) {
			return;
		}

		// Allow administrators to access the 2FA settings & policy hub.
		if ( 'two-fa-khalaf-settings' === $page && current_user_can( 'manage_options' ) ) {
			return;
		}

		// Allow form submissions to admin-post.php for 2FA actions, saving settings, or logout.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Read-only routing check.
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		$allowed_actions = array(
			'two_fa_khalaf_enable',
			'two_fa_khalaf_disable',
			'two_fa_khalaf_regen_backup',
			'two_fa_khalaf_email_codes',
			'two_fa_khalaf_request_disable',
			'two_fa_khalaf_cancel_disable_request',
			'two_fa_khalaf_approve_disable_request',
			'two_fa_khalaf_reject_disable_request',
			'two_fa_khalaf_save_settings',
			'two_fa_khalaf_save_delegates',
			'two_fa_khalaf_transfer_primary',
			'logout',
		);
		if ( in_array( $action, $allowed_actions, true ) ) {
			return;
		}

		// Block all other wp-admin pages and redirect directly to the 2FA setup wizard.
		wp_safe_redirect( admin_url( 'admin.php?page=two-fa-khalaf' ) );
		exit;
	}

	/**
	 * Disable Application Passwords for users who have 2FA enabled or enforced.
	 *
	 * Eliminates REST API & XML-RPC bypasses via static application passwords
	 * for accounts protected by two-factor authentication.
	 *
	 * @param bool         $available Whether application passwords are available for this user.
	 * @param WP_User|null $user      Target user object.
	 * @return bool
	 */
	public static function filter_application_passwords_availability( $available, $user ) {
		if ( ! $available ) {
			return false;
		}

		if ( ! $user || ! ( $user instanceof WP_User ) ) {
			return $available;
		}

		// Check if setting is enabled.
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) && ! Two_FA_Khalaf_Settings::is_app_passwords_blocked() ) {
			return $available;
		}

		// Block if user has 2FA enabled.
		if ( Two_FA_Khalaf_Core::is_enabled( $user->ID ) ) {
			return false;
		}

		// Block if user is enforced to have 2FA.
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) && Two_FA_Khalaf_Settings::is_enforced_for_user( $user->ID ) ) {
			return false;
		}

		return $available;
	}
}
