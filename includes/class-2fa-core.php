<?php
/**
 * Core 2FA Logic — secret management, backup codes, session tokens.
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Two_FA_Khalaf_Core
 *
 * Responsible for:
 * - Storing / retrieving TOTP secrets in user_meta.
 * - Generating and validating backup codes.
 * - Managing interim session tokens between password and OTP steps.
 */
class Two_FA_Khalaf_Core {

	// User meta keys.
	const META_SECRET         = '_two_fa_khalaf_secret';
	const META_ENABLED        = '_two_fa_khalaf_enabled';
	const META_BACKUP_CODES   = '_two_fa_khalaf_backup_codes';

	// Transient prefix for interim session tokens.
	const TRANSIENT_PREFIX    = 'two_fa_khalaf_session_';

	// Transient prefix for failed-attempt / lockout tracking.
	const ATTEMPTS_PREFIX     = 'two_fa_khalaf_attempts_';

	// Number of backup codes to generate.
	const BACKUP_CODE_COUNT   = 8;

	// Session token TTL in seconds (10 minutes).
	const SESSION_TTL         = 600;

	// Max failed OTP attempts before lockout.
	const MAX_ATTEMPTS        = 3;

	// Lockout duration in seconds (5 minutes).
	const LOCKOUT_SECONDS     = 300;

	// Transient prefix for Email OTP.
	const EMAIL_OTP_PREFIX      = 'two_fa_khalaf_email_otp_';

	// Transient prefix for Email OTP resend cooldown.
	const EMAIL_COOLDOWN_PREFIX = 'two_fa_khalaf_email_cd_';

	// Email OTP TTL in seconds (5 minutes).
	const EMAIL_OTP_TTL         = 300;

	// Email resend cooldown in seconds (60 seconds).
	const EMAIL_COOLDOWN_TTL    = 60;

	// -------------------------------------------------------------------------
	// 2FA Status
	// -------------------------------------------------------------------------

	/**
	 * Check whether 2FA is enabled for a user.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	public static function is_enabled( $user_id ) {
		return '1' === get_user_meta( $user_id, self::META_ENABLED, true );
	}

	// -------------------------------------------------------------------------
	// Secret Management
	// -------------------------------------------------------------------------

	/**
	 * Get (or generate-and-store) a pending TOTP secret for a user.
	 *
	 * The secret is stored only after the user verifies the first OTP.
	 * Until then we keep it in a transient keyed to the user.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string Base32 secret.
	 */
	public static function get_pending_secret( $user_id ) {
		$transient_key = 'two_fa_khalaf_pending_' . $user_id;
		$secret        = get_transient( $transient_key );

		if ( ! $secret ) {
			$secret = Two_FA_Khalaf_TOTP::generate_secret();
			set_transient( $transient_key, $secret, 15 * MINUTE_IN_SECONDS );
		}

		return $secret;
	}

	/**
	 * Delete the pending secret transient.
	 *
	 * @param int $user_id WordPress user ID.
	 */
	public static function clear_pending_secret( $user_id ) {
		delete_transient( 'two_fa_khalaf_pending_' . $user_id );
	}

	/**
	 * Enable 2FA for a user — persist secret and generate backup codes.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $secret  Base32 TOTP secret to store.
	 * @return string[] Array of plain-text backup codes (shown once).
	 */
	public static function enable( $user_id, $secret ) {
		update_user_meta( $user_id, self::META_SECRET, $secret );
		update_user_meta( $user_id, self::META_ENABLED, '1' );

		$allow_backup = class_exists( 'Two_FA_Khalaf_Settings' )
			? '1' === (string) Two_FA_Khalaf_Settings::get_option( 'allow_backup_codes', '1' )
			: true;

		$plain_codes = $allow_backup ? self::generate_backup_codes( $user_id ) : array();
		self::clear_pending_secret( $user_id );
		self::clear_attempts( $user_id );

		// Revoke existing application passwords to close any pre-existing backdoors.
		if ( class_exists( 'WP_Application_Passwords' ) ) {
			WP_Application_Passwords::delete_all_application_passwords( $user_id );
		}

		return $plain_codes;
	}

	/**
	 * Disable 2FA for a user and remove all associated meta.
	 *
	 * @param int $user_id WordPress user ID.
	 */
	public static function disable( $user_id ) {
		delete_user_meta( $user_id, self::META_SECRET );
		delete_user_meta( $user_id, self::META_ENABLED );
		delete_user_meta( $user_id, self::META_BACKUP_CODES );
		delete_user_meta( $user_id, '_two_fa_khalaf_last_totp_step' );
		self::clear_pending_secret( $user_id );
		self::clear_attempts( $user_id );
	}

	/**
	 * Get the stored TOTP secret for a user.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string|false Secret or false.
	 */
	public static function get_secret( $user_id ) {
		return get_user_meta( $user_id, self::META_SECRET, true );
	}

	// -------------------------------------------------------------------------
	// OTP Verification
	// -------------------------------------------------------------------------

	/**
	 * Verify a TOTP code or a backup code for a user.
	 *
	 * Enforces a lockout after repeated failed attempts to slow down brute-force
	 * guessing of the 6-digit code.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $code    6-digit TOTP or backup code.
	 * @return bool True if valid.
	 */
	public static function verify_code( $user_id, $code ) {
		if ( self::is_locked_out( $user_id ) ) {
			return false;
		}

		$code = sanitize_text_field( wp_unslash( $code ) );

		// Try TOTP first (with replay protection), then backup codes, then email OTP.
		$secret     = self::get_secret( $user_id );
		$totp_valid = false;
		if ( $secret && Two_FA_Khalaf_TOTP::verify( $secret, $code, $matched_step ) ) {
			$last_step = (int) get_user_meta( $user_id, '_two_fa_khalaf_last_totp_step', true );
			if ( null !== $matched_step && $matched_step > $last_step ) {
				update_user_meta( $user_id, '_two_fa_khalaf_last_totp_step', $matched_step );
				$totp_valid = true;
			}
		}

		$valid = $totp_valid
			|| self::consume_backup_code( $user_id, $code )
			|| self::verify_email_otp( $user_id, $code );

		if ( $valid ) {
			self::clear_attempts( $user_id );
		} else {
			self::register_failed_attempt( $user_id );
			// Introduce a gentle safety throttle delay (250ms) on failed attempts
			// to disrupt automated brute-force scripts even when custom lockout is disabled.
			usleep( 250000 );
		}

		return $valid;
	}

	/**
	 * Verify a code during the "enable 2FA" setup flow (secret not yet persisted).
	 *
	 * Shares the same lockout tracking as verify_code() so the setup wizard
	 * can't be used to brute-force a pending secret either.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $secret  Pending Base32 secret.
	 * @param string $otp     6-digit OTP from the user.
	 * @return bool True if valid.
	 */
	public static function verify_setup_code( $user_id, $secret, $otp ) {
		if ( self::is_locked_out( $user_id ) ) {
			return false;
		}

		$valid = Two_FA_Khalaf_TOTP::verify( $secret, $otp, $matched_step );

		if ( $valid ) {
			if ( null !== $matched_step ) {
				update_user_meta( $user_id, '_two_fa_khalaf_last_totp_step', $matched_step );
			}
			self::clear_attempts( $user_id );
		} else {
			self::register_failed_attempt( $user_id );
			usleep( 250000 );
		}

		return $valid;
	}

	// -------------------------------------------------------------------------
	// Attempt / Lockout Tracking
	// -------------------------------------------------------------------------

	/**
	 * Whether rate limiting / brute-force lockout is active.
	 *
	 * @return bool
	 */
	public static function is_rate_limiting_enabled() {
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			return Two_FA_Khalaf_Settings::is_rate_limiting_enabled();
		}
		return true;
	}

	/**
	 * Whether a user is currently locked out of OTP verification.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	public static function is_locked_out( $user_id ) {
		if ( ! self::is_rate_limiting_enabled() ) {
			return false;
		}

		$data = get_transient( self::ATTEMPTS_PREFIX . $user_id );
		return is_array( $data ) && ! empty( $data['locked_until'] ) && $data['locked_until'] > time();
	}

	/**
	 * Seconds remaining until a locked-out user can try again.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return int Seconds remaining, or 0 if not locked out.
	 */
	public static function get_lockout_remaining( $user_id ) {
		if ( ! self::is_rate_limiting_enabled() ) {
			return 0;
		}

		$data = get_transient( self::ATTEMPTS_PREFIX . $user_id );
		if ( is_array( $data ) && ! empty( $data['locked_until'] ) ) {
			return max( 0, $data['locked_until'] - time() );
		}
		return 0;
	}

	/**
	 * Get configured maximum failed OTP attempts before lockout.
	 *
	 * @return int
	 */
	public static function get_max_attempts() {
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			return (int) Two_FA_Khalaf_Settings::get_option( 'max_attempts', self::MAX_ATTEMPTS );
		}
		return self::MAX_ATTEMPTS;
	}

	/**
	 * Get configured lockout duration in seconds.
	 *
	 * @return int
	 */
	public static function get_lockout_duration() {
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			$minutes = (int) Two_FA_Khalaf_Settings::get_option( 'lockout_minutes', 5 );
			return max( 60, $minutes * 60 );
		}
		return self::LOCKOUT_SECONDS;
	}

	/**
	 * Record a failed OTP attempt and lock the user out if the threshold is hit.
	 *
	 * The counting window is fixed at the FIRST failed attempt and never
	 * renewed by later ones. If every failed attempt instead reset the
	 * transient's full TTL, an attacker pacing guesses further apart than
	 * $lockout_seconds could keep the counter perpetually below the
	 * threshold and never trigger a lockout.
	 *
	 * @param int $user_id WordPress user ID.
	 */
	private static function register_failed_attempt( $user_id ) {
		if ( ! self::is_rate_limiting_enabled() ) {
			return;
		}

		$key             = self::ATTEMPTS_PREFIX . $user_id;
		$data            = get_transient( $key );
		$max_attempts    = self::get_max_attempts();
		$lockout_seconds = self::get_lockout_duration();
		$now             = time();

		if ( ! is_array( $data ) || empty( $data['window_expires'] ) || $now >= (int) $data['window_expires'] ) {
			// First failed attempt in a fresh window — starts the clock.
			$data = array(
				'count'          => 0,
				'locked_until'   => 0,
				'window_expires' => $now + $lockout_seconds,
			);
		}

		++$data['count'];
		$remaining_ttl = max( 1, (int) $data['window_expires'] - $now );

		if ( $data['count'] >= $max_attempts ) {
			$data['locked_until']   = $now + $lockout_seconds;
			$data['count']          = 0;
			$data['window_expires'] = $now + $lockout_seconds;
			// The lockout itself needs a full fresh TTL to cover its duration.
			$remaining_ttl = $lockout_seconds;
		}

		set_transient( $key, $data, $remaining_ttl );
	}

	/**
	 * Clear failed-attempt tracking for a user (called on successful verification).
	 *
	 * @param int $user_id WordPress user ID.
	 */
	private static function clear_attempts( $user_id ) {
		delete_transient( self::ATTEMPTS_PREFIX . $user_id );
	}

	// -------------------------------------------------------------------------
	// Backup Codes
	// -------------------------------------------------------------------------

	/**
	 * Generate fresh backup codes for a user.
	 *
	 * Each code is stored as a slow-hashing password hash (via wp_hash_password / bcrypt)
	 * so plain text is never persisted, and offline dictionary/brute-force attacks against
	 * a leaked database are computationally infeasible.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string[] Plain-text codes (show once to user).
	 */
	public static function generate_backup_codes( $user_id ) {
		$plain_codes  = array();
		$hashed_codes = array();

		for ( $i = 0; $i < self::BACKUP_CODE_COUNT; $i++ ) {
			// 5-character groups joined by dash for readability: XXXXX-XXXXX (40-bit entropy).
			$code           = strtoupper( bin2hex( random_bytes( 5 ) ) );
			$formatted      = substr( $code, 0, 5 ) . '-' . substr( $code, 5, 5 );
			$plain_codes[]  = $formatted;
			$raw_code       = strtoupper( str_replace( '-', '', $formatted ) );
			$hashed_codes[] = wp_hash_password( $raw_code );
		}

		update_user_meta( $user_id, self::META_BACKUP_CODES, wp_json_encode( $hashed_codes ) );

		return $plain_codes;
	}

	/**
	 * Attempt to consume a backup code (one-time use).
	 *
	 * Compares against bcrypt/phpass password hash (wp_check_password) and supports
	 * legacy wp_hash() for seamless backward compatibility.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $code    User-supplied code (with or without dash).
	 * @return bool True if the code was valid and is now consumed.
	 */
	private static function consume_backup_code( $user_id, $code ) {
		$stored_json  = get_user_meta( $user_id, self::META_BACKUP_CODES, true );
		$hashed_codes = $stored_json ? json_decode( $stored_json, true ) : array();

		if ( empty( $hashed_codes ) ) {
			return false;
		}

		// Normalize input: uppercase, remove dashes/spaces.
		$normalized = strtoupper( preg_replace( '/[\-\s]/', '', $code ) );

		foreach ( $hashed_codes as $index => $stored_hash ) {
			if ( wp_check_password( $normalized, $stored_hash ) ) {
				// Remove consumed code.
				unset( $hashed_codes[ $index ] );
				update_user_meta( $user_id, self::META_BACKUP_CODES, wp_json_encode( array_values( $hashed_codes ) ) );
				return true;
			}
		}

		return false;
	}

	/**
	 * Count remaining backup codes.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return int
	 */
	public static function remaining_backup_codes( $user_id ) {
		$stored_json  = get_user_meta( $user_id, self::META_BACKUP_CODES, true );
		$hashed_codes = $stored_json ? json_decode( $stored_json, true ) : array();
		return count( $hashed_codes );
	}

	// -------------------------------------------------------------------------
	// Session Token (interim state between password and OTP steps)
	// -------------------------------------------------------------------------

	/**
	 * Create an interim session token for a user after password verification.
	 *
	 * Stored under a key derived from the user ID (not the token itself), so
	 * repeated login attempts for the same user overwrite one transient row
	 * instead of each attempt leaving behind a new orphaned row that only
	 * gets swept up whenever WP-Cron next runs. The random token is still
	 * what actually authorizes the OTP step; the user ID is only used to
	 * locate the row, and the token is compared with hash_equals().
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string Token to embed in hidden field / URL.
	 */
	public static function create_session_token( $user_id ) {
		$token = bin2hex( random_bytes( 32 ) );
		set_transient( self::TRANSIENT_PREFIX . $user_id, $token, self::SESSION_TTL );
		return $token;
	}

	/**
	 * Validate a session token for a given user ID.
	 *
	 * @param int    $user_id WordPress user ID the token claims to belong to.
	 * @param string $token   Token from hidden field / URL.
	 * @return int|false User ID or false.
	 */
	public static function validate_session_token( $user_id, $token ) {
		$user_id = (int) $user_id;

		if ( ! $user_id || empty( $token ) || ! ctype_xdigit( $token ) || 64 !== strlen( $token ) ) {
			return false;
		}

		$stored_token = get_transient( self::TRANSIENT_PREFIX . $user_id );

		if ( ! $stored_token || ! hash_equals( (string) $stored_token, $token ) ) {
			return false;
		}

		return $user_id;
	}

	/**
	 * Delete a session token after use.
	 *
	 * @param int $user_id WordPress user ID whose session token to delete.
	 */
	public static function delete_session_token( $user_id ) {
		delete_transient( self::TRANSIENT_PREFIX . (int) $user_id );
	}

	// -------------------------------------------------------------------------
	// Email OTP Fallback
	// -------------------------------------------------------------------------

	/**
	 * Check whether Email OTP fallback is enabled in settings.
	 *
	 * @return bool
	 */
	public static function is_email_otp_enabled() {
		if ( class_exists( 'Two_FA_Khalaf_Settings' ) ) {
			return '1' === (string) Two_FA_Khalaf_Settings::get_option( 'allow_email_otp', '1' );
		}
		return true;
	}

	/**
	 * Check whether user is allowed to request another email OTP (cooldown).
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	public static function can_resend_email_otp( $user_id ) {
		return false === get_transient( self::EMAIL_COOLDOWN_PREFIX . (int) $user_id );
	}

	/**
	 * Get seconds remaining until user can request another email OTP.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return int Seconds remaining, or 0 if cooldown expired.
	 */
	public static function get_email_resend_remaining( $user_id ) {
		$expires_at = (int) get_option( '_transient_timeout_' . self::EMAIL_COOLDOWN_PREFIX . (int) $user_id );
		return $expires_at ? max( 0, $expires_at - time() ) : 0;
	}

	/**
	 * Generate, hash, store, and email a 6-digit verification code.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return true|WP_Error True on success, WP_Error on failure.
	 */
	public static function send_email_otp( $user_id ) {
		$user_id = (int) $user_id;

		if ( ! self::is_email_otp_enabled() ) {
			return new WP_Error( 'disabled', __( 'Email verification code is currently disabled.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		if ( ! self::can_resend_email_otp( $user_id ) ) {
			return new WP_Error( 'cooldown', __( 'Please wait before requesting another email code.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		$user = get_userdata( $user_id );
		if ( ! $user || empty( $user->user_email ) ) {
			return new WP_Error( 'no_email', __( 'No email address found for this account.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		// Generate cryptographically secure 6-digit numeric OTP.
		$otp = (string) wp_rand( 100000, 999999 );

		// Hash with wp_hash before storing in transient.
		$hashed = wp_hash( $otp );
		set_transient( self::EMAIL_OTP_PREFIX . $user_id, $hashed, self::EMAIL_OTP_TTL );

		// Enforce cooldown so users cannot spam wp_mail().
		set_transient( self::EMAIL_COOLDOWN_PREFIX . $user_id, 1, self::EMAIL_COOLDOWN_TTL );

		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your Login Verification Code', 'khalaf-mobile-authenticator-2fa' ), $site_name );

		/* translators: %s: user display name */
		$greeting = sprintf( __( 'Hello %s,', 'khalaf-mobile-authenticator-2fa' ), $user->display_name ? $user->display_name : $user->user_login );

		$body  = $greeting . "\r\n\r\n";
		$body .= __( 'A login attempt requires two-factor authentication verification.', 'khalaf-mobile-authenticator-2fa' ) . "\r\n\r\n";
		/* translators: %s: 6-digit verification code */
		$body .= sprintf( __( 'Your login verification code is: %s', 'khalaf-mobile-authenticator-2fa' ), $otp ) . "\r\n\r\n";
		$body .= __( 'This code will expire in 5 minutes and can only be used once.', 'khalaf-mobile-authenticator-2fa' ) . "\r\n";
		$body .= __( 'If you did not request this code, someone may have your password. Please change your password immediately.', 'khalaf-mobile-authenticator-2fa' ) . "\r\n\r\n";
		/* translators: %s: site URL */
		$body .= sprintf( __( 'Sent from: %s', 'khalaf-mobile-authenticator-2fa' ), home_url() ) . "\r\n";

		$sent = wp_mail( $user->user_email, $subject, $body );
		if ( ! $sent ) {
			return new WP_Error( 'mail_failed', __( 'Could not deliver email. Please verify mail configuration.', 'khalaf-mobile-authenticator-2fa' ) );
		}

		return true;
	}

	/**
	 * Verify an Email OTP for a user.
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $code    User-supplied code.
	 * @return bool True if valid.
	 */
	public static function verify_email_otp( $user_id, $code ) {
		if ( ! self::is_email_otp_enabled() ) {
			return false;
		}

		$user_id    = (int) $user_id;
		$clean_code = preg_replace( '/\s+/', '', (string) $code );

		if ( 6 !== strlen( $clean_code ) || ! ctype_digit( $clean_code ) ) {
			return false;
		}

		$stored_hash = get_transient( self::EMAIL_OTP_PREFIX . $user_id );
		if ( ! $stored_hash ) {
			return false;
		}

		$input_hash = wp_hash( $clean_code );
		if ( hash_equals( (string) $stored_hash, $input_hash ) ) {
			// One-time use: delete transient immediately upon successful verification.
			delete_transient( self::EMAIL_OTP_PREFIX . $user_id );
			return true;
		}

		return false;
	}

	/**
	 * Return a masked version of the user's email address for display (e.g. ah***@gmail.com).
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string Masked email address.
	 */
	public static function get_masked_email( $user_id ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || empty( $user->user_email ) ) {
			return '';
		}

		$email = $user->user_email;
		$parts = explode( '@', $email );
		if ( 2 !== count( $parts ) ) {
			return $email;
		}

		$name   = $parts[0];
		$domain = $parts[1];
		$len    = strlen( $name );

		if ( $len <= 2 ) {
			$masked = substr( $name, 0, 1 ) . '*';
		} else {
			$masked = substr( $name, 0, 2 ) . str_repeat( '*', min( 4, $len - 2 ) );
		}

		return $masked . '@' . $domain;
	}
}
