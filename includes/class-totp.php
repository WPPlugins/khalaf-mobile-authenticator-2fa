<?php
/**
 * TOTP (Time-Based One-Time Password) Implementation — RFC 6238.
 *
 * Lightweight, dependency-free implementation.
 * Compatible with Google Authenticator, Authy, Microsoft Authenticator.
 *
 * @package Two_FA_Khalaf
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Two_FA_Khalaf_TOTP
 *
 * Handles TOTP secret generation and OTP verification.
 */
class Two_FA_Khalaf_TOTP {

	/**
	 * Base32 alphabet (RFC 4648).
	 */
	const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * OTP digits length.
	 */
	const OTP_DIGITS = 6;

	/**
	 * Time step in seconds.
	 */
	const TIME_STEP = 30;

	/**
	 * Allowed time drift in steps (1 step = 30s before/after).
	 */
	const ALLOWED_DRIFT = 1;

	/**
	 * Generate a cryptographically random Base32 secret.
	 *
	 * @param int $length Number of bytes before encoding (default 16 = 128-bit).
	 * @return string Base32-encoded secret.
	 */
	public static function generate_secret( $length = 16 ) {
		$random_bytes = random_bytes( $length );
		return self::base32_encode( $random_bytes );
	}

	/**
	 * Verify a user-supplied OTP against the secret.
	 *
	 * Checks current window ± ALLOWED_DRIFT steps to account for clock drift.
	 *
	 * @param string   $secret       Base32-encoded secret.
	 * @param string   $otp          6-digit OTP from the user.
	 * @param int|null $matched_step Optional. Populated with the accepted time-step counter on success.
	 * @return bool True if valid.
	 */
	public static function verify( $secret, $otp, &$matched_step = null ) {
		$matched_step = null;
		$otp          = preg_replace( '/\s+/', '', $otp );

		if ( ! ctype_digit( $otp ) || strlen( $otp ) !== self::OTP_DIGITS ) {
			return false;
		}

		$timestamp  = (int) floor( time() / self::TIME_STEP );
		$key_binary = self::base32_decode( $secret );

		if ( false === $key_binary ) {
			return false;
		}

		for ( $drift = - self::ALLOWED_DRIFT; $drift <= self::ALLOWED_DRIFT; $drift++ ) {
			$step     = $timestamp + $drift;
			$expected = self::generate_otp( $key_binary, $step );
			if ( hash_equals( $expected, $otp ) ) {
				$matched_step = $step;
				return true;
			}
		}

		return false;
	}

	/**
	 * Generate a TOTP OTP for a given key and timestamp counter.
	 *
	 * @param string $key_binary Raw binary key.
	 * @param int    $counter    Timestamp-derived counter.
	 * @return string Zero-padded OTP string.
	 */
	private static function generate_otp( $key_binary, $counter ) {
		// Pack counter as big-endian 64-bit integer.
		$time_bytes = pack( 'N*', 0 ) . pack( 'N*', $counter );

		// HMAC-SHA1.
		$hmac = hash_hmac( 'sha1', $time_bytes, $key_binary, true );

		// Dynamic truncation.
		$offset = ord( $hmac[19] ) & 0x0F;
		$code   = (
			( ( ord( $hmac[ $offset ] ) & 0x7F ) << 24 ) |
			( ( ord( $hmac[ $offset + 1 ] ) & 0xFF ) << 16 ) |
			( ( ord( $hmac[ $offset + 2 ] ) & 0xFF ) << 8 ) |
			( ord( $hmac[ $offset + 3 ] ) & 0xFF )
		);

		$otp = $code % ( 10 ** self::OTP_DIGITS );
		return str_pad( (string) $otp, self::OTP_DIGITS, '0', STR_PAD_LEFT );
	}

	/**
	 * Build the otpauth:// URI for QR code generation.
	 *
	 * @param string $secret      Base32 secret.
	 * @param string $user_email  User's email address.
	 * @param string $issuer      Site/app name.
	 * @return string otpauth URI.
	 */
	public static function get_otpauth_uri( $secret, $user_email, $issuer ) {
		return sprintf(
			'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
			rawurlencode( $issuer ),
			rawurlencode( $user_email ),
			rawurlencode( $secret ),
			rawurlencode( $issuer ),
			self::OTP_DIGITS,
			self::TIME_STEP
		);
	}

	// -------------------------------------------------------------------------
	// Base32 helpers
	// -------------------------------------------------------------------------

	/**
	 * Encode binary string to Base32.
	 *
	 * @param string $data Raw binary data.
	 * @return string Uppercase Base32 string.
	 */
	public static function base32_encode( $data ) {
		$chars  = self::BASE32_CHARS;
		$output = '';
		$len    = strlen( $data );
		$n      = 0;
		$bit_storage = 0;

		for ( $i = 0; $i < $len; $i++ ) {
			$bit_storage = ( $bit_storage << 8 ) | ord( $data[ $i ] );
			$n          += 8;

			while ( $n >= 5 ) {
				$n       -= 5;
				$output  .= $chars[ ( $bit_storage >> $n ) & 0x1F ];
			}
		}

		if ( $n > 0 ) {
			$output .= $chars[ ( $bit_storage << ( 5 - $n ) ) & 0x1F ];
		}

		// Pad to multiple of 8.
		while ( strlen( $output ) % 8 !== 0 ) {
			$output .= '=';
		}

		return $output;
	}

	/**
	 * Decode a Base32 string to binary.
	 *
	 * @param string $data Base32 string (upper or lower case).
	 * @return string|false Binary data or false on failure.
	 */
	public static function base32_decode( $data ) {
		$chars  = self::BASE32_CHARS;
		$data   = strtoupper( rtrim( $data, '=' ) );
		$output = '';
		$len    = strlen( $data );
		$n      = 0;
		$bit_storage = 0;

		for ( $i = 0; $i < $len; $i++ ) {
			$char_pos = strpos( $chars, $data[ $i ] );

			if ( false === $char_pos ) {
				return false;
			}

			$bit_storage = ( $bit_storage << 5 ) | $char_pos;
			$n          += 5;

			if ( $n >= 8 ) {
				$n       -= 8;
				$output  .= chr( ( $bit_storage >> $n ) & 0xFF );
			}
		}

		return $output;
	}
}
