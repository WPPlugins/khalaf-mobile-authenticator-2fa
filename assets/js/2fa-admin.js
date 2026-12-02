/**
 * 2FA Khalaf — Admin JS
 *
 * Runs on both:
 * - The dedicated personal 2FA setup page (admin.php?page=2fa-khalaf)
 * - The plugin settings hub (admin.php?page=2fa-khalaf-settings)
 *
 * Features:
 * - Pure JavaScript tab switcher with localStorage persistence (no PHP reload).
 * - Client-side QR code generation via bundled qrcode.js (no external API).
 * - Copy-to-clipboard for the manual entry secret key.
 * - Client-side .txt download for backup codes.
 */
/* global QRCode, twoFaKhalaf */

(function () {
	'use strict';

	document.addEventListener( 'DOMContentLoaded', function () {
		initTabNavigation();
		initQrCode();
		initCopyButtons();
		initDownloadButton();
		initBulkSelectButtons();
		initConfirmButtons();
		initEnforcementWarning();
	} );

	// ── Pure JavaScript Tabs with LocalStorage Persistence ───────────────────

	var STORAGE_KEY = 'two_fa_khalaf_active_tab';

	function initTabNavigation() {
		var navWrapper = document.querySelector( '.two-fa-tab-nav' );
		if ( ! navWrapper ) {
			return;
		}

		var tabLinks = navWrapper.querySelectorAll( '.nav-tab' );
		var tabPanes = document.querySelectorAll( '.two-fa-tab-pane' );

		function switchTab( targetId ) {
			var activeLink = null;

			tabLinks.forEach( function ( link ) {
				var tabId = link.getAttribute( 'data-tab' );
				if ( tabId === targetId ) {
					link.classList.add( 'nav-tab-active' );
					link.setAttribute( 'aria-selected', 'true' );
					activeLink = link;
				} else {
					link.classList.remove( 'nav-tab-active' );
					link.setAttribute( 'aria-selected', 'false' );
				}
			} );

			tabPanes.forEach( function ( pane ) {
				if ( pane.id === targetId ) {
					pane.style.display = 'block';
					pane.classList.add( 'two-fa-tab-pane--active' );
				} else {
					pane.style.display = 'none';
					pane.classList.remove( 'two-fa-tab-pane--active' );
				}
			} );

			// Update URL hash cleanly without causing a jump.
			if ( window.history && window.history.replaceState ) {
				window.history.replaceState( null, null, '#' + targetId );
			}

			// Persist in localStorage so page reloads stay on the same tab.
			try {
				localStorage.setItem( STORAGE_KEY, targetId );
			} catch ( e ) {
				// Silently fail if localStorage is disabled or restricted.
			}
		}

		// Attach click listener to each tab.
		tabLinks.forEach( function ( link ) {
			link.addEventListener( 'click', function ( e ) {
				e.preventDefault();
				var targetId = link.getAttribute( 'data-tab' );
				if ( targetId ) {
					switchTab( targetId );
				}
			} );
		} );

		// Check URL hash first (e.g. #tab-users from notices), then localStorage.
		var initialTab = null;
		if ( window.location.hash ) {
			var hashId = window.location.hash.replace( '#', '' );
			if ( document.getElementById( hashId ) ) {
				initialTab = hashId;
			}
		}

		if ( ! initialTab ) {
			try {
				var savedTab = localStorage.getItem( STORAGE_KEY );
				if ( savedTab && document.getElementById( savedTab ) ) {
					initialTab = savedTab;
				}
			} catch ( e ) {
				initialTab = null;
			}
		}

		if ( initialTab ) {
			switchTab( initialTab );
		} else {
			// Default to first active tab.
			var firstLink = navWrapper.querySelector( '.nav-tab-active' ) || tabLinks[0];
			if ( firstLink ) {
				var defaultId = firstLink.getAttribute( 'data-tab' );
				if ( defaultId ) {
					switchTab( defaultId );
				}
			}
		}
	}

	// ── QR Code (Local generation only) ──────────────────────────────────────

	function initQrCode() {
		var canvas = document.getElementById( 'two-fa-qr-canvas' );
		if ( ! canvas ) return;

		var uri = ( typeof twoFaKhalaf !== 'undefined' && twoFaKhalaf.otpauthUri )
			? twoFaKhalaf.otpauthUri
			: null;

		if ( ! uri || typeof QRCode === 'undefined' ) {
			var fallbackMsg = ( typeof twoFaKhalaf !== 'undefined' && twoFaKhalaf.qrUnavailable )
				? twoFaKhalaf.qrUnavailable
				: 'QR code unavailable — use the manual key below.';
			var p = document.createElement( 'p' );
			p.className = 'two-fa-qr-unavailable';
			p.style.color = '#b32d2e';
			p.textContent = fallbackMsg;
			canvas.innerHTML = '';
			canvas.appendChild( p );
			return;
		}

		// eslint-disable-next-line no-new
		new QRCode( canvas, {
			text:         uri,
			width:        180,
			height:       180,
			colorDark:    '#000000',
			colorLight:   '#ffffff',
			correctLevel: QRCode.CorrectLevel.M,
		} );
	}

	// ── Copy-to-clipboard ────────────────────────────────────────────────────

	function initCopyButtons() {
		document.querySelectorAll( '.two-fa-copy-btn' ).forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var el = document.getElementById( btn.getAttribute( 'data-target' ) );
				if ( ! el ) return;

				var text = ( el.textContent || el.innerText ).trim();

				if ( navigator.clipboard ) {
					navigator.clipboard.writeText( text ).then( function () { flash( btn ); } );
				} else {
					var ta           = document.createElement( 'textarea' );
					ta.value         = text;
					ta.style.cssText = 'position:fixed;opacity:0;';
					document.body.appendChild( ta );
					ta.select();
					document.execCommand( 'copy' );
					document.body.removeChild( ta );
					flash( btn );
				}
			} );
		} );
	}

	function flash( btn ) {
		var orig    = btn.textContent;
		btn.textContent = '\u2713 Copied!';
		setTimeout( function () { btn.textContent = orig; }, 2000 );
	}

	// ── Download backup codes as .txt ─────────────────────────────────────────

	function initDownloadButton() {
		document.querySelectorAll( '.two-fa-download-btn' ).forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var codes    = [];
				var siteName = btn.getAttribute( 'data-site' ) || 'WordPress';

				try {
					codes = JSON.parse( btn.getAttribute( 'data-codes' ) || '[]' );
				} catch ( e ) {
					alert( 'Error reading codes.' );
					return;
				}

				if ( ! codes.length ) {
					return;
				}

				var date = new Date().toLocaleDateString( undefined, {
					year: 'numeric', month: 'long', day: 'numeric',
				} );

				var lines = [
					siteName + ' \u2014 2FA Backup Codes',
					'Generated: ' + date,
					'',
					'IMPORTANT: Store these codes somewhere safe.',
					'Each code can only be used ONCE.',
					'',
				];

				codes.forEach( function ( code, i ) {
					lines.push( ( i + 1 ) + '. ' + code );
				} );

				lines.push( '' );
				lines.push( 'Do not share these codes with anyone.' );

				var content  = lines.join( '\n' );
				var blob     = new Blob( [ content ], { type: 'text/plain; charset=utf-8' } );
				var url      = URL.createObjectURL( blob );
				var anchor   = document.createElement( 'a' );
				anchor.href  = url;
				anchor.download = '2fa-backup-codes.txt';
				document.body.appendChild( anchor );
				anchor.click();
				document.body.removeChild( anchor );
				URL.revokeObjectURL( url );
			} );
		} );
	}

	// ── Select All / Deselect All Bulk Actions ───────────────────────────────

	function initBulkSelectButtons() {
		// Select All
		document.querySelectorAll( '.two-fa-select-all' ).forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var targetName = btn.getAttribute( 'data-target' );
				if ( ! targetName ) return;

				document.querySelectorAll( 'input[name="' + targetName + '"]' ).forEach( function ( cb ) {
					cb.checked = true;
					// Trigger change event in case any CSS or visual state listens to it
					cb.dispatchEvent( new Event( 'change', { bubbles: true } ) );
				} );
			} );
		} );

		// Deselect All
		document.querySelectorAll( '.two-fa-deselect-all' ).forEach( function ( btn ) {
			btn.addEventListener( 'click', function () {
				var targetName = btn.getAttribute( 'data-target' );
				if ( ! targetName ) return;

				document.querySelectorAll( 'input[name="' + targetName + '"]' ).forEach( function ( cb ) {
					cb.checked = false;
					cb.dispatchEvent( new Event( 'change', { bubbles: true } ) );
				} );
			} );
		} );
	}

	// ── Confirmation Prompts ([data-confirm]) ────────────────────────────────

	function initConfirmButtons() {
		document.querySelectorAll( '[data-confirm]' ).forEach( function ( el ) {
			el.addEventListener( 'click', function ( e ) {
				var msg = el.getAttribute( 'data-confirm' );
				if ( msg && ! window.confirm( msg ) ) {
					e.preventDefault();
				}
			} );
		} );
	}

	// ── Enforcement Warning (Before / During / On Save) ─────────────────────

	function initEnforcementWarning() {
		var enforceToggle = document.getElementById( 'two-fa-enforce-admins-toggle' );
		var liveWarning   = document.getElementById( 'two-fa-enforce-live-warning' );
		var roleBoxes     = document.querySelectorAll( 'input[name="two_fa_enforced_roles[]"]' );

		if ( ! enforceToggle && ! roleBoxes.length ) {
			return;
		}

		function isAnyEnforced() {
			if ( enforceToggle && enforceToggle.checked ) {
				return true;
			}
			for ( var i = 0; i < roleBoxes.length; i++ ) {
				if ( roleBoxes[ i ].checked ) {
					return true;
				}
			}
			return false;
		}

		var wasEnforcedOnLoad = isAnyEnforced();

		function updateLiveWarning() {
			if ( ! liveWarning ) return;
			liveWarning.style.display = ( ! wasEnforcedOnLoad && isAnyEnforced() ) ? 'block' : 'none';
		}

		if ( enforceToggle ) {
			enforceToggle.addEventListener( 'change', updateLiveWarning );
		}
		roleBoxes.forEach( function ( cb ) {
			cb.addEventListener( 'change', updateLiveWarning );
		} );

		var settingsForm = ( enforceToggle || roleBoxes[0] ).closest( 'form' );
		if ( settingsForm ) {
			settingsForm.addEventListener( 'submit', function ( e ) {
				if ( ! wasEnforcedOnLoad && isAnyEnforced() ) {
					var msg = ( typeof twoFaKhalaf !== 'undefined' && twoFaKhalaf.enforceConfirm )
						? twoFaKhalaf.enforceConfirm
						: 'Are you sure you want to enable mandatory 2FA enforcement?';
					if ( ! window.confirm( msg ) ) {
						e.preventDefault();
					}
				}
			} );
		}

		document.querySelectorAll( '.two-fa-go-enforcement' ).forEach( function ( link ) {
			link.addEventListener( 'click', function ( e ) {
				var tab = document.querySelector( '.two-fa-tab-nav .nav-tab[data-tab="tab-enforcement"]' );
				if ( tab ) {
					e.preventDefault();
					tab.click();
				}
			} );
		} );
	}

}());
