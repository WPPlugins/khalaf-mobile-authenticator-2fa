/**
 * 2FA Login Page Countdown & Interactive Helpers
 */
(function() {
	document.addEventListener( 'DOMContentLoaded', function() {
		var el = document.getElementById( 'two-fa-countdown' );
		if ( ! el ) {
			return;
		}

		var sec = parseInt( el.getAttribute( 'data-remaining' ), 10 ) || 0;
		var settings = window.twoFaLoginSettings || {};
		var reloadUrl = settings.reloadUrl || window.location.href;
		var retryText = settings.retryText || 'Try Again Now';

		var timer = setInterval( function() {
			sec--;
			if ( sec <= 0 ) {
				clearInterval( timer );
				el.textContent = '00:00';
				var box = document.getElementById( 'two-fa-lockout-box' );
				if ( box && ! document.getElementById( 'two-fa-retry-btn' ) ) {
					var retryWrap = document.createElement( 'p' );
					retryWrap.id = 'two-fa-retry-btn';
					retryWrap.style.marginTop = '15px';

					var retryLink = document.createElement( 'a' );
					retryLink.href = reloadUrl;
					retryLink.className = 'button button-primary button-large';
					retryLink.style.width = '100%';
					retryLink.style.textAlign = 'center';
					retryLink.style.boxSizing = 'border-box';
					retryLink.textContent = retryText;

					retryWrap.appendChild( retryLink );
					box.appendChild( retryWrap );
				}
			} else {
				var m = Math.floor( sec / 60 );
				var s = sec % 60;
				el.textContent = ( m < 10 ? '0' : '' ) + m + ':' + ( s < 10 ? '0' : '' ) + s;
			}
		}, 1000 );
	} );
})();
