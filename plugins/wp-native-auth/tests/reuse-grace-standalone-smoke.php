<?php
/**
 * Standalone (no-WordPress) test of the refresh-token reuse GRACE WINDOW
 * decision (#131), exercising the real wp_native_auth_refresh_reuse_in_grace()
 * from inc/service.php with a minimal filter stub.
 *
 * A client whose refresh response was lost retries with the just-superseded
 * token. Inside the window (default 60s after the rotation recorded in
 * last_used_at) that is a retry; outside it, or for a revoked family, it is
 * reuse. The DB-backed lifecycle is covered by test-refresh-reuse-detection.php.
 *
 *   php tests/reuse-grace-standalone-smoke.php
 *
 * @package WPNativeAuth\Tests
 */

declare(strict_types=1);

define( 'ABSPATH', __DIR__ . '/' );
define( 'WP_NATIVE_AUTH_REFRESH_REUSE_GRACE_SECONDS', 60 );

$GLOBALS['grace_filter'] = null;

function apply_filters( string $hook, $value, ...$args ) {
	if ( 'wp_native_auth_refresh_reuse_grace_seconds' === $hook && is_callable( $GLOBALS['grace_filter'] ) ) {
		return ( $GLOBALS['grace_filter'] )( $value, ...$args );
	}
	return $value;
}

require_once dirname( __DIR__ ) . '/inc/service.php';

$failures = 0;
$assert   = static function ( bool $cond, string $label ) use ( &$failures ): void {
	fwrite( STDOUT, ( $cond ? 'PASS' : 'FAIL' ) . ": {$label}\n" );
	if ( ! $cond ) {
		++$failures;
	}
};

$now     = 1_800_000_000;
$session = static fn( int $rotated_ago, ?string $revoked = null ): array => array(
	'user_id'      => 38,
	'last_used_at' => gmdate( 'Y-m-d H:i:s', $now - $rotated_ago ),
	'revoked_at'   => $revoked,
);

$assert( wp_native_auth_refresh_reuse_in_grace( $session( 0 ), $now ), 'replay right after rotation is a retry' );
$assert( wp_native_auth_refresh_reuse_in_grace( $session( 51 ), $now ), 'replay 51s after rotation (three timed-out retries) is a retry' );
$assert( wp_native_auth_refresh_reuse_in_grace( $session( 60 ), $now ), 'replay at the window edge is a retry' );
$assert( ! wp_native_auth_refresh_reuse_in_grace( $session( 61 ), $now ), 'replay after the window is reuse' );
$assert( ! wp_native_auth_refresh_reuse_in_grace( $session( 10, '2027-01-15 00:00:00' ), $now ), 'a revoked family gets no grace' );
$assert( ! wp_native_auth_refresh_reuse_in_grace( array( 'user_id' => 38, 'last_used_at' => null, 'revoked_at' => null ), $now ), 'no rotation time, no grace' );
$assert( ! wp_native_auth_refresh_reuse_in_grace( $session( -30 ), $now ), 'a rotation time in the future is not trusted' );

$GLOBALS['grace_filter'] = static fn(): int => 0;
$assert( ! wp_native_auth_refresh_reuse_in_grace( $session( 0 ), $now ), 'filter 0 disables the window' );
$GLOBALS['grace_filter'] = static fn(): int => -5;
$assert( ! wp_native_auth_refresh_reuse_in_grace( $session( 0 ), $now ), 'a negative filter value disables the window' );
$GLOBALS['grace_filter'] = static fn( int $seconds, int $user_id ): int => 38 === $user_id ? 300 : $seconds;
$assert( wp_native_auth_refresh_reuse_in_grace( $session( 200 ), $now ), 'the filter can widen the window per user' );
$GLOBALS['grace_filter'] = null;

if ( $failures > 0 ) {
	fwrite( STDOUT, "\n{$failures} assertion(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "\nAll assertions passed.\n" );
exit( 0 );
