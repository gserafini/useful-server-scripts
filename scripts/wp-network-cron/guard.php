<?php
/**
 * Loaded by cli.py through WP-CLI's --require. Reports what scheduled tasks mail, publish or delete, one "GUARD {json}" line each on
 * stderr. With WP_NETWORK_CRON_STOP_MAIL=1 no mail leaves. Addresses are shortened, contents are never written.
 */
if ( ! class_exists( 'WP_CLI' ) ) { return; }
$wpnc_say = static function ( $what, $a ) { fwrite( STDERR, 'GUARD ' . json_encode( array( 'what' => $what ) + $a, JSON_INVALID_UTF8_SUBSTITUTE ) . "\n" ); };
WP_CLI::add_wp_hook( 'pre_wp_mail', static function ( $r, $m ) use ( $wpnc_say ) {
	$stop = '1' === getenv( 'WP_NETWORK_CRON_STOP_MAIL' );
	$to   = is_array( $m['to'] ) ? implode( ',', $m['to'] ) : (string) $m['to'];
	$wpnc_say( $stop ? 'mail stopped' : 'mail', array( 'to' => preg_replace( '/([^,\s<])[^,\s<@]*@/', '$1***@', $to ), 'subject' => substr( (string) $m['subject'], 0, 80 ) ) );
	return $stop ? true : $r;
}, PHP_INT_MAX, 2 );
WP_CLI::add_wp_hook( 'transition_post_status', static function ( $new, $old, $p ) use ( $wpnc_say ) {
	if ( 'publish' === $new && 'publish' !== $old && 'jp_sitemap' !== substr( $p->post_type, 0, 10 ) ) { $wpnc_say( 'published', array( 'id' => $p->ID, 'type' => $p->post_type, 'from' => $old ) ); }
}, 10, 3 );
WP_CLI::add_wp_hook( 'before_delete_post', static function ( $id ) use ( $wpnc_say ) {
	$p = get_post( $id );
	if ( $p && ! in_array( $p->post_type, array( 'revision' ), true ) && 'jp_' !== substr( $p->post_type, 0, 3 ) ) { $wpnc_say( 'deleted', array( 'id' => $id, 'type' => $p->post_type, 'status' => $p->post_status ) ); }
} );
