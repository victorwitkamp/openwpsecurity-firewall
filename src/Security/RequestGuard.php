<?php

declare(strict_types=1);

namespace VictorWitkamp\OpenWPSecurity\Firewall\Security;

use VictorWitkamp\OpenWPSecurity\Firewall\Configuration\Settings;
use VictorWitkamp\OpenWPSecurity\Core\Database\WordPressTableReference;
use VictorWitkamp\OpenWPSecurity\Core\Http\RequestContext;
use VictorWitkamp\OpenWPSecurity\Core\Http\Response\RequestDenialResponder;
use VictorWitkamp\OpenWPSecurity\Core\Location\GeoIpLookup;
use VictorWitkamp\OpenWPSecurity\Firewall\Logging\RequestLog;
use VictorWitkamp\OpenWPSecurity\Firewall\Logging\RequestLogRepository;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Ban\PermanentBanRepository;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\RequestHandling\RequestHandlingEnforcer;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RequestGuard {
	private const LOGINPROTECTION_BAN_TABLE = 'openwpsecurity_loginprotection_permanent_bans';

	private Settings $settings;
	private PermanentBanRepository $ban_repository;
	private RequestLogRepository $request_logs;
	private GeoIpLookup $geo_ip_lookup;
	private RequestHandlingEnforcer $request_handling_enforcer;
	private RequestDenialResponder $denial_responder;
	private RequestContext $request_context;
	private bool $request_logged = false;

	public function __construct( Settings $settings, PermanentBanRepository $ban_repository, RequestLogRepository $request_logs, GeoIpLookup $geo_ip_lookup, RequestHandlingEnforcer $request_handling_enforcer, RequestDenialResponder $denial_responder, RequestContext $request_context ) {
		$this->settings                  = $settings;
		$this->ban_repository            = $ban_repository;
		$this->request_logs              = $request_logs;
		$this->geo_ip_lookup             = $geo_ip_lookup;
		$this->request_handling_enforcer = $request_handling_enforcer;
		$this->denial_responder          = $denial_responder;
		$this->request_context           = $request_context;
	}

	public function register_hooks(): void {
		add_action( 'init', array( $this, 'log_current_request' ), 0 );
		add_action( 'init', array( $this, 'block_banned_request' ), 1 );
		add_action( 'init', array( $this, 'enforce_request_handling' ), 2 );
		add_action( 'template_redirect', array( $this, 'handle_frontend_request' ), 0 );
	}

	public function log_current_request(): void {
		if ( $this->request_logged ) {
			return;
		}

		if ( 'cli' === PHP_SAPI || 'phpdbg' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$ip                   = $this->get_ip();
		$request_type         = $this->request_context->current_request_type();
		$is_frontend_html     = $this->request_context->is_frontend_html_request();
		$request_method       = $this->request_context->current_method();
		$this->request_logged = true;

		$this->insert_request_log( 'request_hit', $request_type, $request_method, $ip, $is_frontend_html );
	}

	public function block_banned_request(): void {
		if ( 'cli' === PHP_SAPI || 'phpdbg' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$ip  = $this->get_ip();
		$ban = $this->get_enforced_ban_for_ip( $ip );

		if ( array() === $ban ) {
			return;
		}

		$this->denial_responder->deny_permanently(
			$ip,
			$this->request_context->current_request_type(),
			'Access permanently blocked',
			$this->permanent_ban_message( $ban ),
			'All page views, login attempts, admin requests, AJAX calls, REST API requests, XML-RPC requests, and cron requests are blocked.'
		);
	}

	public function enforce_request_handling(): void {
		if ( 'cli' === PHP_SAPI || 'phpdbg' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$this->request_handling_enforcer->enforce_for_request(
			$this->get_ip(),
			$this->request_context->current_request_type()
		);
	}

	public function handle_frontend_request(): void {
		if ( ! $this->request_context->is_frontend_html_request() ) {
			return;
		}

		$ip = $this->get_ip();
		$this->insert_request_log( 'page_visit', 'frontend_page', $this->request_context->current_method(), $ip, true );
	}

	private function get_ip(): string {
		return $this->request_context->current_ip();
	}

	private function get_enforced_ban_for_ip( string $ip ): array {
		$ban = $this->ban_repository->get_ban_for_ip( $ip );

		if ( array() !== $ban ) {
			$ban['enforced_source'] = 'firewall';
			return $ban;
		}

		if ( empty( $this->settings->get()['enforce_loginprotection_bans'] ) ) {
			return array();
		}

		global $wpdb;

		$table = ( new WordPressTableReference( self::LOGINPROTECTION_BAN_TABLE ) )->name();

		if ( ! $this->table_exists( $table ) ) {
			return array();
		}

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is generated internally from $wpdb->prefix.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT created_at, ip_address, country_code, country_name, source, reason, request_uri, user_agent, evidence_json FROM {$table} WHERE ip_address = %s LIMIT 1",
				$ip
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( ! is_array( $row ) ) {
			return array();
		}

		$ban                    = array(
			'ip_address'    => (string) ( $row['ip_address'] ?? '' ),
			'banned_at'     => (string) ( $row['created_at'] ?? '' ),
			'created_at'    => (string) ( $row['created_at'] ?? '' ),
			'country_code'  => (string) ( $row['country_code'] ?? '' ),
			'country_name'  => (string) ( $row['country_name'] ?? '' ),
			'source'        => (string) ( $row['source'] ?? '' ),
			'reason'        => (string) ( $row['reason'] ?? '' ),
			'request_uri'   => (string) ( $row['request_uri'] ?? '' ),
			'user_agent'    => (string) ( $row['user_agent'] ?? '' ),
			'evidence_json' => (string) ( $row['evidence_json'] ?? '' ),
		);
		$ban['enforced_source'] = 'login_protection';

		return $ban;
	}

	private function table_exists( string $table ): bool {
		global $wpdb;

		$match = $wpdb->get_var(
			$wpdb->prepare(
				'SHOW TABLES LIKE %s',
				$table
			)
		);

		return is_string( $match ) && $match === $table;
	}

	private function permanent_ban_message( array $ban ): string {
		if ( 'login_protection' === (string) ( $ban['enforced_source'] ?? '' ) ) {
			return 'This IP address has been permanently banned by OpenWPSecurity - Login Protection and is being enforced globally by OpenWPSecurity - Firewall.';
		}

		return 'This IP address has been permanently banned by OpenWPSecurity - Firewall.';
	}

	private function insert_request_log( string $activity_type, string $request_type, string $method, string $ip, bool $is_frontend_html ): void {
		$geo = $this->geo_ip_lookup->lookup( $ip, ! empty( $this->settings->get()['enable_remote_geoip'] ) );
		$this->request_logs->insert( new RequestLog( $activity_type, $request_type, $method, $ip, (string) ( $geo['country_code'] ?? '' ), (string) ( $geo['country_name'] ?? '' ), $is_frontend_html, $this->request_context->current_url(), $this->request_context->current_user_agent() ) );
	}
}
