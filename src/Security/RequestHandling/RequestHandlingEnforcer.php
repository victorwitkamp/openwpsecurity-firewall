<?php

declare(strict_types=1);

namespace VictorWitkamp\OpenWPSecurity\Firewall\Security\RequestHandling;

use VictorWitkamp\OpenWPSecurity\Core\Http\RequestContext;
use VictorWitkamp\OpenWPSecurity\Core\Http\Response\RequestDenialResponder;
use VictorWitkamp\OpenWPSecurity\Core\Location\GeoIpLookup;
use VictorWitkamp\OpenWPSecurity\Firewall\Configuration\Settings;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Ban\TemporaryBanCreator;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Ban\TemporaryBanRepository;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Captcha\CaptchaGuard;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Incidents\SecurityIncident;
use VictorWitkamp\OpenWPSecurity\Firewall\Security\Incidents\SecurityIncidentRepository;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RequestHandlingEnforcer {
	private Settings $settings;
	private GeoIpLookup $geo_ip_lookup;
	private SecurityIncidentRepository $security_incidents;
	private RequestDenialResponder $denial_responder;
	private RequestHandlingResolver $request_handling_resolver;
	private RequestRateLimitStore $request_rate_limit_store;
	private TemporaryBanRepository $temporary_ban_repository;
	private RequestContext $request_context;
	private EndpointCatalog $request_handling_catalog;
	private CaptchaGuard $captcha_guard;
	private TemporaryBanCreator $temporary_ban_creator;

	public function __construct( Settings $settings, GeoIpLookup $geo_ip_lookup, SecurityIncidentRepository $security_incidents, RequestDenialResponder $denial_responder, RequestHandlingResolver $request_handling_resolver, RequestRateLimitStore $request_rate_limit_store, TemporaryBanRepository $temporary_ban_repository, RequestContext $request_context, EndpointCatalog $request_handling_catalog, CaptchaGuard $captcha_guard, TemporaryBanCreator $temporary_ban_creator ) {
		$this->settings                  = $settings;
		$this->geo_ip_lookup             = $geo_ip_lookup;
		$this->security_incidents        = $security_incidents;
		$this->denial_responder          = $denial_responder;
		$this->request_handling_resolver = $request_handling_resolver;
		$this->request_rate_limit_store  = $request_rate_limit_store;
		$this->temporary_ban_repository  = $temporary_ban_repository;
		$this->request_context           = $request_context;
		$this->request_handling_catalog  = $request_handling_catalog;
		$this->captcha_guard             = $captcha_guard;
		$this->temporary_ban_creator     = $temporary_ban_creator;
	}

	public function enforce_for_request( string $ip, string $request_type ): void {
		if ( $this->should_bypass( $ip ) ) {
			return;
		}

		$request_handling         = $this->request_handling_resolver->for_request_type( $request_type );
		$temporary_block_settings = $this->request_handling_resolver->temporary_block_settings();
		$active_temporary_block   = $this->temporary_ban_repository->active_temporary_ban( $ip );
		$temporary_block_count    = (int) ( $active_temporary_block['temporary_ban_count'] ?? 0 );

		if ( ! empty( $active_temporary_block ) ) {
			$this->deny_active_temporary_ban( $ip, $request_type, $temporary_block_count, $temporary_block_settings );
		}

		if ( array() === $request_handling ) {
			return;
		}

		if ( empty( $request_handling['rate_limit_enabled'] ) ) {
			return;
		}

		$hits = $this->request_rate_limit_store->record_request( $request_type, $ip, (int) $request_handling['rate_limit_window_seconds'] );

		if ( $hits < (int) $request_handling['rate_limit_threshold'] ) {
			return;
		}

		if ( $this->request_handling_catalog->uses_rate_limit_page( $request_type ) ) {
			$this->handle_rate_limited_page_request(
				$ip,
				$request_type,
				$hits,
				(int) $request_handling['rate_limit_threshold'],
				(int) $request_handling['rate_limit_window_seconds']
			);
			return;
		}

		$this->record_incident(
			'request_rate_limited',
			$ip,
			'',
			array(
				'details' => array(
					'request_type'              => $request_type,
					'hit_count'                 => $hits,
					'rate_limit_threshold'      => (int) $request_handling['rate_limit_threshold'],
					'rate_limit_window_seconds' => (int) $request_handling['rate_limit_window_seconds'],
					'temporary_block_enabled'   => ! empty( $temporary_block_settings['enabled'] ),
					'response_action'           => empty( $temporary_block_settings['enabled'] ) ? 'message_only' : 'temporary_block',
				),
			)
		);

		if ( empty( $temporary_block_settings['enabled'] ) ) {
			$this->denial_responder->deny_rate_limited(
				$ip,
				$request_type,
				(int) $request_handling['rate_limit_window_seconds'],
				'Request rate limited',
				'Too many requests from this IP address were detected for this endpoint in a short period.'
			);
		}

		$temporary_block_result = $this->temporary_ban_creator->create_from_rate_limit(
			$ip,
			$request_type,
			$hits,
			(int) $request_handling['rate_limit_threshold'],
			(int) $request_handling['rate_limit_window_seconds']
		);
		$active_temporary_block = $temporary_block_result['temporary_block'];

		if ( ! empty( $temporary_block_result['permanent_ban_created'] ) ) {
			$this->denial_responder->deny_permanently(
				$ip,
				$request_type,
				'Access permanently blocked',
				'This IP address has been permanently banned by request handling after repeated temporary blocks.',
				'All request types are now blocked for this IP address.'
			);
		}

		$this->denial_responder->deny_temporarily(
			$ip,
			$request_type,
			(int) $active_temporary_block['expires_at'],
			403,
			'Access temporarily blocked',
			'This IP address has been temporarily blocked by request handling across all request types.'
		);
	}

	private function handle_rate_limited_page_request( string $ip, string $request_type, int $hits, int $rate_limit_threshold, int $rate_limit_window_seconds ): void {
		if ( $this->request_handling_catalog->supports_captcha( $request_type ) ) {
			$this->captcha_guard->respond_to_rate_limited_request( $ip, $request_type, $hits, $rate_limit_threshold, $rate_limit_window_seconds );
			return;
		}

		$this->record_incident(
			'request_rate_limited',
			$ip,
			'',
			array(
				'details' => array(
					'request_type'              => $request_type,
					'hit_count'                 => $hits,
					'rate_limit_threshold'      => $rate_limit_threshold,
					'rate_limit_window_seconds' => $rate_limit_window_seconds,
					'response_action'           => 'rate_limit_page',
				),
			)
		);

		$this->denial_responder->deny_rate_limited(
			$ip,
			$request_type,
			$rate_limit_window_seconds,
			'Too many requests',
			'This endpoint received too many requests from your IP address. Please try again shortly.'
		);
	}

	private function should_bypass( string $ip ): bool {
		if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return true;
		}

		return $this->request_context->is_ip_whitelisted( $ip );
	}

	private function deny_active_temporary_ban( string $ip, string $request_type, int $temporary_block_count, array $temporary_block_settings ): void {
		$active_temporary_block = $this->temporary_ban_repository->record_active_temporary_ban_denial( $ip, $request_type );

		if ( array() === $active_temporary_block ) {
			return;
		}

		$trigger_request_type                      = (string) ( $active_temporary_block['trigger_request_type'] ?? '' );
		$trigger_request_type                      = '' !== $trigger_request_type ? $trigger_request_type : $request_type;
		$active_block_denial_count                 = (int) ( $active_temporary_block['denial_count'] ?? 0 );
		$active_block_denials_before_permanent_ban = $this->request_handling_resolver->active_block_denials_before_permanent_ban( $trigger_request_type );

		$this->record_incident(
			'request_temporarily_blocked',
			$ip,
			'',
			array(
				'lockout_expires_at' => gmdate( 'Y-m-d H:i:s', (int) $active_temporary_block['expires_at'] ),
				'details'            => array(
					'request_type'              => $request_type,
					'trigger_request_type'      => $trigger_request_type,
					'reason'                    => 'active_temporary_block',
					'temporary_block_count'     => $temporary_block_count,
					'temporary_blocks_before_permanent_ban' => (int) $temporary_block_settings['blocks_before_permanent_ban'],
					'active_block_denial_count' => $active_block_denial_count,
					'active_block_denials_before_permanent_ban' => $active_block_denials_before_permanent_ban,
				),
			)
		);

		if ( $this->temporary_ban_creator->create_permanent_ban_after_active_temporary_ban_denials( $ip, $request_type, $trigger_request_type, $active_block_denial_count, $active_block_denials_before_permanent_ban, $temporary_block_count ) ) {
			$this->temporary_ban_repository->remove_temporary_ban( $ip );
			$this->denial_responder->deny_permanently(
				$ip,
				$request_type,
				'Access permanently blocked',
				'This IP address has been permanently banned after repeated requests during an active temporary block.',
				'All request types are now blocked for this IP address.'
			);
		}

		$this->denial_responder->deny_temporarily(
			$ip,
			$request_type,
			(int) $active_temporary_block['expires_at'],
			403,
			'Access temporarily blocked',
			'This IP address is currently under a request-handling temporary block across all request types.'
		);
	}
	private function record_incident( string $incident_type, string $ip, string $username = '', array $extra = array() ): void {
		$details = isset( $extra['details'] ) && is_array( $extra['details'] ) ? $extra['details'] : array();
		$geo     = $this->geo_ip_lookup->lookup( $ip, ! empty( $this->settings->get()['enable_remote_geoip'] ) );
		$this->security_incidents->insert( new SecurityIncident( $incident_type, $ip, (string) ( $geo['country_code'] ?? '' ), (string) ( $geo['country_name'] ?? '' ), (string) ( $details['request_type'] ?? '' ), (string) ( $details['method'] ?? $this->request_context->current_method() ), isset( $extra['lockout_expires_at'] ) ? (string) $extra['lockout_expires_at'] : null, SecurityIncident::build_summary( $incident_type, $details ), $this->request_context->current_url(), $this->request_context->current_user_agent(), $details ? (string) wp_json_encode( $details ) : '' ) );
	}
}
