<?php

declare(strict_types=1);

namespace VictorWitkamp\OpenWPSecurity\Firewall\Security\Ban;

use VictorWitkamp\OpenWPSecurity\Core\Database\TableSchemaInstaller;
use VictorWitkamp\OpenWPSecurity\Core\Http\IpAddressInspector;
use VictorWitkamp\OpenWPSecurity\Core\Security\Ban\AbstractPermanentBanRepository;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class PermanentBanRepository extends AbstractPermanentBanRepository {
	public function __construct( TableSchemaInstaller $schema_installer, IpAddressInspector $ip_address_inspector ) {
		parent::__construct( $schema_installer, $ip_address_inspector, 'openwpsecurity_firewall_permanent_bans_db_version' );
	}

	public function name(): string {
		global $wpdb;

		return $wpdb->prefix . 'openwpsecurity_firewall_permanent_bans';
	}
}
