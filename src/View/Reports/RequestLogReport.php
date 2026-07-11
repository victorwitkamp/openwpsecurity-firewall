<?php

declare(strict_types=1);

namespace VictorWitkamp\OpenWPSecurity\Firewall\View\Reports;

use VictorWitkamp\OpenWPSecurity\Core\View\Reporting\CountryDistribution;
use VictorWitkamp\OpenWPSecurity\Firewall\Logging\RequestLogRepository;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RequestLogReport {
	private RequestLogRepository $request_log_repository;
	private CountryDistribution $country_distribution;

	public function __construct( RequestLogRepository $request_log_repository, CountryDistribution $country_distribution ) {
		$this->request_log_repository = $request_log_repository;
		$this->country_distribution   = $country_distribution;
	}

	public function count( array $filters = array(), ?int $period_seconds = null ): int {
		return $this->request_log_repository->count( $filters, $period_seconds );
	}

	public function rows( array $filters = array(), ?int $period_seconds = null, ?int $limit = null, int $offset = 0 ): array {
		return $this->request_log_repository->rows( $filters, $period_seconds, $limit, $offset );
	}

	public function countries( array $filters = array(), ?int $period_seconds = null, int $limit = 8 ): array {
		return $this->country_distribution->summarize( $this->request_log_repository->country_totals( $filters, $period_seconds, null ), $limit );
	}

	public function country_options( array $filters = array(), ?int $period_seconds = null ): array {
		return $this->request_log_repository->country_options( $filters, $period_seconds );
	}
}
