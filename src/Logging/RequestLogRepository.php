<?php

declare(strict_types=1);

namespace VictorWitkamp\OpenWPSecurity\Firewall\Logging;

use VictorWitkamp\OpenWPSecurity\Core\Database\TableColumn;
use VictorWitkamp\OpenWPSecurity\Core\Database\TableIndex;
use VictorWitkamp\OpenWPSecurity\Core\Database\TableReference;
use VictorWitkamp\OpenWPSecurity\Core\Database\TableSchema;
use VictorWitkamp\OpenWPSecurity\Core\Database\TableSchemaInstaller;
use VictorWitkamp\OpenWPSecurity\Core\Database\TableWriter;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RequestLogRepository implements TableReference {
	private const DB_VERSION = '1.0.0';

	private TableSchemaInstaller $schema_installer;
	private TableWriter $writer;

	public function __construct( TableSchemaInstaller $schema_installer ) {
		$this->schema_installer = $schema_installer;
		$this->writer           = new TableWriter( $this, $this->table_schema() );
	}

	public function name(): string {
		global $wpdb;

		return $wpdb->prefix . 'openwpsecurity_firewall_request_logs';
	}

	public function maybe_upgrade_schema(): void {
		$this->schema_installer->maybe_upgrade_schema( $this->table_schema() );
	}

	public function insert( RequestLog $request_log ): bool {
		$row      = $request_log->to_row();
		$inserted = $this->writer->insert( $row );

		if ( $inserted ) {
			do_action( 'openwpsecurity_firewall_request_logged', $row );
		}

		return $inserted;
	}

	public function table_schema(): TableSchema {
		return new TableSchema(
			$this,
			'openwpsecurity_firewall_request_logs_db_version',
			self::DB_VERSION,
			array(
				new TableColumn( 'id', 'id bigint(20) unsigned NOT NULL AUTO_INCREMENT' ),
				new TableColumn( 'created_at', 'created_at datetime NOT NULL', '', '%s' ),
				new TableColumn( 'activity_type', "activity_type varchar(50) NOT NULL DEFAULT ''", '', '%s' ),
				new TableColumn( 'request_type', "request_type varchar(80) NOT NULL DEFAULT ''", '', '%s' ),
				new TableColumn( 'method', "method varchar(12) NOT NULL DEFAULT ''", '', '%s' ),
				new TableColumn( 'ip_address', 'ip_address varchar(45) NOT NULL', '', '%s' ),
				new TableColumn( 'country_code', "country_code varchar(12) NOT NULL DEFAULT ''", '', '%s' ),
				new TableColumn( 'country_name', "country_name varchar(191) NOT NULL DEFAULT ''", '', '%s' ),
				new TableColumn( 'is_frontend_html', 'is_frontend_html tinyint(1) unsigned NOT NULL DEFAULT 0', 0, '%d' ),
				new TableColumn( 'request_uri', 'request_uri text NULL', '', '%s' ),
				new TableColumn( 'user_agent', 'user_agent text NULL', '', '%s' ),
			),
			array(
				new TableIndex( 'PRIMARY KEY  (id)' ),
				new TableIndex( 'KEY created_at (created_at)' ),
				new TableIndex( 'KEY activity_type_created_at (activity_type, created_at)' ),
				new TableIndex( 'KEY ip_created_at (ip_address, created_at)' ),
				new TableIndex( 'KEY request_type_created_at (request_type, created_at)' ),
				new TableIndex( 'KEY country_created_at (country_code, created_at)' ),
				new TableIndex( 'KEY method_created_at (method, created_at)' ),
			)
		);
	}

	public function count( array $filters = array(), ?int $period_seconds = null ): int {
			global $wpdb;

			$params = array();
			$sql    = $this->query( 'SELECT COUNT(*)', $params, $filters, $period_seconds );

		if ( empty( $params ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query contains only internal SQL fragments.
			return (int) $wpdb->get_var( $sql );
		}

			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query is built from internal fragments and prepared immediately before execution.
			return (int) $wpdb->get_var( $wpdb->prepare( $sql, $params ) );
	}

	public function rows( array $filters = array(), ?int $period_seconds = null, ?int $limit = null, int $offset = 0 ): array {
		global $wpdb;

		$params = array();
		$sql    = $this->query(
			'SELECT created_at, activity_type, request_type, method, ip_address, country_code, country_name, is_frontend_html, request_uri, user_agent',
			$params,
			$filters,
			$period_seconds
		);
		$sql   .= ' ORDER BY created_at DESC';

		if ( null !== $limit ) {
			$sql     .= ' LIMIT %d OFFSET %d';
			$params[] = max( 1, $limit );
			$params[] = max( 0, $offset );
		}

		if ( empty( $params ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query contains only internal SQL fragments.
			$rows = $wpdb->get_results( $sql, ARRAY_A );
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query is built from internal fragments and prepared immediately before execution.
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, $params ), ARRAY_A );
		}

		return is_array( $rows ) ? $rows : array();
	}

	public function country_totals( array $filters = array(), ?int $period_seconds = null, ?int $limit = 8 ): array {
		global $wpdb;

		$params = array();
		$sql    = $this->query(
			"SELECT
					CASE WHEN country_code = '' THEN '--' ELSE country_code END AS country_code,
					CASE WHEN country_name = '' THEN 'Unknown' ELSE country_name END AS country_name,
					COUNT(*) AS total",
			$params,
			$filters,
			$period_seconds
		);
		$sql   .= " GROUP BY
					CASE WHEN country_code = '' THEN '--' ELSE country_code END,
					CASE WHEN country_name = '' THEN 'Unknown' ELSE country_name END
				ORDER BY total DESC";

		if ( null !== $limit ) {
			$sql     .= ' LIMIT %d';
			$params[] = max( 1, $limit );
		}

		if ( empty( $params ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query contains only internal SQL fragments.
			$rows = $wpdb->get_results( $sql, ARRAY_A );
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Query is built from internal fragments and prepared immediately before execution.
			$rows = $wpdb->get_results( $wpdb->prepare( $sql, $params ), ARRAY_A );
		}

		return is_array( $rows ) ? $this->normalize_country_rows( $rows ) : array();
	}

	public function country_options( array $filters = array(), ?int $period_seconds = null ): array {
		return array_map(
			static function ( array $row ): array {
				return array(
					'code'  => (string) $row['country_code'],
					'label' => trim( (string) $row['country_code'] . ' ' . (string) $row['country_name'] ),
				);
			},
			$this->country_totals( $filters, $period_seconds, null )
		);
	}

	private function query( string $select_clause, array &$params, array $filters, ?int $period_seconds ): string {
		global $wpdb;

		$params = array();
		$sql    = "{$select_clause} FROM {$this->name()} WHERE activity_type = 'request_hit'";

		if ( null !== $period_seconds ) {
			$sql     .= ' AND created_at >= %s';
			$params[] = gmdate( 'Y-m-d H:i:s', time() - $period_seconds );
		}

		if ( ! empty( $filters['request_type'] ) ) {
			$sql     .= ' AND request_type = %s';
			$params[] = (string) $filters['request_type'];
		}

		if ( ! empty( $filters['method'] ) ) {
			$sql     .= ' AND method = %s';
			$params[] = strtoupper( (string) $filters['method'] );
		}

		if ( ! empty( $filters['country_code'] ) ) {
			$sql     .= ' AND country_code = %s';
			$params[] = (string) $filters['country_code'];
		}

		if ( ! empty( $filters['ip_address'] ) ) {
			$sql     .= ' AND ip_address LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $filters['ip_address'] ) . '%';
		}

		if ( ! empty( $filters['request_uri'] ) ) {
			$sql     .= ' AND request_uri LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $filters['request_uri'] ) . '%';
		}

		if ( ! empty( $filters['user_agent'] ) ) {
			$sql     .= ' AND user_agent LIKE %s';
			$params[] = '%' . $wpdb->esc_like( (string) $filters['user_agent'] ) . '%';
		}

		if ( ! empty( $filters['external_only'] ) ) {
			$sql .= " AND country_code <> 'LOCAL' AND ip_address <> ''";
		}

		if ( ! empty( $filters['exclude_internal'] ) ) {
			$sql .= " AND request_type NOT IN ('wp_admin', 'admin_ajax', 'wp_cron')";
		}

		if ( ! empty( $filters['exclude_my_ip'] ) && ! empty( $filters['current_ip'] ) ) {
			$sql     .= ' AND ip_address <> %s';
			$params[] = (string) $filters['current_ip'];
		}

		return $sql;
	}

	private function normalize_country_rows( array $rows ): array {
		return array_map(
			static function ( array $row ): array {
				return array(
					'country_code' => (string) ( $row['country_code'] ?? '--' ),
					'country_name' => (string) ( $row['country_name'] ?? 'Unknown' ),
					'total'        => (int) ( $row['total'] ?? 0 ),
				);
			},
			$rows
		);
	}
}
