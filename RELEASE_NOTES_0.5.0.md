# OpenWPSecurity Firewall 0.5.0

## Highlights

- Updated for `openwpsecurity/core` 0.6.0.
- Reorganized admin-facing classes under `View` namespaces.
- Removed the generic event logger and lookup layers.
- Request logs and security incidents now follow direct entity-to-repository persistence.
- Permanent-ban handling now uses the coordinated core repository abstraction.

## Breaking Changes

- Removed `openwpsecurity_firewall_log_event_data`.
- Removed `openwpsecurity_firewall_logged_event`.
- Added entity-specific post-insert actions:
  - `openwpsecurity_firewall_request_logged`
  - `openwpsecurity_firewall_incident_logged`

## Release Requirement

Do not publish this plugin until `openwpsecurity/core` 0.6.0 is released and this
plugin's lock file has been regenerated against that version.
