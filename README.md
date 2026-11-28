# TabularHost MikroTik

A PHP module for managing MikroTik routers from the TabularHost billing portal: a live status console, a connection checker, and one-click RADIUS setup for hotspot and PPPoE.

It talks to RouterOS v6 and v7 through the API, over a WireGuard tunnel.

## What it does

- **Live status:** CPU, memory, uptime, RouterOS version, and active hotspot and PPPoE users, refreshed automatically. Polling backs off when a router is slow or offline.
- **Terminal:** simple commands such as `/ip address print` go straight to the API. Anything with `[ ]`, `where`, `;` or `$` runs as a temporary script on the router. Risky commands (reboot, user changes, API service, WireGuard) ask for confirmation first.
- **Connection check:** tests the WireGuard handshake, the API and WinBox ports, and the login, then explains the failure in plain language.
- **RADIUS setup:** applies the hotspot or PPPoE RADIUS configuration, then reads it back from the router and reports what actually stuck. Every step is safe to run again and does not clear sessions or leases.
- **Provisioning panel:** generates a one-line command to paste into WinBox for first-time setup.
- **Interface:** responsive, follows the portal's light and dark theme, and shows popup notices for success and failure instead of browser alerts.

## Repository layout

```
src/RouterOSClient.php       Standalone RouterOS API client (namespaced, no dependencies)
portal/zone63/dashboard.php  The console page and its AJAX handlers
portal/zone63/ui.php         The provisioning panel, included by the dashboard
config/config.example.php    Settings template (copy to config.php)
examples/quick-test.php      Command-line check against one router
docs/                        Router-side setup and security notes
```

## Requirements

- PHP 7.4 or newer (8.x recommended) with PDO and the sockets/stream functions enabled
- MySQL or MariaDB
- A WireGuard tunnel between the web server and the routers, with the API reachable only through it
- RouterOS v6 or v7 with the API service enabled

## Quick check from the command line

```bash
TH_ROUTER_PASS='your-password' php examples/quick-test.php 10.250.0.2 admin
```

It prints the board, version, uptime and CPU load, or the exact reason the connection failed.

## Installing the portal module

1. Copy `config/config.example.php` to `config/config.php` and fill in your values. Or set `TH_CONFIG` to point at a config file elsewhere.
2. Put `portal/zone63/dashboard.php` where your portal loads the Zone 63 section. It expects `$pdo` (a PDO connection) and a signed-in admin in `$_SESSION['admin_id']`, and it checks both.
3. Set `provision_dir` in the config to the folder that holds the provisioning backend (`lib.php`, `config.php`). That backend is not part of this repository.
4. Set up the router side and the sudo entry for handshake checks. See [docs/router-setup.md](docs/router-setup.md).
5. Run `php -l` on both PHP files and open the page.

### Database

The module reads these tables and columns:

| Table | Columns used |
| --- | --- |
| `admin_routers` | `id`, `admin_id`, `station_name`, `mikrotik_ip`, `mikrotik_user`, `mikrotik_pass`, `mikrotik_port` |
| `wireguard_peers` | `router_id`, `client_ip`, `public_key` |
| `nas` (optional, FreeRADIUS) | `nasname`, `secret` |
| `radacct` (optional, FreeRADIUS) | `nasipaddress`, `acctstoptime` |

Every query is limited to the signed-in admin's own routers.

## Security

Read [docs/SECURITY.md](docs/SECURITY.md) before deploying. The short version: the terminal can run any RouterOS command, so protect admin accounts, keep the API inside the tunnel, and never commit `config/config.php`.

## Contributing

Issues and pull requests are welcome. Keep changes small, run `php -l` on every file you touch, and never include real IP addresses, passwords or secrets in examples.

## License

MIT. See [LICENSE](LICENSE).
