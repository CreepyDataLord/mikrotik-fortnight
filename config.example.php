<?php
// Copy to config/config.php and fill in real values. config.php is git-ignored: never commit it.
return [
    'core_ip'         => '203.0.113.10',                 // FreeRADIUS / core server address the routers talk to
    'radius_secret'   => getenv('TH_RADIUS_SECRET') ?: 'change-me',
    'wg_server_ip'    => '10.250.0.1',                   // server side of the WireGuard tunnel
    'wg_network'      => '10.250.0.0/24',                // tunnel subnet
    'wg_iface'        => 'wg-mgmt',                      // WireGuard interface name on the routers
    'connect_timeout' => 4.0,                            // seconds to open the TCP connection
    'read_timeout'    => 12.0,                           // seconds to wait for each router reply
    'lock_wait'       => 20,                             // seconds a request waits for its turn on a router
    'provision_dir'   => '/var/www/th-provision',        // folder holding lib.php, config.php, schema.sql (not in this repo)
];
