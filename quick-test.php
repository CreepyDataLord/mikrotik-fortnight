<?php
// Usage:  TH_ROUTER_PASS='secret' php examples/quick-test.php 10.250.0.2 [user] [port]
// The password comes from the environment so it never shows up in the process list.
require __DIR__ . '/../src/RouterOSClient.php';

use TabularHost\MikroTik\RouterOSClient;

$host = $argv[1] ?? null;
if (!$host) { fwrite(STDERR, "Usage: TH_ROUTER_PASS=... php quick-test.php <host> [user] [port]\n"); exit(2); }
$user = $argv[2] ?? 'admin';
$port = (int)($argv[3] ?? 8728);
$pass = (string)getenv('TH_ROUTER_PASS');

$api = new RouterOSClient();
if (!$api->connect($host, $user, $pass, $port, 4.0, 12.0)) {
    fwrite(STDERR, "Connection failed: {$api->error}\n");
    exit(1);
}

$res = $api->comm('/system/resource/print', ['.proplist' => 'board-name,version,uptime,cpu-load,free-memory'])[0] ?? [];
foreach ($res as $key => $value) echo str_pad($key, 14), $value, "\n";

$active = $api->comm('/ip/hotspot/active/print', ['count-only' => ''])[0]['ret'] ?? 0;
echo str_pad('hotspot users', 14), $active, "\n";

$api->disconnect();
