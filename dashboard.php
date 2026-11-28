<?php
// templates/sections/zone63/dashboard.php
// TabularHost Zone 63: MikroTik live console, connection diagnostics and one-click RADIUS setup.
//
// Layout of this file
//   1. Session + config
//   2. RouterOS API client
//   3. Helpers and action handlers
//   4. AJAX dispatcher
//   5. Page data
//   6. Styles
//   7. Markup
//   8. Script

if (!defined('TABULARHOST_AUTH')) {
    if (session_status() === PHP_SESSION_NONE) session_start();
}
date_default_timezone_set('Africa/Nairobi');

$admin_id = (int)($_SESSION['admin_id'] ?? 0);
if (!$admin_id) {
    echo '<div style="padding:24px;color:#b91c1c;font-weight:600;font-family:-apple-system,sans-serif;">
            <h3>Session expired</h3><p>Please sign in again.</p>
          </div>';
    exit();
}

if (empty($_SESSION['th63_csrf'])) {
    $_SESSION['th63_csrf'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['th63_csrf'];

// ============================================================================
// 1. CONFIG
// ============================================================================
$TH = (static function () {
    // Settings live outside the code. See config/config.example.php.
    $file = getenv('TH_CONFIG') ?: __DIR__ . '/../../config/config.php';
    if (!is_file($file)) {
        echo '<div style="padding:24px;color:#b91c1c;font-family:sans-serif;"><h3>Not configured</h3><p>Copy config/config.example.php to config/config.php, or set TH_CONFIG.</p></div>';
        exit();
    }
    return require $file;
})();

// ============================================================================
// 2. ROUTEROS API CLIENT (RouterOS v6 and v7)
// ============================================================================
if (!class_exists('TabularRouterOSAPI')) {
    class TabularRouterOSAPI
    {
        public $connected = false;
        public $error = '';
        private $sock = null;

        public function connect($host, $user, $pass, $port = 8728, $timeout = 4.0, $readTimeout = 12.0)
        {
            $this->disconnect();
            $this->error = '';
            $errno = 0;
            $errstr = '';
            $this->sock = @fsockopen($host, (int)$port, $errno, $errstr, $timeout);
            if (!$this->sock) {
                $this->error = "Cannot open TCP {$host}:{$port} (errno {$errno}: {$errstr})";
                return false;
            }
            $this->setReadTimeout($readTimeout);

            $r = $this->talk(['/login', '=name=' . $user, '=password=' . $pass]);

            // RouterOS older than 6.43 answers with a challenge instead of logging in
            if ($r['ok'] && isset($r['attrs']['ret'])) {
                $hash = md5(chr(0) . $pass . pack('H*', $r['attrs']['ret']));
                $r = $this->talk(['/login', '=name=' . $user, '=response=00' . $hash]);
            }

            if ($r['ok']) {
                $this->connected = true;
                return true;
            }
            if (strpos($r['error'], 'Timed out waiting') === 0) {
                $this->error = "Router accepted the connection but did not answer the login within {$readTimeout}s (it is probably overloaded)";
            } else {
                $this->error = "Login failed for '{$user}': " . ($r['error'] !== '' ? $r['error'] : 'no reply from router');
            }
            $this->disconnect();
            return false;
        }

        public function disconnect()
        {
            if ($this->sock) @fclose($this->sock);
            $this->sock = null;
            $this->connected = false;
        }

        public function setReadTimeout($seconds)
        {
            if ($this->sock) {
                stream_set_timeout($this->sock, (int)$seconds, (int)(($seconds - (int)$seconds) * 1000000));
            }
        }

        /** Runs one command. Returns rows; check $this->error for failures. */
        public function comm($cmd, array $args = [], array $query = [])
        {
            $this->error = '';
            $words = [$cmd];
            foreach ($args as $k => $v)  $words[] = '=' . $k . '=' . $v;
            foreach ($query as $k => $v) $words[] = '?' . $k . '=' . $v;

            $r = $this->talk($words);
            if (!$r['ok']) {
                $this->error = $r['error'] !== '' ? $r['error'] : 'Unknown RouterOS error';
                return [];
            }
            if (!$r['rows'] && $r['attrs']) return [$r['attrs']];
            return $r['rows'];
        }

        /** Runs RouterOS script source on the router through a temporary script entry. */
        public function runScript($source)
        {
            $this->setReadTimeout(40);   // scripts can take a while on small routers

            // Remove leftovers from an earlier run that timed out
            foreach ($this->comm('/system/script/print', ['.proplist' => '.id,name']) as $old) {
                if (isset($old['name'], $old['.id']) && strpos($old['name'], 'th_run_') === 0) {
                    $this->comm('/system/script/remove', ['numbers' => $old['.id']]);
                }
            }

            $name = 'th_run_' . substr(md5(uniqid('', true)), 0, 8);
            $this->comm('/system/script/add', [
                'name'   => $name,
                'source' => $source,
                'policy' => 'read,write,policy,test,password,sniff,sensitive,romon',
            ]);
            if ($this->error !== '') return ['ok' => false, 'error' => $this->error];

            $this->comm('/system/script/run', ['number' => $name]);
            $err = $this->error;
            if (strpos($err, 'Timed out waiting') === 0) {
                $this->disconnect();   // the reply stream is out of step now
                return ['ok' => false, 'error' => 'The router did not finish the script within 40 seconds. It may still be running, so check the router log before trying again.'];
            }
            $this->comm('/system/script/remove', ['numbers' => $name]);
            return ['ok' => $err === '', 'error' => $err];
        }

        // ---- protocol internals -------------------------------------------

        private function encodeLength($n)
        {
            if ($n < 0x80)      return chr($n);
            if ($n < 0x4000)    return chr(($n >> 8) | 0x80) . chr($n & 0xFF);
            if ($n < 0x200000)  return chr(($n >> 16) | 0xC0) . chr(($n >> 8) & 0xFF) . chr($n & 0xFF);
            if ($n < 0x10000000) return chr(($n >> 24) | 0xE0) . chr(($n >> 16) & 0xFF) . chr(($n >> 8) & 0xFF) . chr($n & 0xFF);
            return chr(0xF0) . chr(($n >> 24) & 0xFF) . chr(($n >> 16) & 0xFF) . chr(($n >> 8) & 0xFF) . chr($n & 0xFF);
        }

        private function readBytes($n)
        {
            $data = '';
            while (strlen($data) < $n) {
                $chunk = @fread($this->sock, $n - strlen($data));
                if ($chunk === false || $chunk === '') return null;   // timeout or closed
                $data .= $chunk;
            }
            return $data;
        }

        /** Returns a word, '' at end of sentence, null on timeout or closed socket. */
        private function readWord()
        {
            $b = $this->readBytes(1);
            if ($b === null) return null;
            $c = ord($b);

            if ($c < 0x80) {
                $len = $c;
            } elseif (($c & 0xC0) === 0x80) {
                $x = $this->readBytes(1);  if ($x === null) return null;
                $len = (($c & 0x3F) << 8) | ord($x);
            } elseif (($c & 0xE0) === 0xC0) {
                $x = $this->readBytes(2);  if ($x === null) return null;
                $len = (($c & 0x1F) << 16) | (ord($x[0]) << 8) | ord($x[1]);
            } elseif (($c & 0xF0) === 0xE0) {
                $x = $this->readBytes(3);  if ($x === null) return null;
                $len = (($c & 0x0F) << 24) | (ord($x[0]) << 16) | (ord($x[1]) << 8) | ord($x[2]);
            } else {
                $x = $this->readBytes(4);  if ($x === null) return null;
                $len = (ord($x[0]) << 24) | (ord($x[1]) << 16) | (ord($x[2]) << 8) | ord($x[3]);
            }
            return $len === 0 ? '' : $this->readBytes($len);
        }

        /**
         * Sends one sentence and reads the complete reply.
         * Returns ['ok' => bool, 'rows' => [...], 'attrs' => [...], 'error' => string]
         * ok is true only when the router finished with !done and sent no !trap or !fatal.
         */
        private function talk(array $words)
        {
            $out = ['ok' => false, 'rows' => [], 'attrs' => [], 'error' => ''];
            if (!$this->sock) {
                $out['error'] = 'Not connected';
                return $out;
            }

            $buf = '';
            foreach ($words as $w) $buf .= $this->encodeLength(strlen($w)) . $w;
            if (@fwrite($this->sock, $buf . chr(0)) === false) {
                $out['error'] = 'Could not write to the router socket';
                return $out;
            }

            $type = null;
            $cur = [];
            while (true) {
                $w = $this->readWord();
                if ($w === null) {
                    if ($out['error'] === '') $out['error'] = 'Timed out waiting for the router to answer';
                    break;
                }
                if ($w === '') {                               // end of sentence
                    if ($type === '!re') {
                        $out['rows'][] = $cur;
                    } elseif ($type === '!done') {
                        $out['attrs'] = $cur;
                        $out['ok'] = ($out['error'] === '');
                        break;
                    } elseif ($type === '!fatal') {
                        if ($out['error'] === '') $out['error'] = 'Router closed the session';
                        break;
                    }
                    $type = null;
                    $cur = [];
                    continue;
                }
                if ($type === null) {                          // first word is the reply type
                    $type = $w;
                    continue;
                }
                if ($w[0] === '=' && ($eq = strpos($w, '=', 1)) !== false) {
                    $k = substr($w, 1, $eq - 1);
                    $v = substr($w, $eq + 1);
                    if ($type === '!trap' && $k === 'message') $out['error'] = $v;
                    else $cur[$k] = $v;
                } elseif ($type === '!fatal') {
                    $out['error'] = $w;
                }
            }
            return $out;
        }
    }
}

// ============================================================================
// 3. HELPERS AND ACTION HANDLERS
// ============================================================================
if (!function_exists('th63_json')) {

    function th63_json(array $data, $status = 200)
    {
        while (ob_get_level()) ob_end_clean();
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json');
        }
        echo json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        exit();
    }

    function th63_router($pdo, $rid, $aid)
    {
        $stmt = $pdo->prepare("SELECT r.*, w.client_ip AS wg_ip, w.public_key AS wg_pubkey
                               FROM admin_routers r
                               LEFT JOIN wireguard_peers w ON w.router_id = r.id
                               WHERE r.id = ? AND r.admin_id = ?
                               LIMIT 1");
        $stmt->execute([$rid, $aid]);
        return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** Addresses to try, tunnel first. */
    function th63_targets(array $router)
    {
        $t = [];
        if (!empty($router['wg_ip']))       $t[] = ['ip' => $router['wg_ip'],       'label' => 'WireGuard tunnel'];
        if (!empty($router['mikrotik_ip']) && $router['mikrotik_ip'] !== $router['wg_ip']) {
            $t[] = ['ip' => $router['mikrotik_ip'], 'label' => 'configured IP'];
        }
        return $t;
    }

    /** Connects to the first reachable address. Throws RuntimeException with the real reason. */
    function th63_connect($pdo, $rid, $aid, array $TH)
    {
        $router = th63_router($pdo, $rid, $aid);
        if (!$router) throw new RuntimeException("Router #{$rid} was not found on this account.");

        $targets = th63_targets($router);
        if (!$targets) throw new RuntimeException('This router has no WireGuard or management IP saved.');

        $user = $router['mikrotik_user'] ?: 'admin';
        $pass = (string)$router['mikrotik_pass'];
        $port = (int)$router['mikrotik_port'] ?: 8728;

        $errors = [];
        foreach ($targets as $t) {
            $api = new TabularRouterOSAPI();
            $ok = $api->connect($t['ip'], $user, $pass, $port, $TH['connect_timeout'], $TH['read_timeout']);
            if (!$ok && strpos($api->error, 'did not answer') !== false) {   // busy router: one more try
                usleep(500000);
                $ok = $api->connect($t['ip'], $user, $pass, $port, $TH['connect_timeout'], $TH['read_timeout']);
            }
            if ($ok) {
                return ['api' => $api, 'router' => $router, 'via' => "{$t['ip']} ({$t['label']})"];
            }
            $errors[] = "{$t['label']} {$t['ip']}: " . $api->error;
            // The router answered on this address, so another address will not help
            if (strpos($api->error, 'Cannot open TCP') === false) break;
        }
        throw new RuntimeException(implode(' | ', $errors));
    }

    /** Plain-language next step for a connection error. */
    function th63_hint($msg)
    {
        $m = strtolower($msg);
        if (strpos($m, 'did not answer') !== false || strpos($m, 'timed out waiting') !== false)
            return 'The router accepted the connection but is too busy to reply. A hAP lite does this near 100% CPU. Wait a minute and retry, then find what is using the CPU with: /tool profile duration=5';
        if (strpos($m, 'login failed') !== false)
            return 'The router is reachable but rejected the username or password. Update them with Router login.';
        if (strpos($m, 'errno 13') !== false || strpos($m, 'permission denied') !== false)
            return 'The web server is not allowed to open outbound connections. On RHEL, Rocky or Alma run "setsebool -P httpd_can_network_connect 1" and restart PHP-FPM.';
        if (strpos($m, 'errno 111') !== false || strpos($m, 'connection refused') !== false)
            return 'The router answered but nothing listens on that port. Enable the API service: /ip service enable api';
        if (strpos($m, 'errno 110') !== false || strpos($m, 'timed out') !== false)
            return 'Packets are being dropped. Check the tunnel handshake, then the router\'s input firewall rule for the API port.';
        if (strpos($m, 'errno 101') !== false || strpos($m, 'errno 113') !== false || strpos($m, 'unreachable') !== false || strpos($m, 'no route') !== false)
            return 'The web server has no route to the router. The portal must run on the host that owns the WireGuard interface.';
        return '';
    }

    /** One conversation per router at a time. Returns false if the router stayed busy for $wait seconds. */
    function th63_lock($rid, $wait)
    {
        static $held = [];
        $rid = (int)$rid;
        if (isset($held[$rid])) return true;
        $fh = @fopen(sys_get_temp_dir() . '/th63_router_' . $rid . '.lock', 'c');
        if (!$fh) return true;                       // cannot lock, carry on
        $deadline = microtime(true) + $wait;
        do {
            if (flock($fh, LOCK_EX | LOCK_NB)) { $held[$rid] = $fh; return true; }   // released when the request ends
            usleep(100000);
        } while (microtime(true) < $deadline);
        fclose($fh);
        return false;
    }

    /** Cheap row count using the API's count-only mode. */
    function th63_count(TabularRouterOSAPI $api, $path, array $query = [])
    {
        $rows = $api->comm($path, ['count-only' => ''], $query);
        return (int)($rows[0]['ret'] ?? 0);
    }

    /** RADIUS secret for a router: the FreeRADIUS nas table when it has a row, else the portal config. */
    function th63_radius_secret($pdo, array $router, array $TH)
    {
        try {
            $ips = array_values(array_filter([(string)($router['wg_ip'] ?? ''), (string)($router['mikrotik_ip'] ?? '')]));
            if ($ips) {
                $stmt = $pdo->prepare('SELECT secret FROM nas WHERE nasname IN (' . implode(',', array_fill(0, count($ips), '?')) . ') LIMIT 1');
                $stmt->execute($ips);
                $secret = $stmt->fetchColumn();
                if ($secret !== false && $secret !== '') return [(string)$secret, 'the FreeRADIUS nas table'];
            }
        } catch (Throwable $e) {
            // no nas table: fall through to the portal config
        }
        return [$TH['radius_secret'], 'the portal config'];
    }

    function th63_radius_active($pdo, $rid, $aid)
    {
        try {
            $stmt = $pdo->prepare("SELECT COUNT(*) FROM radacct a
                                   JOIN admin_routers r
                                     ON (a.nasipaddress = r.mikrotik_ip
                                         OR a.nasipaddress IN (SELECT client_ip FROM wireguard_peers WHERE router_id = r.id))
                                   WHERE r.id = ? AND r.admin_id = ? AND a.acctstoptime IS NULL");
            $stmt->execute([$rid, $aid]);
            return (int)$stmt->fetchColumn();
        } catch (Throwable $e) {
            return 0;
        }
    }

    /** Turns "/ip address print" into ['/ip/address/print', []]. Returns null when it needs the script runner. */
    function th63_parse_cli($line)
    {
        if ($line === '' || $line[0] !== '/') return null;
        if (preg_match('/[\[\];{}$|\r\n]|\bwhere\b/i', $line)) return null;

        preg_match_all('/(?:[^\s"]+|"(?:[^"\\\\]|\\\\.)*")+/', $line, $m);
        $skip = ['detail', 'terse', 'brief', 'without-paging', 'as-value'];
        $path = [];
        $args = [];
        foreach ($m[0] as $tok) {
            if (strpos($tok, '=') !== false) {
                list($k, $v) = explode('=', $tok, 2);
                if (strlen($v) >= 2 && $v[0] === '"' && substr($v, -1) === '"') {
                    $v = stripcslashes(substr($v, 1, -1));
                }
                $args[$k] = $v;
            } elseif (!$args && !in_array(strtolower($tok), $skip, true)) {
                $path[] = trim($tok, '/');
            }
        }
        return $path ? ['/' . implode('/', $path), $args] : null;
    }

    function th63_format_rows(array $rows)
    {
        if (!$rows) return '(no output)';
        $blocks = [];
        foreach ($rows as $i => $row) {
            $lines = ['#' . $i];
            foreach ($row as $k => $v) {
                if ($k === '.id') continue;
                $lines[] = "  {$k}: {$v}";
            }
            $blocks[] = implode("\n", $lines);
        }
        return implode("\n\n", $blocks);
    }

    function th63_recent_logs(TabularRouterOSAPI $api, $n)
    {
        $logs = $api->comm('/log/print', ['.proplist' => 'time,topics,message']);
        return array_slice(array_reverse($logs), 0, $n);
    }

    // ---- handlers ---------------------------------------------------------

    function th63_do_credentials($pdo, $rid, $aid)
    {
        $router = th63_router($pdo, $rid, $aid);
        if (!$router) th63_json(['success' => false, 'message' => 'Router not found.']);

        $user = trim((string)($_POST['mikrotik_user'] ?? ''));
        $port = (int)($_POST['mikrotik_port'] ?? 8728);
        if ($user === '') th63_json(['success' => false, 'message' => 'Username is required.']);
        if ($port < 1 || $port > 65535) th63_json(['success' => false, 'message' => 'Port must be between 1 and 65535.']);

        if (($_POST['clear_pass'] ?? '') === '1')            $pass = '';
        elseif ((string)($_POST['mikrotik_pass'] ?? '') !== '') $pass = (string)$_POST['mikrotik_pass'];
        else                                                  $pass = (string)$router['mikrotik_pass'];   // blank keeps current

        $pdo->prepare("UPDATE admin_routers SET mikrotik_user = ?, mikrotik_pass = ?, mikrotik_port = ? WHERE id = ? AND admin_id = ?")
            ->execute([$user, $pass, $port, $rid, $aid]);

        th63_json(['success' => true, 'message' => 'Router login saved. Reconnecting.']);
    }

    function th63_do_telemetry($pdo, $rid, $aid, array $TH)
    {
        $full   = ($_POST['full'] ?? '') === '1';     // identity and log only on full refreshes
        $radius = th63_radius_active($pdo, $rid, $aid);
        try {
            $c = th63_connect($pdo, $rid, $aid, $TH);
            $api = $c['api'];

            // Kept light on purpose: the router may be a hAP lite at high CPU
            $res = $api->comm('/system/resource/print', [
                '.proplist' => 'cpu-load,free-memory,total-memory,free-hdd-space,uptime,version,board-name,platform',
            ])[0] ?? [];
            if (!$res) {
                throw new RuntimeException('Logged in, but /system/resource/print failed: '
                    . ($api->error ?: 'empty reply') . ' (the API user needs the read policy).');
            }
            $hot = th63_count($api, '/ip/hotspot/active/print');
            $ppp = th63_count($api, '/ppp/active/print', ['service' => 'pppoe']);

            $mb = function ($bytes) { return round((int)$bytes / 1048576, 1); };
            $out = [
                'success'        => true,
                'via'            => $c['via'],
                'board'          => $res['board-name'] ?? ($res['platform'] ?? 'RouterOS'),
                'version'        => $res['version'] ?? 'unknown',
                'uptime'         => $res['uptime'] ?? 'unknown',
                'cpu_load'       => (int)($res['cpu-load'] ?? 0),
                'free_memory'    => $mb($res['free-memory'] ?? 0),
                'total_memory'   => $mb($res['total-memory'] ?? 0),
                'free_hdd'       => $mb($res['free-hdd-space'] ?? 0),
                'hotspot_active' => $hot,
                'ppp_active'     => $ppp,
                'total_users'    => max($hot + $ppp, $radius),
            ];
            if ($full) {
                $ident = $api->comm('/system/identity/print')[0] ?? [];
                $out['identity'] = $ident['name'] ?? 'MikroTik';
                $out['logs']     = th63_recent_logs($api, 30);
            }
            $api->disconnect();
            th63_json($out);
        } catch (Exception $e) {
            th63_json([
                'success'       => false,
                'message'       => $e->getMessage(),
                'hint'          => th63_hint($e->getMessage()),
                'radius_active' => $radius,
            ]);
        }
    }

    function th63_do_exec($pdo, $rid, $aid, array $TH)
    {
        $cmd = trim((string)($_POST['command'] ?? ''));
        if ($cmd === '') th63_json(['success' => false, 'message' => 'Enter a command first.']);

        try {
            $c = th63_connect($pdo, $rid, $aid, $TH);
            $api = $c['api'];
            $parsed = th63_parse_cli($cmd);

            if ($parsed) {
                $rows = $api->comm($parsed[0], $parsed[1]);
                if ($api->error !== '') {
                    $err = $api->error;
                    $api->disconnect();
                    th63_json(['success' => false, 'message' => $err, 'hint' => th63_hint($err)]);
                }
                $api->disconnect();
                th63_json(['success' => true, 'mode' => 'api', 'output' => th63_format_rows($rows), 'logs' => []]);
            }

            $r = $api->runScript($cmd);
            $logs = th63_recent_logs($api, 6);
            $api->disconnect();
            if (!$r['ok']) th63_json(['success' => false, 'message' => $r['error'], 'logs' => $logs]);
            th63_json([
                'success' => true,
                'mode'    => 'script',
                'output'  => 'Script ran without errors. Output from :put is not captured, so the latest router log lines are shown below.',
                'logs'    => $logs,
            ]);
        } catch (Exception $e) {
            th63_json(['success' => false, 'message' => $e->getMessage(), 'hint' => th63_hint($e->getMessage())]);
        }
    }

    function th63_do_autoconfig($pdo, $rid, $aid, array $TH)
    {
        $type = (string)($_POST['config_type'] ?? '');
        if (!in_array($type, ['hotspot', 'pppoe'], true)) th63_json(['success' => false, 'message' => 'Unknown setup type.']);

        $router = th63_router($pdo, $rid, $aid);
        if (!$router) th63_json(['success' => false, 'message' => 'Router not found.']);

        $ip = $TH['core_ip'];
        list($secretPlain, $secretFrom) = th63_radius_secret($pdo, $router, $TH);
        $srcOpt = '';
        if (!empty($router['wg_ip']) && is_file($TH['provision_dir'] . '/config.php')) {   // tunnel router: use the tunnel address and secret
            $pc = require $TH['provision_dir'] . '/config.php';
            if (!empty($pc['radius_secret'])) {
                $ip = $TH['wg_server_ip']; $secretPlain = $pc['radius_secret']; $secretFrom = 'the tunnel configuration'; $srcOpt = ' src-address=' . $router['wg_ip'];
            }
        }
        $sec = addcslashes($secretPlain, '"\\$');

        // Every line is safe to run again. Nothing here clears sessions, leases or connections.
        if ($type === 'hotspot') {
            $comment = 'TabularHost-Radius';
            $lines = [
                '/radius remove [find where address=' . $ip . ' && service~"hotspot"]',
                '/radius remove [find where comment="TabularHost-Radius"]',
                "/radius add comment=\"TabularHost-Radius\" service=hotspot address={$ip} secret=\"{$sec}\" authentication-port=1812 accounting-port=1813 timeout=3s{$srcOpt}",
                '/radius incoming set accept=yes port=3799',
                // the profile each hotspot server really uses, not just "default"
                ':foreach s in=[/ip hotspot find] do={ /ip hotspot profile set [find where name=[/ip hotspot get $s profile]] use-radius=yes radius-accounting=yes radius-interim-update=1m }',
                '/ip hotspot walled-garden remove [find where comment="TabularHost-Walled"]',
                '/ip hotspot walled-garden ip remove [find where comment="TabularHost-Walled"]',
            ];
            $hosts = ['tabularhost.shop', '*.tabularhost.shop', 'paystack.com', '*.paystack.com', 'paystack.co', '*.paystack.co', 'safaricom.co.ke', '*.safaricom.co.ke'];
            foreach ($hosts as $h) {
                $lines[] = "/ip hotspot walled-garden add comment=\"TabularHost-Walled\" dst-host=\"{$h}\"";
            }
            $lines[] = "/ip hotspot walled-garden ip add comment=\"TabularHost-Walled\" action=accept dst-address={$ip}";
            $lines[] = '/ip hotspot walled-garden ip add comment="TabularHost-Walled" action=accept dst-host=cdnjs.cloudflare.com';
            $lines[] = '/ip hotspot walled-garden ip add comment="TabularHost-Walled" action=accept dst-host=fonts.googleapis.com';
            // gstatic entries stop Android from detecting the captive portal
            $lines[] = '/ip hotspot walled-garden remove [find where dst-host~"gstatic"]';
            $lines[] = '/ip hotspot walled-garden ip remove [find where dst-host~"gstatic"]';
            $lines[] = '/log info "TabularHost hotspot RADIUS setup applied"';
        } else {
            $comment = 'TabularHost-Radius-PPP';
            $lines = [
                '/radius remove [find where address=' . $ip . ' && service~"ppp"]',
                '/radius remove [find where comment="TabularHost-Radius-PPP"]',
                "/radius add comment=\"TabularHost-Radius-PPP\" service=ppp address={$ip} secret=\"{$sec}\" authentication-port=1812 accounting-port=1813 timeout=3s{$srcOpt}",
                '/radius incoming set accept=yes port=3799',
                '/ppp aaa set use-radius=yes accounting=yes interim-update=1m',
                ':if ([:len [/ip pool find where name="pppoe-pool"]] = 0) do={ /ip pool add name=pppoe-pool ranges=10.0.0.2-10.0.0.254 }',
                ':if ([:len [/ppp profile find where name="pppoe-radius"]] = 0) do={ /ppp profile add name=pppoe-radius local-address=10.0.0.1 remote-address=pppoe-pool dns-server=8.8.8.8,8.8.4.4 }',
                ':if ([:len [/ip firewall nat find where src-address="10.0.0.0/24" && action=masquerade]] = 0) do={ /ip firewall nat add chain=srcnat src-address=10.0.0.0/24 action=masquerade comment="PPPoE Internet Access" }',
                '/log info "TabularHost PPPoE RADIUS setup applied"',
            ];
        }
        $script = implode("\n", $lines);

        try {
            $c = th63_connect($pdo, $rid, $aid, $TH);
            $api = $c['api'];
            $run = $api->runScript($script);
            if (!$run['ok']) {
                $logs = th63_recent_logs($api, 6);
                $api->disconnect();
                th63_json(['success' => false, 'message' => 'The router rejected the script: ' . $run['error'], 'hint' => th63_hint($run['error']), 'logs' => $logs]);
            }

            // Read everything back so the result shows what the router really holds
            $steps = [['label' => 'RADIUS secret source', 'status' => 'info',
                       'detail' => "Used the secret from {$secretFrom}. It must match what FreeRADIUS has for this router."]];
            $add = function ($label, $ok, $detail = '', $warnOnly = false) use (&$steps) {
                $steps[] = ['label' => $label, 'status' => $ok ? 'ok' : ($warnOnly ? 'warn' : 'fail'), 'detail' => $detail];
            };

            $rc = $api->comm('/radius/print', [], ['comment' => $comment])[0] ?? [];
            $secretOk = !isset($rc['secret']) || $rc['secret'] === $secretPlain;
            $add("RADIUS client for {$ip}", $rc && ($rc['address'] ?? '') === $ip && $secretOk,
                 $rc ? ($secretOk ? '' : 'The secret on the router differs from the one sent.') : 'No entry found after the script ran.');

            $inc = $api->comm('/radius/incoming/print')[0] ?? [];
            $add('Disconnect requests accepted on port 3799', ($inc['accept'] ?? '') === 'true');

            if ($type === 'hotspot') {
                $servers = $api->comm('/ip/hotspot/print');
                if (!$servers) {
                    $add('Hotspot server exists', false, 'No hotspot server was found. Run the hotspot provisioning script first.');
                } else {
                    $used = array_values(array_unique(array_column($servers, 'profile')));
                    $bad = [];
                    foreach ($api->comm('/ip/hotspot/profile/print') as $p) {
                        if (in_array($p['name'] ?? '', $used, true)
                            && (($p['use-radius'] ?? '') !== 'true' || ($p['radius-accounting'] ?? 'true') === 'false')) {
                            $bad[] = $p['name'];
                        }
                    }
                    $add('Hotspot profile uses RADIUS with accounting', !$bad,
                         $bad ? 'Not enabled on: ' . implode(', ', $bad) : 'Profile in use: ' . implode(', ', $used));
                }
                $wg = $api->comm('/ip/hotspot/walled-garden/print', ['.proplist' => '.id'], ['comment' => 'TabularHost-Walled']);
                $add('Walled garden allows billing, Paystack and M-Pesa', count($wg) > 0, count($wg) . ' host entries');
            } else {
                $aaa = $api->comm('/ppp/aaa/print')[0] ?? [];
                $add('PPP uses RADIUS with accounting', ($aaa['use-radius'] ?? '') === 'true' && ($aaa['accounting'] ?? '') === 'true',
                     'Interim update: ' . ($aaa['interim-update'] ?? 'unknown'));
                $add('PPPoE profile "pppoe-radius" exists', count($api->comm('/ppp/profile/print', ['.proplist' => '.id'], ['name' => 'pppoe-radius'])) > 0, '', true);
                $add('PPPoE server is running', count($api->comm('/interface/pppoe-server/server/print', ['.proplist' => '.id'])) > 0,
                     'None found. Run the PPPoE provisioning script to create one.', true);
            }
            $api->disconnect();

            $failed = false;
            foreach ($steps as $s) if ($s['status'] === 'fail') $failed = true;
            th63_json([
                'success' => !$failed,
                'message' => $failed ? 'The script ran, but some settings did not stick.' : 'Setup applied and checked on the router.',
                'steps'   => $steps,
            ]);
        } catch (Exception $e) {
            th63_json(['success' => false, 'message' => $e->getMessage(), 'hint' => th63_hint($e->getMessage())]);
        }
    }

    function th63_do_diagnose($pdo, $rid, $aid, array $TH)
    {
        $router = th63_router($pdo, $rid, $aid);
        if (!$router) th63_json(['success' => false, 'message' => 'Router not found.']);

        $targets = th63_targets($router);
        if (!$targets) th63_json(['success' => false, 'message' => 'This router has no WireGuard or management IP saved.']);

        $t     = $targets[0];
        $ip    = $t['ip'];
        $port  = (int)$router['mikrotik_port'] ?: 8728;
        $steps = [];

        $steps[] = ['name' => 'Portal host', 'status' => 'info',
                    'detail' => 'PHP ' . PHP_SAPI . ' on ' . gethostname() . ". Testing {$ip} ({$t['label']})."];

        // 1. WireGuard handshake (needs the sudoers entry from the setup notes)
        if ($t['label'] !== 'WireGuard tunnel') {
            $steps[] = ['name' => 'WireGuard handshake', 'status' => 'skip', 'detail' => 'No tunnel address saved for this router.'];
        } elseif (empty($router['wg_pubkey'])) {
            $steps[] = ['name' => 'WireGuard handshake', 'status' => 'skip', 'detail' => 'No peer public key is stored for this router.'];
        } elseif (!function_exists('shell_exec')) {
            $steps[] = ['name' => 'WireGuard handshake', 'status' => 'skip', 'detail' => 'shell_exec is disabled in PHP, so the handshake cannot be read.'];
        } else {
            $out = (string)@shell_exec('sudo -n /usr/bin/wg show all latest-handshakes 2>&1');
            $age = null;
            foreach (explode("\n", trim($out)) as $line) {
                $p = preg_split('/\s+/', trim($line));
                if (count($p) >= 3 && $p[1] === $router['wg_pubkey'] && (int)$p[2] > 0) $age = time() - (int)$p[2];
            }
            if ($age === null) {
                $steps[] = ['name' => 'WireGuard handshake', 'status' => 'warn',
                            'detail' => 'No handshake found for this peer. wg said: ' . (trim($out) ?: 'nothing'),
                            'hint'   => 'If wg printed a sudo error, allow it: www-data ALL=(root) NOPASSWD: /usr/bin/wg show all latest-handshakes'];
            } elseif ($age < 240) {
                $steps[] = ['name' => 'WireGuard handshake', 'status' => 'ok', 'detail' => "Last handshake {$age} seconds ago."];
            } else {
                $steps[] = ['name' => 'WireGuard handshake', 'status' => 'fail', 'detail' => "Last handshake {$age} seconds ago.",
                            'hint' => 'The tunnel is down. Check the keys, the endpoint and persistent-keepalive on the router.'];
            }
        }

        // 2. TCP reachability. errno separates dropped packets (110) from a closed port (111).
        $apiOpen = false;
        foreach ([[$port, 'API', 'fail'], [8291, 'WinBox', 'warn']] as $row) {
            list($p, $label, $badStatus) = $row;
            $errno = 0; $errstr = '';
            $s = @fsockopen($ip, $p, $errno, $errstr, 2);
            if ($s) {
                fclose($s);
                if ($label === 'API') $apiOpen = true;
                $steps[] = ['name' => "{$label} port {$p}", 'status' => 'ok', 'detail' => 'Accepting connections.'];
            } else {
                $msg = "errno {$errno}: {$errstr}";
                $steps[] = ['name' => "{$label} port {$p}", 'status' => $badStatus, 'detail' => $msg, 'hint' => th63_hint($msg)];
            }
        }

        // 3. API login and a real command
        if (!$apiOpen) {
            $steps[] = ['name' => 'API login', 'status' => 'skip', 'detail' => 'Skipped because the API port is unreachable.'];
        } else {
            $api = new TabularRouterOSAPI();
            $ok  = $api->connect($ip, $router['mikrotik_user'] ?: 'admin', (string)$router['mikrotik_pass'], $port, $TH['connect_timeout'], $TH['read_timeout']);
            if (!$ok) {
                $steps[] = ['name' => 'API login', 'status' => 'fail', 'detail' => $api->error, 'hint' => th63_hint($api->error)];
            } else {
                $steps[] = ['name' => 'API login', 'status' => 'ok', 'detail' => 'Authenticated.'];
                $res = $api->comm('/system/resource/print')[0] ?? [];
                $steps[] = $res
                    ? ['name' => 'Router reply', 'status' => 'ok', 'detail' => ($res['board-name'] ?? 'RouterOS') . ' running RouterOS ' . ($res['version'] ?? '?') . ', uptime ' . ($res['uptime'] ?? '?') . '.']
                    : ['name' => 'Router reply', 'status' => 'fail', 'detail' => $api->error ?: 'Empty reply.', 'hint' => 'The API user needs the read policy.'];
                $api->disconnect();
            }
        }

        $failed = null;
        foreach ($steps as $s) if ($s['status'] === 'fail') { $failed = $s; break; }
        th63_json([
            'success' => true,
            'healthy' => $failed === null,
            'verdict' => $failed ? "{$failed['name']} failed." : 'Every check passed. The portal can reach this router.',
            'steps'   => $steps,
        ]);
    }
}

// ============================================================================
// 4. AJAX DISPATCHER
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'XMLHttpRequest') {

    if (!hash_equals($csrf, (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) {
        th63_json(['success' => false, 'message' => 'Your page token expired. Reload the page and try again.'], 403);
    }

    $rid    = (int)($_POST['router_id'] ?? 0);
    $action = (string)($_POST['action'] ?? '');

    // Free the session lock so a slow router never blocks the rest of the portal
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();

    // One conversation per router at a time. Polling skips when busy; commands wait their turn.
    if (!in_array($action, ['update_credentials', 'prov_create', 'prov_status', 'prov_revoke'], true) && !th63_lock($rid, $action === 'get_telemetry' ? 0 : $TH['lock_wait'])) {
        th63_json($action === 'get_telemetry'
            ? ['success' => false, 'busy' => true, 'message' => 'Another request is talking to the router.']
            : ['success' => false, 'message' => 'The router is busy with another request. Try again in a few seconds.']);
    }

    switch ($action) {
        case 'update_credentials': th63_do_credentials($pdo, $rid, $admin_id);
        case 'get_telemetry':      th63_do_telemetry($pdo, $rid, $admin_id, $TH);
        case 'exec_cli':           th63_do_exec($pdo, $rid, $admin_id, $TH);
        case 'auto_config':        th63_do_autoconfig($pdo, $rid, $admin_id, $TH);
        case 'diagnose':           th63_do_diagnose($pdo, $rid, $admin_id, $TH);
        case 'prov_create':
        case 'prov_status':
        case 'prov_revoke':        require_once $TH['provision_dir'] . '/lib.php'; th_prov_ajax($pdo, $admin_id, $action);
        default:                   th63_json(['success' => false, 'message' => 'Unknown action.']);
    }
}

// ============================================================================
// 5. PAGE DATA
// ============================================================================
$stmt = $pdo->prepare("SELECT r.*, w.client_ip AS wg_ip, w.public_key AS wg_pubkey
                       FROM admin_routers r
                       LEFT JOIN wireguard_peers w ON w.router_id = r.id
                       WHERE r.admin_id = ?
                       ORDER BY r.id DESC");
$stmt->execute([$admin_id]);
$routers = $stmt->fetchAll(PDO::FETCH_ASSOC);

$selected_router_id = (int)($_GET['router_id'] ?? ($routers[0]['id'] ?? 0));
$current_router = null;
foreach ($routers as $r) {
    if ((int)$r['id'] === $selected_router_id) { $current_router = $r; break; }
}
if (!$current_router && $routers) {
    $current_router = $routers[0];
    $selected_router_id = (int)$current_router['id'];
}

// Narrow fix script: only the portal's tunnel address may reach the API
$fix_script = "/ip service set api disabled=no port=8728 address={$TH['wg_network']}\n"
            . "/ip firewall filter add chain=input in-interface={$TH['wg_iface']} protocol=tcp dst-port=8728 src-address={$TH['wg_server_ip']} action=accept place-before=0 comment=\"TabularHost API via WireGuard\"";
?>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Serif:wght@600&display=swap" rel="stylesheet">

<style>
/* ============================ 6. STYLES ================================== */
/* Colours come from the portal's own variables (--surface, --surface-2, --border, --ink, --ink-dim)
   when it defines them, and from the fallbacks below when it does not.
   The script sets data-th="dark" or "light" by reading the real page background. */
.th63 {
    --k-card: var(--surface, #ffffff); --k-card2: var(--surface-2, #f5f7f7); --k-line: var(--border, #dbe2e0);
    --k-ink: var(--ink, #16201f); --k-ink2: var(--ink-dim, #51605d); --k-ink3: #7a8785;
    --k-field: #ffffff; --k-accent: #0e7c70; --k-accent-d: #0a5f56; --k-ring: rgba(14,124,112,.2);
    --k-btn: #12302f; --k-btn-h: #1c4745; --k-btn-ink: #ffffff;
    --k-shadow: 0 1px 2px rgba(16,32,30,.06), 0 6px 16px -8px rgba(16,32,30,.12);
    --k-ok: #148a52; --k-ok-bg: #eef9f3; --k-ok-ink: #0d6b3e; --k-ok-ln: #c3e9d3;
    --k-warn: #c98410; --k-warn-bg: #fff8e8; --k-warn-ink: #7a4f00; --k-warn-ln: #f1dca5;
    --k-bad: #c0301f; --k-bad-bg: #fff3f1; --k-bad-ink: #8f1f12; --k-bad-ln: #f3c8c0;
    --k-info-bg: #ebf6f4; --k-info-ink: #0a5f56; --k-info-ln: #c4e1dc;
    --k-term: #0f1716; --k-term-bar: #15201f; --k-term-line: #25342f; --k-term-ink: #d5e2df;
    --k-term-cmd: #6fd8c8; --k-term-ok: #5fd99b; --k-term-bad: #ff8a78; --k-term-dim: #7f918d;
    --k-sans: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-family: var(--k-sans); font-size: 14px; line-height: 1.5; color: var(--k-ink);
    -webkit-font-smoothing: antialiased;
}
.th63[data-th="dark"] {
    --k-card: var(--surface, #172221); --k-card2: var(--surface-2, #1d2c2b); --k-line: var(--border, #2c3d3b);
    --k-ink: var(--ink, #e8f0ee); --k-ink2: var(--ink-dim, #aab9b6); --k-ink3: #7d8e8b;
    --k-field: #101a19; --k-accent: #35b8a8; --k-accent-d: #5fd0c2; --k-ring: rgba(53,184,168,.28);
    --k-btn: #1f9d8f; --k-btn-h: #25b3a4; --k-btn-ink: #04201c;
    --k-shadow: 0 1px 2px rgba(0,0,0,.35);
    --k-ok: #4ade9c; --k-ok-bg: #11291f; --k-ok-ink: #8ff0c3; --k-ok-ln: #1d4a37;
    --k-warn: #e8a93a; --k-warn-bg: #2b2210; --k-warn-ink: #f3cf85; --k-warn-ln: #55421a;
    --k-bad: #ff7b6b; --k-bad-bg: #2d1815; --k-bad-ink: #ffb0a5; --k-bad-ln: #5a2b25;
    --k-info-bg: #12292a; --k-info-ink: #7fdcd0; --k-info-ln: #1f4b4a;
    --k-term: #0b1211; --k-term-bar: #111b1a; --k-term-line: #233230;
}
.th63 *, .th63 *::before, .th63 *::after { box-sizing: border-box; }
.th63 [hidden] { display: none !important; }
.th63 h1, .th63 h2, .th63 h3, .th63 p { margin: 0; }
.th63 .mono { font-family: SFMono-Regular, Consolas, 'Liberation Mono', monospace; }
.th63 :focus-visible { outline: 2px solid var(--k-accent); outline-offset: 2px; }

#th63Root { width: 100%; max-width: 1000px; margin: 0 auto; padding: 8px 4px 40px; display: flex; flex-direction: column; gap: 16px; }

/* ---- cards (the .sheet and .edge wrappers are kept for ui.php but add nothing) ---- */
.th63 .sheet, .th63 .edge { display: contents; }
.th63 .paper { background: var(--k-card); border: 1px solid var(--k-line); border-radius: 12px; padding: 20px 22px; box-shadow: var(--k-shadow); }
.th63 .edge.dark .paper { background: var(--k-term); border-color: var(--k-term-line); padding: 0; overflow: hidden; }

.th63 h1 { font-size: 20px; font-weight: 600; line-height: 1.3; letter-spacing: -.01em; }
.th63 h2 { font-size: 15.5px; font-weight: 600; line-height: 1.35; }
.th63 .lede, .th63 .sec-note { margin-top: 2px; font-size: 13px; color: var(--k-ink2); }
.th63 .sec-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 10px 16px; }
.th63 .head-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px 20px; }
.th63 .head-tools { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.th63 .head-tools select { max-width: 100%; min-width: 0; }

/* ---- buttons, fields, pills ---- */
.th63 .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 8px; height: 36px; padding: 0 15px;
    border: 1px solid var(--k-line); border-radius: 8px; background: var(--k-card); color: var(--k-ink);
    font: 500 13.5px var(--k-sans); cursor: pointer; transition: background .15s, border-color .15s;
}
.th63 .btn:hover { background: var(--k-card2); border-color: var(--k-ink3); }
.th63 .btn.primary { background: var(--k-btn); border-color: var(--k-btn); color: var(--k-btn-ink); }
.th63 .btn.primary:hover { background: var(--k-btn-h); border-color: var(--k-btn-h); }
.th63 .btn.danger { background: var(--k-bad); border-color: var(--k-bad); color: #fff; }
.th63 .btn.sm { height: 30px; padding: 0 12px; font-size: 12.5px; }
.th63 .btn[disabled] { opacity: .6; cursor: wait; }
.th63 select, .th63 .field, .th63 .th-input {
    height: 36px; padding: 0 12px; border: 1px solid var(--k-line); border-radius: 8px; background: var(--k-field); color: var(--k-ink);
    font: 14px var(--k-sans); transition: border-color .15s, box-shadow .15s;
}
.th63 .field, .th63 .th-input { width: 100%; }
.th63 select:focus, .th63 .field:focus, .th63 .th-input:focus { outline: none; border-color: var(--k-accent); box-shadow: 0 0 0 3px var(--k-ring); }
.th63 .field-label { display: block; margin-bottom: 4px; font-size: 13px; font-weight: 500; color: var(--k-ink2); }
.th63 .pill { display: inline-flex; align-items: center; gap: 7px; padding: 3px 11px; border-radius: 999px; font-size: 12.5px; font-weight: 500; max-width: 100%; border: 1px solid transparent; }
.th63 .pill .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex: none; }
.th63 .pill.warn .dot { animation: pulse 1s ease-in-out infinite; }
.th63 .pill.ok   { background: var(--k-ok-bg);   color: var(--k-ok-ink);   border-color: var(--k-ok-ln); }
.th63 .pill.warn { background: var(--k-warn-bg); color: var(--k-warn-ink); border-color: var(--k-warn-ln); }
.th63 .pill.bad  { background: var(--k-bad-bg);  color: var(--k-bad-ink);  border-color: var(--k-bad-ln); }
.th63 .pill.info { background: var(--k-info-bg); color: var(--k-info-ink); border-color: var(--k-info-ln); }
@keyframes pulse { 50% { opacity: .3; } }

/* ---- notice cards (popups and the connection panel) ---- */
.th63 .notice {
    display: none; position: relative; padding: 13px 14px 13px 16px; gap: 13px; align-items: flex-start;
    border: 1px solid; border-radius: 12px; overflow: hidden; font-size: 13px; line-height: 1.45; text-align: left;
}
.th63 .notice.show { display: flex; animation: noticeIn .4s cubic-bezier(.2,.8,.2,1) both; }
.th63 .notice::before { content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; background: var(--n-color); }
.th63 .n-ico {
    position: relative; flex: 0 0 32px; width: 32px; height: 32px; border-radius: 50%; display: grid; place-items: center; color: #fff;
    background: var(--n-color);
}
.th63 .n-ico::after { content: ''; position: absolute; inset: 0; border-radius: 50%; border: 2px solid var(--n-color); opacity: 0; animation: ring 1.1s .25s ease-out 1 both; }
.th63 .n-ico svg { width: 18px; height: 18px; display: block; overflow: visible; }
.th63 .n-body { min-width: 0; flex: 1; padding-top: 1px; }
.th63 .n-title { display: block; font-size: 13.5px; font-weight: 600; line-height: 1.3; color: var(--n-ink); }
.th63 .n-text { margin-top: 2px; color: var(--k-ink2); overflow-wrap: anywhere; white-space: pre-line; }
.th63 .n-close { flex: none; width: 24px; height: 24px; margin: -3px -4px 0 0; border: 0; background: transparent; border-radius: 6px; font-size: 18px; line-height: 1; color: var(--k-ink2); cursor: pointer; }
.th63 .n-close:hover { background: rgba(127,127,127,.15); }
.th63 .notice.error   { --n-color: var(--k-bad);  --n-ink: var(--k-bad-ink);  background: var(--k-bad-bg);  border-color: var(--k-bad-ln); }
.th63 .notice.success { --n-color: var(--k-ok);   --n-ink: var(--k-ok-ink);   background: var(--k-ok-bg);   border-color: var(--k-ok-ln); }
.th63 .notice.warn    { --n-color: var(--k-warn); --n-ink: var(--k-warn-ink); background: var(--k-warn-bg); border-color: var(--k-warn-ln); }
.th63 .notice.info    { --n-color: var(--k-accent); --n-ink: var(--k-info-ink); background: var(--k-info-bg); border-color: var(--k-info-ln); }
.th63[data-th="dark"] .n-ico { color: #0b1211; }
.th63 .notice.error.show { animation: noticeIn .4s cubic-bezier(.2,.8,.2,1) both, shake .5s .15s cubic-bezier(.36,.07,.19,1) both; }
.th63 .tick-path { stroke-dasharray: 26; stroke-dashoffset: 26; animation: draw .5s .3s cubic-bezier(.65,0,.35,1) forwards; }
.th63 .notice.success .n-ico { animation: pop .5s .05s cubic-bezier(.2,1.4,.4,1) both; }
.th63 .ex-line { stroke-dasharray: 8; stroke-dashoffset: 8; animation: draw .35s .3s ease-out forwards; }
.th63 .ex-dot { opacity: 0; animation: fadeIn .2s .62s ease-out forwards; }
@keyframes noticeIn { from { opacity: 0; transform: translateY(-8px) scale(.985); } to { opacity: 1; transform: none; } }
@keyframes draw { to { stroke-dashoffset: 0; } }
@keyframes fadeIn { to { opacity: 1; } }
@keyframes pop { 0% { transform: scale(.4); } 100% { transform: scale(1); } }
@keyframes ring { 0% { transform: scale(1); opacity: .55; } 100% { transform: scale(1.9); opacity: 0; } }
@keyframes shake { 10%,90% { transform: translateX(-1px); } 20%,80% { transform: translateX(2px); } 30%,50%,70% { transform: translateX(-4px); } 40%,60% { transform: translateX(4px); } }
@keyframes toastOut { to { opacity: 0; transform: translateY(-8px); } }

.th63 #doctor .n-ico { margin-top: 2px; }
.th63 .errbox { margin: 8px 0 0; padding: 9px 11px; border-radius: 8px; background: rgba(192,48,31,.08); color: var(--k-bad-ink); font-size: 12.5px; white-space: pre-wrap; word-break: break-word; }
.th63 .hint { margin-top: 8px; color: var(--k-ink2); }
.th63 .doc-actions { margin-top: 12px; display: flex; flex-wrap: wrap; gap: 8px; }
.th63 details.fix { margin-top: 12px; font-size: 13px; }
.th63 details.fix summary, .th63 details.multi summary { cursor: pointer; font-weight: 500; }
.th63 details.fix pre { margin: 8px 0; padding: 10px 12px; border-radius: 8px; background: var(--k-term); color: var(--k-term-cmd); font-size: 12px; overflow-x: auto; }

/* ---- step lists ---- */
.th63 .steps { list-style: none; margin: 12px 0 0; padding: 0; border: 1px solid var(--k-line); border-radius: 10px; overflow: hidden; background: var(--k-card); }
.th63 .steps li { display: flex; gap: 12px; padding: 9px 12px; font-size: 13px; }
.th63 .steps li + li { border-top: 1px solid var(--k-line); }
.th63 .steps .tag { flex: none; min-width: 64px; font-size: 12px; font-weight: 600; }
.th63 .steps .ok .tag { color: var(--k-ok); } .th63 .steps .fail .tag { color: var(--k-bad); }
.th63 .steps .warn .tag { color: var(--k-warn); } .th63 .steps .info .tag, .th63 .steps .skip .tag { color: var(--k-ink3); }
.th63 .steps .s-name { font-weight: 500; } .th63 .steps .s-detail, .th63 .steps .s-hint { color: var(--k-ink2); word-break: break-word; }

/* ---- status tiles ---- */
.th63 .stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.th63 .stat { background: var(--k-card); border: 1px solid var(--k-line); border-radius: 12px; box-shadow: var(--k-shadow); padding: 16px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.th63 .stat-label { font-size: 12.5px; font-weight: 500; color: var(--k-ink3); }
.th63 .stat-value { font-size: 22px; font-weight: 600; line-height: 1.2; font-variant-numeric: tabular-nums; word-break: break-word; }
.th63 .stat-sub { font-size: 12px; color: var(--k-ink2); word-break: break-word; }
.th63 .meter { width: 100%; height: 5px; border-radius: 99px; background: var(--k-line); overflow: hidden; }
.th63 .meter > span { display: block; height: 100%; width: 0; background: var(--k-ok); transition: width .4s ease; }
.th63 .meter > span.mid { background: #d49412; } .th63 .meter > span.high { background: var(--k-bad); }

/* ---- setup ---- */
.th63 .setup { margin-top: 16px; display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.th63 .setup-item { border: 1px solid var(--k-line); border-radius: 10px; padding: 16px; display: flex; flex-direction: column; align-items: flex-start; gap: 10px; background: var(--k-card2); }
.th63 .setup-item strong { font-size: 14px; }
.th63 .setup-item p { font-size: 13px; color: var(--k-ink2); }
.th63 .setup-item .steps { width: 100%; margin-top: 2px; }

/* ---- terminal (dark in both themes) ---- */
.th63 .term-bar { padding: 10px 14px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; background: var(--k-term-bar); border-bottom: 1px solid var(--k-term-line); }
.th63 .term-prompt { color: var(--k-term-dim); font-size: 12.5px; }
.th63 .term .btn { background: #1b2a28; border-color: #2d413d; color: #e3efec; }
.th63 .term .btn:hover { background: #26403a; }
.th63 .term .btn.primary { background: #1f9d8f; border-color: #1f9d8f; color: #04201c; }
.th63 .term-screen { height: 300px; overflow-y: auto; padding: 14px; font-size: 12.5px; line-height: 1.55; color: var(--k-term-ink); }
.th63 .term-screen div { white-space: pre-wrap; word-break: break-word; margin-bottom: 2px; }
.th63 .term-screen .cmd { color: var(--k-term-cmd); margin-top: 8px; } .th63 .term-screen .ok { color: var(--k-term-ok); }
.th63 .term-screen .err { color: var(--k-term-bad); } .th63 .term-screen .dim { color: var(--k-term-dim); }
.th63 .chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 8px 12px; border-top: 1px solid var(--k-term-line); background: var(--k-term-bar); }
.th63 .chip { background: transparent; border: 1px solid #2d413d; color: var(--k-term-dim); border-radius: 99px; padding: 3px 10px; font-size: 12px; cursor: pointer; }
.th63 .chip:hover { color: var(--k-term-cmd); border-color: var(--k-term-cmd); }
.th63 .term-input { display: flex; align-items: center; gap: 10px; padding: 8px 12px; border-top: 1px solid var(--k-term-line); background: var(--k-term-bar); }
.th63 .term-input .caret { color: var(--k-term-ok); font-weight: 700; }
.th63 .term-input input { flex: 1; min-width: 0; background: transparent; border: 0; color: var(--k-term-cmd); font-size: 14px; outline: none; }
.th63 details.multi { border-top: 1px solid var(--k-term-line); background: var(--k-term-bar); padding: 8px 12px; }
.th63 details.multi summary { font-size: 12.5px; color: var(--k-term-dim); }
.th63 details.multi textarea { width: 100%; margin-top: 8px; min-height: 100px; resize: vertical; background: var(--k-term); border: 1px solid #2d413d; border-radius: 8px; color: var(--k-term-cmd); font-size: 12.5px; padding: 8px; }
.th63 details.multi .row { display: flex; justify-content: flex-end; margin-top: 6px; }

/* ---- log ---- */
.th63 details.logbox summary { display: flex; align-items: center; gap: 10px; font-size: 15.5px; font-weight: 600; cursor: pointer; }
.th63 .logs { margin-top: 12px; max-height: 260px; overflow-y: auto; font-size: 12.5px; }
.th63 .logs .row { padding: 7px 0; border-bottom: 1px solid var(--k-line); display: grid; grid-template-columns: auto 1fr; gap: 4px 12px; word-break: break-word; }
.th63 .logs .row:last-child { border-bottom: 0; }
.th63 .logs .time { color: var(--k-ink3); } .th63 .logs .topic { font-weight: 600; color: var(--k-accent-d); }
.th63 .logs .row.bad .topic, .th63 .logs .row.bad .msg { color: var(--k-bad); }
.th63 .logs .empty { color: var(--k-ink3); padding: 10px 0; }

/* ---- popups and dialogs ---- */
#th63Toasts { position: fixed; z-index: 100000; left: 50%; transform: translateX(-50%); top: calc(14px + env(safe-area-inset-top, 0px)); width: min(440px, calc(100vw - 24px)); display: flex; flex-direction: column; gap: 10px; pointer-events: none; }
#th63Toasts .notice { pointer-events: auto; box-shadow: 0 12px 28px -10px rgba(0,0,0,.35); }
#th63Toasts .notice.leaving { animation: toastOut .25s ease-in forwards; }
dialog.th63 { border: 1px solid var(--k-line); border-radius: 14px; padding: 0; width: calc(100% - 28px); max-width: 440px; color: var(--k-ink); background: var(--k-card); box-shadow: 0 30px 60px -20px rgba(0,0,0,.55); }
dialog.th63::backdrop { background: rgba(8,16,15,.55); }
dialog.th63[open] { animation: noticeIn .3s cubic-bezier(.2,.8,.2,1) both; }
dialog.th63 .d-body { padding: 22px 24px 8px; }
dialog.th63 h3 { font-size: 16.5px; font-weight: 600; margin: 0 0 6px; }
dialog.th63 p { margin: 0 0 10px; font-size: 13px; color: var(--k-ink2); white-space: pre-line; }
dialog.th63 .d-field { margin-bottom: 12px; }
dialog.th63 .check { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--k-ink2); }
dialog.th63 .check input { accent-color: var(--k-accent); }
dialog.th63 .d-foot { display: flex; justify-content: flex-end; gap: 10px; padding: 10px 24px 22px; }

/* ---- responsive ---- */
@media (max-width: 860px) { .th63 .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 700px) { .th63 .setup { grid-template-columns: 1fr; } }
@media (max-width: 480px) {
    .th63 .paper { padding: 16px; }
    .th63 .stat { padding: 12px; }
    .th63 .stat-value { font-size: 19px; }
    .th63 .head-tools, .th63 .head-tools select, .th63 .head-tools .btn { width: 100%; }
    .th63 .th-input, .th63 .field, .th63 select, .th63 .term-input input { font-size: 16px; }
    .th63 .term-screen { height: 260px; }
}
@media (prefers-reduced-motion: reduce) {
    .th63 *, .th63 *::before, .th63 *::after, dialog.th63[open] { animation: none !important; transition-duration: .01ms !important; }
    .th63 .tick-path, .th63 .ex-line { stroke-dashoffset: 0; } .th63 .ex-dot { opacity: 1; } .th63 .n-ico::after { display: none; }
}
</style>

<?php if (!$routers): ?>
<div id="th63Root" class="th63">
    <div class="sheet"><div class="edge"><div class="paper" style="text-align:center;padding:36px 24px;">
        <h2>No routers yet</h2>
        <p class="sec-note">Add a router in the Routers section. Its live status, terminal and RADIUS setup will appear here.</p>
    </div></div></div>
</div>
<?php return; endif; ?>

<!-- ============================ 7. MARKUP ================================= -->
<div id="th63Root" class="th63">

    <!-- Header -->
    <div class="sheet"><div class="edge"><header class="paper head-row">
        <div>
            <h1>Router console</h1>
            <p class="lede">Live status, setup and commands for your MikroTik router.</p>
        </div>
        <div class="head-tools">
            <select id="routerSelect" aria-label="Active router">
                <?php foreach ($routers as $r): ?>
                    <option value="<?= (int)$r['id'] ?>" <?= (int)$r['id'] === $selected_router_id ? 'selected' : '' ?>>
                        <?= htmlspecialchars($r['station_name'] ?: 'Router #' . $r['id']) ?> (<?= htmlspecialchars(!empty($r['wg_ip']) ? $r['wg_ip'] : $r['mikrotik_ip']) ?>)
                    </option>
                <?php endforeach; ?>
            </select>
            <span class="pill warn" id="connBadge"><span class="dot"></span><span id="connText">Connecting</span></span>
            <button type="button" class="btn" id="btnCheck">Check connection</button>
            <button type="button" class="btn" id="btnLogin">Router login</button>
        </div>
    </header></div></div>

    <!-- Connection panel: appears on failure or when you run the check -->
    <section class="notice error" id="doctor" aria-live="polite">
        <span class="n-ico" id="dIco"></span>
        <div class="n-body">
            <strong class="n-title" id="dTitle"></strong>
            <p class="n-text" id="dSub"></p>
            <pre class="errbox mono" id="dErr" hidden></pre>
            <p class="hint" id="dHint" hidden></p>
            <ul class="steps" id="dSteps" hidden></ul>
            <div class="doc-actions">
                <button type="button" class="btn primary sm" id="btnCheck2">Check again</button>
                <button type="button" class="btn sm" id="btnLogin2">Edit router login</button>
            </div>
            <details class="fix">
                <summary>Router-side fix script</summary>
                <p style="margin:8px 0 0;color:var(--ink-2);">Paste into WinBox, New Terminal. It opens the API to the portal's tunnel address only, not to the internet.</p>
                <pre class="mono" id="fixScript"><?= htmlspecialchars($fix_script) ?></pre>
                <button type="button" class="btn sm" id="btnCopyFix">Copy script</button>
            </details>
        </div>
        <button type="button" class="n-close" id="btnDismiss" aria-label="Dismiss">&times;</button>
    </section>

    <!-- Status -->
    <section class="stats" aria-label="Router status">
            <div class="stat">
                <span class="stat-label">CPU load</span>
                <span class="stat-value" id="valCpu">--</span>
                <div class="meter"><span id="barCpu"></span></div>
                <span class="stat-sub" id="valBoard">Waiting for the router</span>
            </div>
            <div class="stat">
                <span class="stat-label">Memory</span>
                <span class="stat-value" id="valMem">--</span>
                <div class="meter"><span id="barMem"></span></div>
                <span class="stat-sub" id="valUptime">Uptime unknown</span>
            </div>
            <div class="stat">
                <span class="stat-label">Active subscribers</span>
                <span class="stat-value" id="valUsers">--</span>
                <span class="stat-sub" id="valUsersSub">Waiting for the router</span>
            </div>
            <div class="stat">
                <span class="stat-label">RouterOS</span>
                <span class="stat-value" id="valVersion">--</span>
                <span class="stat-sub" id="valIdentity">Identity unknown</span>
            </div>
    </section>

    <!-- Provisioning panel (separate file, restyle it next) -->
    <?php include $TH['provision_dir'] . '/ui.php'; ?>

    <!-- RADIUS setup -->
    <div class="sheet"><div class="edge"><section class="paper" aria-label="RADIUS setup">
        <h2>RADIUS setup</h2>
        <p class="sec-note">Safe to run again. Connected users, leases and sessions are not touched.</p>
        <div class="setup">
            <div class="setup-item">
                <strong>Hotspot</strong>
                <p>RADIUS client, accounting every minute, and the walled garden for billing, Paystack and M-Pesa.</p>
                <button type="button" class="btn primary" data-setup="hotspot">Apply hotspot setup</button>
                <ul class="steps" id="setupResult-hotspot" hidden></ul>
            </div>
            <div class="setup-item">
                <strong>PPPoE</strong>
                <p>PPP accounting, disconnect requests, and the pool, profile and NAT rule if they are missing.</p>
                <button type="button" class="btn primary" data-setup="pppoe">Apply PPPoE setup</button>
                <ul class="steps" id="setupResult-pppoe" hidden></ul>
            </div>
        </div>
    </section></div></div>

    <!-- Terminal -->
    <div class="sheet"><div class="edge dark"><section class="paper term" aria-label="Router terminal">
        <div class="term-bar">
            <span class="term-prompt mono" id="termPrompt">[admin@MikroTik] terminal</span>
            <div style="display:flex;gap:6px;">
                <button type="button" class="btn sm" id="btnClear">Clear</button>
                <button type="button" class="btn sm" id="btnRefresh">Refresh</button>
            </div>
        </div>
        <div class="term-screen mono" id="termScreen" role="log" aria-live="polite"></div>
        <div class="chips mono" aria-label="Quick commands">
            <button type="button" class="chip" data-cmd="/interface print">/interface print</button>
            <button type="button" class="chip" data-cmd="/ip address print">/ip address print</button>
            <button type="button" class="chip" data-cmd="/ip hotspot active print">/ip hotspot active print</button>
            <button type="button" class="chip" data-cmd="/ppp active print">/ppp active print</button>
            <button type="button" class="chip" data-cmd="/radius print">/radius print</button>
        </div>
        <details class="multi">
            <summary>Paste a multi-line script</summary>
            <textarea id="multiInput" class="mono" placeholder="Paste a full RouterOS script here"></textarea>
            <div class="row"><button type="button" class="btn primary sm" id="btnRunScript">Run script</button></div>
        </details>
        <div class="term-input">
            <span class="caret mono">&gt;</span>
            <input type="text" id="termInput" class="mono" placeholder="/interface print" autocomplete="off" spellcheck="false" aria-label="RouterOS command">
            <button type="button" class="btn primary sm" id="btnRun">Run</button>
        </div>
    </section></div></div>

    <!-- Log -->
    <div class="sheet"><div class="edge"><section class="paper" aria-label="Router log">
        <details class="logbox" open>
            <summary>Router log <span class="pill info" id="logCount">Latest events</span></summary>
            <div class="logs mono" id="logStream"><div class="empty">Waiting for the router.</div></div>
        </details>
    </section></div></div>
</div>

<!-- Router login dialog -->
<dialog class="th63" id="dlgLogin">
    <form id="loginForm">
        <div class="d-body">
            <h3>Router login</h3>
            <p>The portal uses these details to talk to the router's API.</p>
            <div class="d-field">
                <label class="field-label" for="credUser">Username</label>
                <input type="text" class="th-input" id="credUser" value="<?= htmlspecialchars($current_router['mikrotik_user'] ?? 'admin') ?>" required autocomplete="off">
            </div>
            <div class="d-field">
                <label class="field-label" for="credPass">Password</label>
                <input type="password" class="th-input" id="credPass" placeholder="Leave blank to keep the saved password" autocomplete="new-password">
            </div>
            <div class="d-field">
                <label class="check"><input type="checkbox" id="credNoPass"> This router has no password</label>
            </div>
            <div class="d-field">
                <label class="field-label" for="credPort">API port</label>
                <input type="number" class="th-input" id="credPort" min="1" max="65535" value="<?= (int)($current_router['mikrotik_port'] ?? 8728) ?: 8728 ?>" required>
            </div>
        </div>
        <div class="d-foot">
            <button type="button" class="btn" id="loginCancel">Cancel</button>
            <button type="submit" class="btn primary" id="loginSave">Save and reconnect</button>
        </div>
    </form>
</dialog>

<!-- Confirm dialog -->
<dialog class="th63" id="dlgConfirm">
    <form method="dialog">
        <div class="d-body">
            <h3 id="confirmTitle"></h3>
            <p id="confirmBody"></p>
        </div>
        <div class="d-foot">
            <button value="cancel" class="btn">Cancel</button>
            <button value="ok" class="btn primary" id="confirmOk">Continue</button>
        </div>
    </form>
</dialog>

<div id="th63Toasts" class="th63" role="status" aria-live="polite"></div>

<!-- ============================ 8. SCRIPT ================================= -->
<script>
(function () {
    'use strict';

    const CFG = <?= json_encode([
        'routerId' => $selected_router_id,
        'csrf'     => $csrf,
    ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;

    const $ = (id) => document.getElementById(id);
    let routerId = CFG.routerId;
    let inflight = false;
    let pinned = false;          // true while the person is looking at a manual check
    let busy = false;
    let lastOk = null;           // last known connection state, so popups fire on change only
    const history = [];
    let hIdx = 0;

    // ---- theme: follow the portal's light or dark mode ------------------------
    function pageIsDark() {
        let el = $('th63Root').parentElement;
        while (el) {
            const c = getComputedStyle(el).backgroundColor || '';
            const m = c.startsWith('color(') ? null : c.match(/[\d.]+/g);
            if (m && m.length >= 3 && (m.length < 4 || parseFloat(m[3]) > 0.5)) {
                return (0.299 * m[0] + 0.587 * m[1] + 0.114 * m[2]) / 255 < 0.45;
            }
            el = el.parentElement;
        }
        return window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    function applyTheme() {
        const v = pageIsDark() ? 'dark' : 'light';
        document.querySelectorAll('.th63').forEach((n) => { if (n.dataset.th !== v) n.dataset.th = v; });
    }
    applyTheme();
    new MutationObserver(applyTheme).observe(document.documentElement, { attributes: true });
    if (document.body) new MutationObserver(applyTheme).observe(document.body, { attributes: true });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
    setInterval(applyTheme, 3000);

    // ---- server calls -------------------------------------------------------
    async function api(action, data) {
        const fd = new FormData();
        fd.append('action', action);
        fd.append('router_id', routerId);
        Object.entries(data || {}).forEach(([k, v]) => fd.append(k, v));
        const resp = await fetch(window.location.href, {
            method: 'POST',
            headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': CFG.csrf },
            body: fd
        });
        const text = await resp.text();
        try { return JSON.parse(text); }
        catch (e) {
            return { success: false, message: 'The server did not return JSON (HTTP ' + resp.status + '). It started with: ' + text.slice(0, 160).replace(/\s+/g, ' ') };
        }
    }

    // ---- notice icons and popups -------------------------------------------
    const SVG = (inner, w) => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="' + (w || 2.4) + '" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + '</svg>';
    const ICONS = {
        success: SVG('<path class="tick-path" d="M6.2 12.6l4 4 7.6-8.6"/>', 2.6),
        error:   SVG('<path class="ex-line" d="M12 6.5v6.5"/><path class="ex-dot" d="M12 17.2v.1"/>'),
        warn:    SVG('<path class="ex-line" d="M12 6.5v6.5"/><path class="ex-dot" d="M12 17.2v.1"/>'),
        info:    SVG('<path d="M12 11v5.5"/><path d="M12 7.6v.1"/>')
    };

    /** Popup notice. kind: success | error | warn | info */
    function notify(kind, title, text) {
        const el = document.createElement('div');
        el.className = 'notice show ' + kind;
        el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
        const ico = document.createElement('span'); ico.className = 'n-ico'; ico.innerHTML = ICONS[kind];
        const body = document.createElement('div'); body.className = 'n-body';
        const t = document.createElement('strong'); t.className = 'n-title'; t.textContent = title;
        body.appendChild(t);
        if (text) { const p = document.createElement('p'); p.className = 'n-text'; p.textContent = text; body.appendChild(p); }
        const x = document.createElement('button'); x.type = 'button'; x.className = 'n-close'; x.setAttribute('aria-label', 'Close'); x.innerHTML = '&times;';
        const close = () => { el.classList.add('leaving'); setTimeout(() => el.remove(), 260); };
        x.onclick = close;
        el.appendChild(ico); el.appendChild(body); el.appendChild(x);
        const box = $('th63Toasts');
        box.appendChild(el);
        while (box.children.length > 4) box.firstElementChild.remove();
        setTimeout(close, kind === 'error' ? 9000 : 5000);
    }

    window.th63Notify = notify;   // used by the provisioning panel (ui.php)

    function confirmCard(title, body, okText, danger) {
        return new Promise((resolve) => {
            const dlg = $('dlgConfirm');
            $('confirmTitle').textContent = title;
            $('confirmBody').textContent = body;
            const ok = $('confirmOk');
            ok.textContent = okText || 'Continue';
            ok.className = 'btn ' + (danger ? 'danger' : 'primary');
            dlg.returnValue = '';
            dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), { once: true });
            dlg.showModal();
        });
    }

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
        return new Promise((resolve, reject) => {
            const ta = document.createElement('textarea');
            ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
            document.body.appendChild(ta); ta.select();
            try { document.execCommand('copy') ? resolve() : reject(); } catch (e) { reject(e); }
            ta.remove();
        });
    }

    // ---- terminal -----------------------------------------------------------
    function term(text, kind) {
        const screen = $('termScreen');
        const line = document.createElement('div');
        if (kind) line.className = kind;
        line.textContent = text;
        screen.appendChild(line);
        screen.scrollTop = screen.scrollHeight;
    }

    function termLogs(logs) {
        (logs || []).forEach((l) => term('[log] ' + (l.time || '') + ' ' + (l.topics || '') + ': ' + (l.message || ''), 'dim'));
    }

    const RISKY = /(reset-configuration|\/system\s+(reboot|shutdown)|\/user\s+(remove|set|disable)|\/ip\s+service|wireguard)/i;

    async function sendCommand(text) {
        if (busy || !routerId) return;
        if (RISKY.test(text)) {
            const go = await confirmCard('Run this command?', 'It can change how you reach the router or restart it, and you could lose access.\n\n' + text, 'Run command', true);
            if (!go) return;
        }
        busy = true; setRunDisabled(true);
        term('[admin@' + (term.identity || 'MikroTik') + '] > ' + text, 'cmd');
        try {
            const r = await api('exec_cli', { command: text });
            if (r.success) {
                term(r.output || '(no output)', 'ok');
                termLogs(r.logs);
                notify('success', 'Command completed', r.mode === 'script' ? 'The script ran without errors.' : '');
            } else {
                term(r.message || 'The command failed.', 'err');
                if (r.hint) term(r.hint, 'dim');
                termLogs(r.logs);
                notify('error', 'Command failed', (r.message || 'The router rejected the command.') + (r.hint ? '\n' + r.hint : ''));
            }
        } catch (e) {
            term('The portal could not be reached: ' + e.message, 'err');
            notify('error', 'Portal not reachable', e.message);
        }
        busy = false; setRunDisabled(false);
    }

    function setRunDisabled(v) { $('btnRun').disabled = v; $('btnRunScript').disabled = v; }

    function runSingle() {
        const input = $('termInput');
        const v = input.value.trim();
        if (!v) return;
        history.push(v); hIdx = history.length;
        input.value = '';
        sendCommand(v);
    }

    // ---- steps list and connection panel -----------------------------------
    const STEP_WORD = { ok: 'Passed', fail: 'Failed', warn: 'Warning', skip: 'Skipped', info: 'Note' };

    function renderSteps(ul, steps, nameKey) {
        ul.innerHTML = '';
        steps.forEach((s) => {
            const status = s.status || (s.ok ? 'ok' : 'fail');
            const li = document.createElement('li');
            li.className = status;
            const tag = document.createElement('span'); tag.className = 'tag'; tag.textContent = STEP_WORD[status];
            const body = document.createElement('div');
            const name = document.createElement('div'); name.className = 's-name'; name.textContent = s[nameKey] || s.label || '';
            body.appendChild(name);
            if (s.detail) { const d = document.createElement('div'); d.className = 's-detail'; d.textContent = s.detail; body.appendChild(d); }
            if (s.hint)   { const h = document.createElement('div'); h.className = 's-hint'; h.textContent = s.hint; body.appendChild(h); }
            li.appendChild(tag); li.appendChild(body);
            ul.appendChild(li);
        });
        ul.hidden = steps.length === 0;
    }

    function showDoctor(o) {
        const box = $('doctor');
        const kind = o.tone === 'ok' ? 'success' : 'error';
        box.className = 'notice show ' + kind;
        $('dIco').innerHTML = ICONS[kind];
        $('dTitle').textContent = o.title;
        $('dSub').textContent = o.sub || '';
        const err = $('dErr'); err.textContent = o.error || ''; err.hidden = !o.error;
        const hint = $('dHint'); hint.textContent = o.hint || ''; hint.hidden = !o.hint;
        if (o.steps) renderSteps($('dSteps'), o.steps, 'name');
        else if (!pinned) $('dSteps').hidden = true;
    }

    function hideDoctor() { $('doctor').className = 'notice error'; pinned = false; }

    async function runCheck() {
        if (!routerId) return;
        pinned = true;
        const btns = [$('btnCheck'), $('btnCheck2')];
        btns.forEach((b) => { b.disabled = true; });
        showDoctor({ title: 'Checking the connection', sub: 'Testing the tunnel, the API port and the login in order.', tone: 'bad', steps: [] });
        try {
            const r = await api('diagnose');
            if (!r.success) {
                showDoctor({ title: 'The check could not run', error: r.message, tone: 'bad', steps: [] });
                notify('error', 'Check could not run', r.message);
            } else {
                showDoctor({ title: r.healthy ? 'Connection is healthy' : 'Found a problem', sub: r.verdict, tone: r.healthy ? 'ok' : 'bad', steps: r.steps });
                notify(r.healthy ? 'success' : 'error', r.healthy ? 'Connection is healthy' : 'Connection problem found', r.verdict);
            }
        } catch (e) {
            showDoctor({ title: 'The check could not run', error: e.message, tone: 'bad', steps: [] });
            notify('error', 'Check could not run', e.message);
        }
        btns.forEach((b) => { b.disabled = false; });
    }

    // ---- telemetry ----------------------------------------------------------
    function setBadge(kind, text) {
        $('connBadge').className = 'pill ' + kind;
        $('connText').textContent = text;
    }

    function setMeter(id, pct) {
        const el = $(id);
        el.style.width = Math.max(0, Math.min(100, pct)) + '%';
        el.className = pct >= 85 ? 'high' : (pct >= 60 ? 'mid' : '');
    }

    function resetMetrics() {
        $('valCpu').textContent = '--'; setMeter('barCpu', 0);
        $('valMem').textContent = '--'; setMeter('barMem', 0);
        $('valBoard').textContent = 'Router offline';
        $('valUptime').textContent = 'Uptime unknown';
        $('valVersion').textContent = '--';
        $('valIdentity').textContent = 'Identity unknown';
    }

    function renderLogs(logs) {
        const stream = $('logStream');
        stream.innerHTML = '';
        if (!logs || !logs.length) {
            const e = document.createElement('div'); e.className = 'empty'; e.textContent = 'No log entries yet.'; stream.appendChild(e); return;
        }
        logs.forEach((l) => {
            const topics = l.topics || 'system';
            const row = document.createElement('div');
            row.className = 'row' + (/error|critical|warning/.test(topics) ? ' bad' : '');
            const time = document.createElement('span'); time.className = 'time'; time.textContent = l.time || '';
            const right = document.createElement('span');
            const t = document.createElement('span'); t.className = 'topic'; t.textContent = '[' + topics + '] ';
            const m = document.createElement('span'); m.className = 'msg'; m.textContent = l.message || '';
            right.appendChild(t); right.appendChild(m);
            row.appendChild(time); row.appendChild(right);
            stream.appendChild(row);
        });
        $('logCount').textContent = logs.length + ' latest events';
    }

    function applyTelemetry(r) {
        setBadge('ok', 'Connected via ' + r.via);
        if (!pinned) hideDoctor();
        $('valCpu').textContent = r.cpu_load + '%';
        setMeter('barCpu', r.cpu_load);
        $('valBoard').textContent = r.board + ', ' + r.free_hdd + ' MB free';
        const used = Math.max(0, r.total_memory - r.free_memory);
        $('valMem').textContent = used.toFixed(0) + ' / ' + r.total_memory.toFixed(0) + ' MB';
        setMeter('barMem', r.total_memory ? (used / r.total_memory) * 100 : 0);
        $('valUptime').textContent = 'Up ' + r.uptime;
        $('valUsers').textContent = r.total_users + ' online';
        $('valUsersSub').textContent = r.hotspot_active + ' hotspot, ' + r.ppp_active + ' PPPoE';
        $('valVersion').textContent = 'v' + r.version;
        if (r.identity !== undefined) {
            $('valIdentity').textContent = r.identity;
            $('termPrompt').textContent = '[admin@' + r.identity + '] terminal';
            term.identity = r.identity;
        }
        if (r.logs !== undefined) renderLogs(r.logs);
        if (lastOk !== true) {
            notify('success', lastOk === false ? 'Router is back online' : 'Router connected', 'Reached through ' + r.via + '.');
            lastOk = true;
        }
    }

    function applyFailure(r) {
        setBadge('bad', 'Router unreachable');
        resetMetrics();
        if (r.radius_active !== undefined) {
            $('valUsers').textContent = r.radius_active + ' online';
            $('valUsersSub').textContent = 'From RADIUS, router offline';
        }
        showDoctor({
            title: 'The portal cannot reach this router',
            sub: 'This is the exact error the portal got.',
            error: r.message || 'No error message was returned.',
            hint: r.hint || '',
            tone: 'bad'
        });
        if (lastOk !== false) {
            notify('error', 'Router unreachable', r.message || 'No error message was returned.');
            lastOk = false;
        }
    }

    let polls = 0;
    let failures = 0;
    let needFull = true;       // identity and log are only sent on full refreshes

    async function refresh(full, manual) {
        if (inflight || !routerId) return;
        inflight = true;
        const asked = routerId;
        try {
            const r = await api('get_telemetry', { full: (full || needFull) ? '1' : '0' });
            if (asked === routerId) {
                if (r.busy) { if (manual) notify('info', 'Router is busy', 'Another request is talking to it. Try again in a moment.'); }
                else if (r.success) { failures = 0; needFull = false; applyTelemetry(r); if (manual) notify('success', 'Status updated', ''); }
                else { failures++; needFull = true; applyFailure(r); }
            }
        } catch (e) {
            if (asked === routerId) { failures++; needFull = true; applyFailure({ message: 'The portal could not be reached: ' + e.message }); }
        }
        inflight = false;
    }

    // ---- RADIUS setup -------------------------------------------------------
    const SETUP_TEXT = {
        hotspot: ['Apply hotspot setup?', 'This replaces the hotspot RADIUS client, turns on RADIUS and 1 minute accounting on the profile your hotspot uses, and rebuilds the TabularHost walled garden. Active users, leases and connections are not touched.'],
        pppoe:   ['Apply PPPoE setup?', 'This replaces the PPP RADIUS client, turns on RADIUS and accounting for PPP, and adds the pppoe-pool, pppoe-radius profile and NAT rule only if they are missing. Connected PPPoE users stay online.']
    };

    async function runSetup(type, btn) {
        const go = await confirmCard(SETUP_TEXT[type][0], SETUP_TEXT[type][1], 'Apply setup', false);
        if (!go) return;
        btn.disabled = true;
        const label = btn.textContent;
        btn.textContent = 'Applying';
        term('Applying ' + type + ' setup', 'cmd');
        try {
            const r = await api('auto_config', { config_type: type });
            if (r.steps) renderSteps($('setupResult-' + type), r.steps, 'label');
            if (r.success) {
                term(r.message, 'ok');
                notify('success', 'Setup applied', r.message);
            } else {
                term(r.message || 'Setup failed.', 'err');
                if (r.hint) term(r.hint, 'dim');
                termLogs(r.logs);
                notify('error', 'Setup failed', (r.message || 'The router rejected the setup.') + (r.hint ? '\n' + r.hint : ''));
            }
            refresh(true);
        } catch (e) {
            notify('error', 'Portal not reachable', e.message);
        }
        btn.disabled = false; btn.textContent = label;
    }

    // ---- wiring -------------------------------------------------------------
    $('routerSelect').addEventListener('change', (e) => {
        routerId = parseInt(e.target.value, 10);
        pinned = false; hideDoctor(); resetMetrics();
        setBadge('warn', 'Connecting');
        term('Switched to router #' + routerId, 'dim');
        polls = 0; failures = 0; needFull = true; lastOk = null;
        refresh(true);
    });

    ['btnCheck', 'btnCheck2'].forEach((id) => $(id).addEventListener('click', runCheck));
    ['btnLogin', 'btnLogin2'].forEach((id) => $(id).addEventListener('click', () => $('dlgLogin').showModal()));
    $('loginCancel').addEventListener('click', () => $('dlgLogin').close());
    $('btnDismiss').addEventListener('click', hideDoctor);
    $('btnRefresh').addEventListener('click', () => refresh(true, true));
    $('btnClear').addEventListener('click', () => { $('termScreen').innerHTML = ''; });
    $('btnRun').addEventListener('click', runSingle);
    $('btnCopyFix').addEventListener('click', () => {
        copyText($('fixScript').textContent.trim())
            .then(() => notify('success', 'Script copied', 'Paste it into WinBox, New Terminal.'))
            .catch(() => notify('error', 'Copy was blocked', 'Select the script and copy it by hand.'));
    });
    $('btnRunScript').addEventListener('click', () => {
        const area = $('multiInput');
        const v = area.value.trim();
        if (!v) { notify('warn', 'Nothing to run', 'Paste a script first.'); return; }
        sendCommand(v).then(() => { area.value = ''; });
    });
    document.querySelectorAll('.chip').forEach((c) => c.addEventListener('click', () => sendCommand(c.dataset.cmd)));
    document.querySelectorAll('[data-setup]').forEach((b) => b.addEventListener('click', () => runSetup(b.dataset.setup, b)));

    $('termInput').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { runSingle(); }
        else if (e.key === 'ArrowUp')   { if (hIdx > 0) { hIdx--; e.target.value = history[hIdx] || ''; e.preventDefault(); } }
        else if (e.key === 'ArrowDown') { if (hIdx < history.length - 1) { hIdx++; e.target.value = history[hIdx] || ''; } else { hIdx = history.length; e.target.value = ''; } }
    });

    $('loginForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const save = $('loginSave');
        save.disabled = true;
        try {
            const r = await api('update_credentials', {
                mikrotik_user: $('credUser').value,
                mikrotik_pass: $('credPass').value,
                mikrotik_port: $('credPort').value,
                clear_pass: $('credNoPass').checked ? '1' : '0'
            });
            if (r.success) {
                $('dlgLogin').close();
                $('credPass').value = '';
                notify('success', 'Login saved', r.message);
                setBadge('warn', 'Reconnecting');
                failures = 0; lastOk = null;
                refresh(true);
            } else {
                notify('error', 'Could not save the login', r.message || 'Check the details and try again.');
            }
        } catch (err) {
            notify('error', 'Portal not reachable', err.message);
        }
        save.disabled = false;
    });

    term('TabularHost MikroTik terminal', 'ok');
    term('Simple commands such as "/ip address print" go straight to the router API. Anything with [ ], where, ; or $ runs as a script.', 'dim');

    // Poll gently: a light check every 20s, a full refresh every 5th poll,
    // and back off up to 60s while the router is failing.
    function tick() {
        if (!document.getElementById('th63Root')) return;            // page was swapped out
        const run = document.hidden ? Promise.resolve() : refresh(++polls % 5 === 0);
        run.then(() => setTimeout(tick, Math.min(60000, 20000 * (1 + failures))));
    }
    refresh(true).then(() => setTimeout(tick, 20000));
})();
</script>
