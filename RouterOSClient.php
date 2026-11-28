<?php
/**
 * Minimal RouterOS API client (RouterOS v6 and v7, plain API on port 8728).
 *
 * Speaks the API over a normal TCP socket, so keep it inside a private network
 * such as a WireGuard tunnel. Never expose the API port to the internet.
 */
namespace TabularHost\MikroTik;

class RouterOSClient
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
