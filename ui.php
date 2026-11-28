<?php
// Included by the Zone 63 dashboard inside #th63Root. Uses $routers and $csrf from that page.
// Styling comes from the dashboard's stylesheet; popups come from window.th63Notify.
?>
<div class="sheet"><div class="edge"><section class="paper" id="provCard" aria-label="Provision a router">
    <div class="sec-head">
        <div>
            <h2>Provision a router</h2>
            <p class="sec-note">Generate one command, paste it into WinBox, and the router sets itself up.</p>
        </div>
        <span class="pill info" id="provPill">Ready</span>
    </div>

    <div style="margin-top:16px;display:flex;flex-direction:column;gap:14px;">

        <div id="provForm" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;align-items:end;">
            <div>
                <label class="field-label" for="provTarget">Router</label>
                <select id="provTarget" class="field">
                    <option value="0">New router</option>
                    <?php foreach ($routers as $r): ?>
                        <option value="<?= (int)$r['id'] ?>">Re-provision: <?= htmlspecialchars($r['station_name'] ?: 'Router #' . $r['id']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div>
                <label class="field-label" for="provName">Station name</label>
                <input type="text" id="provName" class="field" maxlength="40" placeholder="e.g. Kambu Branch" autocomplete="off">
            </div>
            <div>
                <label class="field-label" for="provService">Service</label>
                <select id="provService" class="field">
                    <option value="hotspot">Hotspot</option>
                    <option value="pppoe">PPPoE</option>
                </select>
            </div>
            <div>
                <button type="button" class="btn primary" id="provGo" style="width:100%;">Generate command</button>
            </div>
        </div>

        <label style="display:flex;gap:8px;align-items:flex-start;font-size:12.5px;color:var(--k-ink2);">
            <input type="checkbox" id="provLegacy" style="margin-top:3px;accent-color:var(--k-accent);">
            <span>Older router: skip the certificate check on the download. Use only if the first command fails with a certificate error.</span>
        </label>

        <div id="provCmdBox" hidden style="display:flex;flex-direction:column;gap:10px;align-items:stretch;">
            <p class="sec-note" style="margin:0;">Open WinBox, click <strong>New Terminal</strong>, paste this one line and press Enter. It works once and expires <span id="provLeft" class="mono"></span>.</p>
            <pre class="mono" id="provCmd" style="margin:0;width:100%;padding:10px 12px;border-radius:8px;background:var(--k-term);color:var(--k-term-cmd);font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-all;"></pre>
            <div class="doc-actions" style="margin-top:0;">
                <button type="button" class="btn primary sm" id="provCopy">Copy command</button>
                <button type="button" class="btn sm" id="provRevoke">Cancel this command</button>
            </div>
        </div>

        <p id="provInfo" class="sec-note" style="margin:0;" hidden></p>
        <pre class="errbox mono" id="provError" hidden></pre>
        <ul class="steps" id="provSteps" hidden></ul>
        <div id="provDone" class="doc-actions" style="margin-top:0;" hidden>
            <button type="button" class="btn primary" id="provOpen">Open this router in the console</button>
        </div>
    </div>
</section></div></div>

<script>
(function () {
    'use strict';
    const CSRF = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    const $ = (id) => document.getElementById(id);
    const say = (kind, title, text) => { if (window.th63Notify) window.th63Notify(kind, title, text || ''); };
    const WORD = { ok: 'Passed', fail: 'Failed', warn: 'Warning', skip: 'Skipped', info: 'Running' };
    let timer = null, leftTimer = null, left = 0, lastRouter = 0, current = '', lastState = '';

    async function api(action, data) {
        const fd = new FormData();
        fd.append('action', action);
        Object.entries(data || {}).forEach(([k, v]) => fd.append(k, v));
        const r = await fetch(window.location.href, { method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': CSRF }, body: fd });
        const t = await r.text();
        try { return JSON.parse(t); } catch (e) { return { success: false, message: 'The server did not return JSON (HTTP ' + r.status + '): ' + t.slice(0, 160).replace(/\s+/g, ' ') }; }
    }

    function pill(kind, text) { const p = $('provPill'); p.className = 'pill ' + kind; p.textContent = text; }
    function fmt(s) { return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0') + ' from now'; }
    function showError(msg) { const e = $('provError'); e.hidden = !msg; e.textContent = msg || ''; }

    function drawSteps(steps) {
        const ul = $('provSteps');
        ul.innerHTML = '';
        steps.forEach((s) => {
            const li = document.createElement('li');
            li.className = s.status;
            const tag = document.createElement('span'); tag.className = 'tag'; tag.textContent = WORD[s.status] || '';
            const b = document.createElement('div');
            const n = document.createElement('div'); n.className = 's-name'; n.textContent = s.label; b.appendChild(n);
            if (s.detail) { const d = document.createElement('div'); d.className = 's-detail'; d.textContent = s.detail; b.appendChild(d); }
            li.appendChild(tag); li.appendChild(b); ul.appendChild(li);
        });
        ul.hidden = !steps.length;
    }

    function stopTimers() { if (timer) clearInterval(timer); if (leftTimer) clearInterval(leftTimer); timer = leftTimer = null; }

    function startCountdown() {
        if (leftTimer) clearInterval(leftTimer);
        leftTimer = setInterval(() => { left = Math.max(0, left - 1); $('provLeft').textContent = fmt(left); }, 1000);
    }

    // quiet = true on page load, so an old result does not pop up again
    function apply(r, quiet) {
        const st = r.state;
        const changed = !quiet && st !== lastState;
        lastState = st;
        showError('');
        if (st === 'none') { pill('info', 'Ready'); $('provCmdBox').hidden = true; $('provInfo').hidden = true; drawSteps([]); return; }
        if (st === 'pending') {
            pill('warn', 'Waiting for the router');
            left = r.left; $('provLeft').textContent = fmt(left);
            $('provInfo').hidden = true;
            drawSteps([]);
            return;
        }
        $('provCmdBox').hidden = true;
        $('provInfo').hidden = false;
        $('provInfo').textContent = (r.station || 'Router') + ' (' + (r.service === 'pppoe' ? 'PPPoE' : 'Hotspot') + ')' + (r.board ? ', ' + r.board : '') + (r.version ? ', RouterOS ' + r.version : '') + (r.tunnel_ip ? ', tunnel ' + r.tunnel_ip : '');
        drawSteps(r.steps || []);
        lastRouter = r.router_id;
        if (st === 'running') {
            pill('warn', 'Provisioning');
            if (changed) say('info', 'Router connected', 'Provisioning has started. This page updates by itself.');
        } else if (st === 'done') {
            pill('ok', 'Finished'); $('provDone').hidden = false; stopTimers();
            if (changed) say('success', 'Provisioning finished', (r.station || 'The router') + ' is set up and ready.');
        } else if (st === 'failed') {
            pill('bad', 'Stopped on an error'); stopTimers();
            showError('Fix the cause shown on the failed step, then generate a new command. Steps that already passed are safe to run again.');
            if (changed) say('error', 'Provisioning stopped', 'A step failed. The cause is shown in the list.');
        } else if (st === 'expired') {
            pill('bad', 'Command expired'); $('provCmdBox').hidden = true; stopTimers();
            if (changed) say('warn', 'Command expired', 'Generate a new command to continue.');
        } else if (st === 'revoked') {
            pill('info', 'Cancelled'); stopTimers();
        }
        if (st !== 'done') $('provDone').hidden = true;
    }

    async function poll() {
        try { const r = await api('prov_status'); if (r.success) { apply(r); if (['done', 'failed', 'expired', 'revoked', 'none'].includes(r.state)) stopTimers(); } } catch (e) { /* keep polling */ }
    }

    function startPolling() { stopTimers(); poll(); timer = setInterval(poll, 2000); }

    $('provTarget').addEventListener('change', (e) => {
        const o = e.target.options[e.target.selectedIndex];
        if (e.target.value !== '0') $('provName').value = o.textContent.replace('Re-provision: ', '');
    });

    $('provGo').addEventListener('click', async () => {
        const btn = $('provGo'); btn.disabled = true;
        $('provDone').hidden = true; showError(''); drawSteps([]);
        try {
            const r = await api('prov_create', {
                target_router: $('provTarget').value, station_name: $('provName').value,
                service: $('provService').value, legacy_tls: $('provLegacy').checked ? '1' : '0'
            });
            if (!r.success) {
                const msg = r.message || 'Could not create the command.';
                showError(msg);
                say('error', 'Could not create the command', msg);
            } else {
                current = r.command; $('provCmd').textContent = current; $('provCmdBox').hidden = false;
                left = r.ttl; $('provLeft').textContent = fmt(left); startCountdown(); pill('warn', 'Waiting for the router'); lastState = 'pending'; startPolling();
                say('success', 'Command ready', 'Copy it and paste it into WinBox, New Terminal.');
            }
        } catch (e) {
            const msg = 'The portal could not be reached: ' + e.message;
            showError(msg);
            say('error', 'Portal not reachable', e.message);
        }
        btn.disabled = false;
    });

    $('provCopy').addEventListener('click', () => {
        const ok = () => { say('success', 'Command copied', 'Paste it into WinBox, New Terminal.'); };
        const fail = () => { say('error', 'Copy was blocked', 'Select the command and copy it by hand.'); };
        if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(current).then(ok, fail);
        else {
            const ta = document.createElement('textarea'); ta.value = current; ta.style.position = 'fixed'; ta.style.opacity = '0';
            document.body.appendChild(ta); ta.select();
            try { document.execCommand('copy') ? ok() : fail(); } catch (e) { fail(); }
            ta.remove();
        }
    });

    $('provRevoke').addEventListener('click', async () => {
        try {
            await api('prov_revoke');
            current = ''; $('provCmdBox').hidden = true; poll();
            say('info', 'Command cancelled', 'It can no longer be used.');
        } catch (e) {
            say('error', 'Could not cancel', e.message);
        }
    });
    $('provOpen').addEventListener('click', () => { window.location.href = window.location.pathname + '?router_id=' + lastRouter; });

    // Resume a command that is already running when the page loads (no popups for old results)
    (async () => {
        const r = await api('prov_status');
        if (!r.success) return;
        if (['pending', 'running'].includes(r.state)) { lastState = r.state; if (r.state === 'pending') { left = r.left; startCountdown(); } startPolling(); }
        else apply(r, true);
    })();
})();
</script>
