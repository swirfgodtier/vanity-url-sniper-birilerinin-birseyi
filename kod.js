import http2 from 'http2.0';
import UltraWS from 'superws';
import h11 from 'http1.1';
import { watchFile } from 'fstalk/watchfile';
import fs from 'fs';

const { RawTls13Socket } = h11;
const fast = http2.fast;
const AGENTS = Array.from({ length: 1 }, () => new fast.Agent());
const { token } = JSON.parse(fs.readFileSync('config.json'));
const GID = '1579118568082112663', HOST = 'canary.discord.com', IP = '162.159.135.232';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36';
const SP = 'eyJicm93c2VyIjoiQ2hyb21lIiwiYnJvd3Nlcl91c2VyX2FnZW50IjoiTW96aWxsYS81LjAgKFdpbmRvd3MgTlQgMTAuMDsgV2luNjQ7IHg2NCkgQXBwbGVXZWJLaXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzEzMi4wLjAuMCBTYWZhcmkvNTM3LjM2Iiwib3NfdmVyc2lvbiI6IjEwIn0=';
const HB = '{"op":1,"d":null}';
const ID = JSON.stringify({ op: 2, d: { token, intents: 1, properties: { os: 'Windows', browser: 'Chrome' } } });
const PING = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const OPTS = { host: IP, port: 443, tls: true, servername: HOST, authority: HOST };

// metrics — sadece aktivite varken bas
const st = { sent: 0, ok: 0, fail: 0, t0: Date.now() };
setInterval(() => {
    if (!st.sent) return;
    const s = ((Date.now() - st.t0) / 1000) | 0;
    console.log(`[${s}s] sent=${st.sent} ok=${st.ok} fail=${st.fail} (${(st.sent / s).toFixed(1)}/s)`);
}, 10000).unref();

const readMfa = () => { try { return fs.readFileSync('mfa.txt', 'utf8').trim(); } catch { return ''; } };
let MFA = readMfa();
const hdrs = () => ({ authorization: token, 'x-discord-mfa-authorization': MFA, 'content-type': 'application/json', 'content-length': '0', 'user-agent': UA, 'x-super-properties': SP });
const vanity = new Map();
const cooldown = new Map(); // agent -> retry-after bitis zamani

watchFile('mfa.txt', () => {
    const m = readMfa();
    if (m !== MFA) {
        MFA = m;
        for (const p of vanity.values()) p.opts.headers['x-discord-mfa-authorization'] = m;
        prime();
    }
}, { debounce: 100 });

const snipe = code => {
    const body = Buffer.allocUnsafe(11 + code.length);
    body.write('{"code":"'); body.write(code, 9); body.write('"}', 9 + code.length);
    return { code, body, opts: { ...OPTS, method: 'PATCH', path: `/api/v9/guilds/${GID}/vanity-url`, headers: { ...hdrs(), 'content-length': String(body.length) } } };
};

const get = a => {
    const r = a.request({ ...OPTS, method: 'GET', path: `/api/v9/guilds/${GID}/vanity-url`, headers: hdrs() });
    r.on('error', () => setTimeout(() => get(a), 2000));
    r.end();
};
const prime = () => AGENTS.forEach((a, i) => setTimeout(() => get(a), i * 2000));

function fire(a, p, retry) {
    if ((cooldown.get(a) || 0) > Date.now()) return; // 429 backoff
    const r = a.request(p.opts);
    r.on('response', res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
            st.sent++;
            const d = Buffer.concat(chunks).toString('utf8');
            if (res.statusCode === 200) { st.ok++; console.log(`[OK] ${p.code}`); }
            else { st.fail++; console.log(`[${res.statusCode}] ${p.code} ${d.slice(0, 120)}`); }
            if (res.statusCode === 429) {
                const ra = +(res.headers['retry-after'] || 1);
                cooldown.set(a, Date.now() + ra * 1000);
            }
        });
    });
    r.on('error', () => { st.fail++; if (!retry) setTimeout(() => fire(a, p, true), 300); });
    r.end(p.body);
}
const send = p => { for (const a of AGENTS) fire(a, p, false); };

// --- gateway (reconnect + resume + zombie detection) ---
let ws = null, hb = null, sid = null, seq = 0, lastAck = 0;

const connect = () => {
    ws = new UltraWS('wss://gateway.discord.gg/?v=9&encoding=json', {
        reconnect: false, // kendi reconnect'imiz — resume icin session state'i biz tutuyoruz
        stats: false, autoPing: false,
        // node:tls yerine kendi TLS 1.3'umuz (http1.1 RawTls13Socket)
        createSocket: (url) => {
            const s = new RawTls13Socket({ host: url.hostname, port: 443, alpn: ['http/1.1'] });
            s.connect();
            return s;
        }
    });

    ws.on('view', (buf, off, len) => {
        let m;
        try { m = JSON.parse(buf.toString('utf8', off, off + len)); } catch { return; }
        if (m.s != null) seq = m.s;
        if (m.op === 11) { lastAck = Date.now(); return; } // heartbeat ACK — zombie kontrolu
        if (m.t === 'GUILD_UPDATE') {
            const p = vanity.get(m.d && m.d.id);
            if (p && m.d.vanity_url_code !== p.code) send(p);
        } else if (m.t === 'READY') {
            console.log('[ws] ready');
            sid = m.d.session_id;
            vanity.clear();
            for (const g of m.d.guilds || []) if (g.vanity_url_code) {
                vanity.set(g.id, snipe(g.vanity_url_code));
                if (g.id === GID) console.log(`vanity: ${g.vanity_url_code}`);
            }
        } else if (m.op === 10) {
            const iv = m.d.heartbeat_interval;
            ws.send(sid ? `{"op":6,"d":{"token":"${token}","session_id":"${sid}","seq":${seq}}}` : ID);
            clearInterval(hb);
            hb = setInterval(() => ws.send(HB), iv);
        } else if (m.op === 7) {
            // reconnect — ayni session'da resume dene
            try { ws.close(); } catch {}
        } else if (m.op === 9) { sid = null; console.log('[ws] close op=9'); }
    });

    ws.on('close', () => setTimeout(connect, 500));
    ws.on('error', () => {});
};

// zombie: heartbeat gonderdik ama ACK gelmiyorsa baglanti olmus demektir
setInterval(() => {
    if (ws && ws._sock && !ws._sock.destroyed && lastAck && Date.now() - lastAck > 60000) {
        console.log('[gw] heartbeat ack timeout — reconnect');
        try { ws._sock.destroy(); } catch {}
    }
}, 15000);

prime();
connect();

setInterval(() => {
    for (const a of AGENTS) for (const k in a.conns) {
        const c = a.conns[k];
        if (c && c.ready && !c.goaway && c.socket && !c.socket.destroyed) c.socket.write(PING);
    }
}, 10000);
