/**
 * 학교 축제용 익명 랜덤채팅 서버
 *
 * - QR에 담긴 비밀 링크(?k=토큰)로 들어온 사람만 접속 가능 (쿠키로 기억)
 * - (선택) 학교 Wi-Fi 대역(IP)만 허용
 * - 메시지는 서버에 저장하지 않음 (메모리에서 바로 전달만 함)
 * - 욕설 필터, 도배 방지, 신고 누적 시 자동 차단, 관리자 일시정지
 */
const express = require('express');
const http = require('http');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const QRCode = require('qrcode');
const { WebSocketServer } = require('ws');

// ───────────────────────── 설정 ─────────────────────────
const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, ''); // 배포 주소 (Render는 자동 설정)
const ALLOWED_IP_PREFIX = process.env.ALLOWED_IP_PREFIX || ''; // 예: "192.168.0." (학교 Wi-Fi만 허용)
const MAX_LEN = 200;           // 메시지 최대 길이
const MIN_INTERVAL_MS = 400;   // 메시지 간 최소 간격
const REPORTS_TO_BAN = 3;      // 이 횟수만큼 신고되면 차단
const BAN_MS = 30 * 60 * 1000; // 차단 시간 30분

function loadSecret(envName, fileName, bytes) {
  if (process.env[envName]) return process.env[envName];
  const file = path.join(__dirname, fileName);
  try {
    return fs.readFileSync(file, 'utf8').trim();
  } catch {
    const v = crypto.randomBytes(bytes).toString('hex');
    try { fs.writeFileSync(file, v); } catch {}
    return v;
  }
}
const ACCESS_TOKEN = loadSecret('ACCESS_TOKEN', '.token', 4); // QR에 들어가는 토큰
const ADMIN_KEY = loadSecret('ADMIN_KEY', '.adminkey', 6);    // 관리자 페이지 키

// ───────────────────────── 유틸 ─────────────────────────
const safeEqual = (a, b) => {
  const A = Buffer.from(String(a)); const B = Buffer.from(String(b));
  return A.length === B.length && crypto.timingSafeEqual(A, B);
};

function parseCookies(header = '') {
  const out = {};
  header.split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > -1) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function clientIp(req) {
  return (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

function ipAllowed(req) {
  if (!ALLOWED_IP_PREFIX) return true;
  const ip = clientIp(req);
  return ip === '127.0.0.1' || ip === '::1' || ip.startsWith(ALLOWED_IP_PREFIX);
}

function hasValidCookie(req) {
  const c = parseCookies(req.headers.cookie);
  return c.fk && safeEqual(c.fk, ACCESS_TOKEN);
}

// 간단한 욕설 필터 (필요한 단어는 계속 추가하세요)
const BAD_WORDS = [
  '시발', '씨발', 'ㅅㅂ', 'ㅆㅂ', '병신', 'ㅂㅅ', '개새끼', '새끼', '지랄', '좆', '존나', '꺼져',
  '썅', '미친놈', '미친년', '창녀', '한남', '김치녀', '장애인새끼',
  'fuck', 'shit', 'bitch', 'asshole',
];
function isBad(text) {
  const norm = text.toLowerCase().replace(/[\s.\-_*~!?,/\\|'"`^0-9]/g, '');
  return BAD_WORDS.some((w) => norm.includes(w));
}

// ───────────────────────── 상태 ─────────────────────────
let paused = false;
const clients = new Map(); // id -> client
const queue = [];          // 매칭 대기열 (client id)
const reports = new Map(); // 대상 cid -> 신고 수
const bans = new Map();    // cid -> 해제 시각
const stats = { matches: 0, messages: 0, reports: 0, blockedMsgs: 0, peak: 0 };

function send(c, obj) {
  if (c && c.ws.readyState === 1) c.ws.send(JSON.stringify(obj));
}
function broadcastOnline() {
  const n = clients.size;
  stats.peak = Math.max(stats.peak, n);
  for (const c of clients.values()) send(c, { type: 'online', count: n });
}
function removeFromQueue(id) {
  const i = queue.indexOf(id);
  if (i > -1) queue.splice(i, 1);
}
function isBanned(cid) {
  const until = bans.get(cid);
  if (!until) return false;
  if (Date.now() > until) { bans.delete(cid); reports.delete(cid); return false; }
  return true;
}

function leavePartner(c, notify = true) {
  const p = c.partner && clients.get(c.partner);
  c.partner = null;
  if (p) {
    p.partner = null;
    if (notify) send(p, { type: 'partner_left' });
  }
}

function tryMatch() {
  while (queue.length >= 2) {
    const a = clients.get(queue.shift());
    const b = clients.get(queue.shift());
    if (!a || !b) { if (a) queue.unshift(a.id); if (b) queue.unshift(b.id); continue; }
    if (a.cid === b.cid) { // 같은 사람(여러 탭)끼리 매칭 방지
      queue.push(b.id); queue.unshift(a.id);
      if (queue.length === 2) return;
      continue;
    }
    a.partner = b.id; b.partner = a.id;
    a.lastPartnerCid = b.cid; b.lastPartnerCid = a.cid;
    stats.matches++;
    send(a, { type: 'matched', nick: b.nick });
    send(b, { type: 'matched', nick: a.nick });
  }
}

function startSearch(c) {
  if (paused) return send(c, { type: 'paused' });
  if (isBanned(c.cid)) return send(c, { type: 'banned' });
  leavePartner(c);
  removeFromQueue(c.id);
  queue.push(c.id);
  send(c, { type: 'waiting' });
  tryMatch();
}

// ───────────────────────── HTTP ─────────────────────────
const app = express();
app.disable('x-powered-by');

const denyPage = (msg) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font-family:system-ui;display:grid;place-items:center;min-height:100vh;margin:0;background:#12121a;color:#eee;text-align:center;padding:24px">
<div><div style="font-size:48px">🔒</div><h2>${msg}</h2><p style="color:#999">축제 부스의 QR코드를 다시 스캔해 주세요.</p></div></body>`;

// 헬스체크 (호스팅 서비스가 서버 상태를 확인할 때 사용)
app.get('/healthz', (req, res) => res.type('text').send('ok'));

const baseUrl = (req) =>
  PUBLIC_URL || `${(req.headers['x-forwarded-proto'] || req.protocol).split(',')[0]}://${req.get('host')}`;

app.get('/', (req, res) => {
  if (!ipAllowed(req)) return res.status(403).send(denyPage('학교 Wi-Fi에서만 사용할 수 있어요'));
  const k = req.query.k;
  if (k && safeEqual(k, ACCESS_TOKEN)) {
    res.setHeader('Set-Cookie', [
      `fk=${encodeURIComponent(ACCESS_TOKEN)}; Path=/; Max-Age=${60 * 60 * 24 * 3}; HttpOnly; SameSite=Lax`,
      `cid=${crypto.randomBytes(8).toString('hex')}; Path=/; Max-Age=${60 * 60 * 24 * 3}; SameSite=Lax`,
    ].filter((s) => !(s.startsWith('cid=') && parseCookies(req.headers.cookie).cid)));
    return res.redirect('/'); // 주소창에서 토큰 숨기기
  }
  if (!hasValidCookie(req)) return res.status(401).send(denyPage('입장 코드가 필요해요'));
  res.sendFile(path.join(__dirname, 'index.html'));
});

// 관리자
const adminOk = (req) => req.query.key && safeEqual(req.query.key, ADMIN_KEY);
app.get('/admin', (req, res) => {
  if (!adminOk(req)) return res.status(404).end();
  res.type('html').send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>관리자</title><body style="font-family:system-ui;padding:20px;max-width:480px;margin:auto">
<h2>랜덤채팅 관리자</h2>
<p style="margin:0 0 6px;color:#555">📱 이 QR을 인쇄하거나 화면에 띄우세요 (길게 눌러 저장)</p>
<img id="qr" alt="QR" style="width:100%;max-width:320px;display:block;margin:0 0 16px;border:1px solid #ddd;border-radius:8px">
<pre id="s" style="background:#f3f3f3;padding:12px;border-radius:8px"></pre>
<button id="b" style="padding:12px 18px;font-size:16px"></button>
<script>
const key=new URLSearchParams(location.search).get('key');
document.getElementById('qr').src='/qr?key='+encodeURIComponent(key);
async function load(){const r=await fetch('/admin/stats?key='+key);const d=await r.json();
document.getElementById('s').textContent=JSON.stringify(d,null,2);
document.getElementById('b').textContent=d.paused?'▶ 다시 열기':'⏸ 일시정지(신규 매칭 중단)';
document.getElementById('b').onclick=async()=>{await fetch('/admin/pause?key='+key+'&on='+(d.paused?0:1),{method:'POST'});load()}}
load();setInterval(load,3000);
</script></body>`);
});
// 접속용 QR 이미지 (관리자만) – 호스팅 환경에서도 바로 내려받을 수 있게
app.get('/qr', async (req, res) => {
  if (!adminOk(req)) return res.status(404).end();
  try {
    const buf = await QRCode.toBuffer(`${baseUrl(req)}/?k=${ACCESS_TOKEN}`, { width: 900, margin: 2 });
    res.type('png').send(buf);
  } catch {
    res.status(500).end();
  }
});
app.get('/admin/stats', (req, res) => {
  if (!adminOk(req)) return res.status(404).end();
  res.json({ paused, online: clients.size, waiting: queue.length, bannedNow: [...bans.keys()].filter(isBanned).length, ...stats });
});
app.post('/admin/pause', (req, res) => {
  if (!adminOk(req)) return res.status(404).end();
  paused = req.query.on === '1';
  if (paused) {
    for (const id of queue.splice(0)) send(clients.get(id), { type: 'paused' });
  }
  res.json({ paused });
});

// ───────────────────────── WebSocket ─────────────────────────
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 2 * 1024 });

server.on('upgrade', (req, socket, head) => {
  if (!ipAllowed(req) || !hasValidCookie(req) || req.url !== '/ws') {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

let seq = 0;
wss.on('connection', (ws, req) => {
  const cookies = parseCookies(req.headers.cookie);
  const id = String(++seq);
  const c = {
    id, ws,
    cid: cookies.cid || clientIp(req),
    nick: '익명' + Math.floor(1000 + Math.random() * 9000),
    partner: null,
    lastMsgAt: 0,
    reportedPartners: new Set(),
    alive: true,
  };
  clients.set(id, c);
  send(c, { type: 'hello', nick: c.nick, max: MAX_LEN });
  broadcastOnline();

  ws.on('pong', () => { c.alive = true; });

  ws.on('message', (raw) => {
    let m;
    try { m = JSON.parse(raw.toString()); } catch { return; }
    if (!m || typeof m.type !== 'string') return;

    switch (m.type) {
      case 'find':
        startSearch(c);
        break;

      case 'next':
        startSearch(c);
        break;

      case 'leave':
        leavePartner(c);
        removeFromQueue(c.id);
        send(c, { type: 'idle' });
        break;

      case 'typing': {
        const p = c.partner && clients.get(c.partner);
        if (p) send(p, { type: 'typing' });
        break;
      }

      case 'msg': {
        const p = c.partner && clients.get(c.partner);
        if (!p) return;
        const now = Date.now();
        if (now - c.lastMsgAt < MIN_INTERVAL_MS) return send(c, { type: 'notice', text: '너무 빨리 보내고 있어요 🐢' });
        const text = String(m.text || '').trim().slice(0, MAX_LEN);
        if (!text) return;
        if (isBad(text)) {
          stats.blockedMsgs++;
          return send(c, { type: 'notice', text: '부적절한 표현이 있어 전송되지 않았어요 🚫' });
        }
        c.lastMsgAt = now;
        stats.messages++;
        send(p, { type: 'msg', text });
        break;
      }

      case 'report': {
        const p = c.partner && clients.get(c.partner);
        if (!p || c.reportedPartners.has(p.cid)) return;
        c.reportedPartners.add(p.cid);
        stats.reports++;
        const n = (reports.get(p.cid) || 0) + 1;
        reports.set(p.cid, n);
        send(c, { type: 'notice', text: '신고가 접수되었어요. 다음 상대로 넘어갈게요.' });
        if (n >= REPORTS_TO_BAN) {
          bans.set(p.cid, Date.now() + BAN_MS);
          send(p, { type: 'banned' });
          leavePartner(p, false);
          removeFromQueue(p.id);
        }
        startSearch(c);
        break;
      }
    }
  });

  ws.on('close', () => {
    leavePartner(c);
    removeFromQueue(c.id);
    clients.delete(id);
    broadcastOnline();
  });
  ws.on('error', () => {});
});

// 죽은 연결 정리
setInterval(() => {
  for (const c of clients.values()) {
    if (!c.alive) { c.ws.terminate(); continue; }
    c.alive = false;
    try { c.ws.ping(); } catch {}
  }
}, 30000);

// ───────────────────────── 시작 ─────────────────────────
function lanIp() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const i of list || []) {
      if (i.family === 'IPv4' && !i.internal) return i.address;
    }
  }
  return 'localhost';
}

server.listen(PORT, '0.0.0.0', async () => {
  const base = PUBLIC_URL || `http://${lanIp()}:${PORT}`;
  const url = `${base}/?k=${ACCESS_TOKEN}`;
  console.log('\n===== 축제 랜덤채팅 서버 시작 =====');
  console.log('QR에 들어갈 주소 :', url);
  console.log('관리자 페이지   :', `${base}/admin?key=${ADMIN_KEY}`);
  if (ALLOWED_IP_PREFIX) console.log('IP 제한         :', ALLOWED_IP_PREFIX + '*');
  try {
    const out = path.join(__dirname, 'qr.png');
    await QRCode.toFile(out, url, { width: 800, margin: 2 });
    console.log('QR 이미지 저장  :', out);
  } catch (e) {
    console.log('QR 이미지 생성 실패:', e.message);
  }
  console.log('===================================\n');
});
