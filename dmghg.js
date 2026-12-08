'use strict';
// DMGHG 本地源 · CatPaw 单文件 bundle（Node 18 兼容，内联加解密与业务层）。
const nodeCrypto = require('node:crypto');
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');
const nodePath = require('node:path');
const { URL } = require('node:url');

// DMGHG 本地源 - 加解密工具（Node 18 兼容，仅用 node:crypto）。
// 对照 Python: fc/dmghg_core.py 的 aes_* / rsa_decrypt_key_hex / md5_hex / rand_hex。

function md5Hex(str) {
  return nodeCrypto.createHash('md5').update(String(str), 'utf8').digest('hex');
}

function randHex(n) {
  return nodeCrypto.randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n);
}

function aesAlgo(keyLen) {
  if (keyLen === 16) return 'aes-128-cbc';
  if (keyLen === 32) return 'aes-256-cbc';
  throw new Error('不支持的 AES key 长度: ' + keyLen);
}

// AES-CBC 加密，输出 base64。key/iv 为字符串（utf8 字节）。
function aesEncryptB64(plainStr, keyStr, ivStr) {
  const key = Buffer.from(keyStr, 'utf8');
  const iv = Buffer.from(ivStr, 'utf8');
  const cipher = nodeCrypto.createCipheriv(aesAlgo(key.length), key, iv);
  return Buffer.concat([cipher.update(Buffer.from(plainStr, 'utf8')), cipher.final()]).toString('base64');
}

// AES-CBC 解密，输入 base64，输出 utf8。key/iv 为 Buffer。
function aesDecryptUtf8(b64, keyBuf, ivBuf) {
  const decipher = nodeCrypto.createDecipheriv(aesAlgo(keyBuf.length), keyBuf, ivBuf);
  return Buffer.concat([decipher.update(Buffer.from(b64, 'base64')), decipher.final()]).toString('utf8');
}

// ===== RSA 私钥（2048, N/D hex 内嵌）=====
// 不依赖 Node 密钥对象/JWK（后者要求 p/q CRT 因子，我们只有 n/d/e）。
// 纯 BigInt 模幂做原始 RSA 解密，再手动剥离 PKCS1 v1.5 type-2 填充，
// 对齐 Python PKCS1_v1_5.new(key).decrypt 的行为。

function modPow(base, exp, mod) {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

// RSA PKCS1 v1.5 私钥解密一个 base64 块，返回 Buffer。
function rsaDecryptBuffer(b64, nHex, dHex) {
  const n = BigInt('0x' + nHex);
  const d = BigInt('0x' + dHex);
  const data = Buffer.from(b64, 'base64');
  const blockSize = 256; // 2048 bit / 8
  if (data.length === 0 || data.length % blockSize !== 0) {
    throw new Error('RSA 密文长度异常: ' + data.length);
  }
  const out = [];
  for (let off = 0; off < data.length; off += blockSize) {
    const block = data.subarray(off, off + blockSize);
    const c = BigInt('0x' + (block.toString('hex') || '0'));
    const m = modPow(c, d, n);
    const mb = Buffer.from(m.toString(16).padStart(blockSize * 2, '0'), 'hex');
    if (mb[0] !== 0x00 || mb[1] !== 0x02) throw new Error('RSA 填充块无效');
    const end = mb.indexOf(0x00, 2);
    if (end < 10 || end === blockSize - 1) throw new Error('RSA 填充损坏');
    out.push(mb.subarray(end + 1));
  }
  return Buffer.concat(out);
}

// 解出 16 字节 AES key，返回 32 位 hex（对齐 Python rsa_decrypt_key_hex）。
function rsaDecryptKeyHex(b64, nHex, dHex) {
  return rsaDecryptBuffer(b64, nHex, dHex).toString('hex');
}

// ===== base64url（兼容旧 token 入口）=====
function b64urlEncodeUtf8(s) {
  return Buffer.from(s, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecodeUtf8(b64url) {
  let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  return Buffer.from(b64, 'base64').toString('utf8');
}
const crypto = {
  md5Hex, randHex, aesEncryptB64, aesDecryptUtf8,
  rsaDecryptBuffer, rsaDecryptKeyHex, b64urlEncodeUtf8, b64urlDecodeUtf8,
  randomInt: nodeCrypto.randomInt,
};

// DMGHG 本地源 - 业务层（对照 Python fc/dmghg_core.py，Node 18 兼容）。

// ===== 站点配置（与 Python 基线一致，禁止改动）=====
const BASE = 'http://bkbfdm.cenmo.fun';
const AUTH_KEY = 'ziISjqkXPsGUMRNGyWigxDGtJbfTdcGv'; // 32B -> AES-256
const AUTH_IV = 'WonrnVkxeIxDcFbv';              // 16B
const APPID = '4150439554430627';
const X_VERSION = '2024-09-24';
const SYSTEM = '3';
const RSA_N_HEX = 'bdb1e04c2ec2e43729b1cec63c366d0f967da905e884e6f9743bf2b760319059cc3454ac4c5aefb30ff98e405010da311651c936e0ff9bcb22b4d593f1e08612db4eab0223aa14df2cbd3c692790787c0eb63d61e33b7839a1a9933279552d8c478c016c06ec77dfa2996181be1778b67c641294af31d166f05bb4a2458b52cb36f3a1aca6c5cf4394f4bbec321332fb71f7bda9f1364e5b008d988055ac958828f89ee543d224c4418b873a2abe39f3f56f822ce77aefc91140c8dee0bdfb7133d38c6a2a31a9d588cb570640e6c1ac5eac2566d85be351933ce97b8cf91498b29cff8bace433dfabb99834b1e8b4ab63052ea093d1f63f166f012bcab2791d';
const RSA_D_HEX = '11b2607c7af84f961ddbaab0afb95c1f5228d2f5ec2549ef07baf7ffc7879831e86d116129966a3a48493dce1e2a1450f40619417768213ea8343aa09cb6178bf6cdb602731550f12919566370ff775e0b7950ecaae847650901eaeb908a33bf9c852134d4c886be644aeedfcdbe1ed2d773f68fcc70575ac51da912626e8700a8e68844ff3d4ea3e3c2d8e1a25d1b95a019b819672405d3e2d57c8aff99c83667049173750340e72f3aa548c052caa156cf792541c2972bd285a038cb2f49216b552acb3e58bf9603fed19e0bb8c366b2e67d2ac93973855da1d95d7879c9f90bada851933e625c43f43ea815a6ee0b1ad55142d9df6c590b90d332c630c279';

const CLASS_MAP = {
  '日漫': '20', '国漫': '21', '剧场': '22', '美漫': '23',
  '特摄': '25', '少儿': '32', '动态漫': '26', '猜你想看': '27',
};

const sleep = ms => new Promise(r => setTimeout(r, ms));

// ===== v5 诊断：上游 TCP 连通自检（主站/解析端/m3u8 主链/分片 CDN），结果带到可见字段 =====
const diag = { node: String(process.versions.node || '?'), base: '?', play: '?', m3u8: '?', seg: '?' };
// 播放阶段运行时日志（play 应答 / hls / seg），环形缓冲，详情诊断行带出最近几条。
const rtLog = [];
function rt(tag, msg) {
  try { rtLog.push(tag + ':' + String(msg == null ? '' : msg).slice(0, 50)); if (rtLog.length > 12) rtLog.shift(); } catch (_) {}
}
const PLAY_HOST = 'jxbfdm.cenmo.fun';
const M3U8_HOST = 'm3bkbfdm.hzhcbkj.cn';
const SEG_HOST = 'hw2.a.kwimgs.com';
function probeHost(host, port, key) {
  return new Promise(res => {
    let done = false;
    const finish = v => { if (!done) { done = true; diag[key] = v; res(); } };
    let sock;
    try { sock = net.connect(port, host, () => { try { sock.destroy(); } catch (_) {} finish('ok'); }); }
    catch (e) { return finish('err:' + (e.code || 'init')); }
    sock.setTimeout(3000);
    sock.once('timeout', () => { try { sock.destroy(); } catch (_) {} finish('timeout'); });
    sock.once('error', e => finish('err:' + (e.code || String(e.message).slice(0, 18))));
  });
}
function runProbes() {
  let baseHost = '?';
  try { baseHost = new URL(BASE).hostname; } catch (_) {}
  Promise.all([
    probeHost(baseHost, 80, 'base'),
    probeHost(PLAY_HOST, 80, 'play'),
    probeHost(M3U8_HOST, 80, 'm3u8'),
    probeHost(SEG_HOST, 443, 'seg'),
  ]).catch(() => {});
}

// ===== 原始 HTTP（原生 net.Socket，绕开 http.request 连接层；Node 18/25 兼容）=====

function parseHttp(buf) {
  const idx = buf.indexOf('\r\n\r\n');
  if (idx < 0) return { status: 0, body: buf };
  const head = buf.slice(0, idx);
  let body = buf.slice(idx + 4);
  const m = head.match(/HTTP\/1\.\d (\d+)/);
  const status = m ? Number(m[1]) : 0;
  if (/transfer-encoding:\s*chunked/i.test(head)) {
    const parts = [];
    let i = 0;
    while (i < body.length) {
      const nl = body.indexOf('\r\n', i);
      if (nl < 0) break;
      const size = parseInt(body.slice(i, nl).trim(), 16);
      if (!Number.isFinite(size) || size <= 0) break;
      parts.push(body.slice(nl + 2, nl + 2 + size));
      i = nl + 2 + size + 2;
    }
    body = parts.join('');
  }
  return { status, body };
}

function httpGet(urlStr, headers, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch (e) { return reject(e); }
    const h = { 'Host': u.hostname, 'Accept-Encoding': 'identity', 'Connection': 'close', ...headers };
    const head = 'GET ' + (u.pathname + u.search) + ' HTTP/1.1\r\n' +
      Object.entries(h).map(([k, v]) => k + ': ' + v).join('\r\n') + '\r\n\r\n';
    const sock = net.connect(u.port || 80, u.hostname, () => sock.write(head));
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(new Error('http_timeout')); }, timeoutMs);
    sock.on('data', d => { buf += d.toString('utf8'); });
    sock.on('close', () => { clearTimeout(timer); resolve(parseHttp(buf)); });
    sock.on('error', e => { clearTimeout(timer); reject(e); });
  });
}

// ===== 本地播放代理：拉取上游 m3u8/分片，纠正伪装后缀与类型，供播放器解封装 =====
const SELF_HASH = (() => {
  try { const b = nodePath.basename(__dirname); return /^[a-f0-9]{64}$/.test(b) ? b : ''; }
  catch (_) { return ''; }
})();
const PROXY_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';

function fetchBinary(urlStr, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(urlStr); } catch (e) { return reject(e); }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(urlStr, { method: 'GET', headers: { 'User-Agent': PROXY_UA, 'Accept-Encoding': 'identity' }, timeout: timeoutMs }, resp => {
      const chunks = []; let size = 0;
      resp.on('data', d => { size += d.length; if (size > 64 * 1024 * 1024) { resp.destroy(); reject(new Error('too_large')); } else chunks.push(d); });
      resp.on('end', () => resolve({ status: resp.statusCode, contentType: String(resp.headers['content-type'] || ''), body: Buffer.concat(chunks) }));
      resp.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('http_timeout')));
    req.on('error', reject);
    req.end();
  });
}

// 上游 m3u8 直链包成本地 catpaw 代理地址；非真机（无 64hex hash）回退直链。
function proxyM3u8(remoteUrl) {
  if (!SELF_HASH || !/^https?:/i.test(remoteUrl)) return remoteUrl;
  return `catpaw://${SELF_HASH}/api/hls?u=${encodeURIComponent(remoteUrl)}`;
}

// 上游产物分两类：HLS 清单（.m3u8，需本地改写清单 + 分片透传）与单文件直链（MP4/TS 等，播放器直拉即可）。
function mediaKind(format, url) {
  const f = String(format || '').toUpperCase();
  if (f.includes('HLS')) return 'hls';
  if (f.includes('MP4') || f.includes('VIDEO') || f.includes('DIRECT') || f.includes('MPD')) return 'direct';
  return /\.m3u8(\?|$)/i.test(url) ? 'hls' : 'direct';
}
// HLS 包本地 catpaw 代理；单文件直链原样回显，不经过清单改写。
function packMedia(format, remoteUrl) {
  return mediaKind(format, remoteUrl) === 'hls' ? proxyM3u8(remoteUrl) : remoteUrl;
}

// 取证：detail 阶段后台自连上游 HLS 清单 + 首片，记录真机 NodeMobile 出站健康度到 rtLog。
// 单文件直链（MP4 等）不在此下载，避免大文件撑爆缓冲；连通性交由播放器起播时验证。
async function probeOutbound(rawUrl) {
  if (!/^https?:/i.test(rawUrl)) { rt('probe', 'bad-u'); return; }
  if (!/\.m3u8(\?|$)/i.test(rawUrl)) { rt('probe-direct', 'direct-url'); return; }
  try {
    const r = await fetchBinary(rawUrl, 5000);
    const segLines = r.body.toString('utf8').split('\n').filter(l => l.trim() && !l.startsWith('#'));
    rt('probe-hls', 'up' + r.status + ' ' + r.body.length + 'b/' + segLines.length + 'seg');
    if (!segLines.length) return;
    const first = /^https?:/i.test(segLines[0]) ? segLines[0].trim() : (() => { try { return new URL(segLines[0].trim(), rawUrl).href; } catch (_) { return ''; } })();
    if (!first) { rt('probe-seg', 'bad-rel'); return; }
    const s = await fetchBinary(first, 5000);
    rt('probe-seg', 'up' + s.status + ' ' + s.body.length + 'b/' + s.body.slice(0, 4).toString('hex'));
  } catch (e) {
    rt('probe-err', String((e && e.message) || e).slice(0, 46));
  }
}

// ===== 响应解密 =====
function apiDecrypt(body) {
  const txt = typeof body === 'string' ? body.trim() : JSON.stringify(body);
  try { return JSON.parse(txt); } catch (_) { /* 两段式加密 */ }
  const parts = txt.split('.');
  if (parts.length !== 2) throw new Error('接口响应解密失败: ' + txt.slice(0, 100));
  const keyHex = crypto.rsaDecryptKeyHex(parts[0], RSA_N_HEX, RSA_D_HEX);
  const keyBuf = Buffer.from(keyHex, 'hex');
  const ivBuf = Buffer.from(keyBuf).reverse();
  const text = crypto.aesDecryptUtf8(parts[1], keyBuf, ivBuf);
  return JSON.parse(text);
}

// ===== 带认证的请求 =====
async function getWithAuth(url) {
  const ts = String(Date.now());
  const plainB64 = Buffer.from(`0.1.0-${ts}-3-1.0.0-win32`, 'utf8').toString('base64');
  const auth = crypto.aesEncryptB64(plainB64, AUTH_KEY, AUTH_IV);
  const headers = {
    'Accept': 'application/json',
    'Content-Type': 'application/json',
    'x-version': X_VERSION,
    'appid': APPID,
    'system': SYSTEM,
    'requrl': BASE,
    'ts': ts,
    'authentication': auth,
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
  };
  const r = await httpGet(url, headers, 15000);
  const obj = apiDecrypt(r.body);
  if (Number(obj.code ?? -1) !== 20000) {
    throw new Error(`接口请求未成功: code=${obj.code} msg=${obj.msg}`);
  }
  return obj.data ?? {};
}

async function apiGet(path, params, retries = 3) {
  let url = BASE + path;
  if (params) {
    const qs = Object.entries(params)
      .filter(([, v]) => v != null)
      .map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(String(v)))
      .join('&');
    if (qs) url += '?' + qs;
  }
  let lastErr;
  for (let i = 0; i < retries; i++) {
    try { return await getWithAuth(url); }
    catch (e) {
      lastErr = e;
      if (/429209/.test(String(e.message)) && i < retries - 1) { await sleep(1500 * (i + 1)); continue; }
      throw e;
    }
  }
  throw lastErr;
}

// ===== 卡片映射 =====
function mapCard(o) {
  return {
    vod_id: String(o.id ?? ''),
    vod_name: String(o.name ?? ''),
    vod_pic: o.pic ?? '',
    vod_remarks: `b:${diag.base} p:${diag.play} m:${diag.m3u8} s:${diag.seg} ` + String(o.continu ?? o.remarks ?? ''),
    type_name: String(o.type ?? o.typename ?? ''),
    vod_year: String(o.year ?? ''),
    vod_area: String(o.area ?? ''),
    vod_actor: String(o.actor ?? ''),
    vod_director: String(o.director ?? ''),
    vod_content: String(o.content ?? ''),
  };
}

function classList() {
  return Object.entries(CLASS_MAP).map(([name, tid]) => ({
    type_id: tid, type_name: name, type_pid: '0', type_remarks: '', type_mid: '0',
  }));
}

function maccmsResponse(items) {
  return { code: 1, msg: '数据列表', page: 1, pagecount: 1, limit: items.length, total: items.length, list: items };
}

function pagedResponse(items, page, limit) {
  const pagecount = items.length < limit ? 1 : page + 1;
  return { code: 1, msg: '数据列表', page, pagecount, limit, total: items.length, list: items };
}

// ===== 主流程：分类片单 / 搜索 =====
async function listVods(channel = '', page = 1, limit = 24) {
  const params = { page, limit };
  if (channel) params.channel = channel;
  const data = await apiGet('/pc/video/list', params);
  return (data.items ?? []).filter(o => o.id && o.name).map(mapCard);
}

async function search(keyword) {
  const all = [];
  const seen = new Set();
  let pg = 1;
  while (true) {
    const data = await apiGet('/pc/video/search', { key: keyword, page: pg, limit: 24 });
    const items = data.items ?? [];
    if (!items.length) break;
    let added = 0;
    for (const o of items) {
      if (o.id && !seen.has(o.id)) { seen.add(o.id); all.push(o); added++; }
    }
    const total = Number(data.total ?? 0);
    if (all.length >= total || added === 0 || pg >= 5) break;
    pg++;
    await sleep(300);
  }
  return all.filter(o => o.id && o.name).map(mapCard);
}

// ===== 播放规则文本工具（对照 Python sd/ndt/iur/clean）=====
function sd(s, key) {
  let m = String(s).match(new RegExp(`\\b${key}\\s*=\\s*["']([^"']*)["']`));
  if (m) return m[1];
  m = String(s).match(new RegExp(`\\b${key}\\s*=\\s*([^,\\s\\}}]+)`));
  return m ? m[1] : '';
}
function ndt(s, key) {
  const m = String(s).match(new RegExp(`\\b${key}\\s*=\\s*\\{([\\s\\S]*?)\\}`));
  if (!m) throw new Error(`播放规则缺少配置 ${key}`);
  return m[1];
}
function iur(s, key, defval) {
  const m = String(s).match(new RegExp(`\\b${key}\\s*=\\s*(\\d+)`));
  return m ? Number(m[1]) : defval;
}
function clean(s) { return String(s ?? '').replace(/[$#]/g, ' ').trim(); }
function randDigits(n) {
  const max = 10 ** n;
  const v = crypto.randomInt ? crypto.randomInt(0, max) : Math.floor(Math.random() * max);
  return String(v).padStart(n, '0');
}

// ===== 播放解析（多步签名，对照 Python resolve_play_line）=====
async function resolvePlayLine(t) {
  const parseStr = String(t.parse ?? '');
  const url = String(t.url ?? '').trim();
  if (!url) throw new Error('该线路未提供播放地址');

  // 直链直接返回
  if (Number(t.ps ?? 1) === 0 && url.startsWith('http')) {
    return [{ name: clean(t.resolution ?? '') || '默认', url, headers: t.lua_header ?? {} }];
  }
  if (!parseStr.includes('wrap_md5_id') || !parseStr.includes('build_api_client_headers')) {
    throw new Error('暂不支持此线路的播放解析规则: ' + parseStr.slice(0, 80));
  }

  const aesKey = sd(parseStr, 'MD5_AES_KEY');
  const aesIv = sd(parseStr, 'MD5_AES_IV');
  if (aesKey.length !== 16 || aesIv.length !== 16) throw new Error('播放规则的 AES 参数无效');

  const authCfg = ndt(parseStr, 'API_AUTH_CONFIG');
  const headCfg = ndt(parseStr, 'API_HEADER_AUTH');
  const path = '/' + sd(authCfg, 'PATH').replace(/^\//, '');

  const c = randDigits(4);
  const u = url.replace('new-', '').toLowerCase().split('').reverse().join('');
  const x = crypto.md5Hex(`${c}:${u}:${aesKey}:${aesIv}`).slice(0, 2);
  const l = crypto.aesEncryptB64(`${c}-${u.slice(0, 16)}${x}${u.slice(16)}`, aesKey, aesIv);

  const d = Math.floor(Date.now() / 1000);
  const f = d + iur(authCfg, 'EXPIRE', 600);
  const p = crypto.randHex(16);
  const h = crypto.md5Hex(`${path}-${f}-${p}-0-${sd(authCfg, 'KEY')}`);
  const sign = `sign=${f}-${p}-0-${h}`;

  const g = (k, O, P) => {
    const B = crypto.randHex(20);
    const q = P != null ? d + P : 0;
    const G = [path, l, sign, ...(q ? [String(q)] : []), ...O.map(String), B, k];
    return 'v1:' + (q ? `${q}:` : '') + B + ':' + crypto.md5Hex(G.join('|'));
  };
  const y = g(sd(headCfg, 'KEY'), [], iur(headCfg, 'EXPIRE', 600));
  const b = g(sd(headCfg, 'EXTRA_KEY'), [y]);
  const A = g(sd(headCfg, 'CHECK_KEY'), [y, b]);

  const endpoint = sd(parseStr, 'API_ENDPOINT');
  const E = endpoint + encodeURIComponent(l) + '&' + sign;
  if (!E.startsWith('http')) throw new Error('播放解析地址无效: ' + E.slice(0, 80));

  const headers = { 'Accept': '*/*' };
  headers[sd(headCfg, 'HEADER')] = y;
  headers[sd(headCfg, 'EXTRA_HEADER')] = b;
  headers[sd(headCfg, 'PROBE_HEADER')] = sd(headCfg, 'PROBE_KEY');
  headers[sd(headCfg, 'CHECK_HEADER')] = A;

  const r = await httpGet(E, headers, 15000);
  const C = JSON.parse(r.body);
  if (Number(C.code ?? -1) !== 0) throw new Error(`播放解析上游返回错误: code=${C.code}`);

  const playAddr = (C.data ?? {}).playAddr ?? [];
  if (!playAddr.length) throw new Error('上游未返回可播放的媒体地址');

  // 注意：与 Python 一致，解密时 key/iv 位置交换（key=aesIv, iv=aesKey）。
  const decField = v => {
    try { return crypto.aesDecryptUtf8(v, Buffer.from(aesIv, 'utf8'), Buffer.from(aesKey, 'utf8')) || v; }
    catch (_) { return v; }
  };

  const results = [];
  for (const item of playAddr) {
    if (!('m3u8FileDomain' in item) || !('addr' in item)) continue;
    const O = decField(item.m3u8FileDomain) + decField(item.addr);
    if (!O.startsWith('http')) continue;
    results.push({
      name: clean([item.desc ?? '', item.title ?? ''].filter(Boolean).join(' ')) || '默认',
      url: packMedia(item.format, O),
      raw: O,
      kind: mediaKind(item.format, O),
      headers: { 'User-Agent': PROXY_UA },
    });
  }
  if (!results.length) throw new Error('上游未返回可播放的媒体地址');
  return results;
}

async function resolveDirect(vodId, play, part) {
  let lines;
  try { lines = await apiGet('/pc/video/play', { id: vodId, play, part }); }
  catch (e) { throw new Error('[play接口] ' + String((e && e.message) || e).slice(0, 50)); }
  let lastErr = '此剧集暂无可用线路';
  const candidates = [];
  for (const t of lines) {
    let rs;
    try { rs = await resolvePlayLine(t); }
    catch (e) { lastErr = '[解析] ' + String((e && e.message) || e).slice(0, 50); continue; }
    for (const r of rs) candidates.push({ url: r.url, raw: r.raw || '', kind: r.kind || '' });
  }
  if (!candidates.length) throw new Error(lastErr);
  // 直链(MP4)优先于 HLS；同类型保持上游顺序（Node 稳定排序），避免占位 HLS 排在真 MP4 前被误选。
  candidates.sort((a, b) => (b.kind === 'direct') - (a.kind === 'direct'));
  return candidates[0];
}

// 并发池：对齐 Python ThreadPoolExecutor 上限，避免一次性打爆连接。
async function poolMap(items, concurrency, fn) {
  const res = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const idx = i++;
      if (idx >= items.length) break;
      res[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return res;
}

async function toMaccmsVod(data) {
  const parts = data.parts ?? [];
  const vodId = data.id;
  const fromList = [], urlList = [];
  let totalEps = 0, okEps = 0;
  let firstUrl = '', firstRaw = '', firstKind = '';
  const errSet = new Set();
  for (const u of parts) {
    if (!u.play || !Array.isArray(u.part)) continue;
    const eps = u.part.filter(l => typeof l === 'string' && l.trim());
    if (!eps.length) continue;
    const resolved = await poolMap(eps, 6, async (ep) => {
      try { const direct = await resolveDirect(vodId, u.play, ep); return [clean(ep), direct, null]; }
      catch (e) { return [null, null, String((e && e.message) || e).slice(0, 80)]; }
    });
    const epUrls = [];
    for (const r of resolved) {
      totalEps++;
      if (r && r[1]) {
        const d = r[1];
        okEps++;
        if (!firstUrl) firstUrl = d.url;
        if (!firstRaw && d.raw) firstRaw = d.raw;
        if (!firstKind && d.kind) firstKind = d.kind;
        epUrls.push(`${r[0]}$${d.url}`);
      }
      else if (r && r[2]) { errSet.add(r[2]); }
    }
    if (epUrls.length) {
      fromList.push(clean(u.play_zh || u.play || ''));
      urlList.push(epUrls.join('#'));
    }
  }
  // 后台自连首集上游做出站探测，不阻塞详情响应；结果写 rtLog，下次详情带出。
  if (firstRaw) { probeOutbound(firstRaw).catch(() => {}); }
  let remarks = '';
  if (totalEps > 0) {
    const errs = [...errSet].slice(0, 3).join(' | ');
    remarks = okEps > 0
      ? `已解析 ${okEps}/${totalEps} 集` + (errs ? `；失败：${errs}` : '')
      : `全部解析失败 ${totalEps} 集：${errs}`;
  }
  const proxyTag = SELF_HASH ? 'proxy:on' : 'proxy:off';
  const epPreview = firstUrl ? ' u:' + firstUrl.slice(0, 40) : '';
  const rawPreview = firstRaw ? ' r:' + firstRaw.slice(0, 28) : '';
  const kindPreview = firstKind ? ' k:' + firstKind : '';
  const logPreview = rtLog.length ? ' log:[' + rtLog.slice(-5).join(' ') + ']' : '';
  const diagTag = `【v6.5 n${diag.node} ${proxyTag} b:${diag.base} p:${diag.play} m:${diag.m3u8} s:${diag.seg}${kindPreview}${epPreview}${rawPreview}${logPreview}】`;
  const diagLine = remarks ? `${diagTag} ${remarks}` : diagTag;
  return {
    vod_id: String(data.id ?? ''),
    vod_name: String(data.name ?? ''),
    vod_pic: data.pic ?? '',
    vod_year: String(data.year ?? ''),
    vod_area: String(data.area ?? ''),
    type_name: String(data.type ?? ''),
    vod_actor: diagLine,
    vod_director: String(data.director ?? ''),
    vod_content: diagLine + '\n' + String(data.content ?? ''),
    vod_remarks: remarks,
    vod_play_from: fromList.join('$$$'),
    vod_play_url: urlList.join('$$$'),
  };
}

async function detail(vodId) {
  const data = await apiGet('/pc/video/detail', { id: vodId });
  return toMaccmsVod(data);
}

// ===== CatPaw 本地 HTTP 入口（对照 host.cjs worker 契约）=====
let server;

function json(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  if (res.headersSent) return res.end(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': String(body.length),
  });
  res.end(body);
}

async function handle(req, res) {
  req.on('error', () => {});
  res.on('error', () => {});
  let u;
  try { u = new URL(req.url, 'http://127.0.0.1'); } catch (_) { return json(res, 400, { code: 0, msg: 'route' }); }
  const q = u.searchParams;
  const port = server && server.address ? (server.address().port || 0) : 0;
  const loopback = `http://127.0.0.1:${port}`;

  try {
    if (u.pathname === '/t4') {
      return json(res, 200, {
        sites: [{
          key: 'dmghg',
          name: '动漫共和国·v6.5',
          type: 4,
          api: loopback + '/api/vod',
          searchable: 1,
        }],
      });
    }

    if (u.pathname === '/api/vod') {
      const ac = q.get('ac') || '';
      const wd = q.get('wd') || '';
      const tid = q.get('tid') || q.get('t') || '';
      const pg = parseInt(q.get('pg') || q.get('page') || '1', 10) || 1;
      const limit = parseInt(q.get('limit') || '24', 10) || 24;
      const id = q.get('id') || q.get('ids') || '';
      const play = q.get('play') || '';

      // 壳 CatPaw 二次解析：详情阶段每条地址被包成 mmpaw://play?id=<成品地址>&flag=，
      // 播放时回到本端点取 play，原样回显成品地址（catpaw 代理链或 http 直链）。
      if (play) {
        let rawO = '';
        try {
          const qm = play.indexOf('?');
          if (qm >= 0) {
            for (const kv of play.slice(qm + 1).split('&')) {
              if (kv.startsWith('u=')) rawO = decodeURIComponent(kv.slice(2));
            }
          } else if (/^https?:/i.test(play)) rawO = play;
        } catch (_) {}
        const kind = /^catpaw:/i.test(play) ? 'catpaw' : (/^https?:/i.test(play) ? 'http' : 'bad');
        rt('play', kind + ':len' + play.length + (rawO ? ' raw:' + rawO.slice(0, 24) : ''));
        if (kind !== 'bad') {
          return json(res, 200, { url: play, parse: 0, jx: 0, header: { 'User-Agent': PROXY_UA } });
        }
        return json(res, 200, { code: 0, msg: 'bad play id: ' + play.slice(0, 40) });
      }

      if (ac === 'class') return json(res, 200, maccmsResponse(classList()));
      if (ac === 'detail' && id) return json(res, 200, maccmsResponse([await detail(id)]));
      if (wd) return json(res, 200, maccmsResponse(await search(wd)));
      const items = await listVods(tid, pg, limit);
      return json(res, 200, pagedResponse(items, pg, limit));
    }

    if (u.pathname === '/api/hls') {
      const raw = q.get('u') || '';
      if (!/^https?:/i.test(raw)) { rt('hls', 'bad-u'); return json(res, 400, { code: 0, msg: 'bad u' }); }
      try {
        const r = await fetchBinary(raw);
        if (r.status !== 200) { rt('hls', 'up ' + r.status); return json(res, r.status || 502, { code: 0, msg: 'upstream ' + r.status }); }
        const lines = r.body.toString('utf8').split('\n').map(line => {
          const t = line.trim();
          if (!t || t.startsWith('#')) return line;
          const seg = /^https?:/i.test(t) ? t : (() => { try { return new URL(t, raw).href; } catch (_) { return t; } })();
          return '/api/seg?u=' + encodeURIComponent(seg);
        });
        rt('hls', 'ok ' + r.body.length + 'b/' + lines.filter(l => l.trim() && !l.startsWith('#')).length + 'seg');
        const out = Buffer.from(lines.join('\n'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Content-Length': String(out.length), 'Cache-Control': 'no-store' });
        return res.end(out);
      } catch (e) {
        rt('hls-err', String((e && e.message) || e).slice(0, 46));
        return json(res, 200, { code: 0, msg: 'hls ' + String((e && e.message) || e).slice(0, 40) });
      }
    }

    if (u.pathname === '/api/seg') {
      const raw = q.get('u') || '';
      if (!/^https?:/i.test(raw)) { rt('seg', 'bad-u'); return json(res, 400, { code: 0, msg: 'bad u' }); }
      try {
        const r = await fetchBinary(raw);
        if (r.status !== 200) { rt('seg', 'up ' + r.status); return json(res, r.status || 502, { code: 0, msg: 'seg ' + r.status }); }
        rt('seg', 'ok ' + r.body.length + 'b/' + (r.body.slice(0, 4).toString('hex') || '?'));
        res.writeHead(200, { 'Content-Type': 'video/MP2T', 'Content-Length': String(r.body.length), 'Cache-Control': 'no-store' });
        return res.end(r.body);
      } catch (e) {
        rt('seg-err', String((e && e.message) || e).slice(0, 46));
        return json(res, 200, { code: 0, msg: 'seg ' + String((e && e.message) || e).slice(0, 40) });
      }
    }

    return json(res, 404, { code: 0, msg: 'route_not_found' });
  } catch (e) {
    return json(res, 200, { code: 0, msg: String((e && e.message) || e) });
  }
}

exports.start = async () => {
  // host 注入的全局工厂；同时引用 catDartServerPort 以通过 bundle 识别。
  const catDartServerPort = globalThis.catDartServerPort;
  if (typeof catDartServerPort === 'function') catDartServerPort();
  server = catServerFactory(handle);
  await new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
    server.listen(0, '127.0.0.1');
  });
  runProbes();
};
