/**
 * DSH Console — local-first, privacy-preserving request accounting.
 * Uses DSH's committed session/event feed; never intercepts or modifies LLM calls.
 * The plugin ID remains dsh-vault for existing configuration compatibility.
 */
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, readFileSync, writeFileSync, chmodSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir, hostname } from 'node:os';
import { randomUUID, randomBytes, timingSafeEqual, createCipheriv, createDecipheriv, createHash } from 'node:crypto';

const DIR = join(homedir(), '.dsh', 'console');
const DB_PATH = join(DIR, 'metrics.sqlite');
const KEY_PATH = join(DIR, 'peer-token');
const FIELDS = ['input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens'];
const positive = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null;
const safeText = (v, max = 180) => String(v ?? '').slice(0, max);
const safeCount = (v, d = 50, max = 500) => Number.isFinite(Number(v)) ? Math.max(1, Math.min(max, Math.floor(Number(v)))) : d;
const now = () => Date.now();
function firstTokenTime(stream) {
  if (!Array.isArray(stream)) return null;
  for (const item of stream) {
    if (item?.type === 'chunk') {
      const c = item.chunk;
      const has = (c?.type === 'text-delta' || c?.type === 'reasoning-delta')
        ? c.text !== '' : c?.type === 'tool-call-delta'
          ? c.argumentsDelta !== '' || c.name !== undefined : false;
      if (has && Number.isFinite(item.time)) return item.time;
      continue;
    }
    if (item?.type === 'tool-call-chunks' && item.name !== undefined && Number.isFinite(item.time0)) return item.time0;
    if (item?.type !== 'text-chunks' && item?.type !== 'reasoning-chunks' && item?.type !== 'tool-call-chunks') continue;
    const parts = item.type === 'tool-call-chunks' ? item.args : item.texts;
    if (!Array.isArray(parts)) continue;
    let time = Number(item.time0);
    if (!Number.isFinite(time)) continue;
    for (let i = 0; i < parts.length; i++) {
      if (i > 0) time += Number(item.dt?.[i - 1]) || 0;
      if (parts[i] !== '') return time;
    }
  }
  return null;
}

function peerUrl(value) {
  const url = new URL(String(value));
  if (url.username || url.password || url.search || url.hash) throw new Error('设备地址不得包含账号、查询参数或片段');
  if (url.protocol !== 'https:') {
    if (url.protocol !== 'http:' || !/^(localhost|127\.0\.0\.1|10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.(?:\d{1,3}\.)\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:\d{1,3}\.)\d{1,3}|169\.254\.(?:\d{1,3}\.)\d{1,3})$/.test(url.hostname)) {
      throw new Error('公网设备必须使用 HTTPS；HTTP 仅允许私有局域网或组网地址');
    }
  }
  return url.origin;
}

function secureMatch(actual, expected) {
  if (!actual || !expected) return false;
  const a = Buffer.from(String(actual));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

function percentile(sorted, p) {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1)];
}

export class ConsoleMetrics {
  constructor({ dataDir = DIR, deviceName = hostname() } = {}) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(join(dataDir, 'metrics.sqlite'), { timeout: 3000 });
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000; PRAGMA foreign_keys=ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'local',
        last_seen INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS requests (
        device_id TEXT NOT NULL, event_id TEXT NOT NULL,
        created_at INTEGER NOT NULL, session_id TEXT, turn INTEGER, step INTEGER,
        provider TEXT NOT NULL, model TEXT NOT NULL, status TEXT NOT NULL,
        duration_ms INTEGER, ttft_ms INTEGER,
        input_tokens INTEGER, output_tokens INTEGER,
        cache_read_tokens INTEGER, cache_write_tokens INTEGER, reasoning_tokens INTEGER,
        cost REAL, currency TEXT, error TEXT,
        PRIMARY KEY(device_id,event_id)
      );
      CREATE INDEX IF NOT EXISTS idx_console_requests_time ON requests(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_console_requests_device_time ON requests(device_id,created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_console_requests_model ON requests(provider,model,created_at DESC);
      CREATE TABLE IF NOT EXISTS pricing (
        provider TEXT NOT NULL, model TEXT NOT NULL,
        input_price REAL NOT NULL, output_price REAL NOT NULL,
        cache_read_price REAL, cache_write_price REAL,
        currency TEXT NOT NULL DEFAULT 'USD',
        peak_start TEXT, peak_end TEXT, peak_timezone TEXT NOT NULL DEFAULT 'UTC',
        peak_multiplier REAL NOT NULL DEFAULT 1,
        updated_at INTEGER NOT NULL, PRIMARY KEY(provider,model)
      );
      CREATE TABLE IF NOT EXISTS peers (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL,
        token TEXT NOT NULL, access_token TEXT, cursor TEXT,
        last_sync INTEGER, last_error TEXT, lan INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS lan_grants (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL, last_used INTEGER
      );
    `);
    const peerColumns = this.db.prepare("PRAGMA table_info(peers)").all().map(col=>col.name);
    if (!peerColumns.includes('access_token')) this.db.exec('ALTER TABLE peers ADD COLUMN access_token TEXT');
    if (!peerColumns.includes('lan')) this.db.exec('ALTER TABLE peers ADD COLUMN lan INTEGER NOT NULL DEFAULT 0');
    const priceColumns = this.db.prepare("PRAGMA table_info(pricing)").all().map(col=>col.name);
    if (!priceColumns.includes('peak_timezone')) this.db.exec("ALTER TABLE pricing ADD COLUMN peak_timezone TEXT NOT NULL DEFAULT 'UTC'");
    const idRow = this.db.prepare("SELECT value FROM metadata WHERE key='device_id'").get();
    this.deviceId = idRow?.value || randomUUID();
    if (!idRow) this.db.prepare("INSERT INTO metadata(key,value) VALUES('device_id',?)").run(this.deviceId);
    this.deviceName = deviceName;
    this.db.prepare("INSERT INTO devices(id,name,origin,last_seen) VALUES(?,?,'local',?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,last_seen=excluded.last_seen")
      .run(this.deviceId, this.deviceName, now());
    const keyPath = join(dataDir, 'peer-token');
    if (!existsSync(keyPath)) writeFileSync(keyPath, randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
    chmodSync(keyPath, 0o600);
    this.peerToken = readFileSync(keyPath, 'utf8').trim();
    this.encryptionKey = Buffer.from(this.peerToken, 'hex');
    this.steps = new Map();
    this.queue = [];
    this.closed = false;
    this.syncing = false;
    this.controller = new AbortController();
    this.insert = this.db.prepare(`INSERT OR IGNORE INTO requests(
      device_id,event_id,created_at,session_id,turn,step,provider,model,status,
      duration_ms,ttft_ms,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,
      reasoning_tokens,cost,currency,error
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    this.flushTimer = setInterval(() => this.flush(), 1200);
    this.syncTimer = setInterval(() => void this.syncPeers(), 60000);
    this.flushTimer.unref?.();
    this.syncTimer.unref?.();
  }

  identity(includeToken = false) {
    return { id: this.deviceId, name: this.deviceName, ...(includeToken ? { token: this.peerToken } : {}) };
  }

  record(session, event) {
    if (this.closed || !session || !event) return;
    const type = event.type;
    if (type !== 'step/start' && type !== 'step/end' && type !== 'assistant/message' && type !== 'assistant/attempt') return;
    const data = event.data || {};
    const sessionId = safeText(session.id, 128);
    const key = `${sessionId}:${data.turn ?? ''}:${data.step ?? ''}`;
    if (type === 'step/start') {
      this.steps.set(key, Number(event.time) || now());
      if (this.steps.size > 4000) this.steps.clear();
      return;
    }
    if (type === 'step/end') {
      this.steps.delete(key);
      return;
    }
    const source = data.message?.source || {};
    const usage = data.usage || null;
    const start = this.steps.get(key);
    const duration = start ? Math.max(0, Number(event.time) - start) : null;
    const first = firstTokenTime(data.stream);
    const recorded = {
      device_id: this.deviceId,
      event_id: `${sessionId}:${event.seq}`,
      created_at: Number(event.time) || now(),
      session_id: sessionId,
      turn: positive(data.turn),
      step: positive(data.step),
      provider: safeText(source.provider || data.provider || 'unknown'),
      model: safeText(source.model || data.model || 'unknown'),
      status: type === 'assistant/message' ? (data.interrupted ? 'interrupted' : 'success') : 'failed',
      duration_ms: duration,
      ttft_ms: start !== undefined && first !== null ? Math.max(0, first - start) : null,
      input_tokens: positive(usage?.inputTokens),
      output_tokens: positive(usage?.outputTokens),
      cache_read_tokens: positive(usage?.cacheReadTokens),
      cache_write_tokens: positive(usage?.cacheWriteTokens),
      reasoning_tokens: positive(usage?.reasoningTokens),
      cost: null, currency: null,
      // Provider error message may contain credentials, URLs or parts of prompts.
      // Store only a bounded machine category.
      error: type === 'assistant/attempt'
        ? safeText(data.stream?.finish?.failure?.kind || data.stream?.finish?.failure?.code || 'request attempt failed', 80) : null,
    };
    this.queue.push(recorded);
    if (this.queue.length >= 100) this.flush();
  }

  quote(row) {
    const p = this.db.prepare('SELECT * FROM pricing WHERE provider=? AND model=?').get(row.provider, row.model)
      || this.db.prepare("SELECT * FROM pricing WHERE provider='*' AND model=?").get(row.model);
    if (!p || row.input_tokens === null || row.output_tokens === null) return row;
    const input = row.input_tokens + (row.cache_read_tokens || 0) + (row.cache_write_tokens || 0);
    // TokenUsage.inputTokens excludes cache hits. Distinct cached tokens are priced separately.
    const cached = (row.cache_read_tokens || 0) + (row.cache_write_tokens || 0);
    const uncached = Math.max(0, input - cached);
    let rate = 1;
    if (p.peak_start && p.peak_end) {
      const date = new Date(row.created_at);
      const hhmm = new Intl.DateTimeFormat('en-GB', {
        timeZone: p.peak_timezone || 'UTC', hour:'2-digit',minute:'2-digit',hourCycle:'h23',
      }).format(date);
      const inside = p.peak_start <= p.peak_end
        ? hhmm >= p.peak_start && hhmm < p.peak_end
        : hhmm >= p.peak_start || hhmm < p.peak_end;
      if (inside) rate = p.peak_multiplier;
    }
    row.cost = rate * (
      uncached * p.input_price + row.output_tokens * p.output_price
      + (row.cache_read_tokens || 0) * (p.cache_read_price ?? p.input_price)
      + (row.cache_write_tokens || 0) * (p.cache_write_price ?? p.input_price)
    ) / 1000000;
    row.currency = p.currency;
    return row;
  }

  flush() {
    if (this.closed || !this.queue.length) return;
    const batch = this.queue.splice(0, this.queue.length);
    try {
      this.db.exec('BEGIN IMMEDIATE');
      for (const item of batch) {
        const quoted = this.quote(item);
        this.insert.run(...[
          'device_id','event_id','created_at','session_id','turn','step','provider','model','status',
          'duration_ms','ttft_ms',...FIELDS,'cost','currency','error',
        ].map(k => quoted[k]));
      }
      this.db.exec('COMMIT');
    } catch (error) {
      try { this.db.exec('ROLLBACK'); } catch {}
      this.queue.unshift(...batch);
      if (this.queue.length > 30000) this.queue.length = 30000;
      console.warn('DSH Console metrics flush failed:', error?.message);
    }
  }

  where(params = {}) {
    const scope = safeText(params.device || 'local');
    const days = ({'15m':15/1440,'1h':1/24,'6h':1/4,'1d':1,'7d':7,'30d':30,'all':null})[params.period] ?? (params.period==='all'?null:7);
    const cond = [], args = [];
    if (scope !== 'all') {
      const ids = scope === 'local' ? [this.deviceId] : scope.split(',').filter(x => /^[a-zA-Z0-9_-]{1,100}$/.test(x)).slice(0, 20);
      if (!ids.length) throw new Error('无有效的设备 ID');
      cond.push(`device_id IN (${ids.map(() => '?').join(',')})`);
      args.push(...ids);
    }
    if (days !== null) { cond.push('created_at>=?'); args.push(now() - days * 86400000); }
    if (params.provider) { cond.push('provider=?'); args.push(safeText(params.provider)); }
    if (params.model) { cond.push('model=?'); args.push(safeText(params.model)); }
    if (params.status) { cond.push('status=?'); args.push(safeText(params.status)); }
    if (params.q) {
      const escaped = safeText(params.q, 120).replace(/[\\%_]/g, x => '\\' + x);
      const term = '%' + escaped + '%';
      cond.push("(provider LIKE ? ESCAPE '\\' OR model LIKE ? ESCAPE '\\' OR session_id LIKE ? ESCAPE '\\')");
      args.push(term, term, term);
    }
    return { sql: cond.length ? 'WHERE ' + cond.join(' AND ') : '', args };
  }

  overview(params = {}) {
    this.flush();
    const { sql, args } = this.where(params);
    const summary = this.db.prepare(`SELECT COUNT(*) requests,
      SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) successes,
      SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) failures,
      SUM(COALESCE(input_tokens,0)) inputTokens,
      SUM(COALESCE(output_tokens,0)) outputTokens,
      SUM(COALESCE(cache_read_tokens,0)) cacheReadTokens,
      SUM(COALESCE(cache_write_tokens,0)) cacheWriteTokens,
      SUM(COALESCE(reasoning_tokens,0)) reasoningTokens,
      SUM(cost) knownCost,
      SUM(CASE WHEN cost IS NULL THEN 1 ELSE 0 END) unpricedRequests,
      SUM(CASE WHEN input_tokens IS NULL OR output_tokens IS NULL THEN 1 ELSE 0 END) unknownUsageRequests,
      AVG(duration_ms) avgMs, AVG(ttft_ms) avgTtftMs,
      SUM(CASE WHEN output_tokens IS NOT NULL AND duration_ms>ttft_ms THEN output_tokens ELSE 0 END) decodeTokens,
      SUM(CASE WHEN output_tokens IS NOT NULL AND duration_ms>ttft_ms THEN duration_ms-ttft_ms ELSE 0 END) decodeMs
      FROM requests ${sql}`).get(...args);
    const models = this.db.prepare(`SELECT provider, model, COUNT(*) requests,
      SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_read_tokens,0)+COALESCE(cache_write_tokens,0)) tokens,
      AVG(duration_ms) avgMs, SUM(cost) cost
      FROM requests ${sql} GROUP BY provider,model ORDER BY tokens DESC LIMIT 60`).all(...args);
    const granularity = ['15m','1h','6h'].includes(params.period) ? '%Y-%m-%d %H:%M' : params.period === '1d' ? '%Y-%m-%d %H:00' : '%Y-%m-%d';
    const trend = this.db.prepare(`SELECT strftime('${granularity}', created_at/1000, 'unixepoch') day,
      COUNT(*) requests, SUM(COALESCE(input_tokens,0)) inputTokens,
      SUM(COALESCE(output_tokens,0)) outputTokens,
      SUM(COALESCE(cache_read_tokens,0)+COALESCE(cache_write_tokens,0)) cachedTokens,
      SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) successes,
      SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) failures,
      SUM(CASE WHEN status='interrupted' THEN 1 ELSE 0 END) interrupted,
      AVG(duration_ms) avgMs, AVG(ttft_ms) ttftMs,
      SUM(cost) cost FROM requests ${sql} GROUP BY day ORDER BY day`).all(...args);
    const heatmap = this.db.prepare(`SELECT CAST(strftime('%w',created_at/1000,'unixepoch','localtime') AS INTEGER) weekday, CAST(strftime('%H',created_at/1000,'unixepoch','localtime') AS INTEGER) hour, COUNT(*) requests FROM requests ${sql} GROUP BY weekday,hour`).all(...args);
    const deviceUsage = this.db.prepare(`SELECT device_id,COUNT(*) requests,SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_read_tokens,0)+COALESCE(cache_write_tokens,0)) tokens FROM requests ${sql} GROUP BY device_id`).all(...args);
    const costTrend = this.db.prepare(`SELECT strftime('${granularity}',created_at/1000,'unixepoch') day,currency,SUM(cost) cost FROM requests ${sql ? sql+' AND' : 'WHERE'} cost IS NOT NULL GROUP BY day,currency ORDER BY day`).all(...args);
    const devices = this.db.prepare('SELECT id,name,origin,last_seen FROM devices ORDER BY origin, name').all();
    const costByCurrency = this.db.prepare(`SELECT currency,SUM(cost) total FROM requests ${sql ? sql+' AND' : 'WHERE'} cost IS NOT NULL GROUP BY currency ORDER BY currency`).all(...args);
    const latencyRows = this.db.prepare(`SELECT duration_ms FROM requests ${sql ? sql+' AND' : 'WHERE'} duration_ms IS NOT NULL ORDER BY duration_ms LIMIT 100000`).all(...args);
    const latencies = latencyRows.map(r=>r.duration_ms);
    return { ok: true, device: this.identity(), devices, summary: {
      ...summary, totalTokens: (summary.inputTokens||0)+(summary.outputTokens||0)+(summary.cacheReadTokens||0)+(summary.cacheWriteTokens||0),
      p50Ms: percentile(latencies,.5), p95Ms: percentile(latencies,.95), p99Ms: percentile(latencies,.99),
      outputTps: summary.decodeMs > 0 ? summary.decodeTokens * 1000 / summary.decodeMs : null,
      knownCost: summary.knownCost || 0,
    }, models, trend, heatmap, deviceUsage, costTrend, costByCurrency, periods: ['15m','1h','6h','1d','7d','30d','all'], pricingNote: '费用为按配置规则计算的估算；无价格规则的请求不会视为免费' };
  }

  requests(params = {}) {
    this.flush();
    const { sql, args } = this.where(params);
    const limit = safeCount(params.limit, 50, 200);
    const offset = Math.max(0, Math.min(10000000, Number(params.offset) || 0));
    const total = this.db.prepare(`SELECT COUNT(*) AS count FROM requests ${sql}`).get(...args).count;
    return { ok: true, requests: this.db.prepare(`SELECT * FROM requests ${sql} ORDER BY created_at DESC LIMIT ? OFFSET ?`).all(...args, limit, offset), limit, offset, total };
  }

  exportRequests(params = {}) {
    this.flush();
    const { sql, args } = this.where(params);
    const rows = this.db.prepare(`SELECT * FROM requests ${sql} ORDER BY created_at DESC LIMIT 20001`).all(...args);
    return { ok:true, rows: rows.slice(0,20000), truncated: rows.length > 20000 };
  }

  prices() { return { ok: true, prices: this.db.prepare('SELECT * FROM pricing ORDER BY provider,model').all() }; }

  savePrice(value) {
    const provider = safeText(value.provider);
    const model = safeText(value.model);
    if (!provider || !model) throw new Error('请填写供应商与模型');
    const get = k => { const v = Number(value[k]); if (!Number.isFinite(v) || v < 0) throw new Error(k + ' 必须是非负数'); return v; };
    const input = get('inputPrice'), output = get('outputPrice');
    const read = value.cacheReadPrice === '' || value.cacheReadPrice == null ? null : get('cacheReadPrice');
    const write = value.cacheWritePrice === '' || value.cacheWritePrice == null ? null : get('cacheWritePrice');
    const currency = safeText(value.currency || 'USD', 8).toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) throw new Error('币种须为三字母 ISO 代码');
    const start = value.peakStart || null, end = value.peakEnd || null;
    const timezone = safeText(value.peakTimezone || 'UTC', 80);
    try { new Intl.DateTimeFormat('en-US',{ timeZone: timezone }); }
    catch { throw new Error('请输入有效的 IANA 时区，例如 Asia/Shanghai'); }
    if ((start || end) && (!/^([01]\d|2[0-3]):[0-5]\d$/.test(start||'') || !/^([01]\d|2[0-3]):[0-5]\d$/.test(end||''))) throw new Error('峰值时间须为 UTC HH:MM');
    const multi = Number(value.peakMultiplier ?? 1);
    if (!Number.isFinite(multi) || multi <= 0 || multi > 100) throw new Error('峰值倍率不合法');
    this.db.prepare(`INSERT INTO pricing(provider,model,input_price,output_price,cache_read_price,cache_write_price,currency,peak_start,peak_end,peak_timezone,peak_multiplier,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(provider,model) DO UPDATE SET
      input_price=excluded.input_price, output_price=excluded.output_price,
      cache_read_price=excluded.cache_read_price, cache_write_price=excluded.cache_write_price,
      currency=excluded.currency,peak_start=excluded.peak_start,peak_end=excluded.peak_end,
      peak_timezone=excluded.peak_timezone,
      peak_multiplier=excluded.peak_multiplier,updated_at=excluded.updated_at`)
      .run(provider,model,input,output,read,write,currency,start,end,timezone,multi,now());
    return this.prices();
  }

  peers() {
    const peers = this.db.prepare('SELECT id,name,url,last_sync,last_error,lan FROM peers ORDER BY name').all()
      .map(row => ({ ...row, lan: Boolean(row.lan) }));
    return { ok: true, peers };
  }

  encrypt(value) {
    if (!value) return null;
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    const payload = Buffer.concat([cipher.update(String(value),'utf8'), cipher.final()]);
    return 'enc:v1:' + Buffer.concat([iv,cipher.getAuthTag(),payload]).toString('base64url');
  }

  decrypt(value) {
    if (!value) return '';
    // Accept pre-encryption rows created by the initial prototype.
    if (!String(value).startsWith('enc:v1:')) return String(value);
    const bytes = Buffer.from(String(value).slice(7), 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', this.encryptionKey, bytes.subarray(0,12));
    decipher.setAuthTag(bytes.subarray(12,28));
    return Buffer.concat([decipher.update(bytes.subarray(28)),decipher.final()]).toString('utf8');
  }

  savePeer(data) {
    const id = safeText(data.id, 100), name = safeText(data.name), url = peerUrl(data.url);
    const token = safeText(data.token, 256);
    const accessToken = safeText(data.accessToken || '', 1024);
    const lan = data.lan === true ? 1 : 0;
    if (!/^[a-zA-Z0-9_-]{8,100}$/.test(id) || !name || !/^[a-f0-9]{64}$/.test(token)) throw new Error('设备 ID、名称或访问令牌无效');
    if (id === this.deviceId) throw new Error('不能添加本设备作为远程设备');
    this.db.prepare(`INSERT INTO peers(id,name,url,token,access_token,lan) VALUES(?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,token=excluded.token,
      access_token=excluded.access_token,lan=excluded.lan,cursor=NULL,last_error=NULL`)
      .run(id,name,url,this.encrypt(token),this.encrypt(accessToken),lan);
    return this.peers();
  }

  /** Internal lookup that returns the decrypted peer credential for LAN pairing/config sync only. */
  getPeerCredentials(id) {
    const row = this.db.prepare('SELECT * FROM peers WHERE id=?').get(safeText(id, 100));
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      url: row.url,
      token: this.decrypt(row.token),
      accessToken: row.access_token ? this.decrypt(row.access_token) : '',
      lan: Boolean(row.lan),
    };
  }

  deletePeer(id) {
    const peerId = safeText(id,100);
    this.db.prepare('DELETE FROM peers WHERE id=?').run(peerId);
    this.db.prepare('DELETE FROM lan_grants WHERE id=?').run(peerId);
    return this.peers();
  }

  issueLanGrant(granteeId, name) {
    const token = randomBytes(32).toString('hex');
    this.registerLanGrant(granteeId, name, token);
    return token;
  }

  registerLanGrant(granteeId, name, token) {
    const id = safeText(granteeId, 100);
    const label = safeText(name, 180);
    if (!/^[a-zA-Z0-9_-]{8,100}$/.test(id) || !label || !/^[a-f0-9]{64}$/.test(token)) {
      throw new Error('局域网授权信息无效');
    }
    const hash = createHash('sha256').update(token).digest('hex');
    this.db.prepare(`INSERT INTO lan_grants(id,name,token_hash,created_at,last_used) VALUES(?,?,?,?,NULL)
      ON CONFLICT(id) DO UPDATE SET name=excluded.name,token_hash=excluded.token_hash,
      created_at=excluded.created_at,last_used=NULL`).run(id,label,hash,now());
  }

  resolvePeerToken(token) {
    const raw = typeof token === 'string' ? token : '';
    if (!raw || raw.length > 256) return null;
    if (secureMatch(raw, this.peerToken)) return { kind: 'global' };
    if (!/^[a-f0-9]{64}$/.test(raw)) return null;
    const hash = createHash('sha256').update(raw).digest('hex');
    const row = this.db.prepare('SELECT id,name FROM lan_grants WHERE token_hash=?').get(hash);
    return row ? { kind: 'grant', id: row.id, name: row.name } : null;
  }

  checkPeer(token) { return this.resolvePeerToken(token) !== null; }

  exportPeer(cursor = '', limit = 500) {
    this.flush();
    let timestamp = -1, key = '';
    if (cursor) {
      try {
        const parsed = JSON.parse(Buffer.from(cursor,'base64url').toString('utf8'));
        timestamp = Number(parsed.time); key = String(parsed.key || '');
        if (!Number.isFinite(timestamp) || timestamp < 0 || key.length > 300) throw new Error();
      } catch { throw new Error('同步游标无效'); }
    }
    const rows = this.db.prepare(`SELECT * FROM requests WHERE device_id=? AND
      (created_at>? OR (created_at=? AND event_id>?))
      ORDER BY created_at,event_id LIMIT ?`).all(this.deviceId,timestamp,timestamp,key,safeCount(limit,500,1000));
    const last = rows.at(-1);
    const nextCursor = last ? Buffer.from(JSON.stringify({ time: last.created_at, key: last.event_id })).toString('base64url') : cursor;
    return { ok:true, device: this.identity(), rows, cursor:nextCursor, more: rows.length === safeCount(limit,500,1000) };
  }

  async syncPeers() {
    if (this.closed || this.syncing) return;
    this.syncing = true;
    try {
      const peers = this.db.prepare('SELECT * FROM peers').all();
      for (const peer of peers) {
        let cursor = peer.cursor || '';
        try {
          for (let i=0;i<10;i++) {
            const url = new URL('/api/console/peer/export',peer.url);
            if (cursor) url.searchParams.set('cursor',cursor);
            const headers = {'x-console-peer-token':this.decrypt(peer.token)};
            if (peer.access_token) headers.authorization = 'Bearer ' + this.decrypt(peer.access_token);
            const response = await fetch(url,{ headers,
              signal:AbortSignal.any([this.controller.signal,AbortSignal.timeout(8000)]), redirect:'error' });
            if (!response.ok) throw new Error('HTTP '+response.status);
            const payload = await response.json();
            if (!payload.ok || payload.device?.id !== peer.id || !Array.isArray(payload.rows) || payload.rows.length > 1000) throw new Error('远程设备响应不合法');
            this.db.exec('BEGIN IMMEDIATE');
            try {
              this.db.prepare(`INSERT INTO devices(id,name,origin,last_seen) VALUES(?,?,'peer',?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name,last_seen=excluded.last_seen`).run(peer.id, peer.name, now());
              for (const row of payload.rows) {
                if (row.device_id !== peer.id || typeof row.event_id !== 'string' || !Number.isFinite(row.created_at)) continue;
                this.insert.run(...['device_id','event_id','created_at','session_id','turn','step','provider','model','status','duration_ms','ttft_ms',...FIELDS,'cost','currency','error']
                  .map(k=>row[k] ?? null));
              }
              cursor = String(payload.cursor || cursor);
              this.db.prepare('UPDATE peers SET cursor=?,last_sync=?,last_error=NULL WHERE id=?').run(cursor,now(),peer.id);
              this.db.exec('COMMIT');
            } catch (e) { this.db.exec('ROLLBACK'); throw e; }
            if (!payload.more || payload.rows.length===0) break;
          }
        } catch (e) {
          this.db.prepare('UPDATE peers SET last_error=? WHERE id=?').run(safeText(e.message,300),peer.id);
        }
      }
    } finally { this.syncing = false; }
  }

  async close() {
    if (this.closed) return;
    clearInterval(this.flushTimer); clearInterval(this.syncTimer);
    this.controller.abort();
    while (this.syncing) await new Promise(resolve => setTimeout(resolve, 10));
    this.flush(); this.closed=true;
    this.db.close();
  }
}
