/**
 * LAN/subnet discovery, approval-based peer pairing, and one-click config sync.
 *
 * Discovery advertises only a device id, display name, transport port, version
 * and capability list. No usage records, credentials, or configuration are
 * broadcast. Pairing requires an explicit approval on the receiving device.
 * All side-effecting LAN endpoints require a per-device bearer grant.
 */
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

export const LAN_PROTOCOL = 1;
export const DEFAULT_DISCOVERY_PORT = 53411;
export const DEFAULT_LAN_PORT = 53412;
export const SUBNET_SCAN_MAX_HOSTS = 1024;

const BEACON_INTERVAL_MS = 5000;
const SUBNET_SCAN_INTERVAL_MS = 60000;
const DISCOVERY_TTL_MS = 20000;
const PAIR_REQUEST_TTL_MS = 5 * 60 * 1000;
const CONFIG_OFFER_TTL_MS = 10 * 60 * 1000;
const COMPLETED_TTL_MS = 10 * 60 * 1000;
const MAX_REQUESTS = 64;
const MAX_EXTRA_SUBNETS = 16;
const MAX_JSON_BODY = 256 * 1024;
const MAX_ZIP_BYTES = 128 * 1024 * 1024;
const MAX_CONFIG_BODY = Math.ceil(MAX_ZIP_BYTES / 3) * 4 + 2 * 1024 * 1024;
const DEVICE_ID_RE = /^[a-zA-Z0-9_-]{8,100}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const REQUEST_ID_RE = /^[a-f0-9]{32}$/;
const MAGIC = 'dsh-console-lan';

function cleanText(value, max = 180) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function envPort(name, fallback) {
  const value = Number(process.env[name]);
  return Number.isInteger(value) && value >= 0 && value <= 65535 ? value : fallback;
}

function prefixFromMask(mask) {
  const n = ipv4ToNumber(mask);
  if (n === null) return null;
  let prefix = 0;
  let zeroSeen = false;
  for (let i = 31; i >= 0; i--) {
    if ((n >>> i) & 1) {
      if (zeroSeen) return null;
      prefix++;
    } else {
      zeroSeen = true;
    }
  }
  return prefix;
}

function ipv4ToNumber(value) {
  const parts = String(value ?? '').trim().split('.');
  if (parts.length !== 4) return null;
  const octets = parts.map(part => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  if (octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function numberToIpv4(value) {
  const n = Number(value) >>> 0;
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function isPrivateAddress(value) {
  let address = String(value ?? '').trim().replace(/^\[|\]$/g, '');
  if (address.toLowerCase().startsWith('::ffff:')) address = address.slice(7);
  const v4 = ipv4ToNumber(address);
  if (v4 !== null) {
    const a = (v4 >>> 24) & 255;
    const b = (v4 >>> 16) & 255;
    return a === 10 || a === 127
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168)
      || (a === 169 && b === 254)
      || (a === 100 && b >= 64 && b <= 127);
  }
  if (net.isIPv6(address)) {
    const lower = address.toLowerCase();
    return lower === '::1' || /^fe[89ab]/.test(lower) || /^f[cd]/.test(lower);
  }
  return false;
}

function cidrFromAddress(address, prefix) {
  const n = ipv4ToNumber(address);
  if (n === null) throw new Error('子网地址无效');
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return `${numberToIpv4((n & mask) >>> 0)}/${prefix}`;
}

/**
 * Parse and validate an IPv4 CIDR. Only private, loopback, link-local and
 * overlay (100.64.0.0/10) ranges are accepted, and a subnet must have no more
 * than SUBNET_SCAN_MAX_HOSTS usable addresses.
 */
export function parseCidr(value) {
  const raw = cleanText(value, 64);
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(raw);
  if (!match) throw new Error('子网格式应为 IPv4 CIDR，例如 10.0.111.0/24');
  const ip = match[1];
  const prefix = Number(match[2]);
  if (ipv4ToNumber(ip) === null || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) {
    throw new Error('子网格式应为 IPv4 CIDR，例如 10.0.111.0/24');
  }
  if (!isPrivateAddress(ip)) {
    throw new Error('只允许扫描私有 / 组网地址，不能扫描公网地址');
  }
  const network = ipv4ToNumber(cidrFromAddress(ip, prefix).split('/')[0]);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const count = prefix === 32 ? 1 : prefix === 31 ? 2 : broadcast - network - 1;
  if (count > SUBNET_SCAN_MAX_HOSTS) {
    throw new Error(`子网过大（${count} 个地址），单次最多扫描 ${SUBNET_SCAN_MAX_HOSTS} 个地址`);
  }
  return {
    cidr: `${numberToIpv4(network)}/${prefix}`,
    network,
    broadcast,
    first: prefix === 32 ? network : prefix === 31 ? network : network + 1,
    last: prefix === 32 ? network : prefix === 31 ? broadcast : broadcast - 1,
    count,
  };
}

function originFor(host, port) {
  return `http://${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
}

function sendJson(res, status, data) {
  if (res.headersSent) return;
  const body = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': body.length,
  });
  res.end(body);
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let overflow = false;
    req.on('data', chunk => {
      if (overflow) return;
      total += chunk.length;
      if (total > maxBytes) {
        overflow = true;
        chunks.length = 0;
        const error = new Error(`请求体超过 ${Math.ceil(maxBytes / (1024 * 1024))} MiB 上限`);
        error.status = 413;
        reject(error);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!overflow) resolve(Buffer.concat(chunks, total)); });
    req.on('error', reject);
  });
}

async function readJson(req, maxBytes = MAX_JSON_BODY) {
  const buf = await readBody(req, maxBytes);
  if (!buf.length) return {};
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (!isPlainObject(parsed)) throw new Error('not an object');
    return parsed;
  } catch {
    const error = new Error('请求体 JSON 格式无效');
    error.status = 400;
    throw error;
  }
}

function compactInspection(inspection) {
  const arr = value => Array.isArray(value) ? value.map(item => cleanText(item, 400)) : [];
  return {
    manifest: {
      createdAt: inspection?.manifest?.createdAt || null,
      deviceLabel: inspection?.manifest?.deviceLabel || null,
      dshVersion: inspection?.manifest?.dshVersion || null,
      platform: inspection?.manifest?.platform || null,
    },
    changes: arr(inspection?.changes),
    warnings: arr(inspection?.warnings),
    endpointChanges: arr(inspection?.endpointChanges),
    rowCount: Number(inspection?.profile?.rowCount) || 0,
    modelProviderCount: Number(inspection?.profile?.modelProviderCount) || 0,
    secretSummary: inspection?.profile?.secretSummary || inspection?.secretSummary || null,
    reauthNeeded: Array.isArray(inspection?.profile?.reauthNeeded)
      ? inspection.profile.reauthNeeded.map(x => ({ key: cleanText(x?.key, 180), reason: cleanText(x?.reason, 240) }))
      : [],
  };
}

function compactRestoreResult(result) {
  if (!isPlainObject(result)) return null;
  return {
    ok: Boolean(result.ok),
    restored: Boolean(result.restored),
    rollbackId: result.rollbackId || null,
    error: result.error ? cleanText(result.error, 500) : undefined,
    warnings: Array.isArray(result.warnings) ? result.warnings.map(x => cleanText(x, 400)) : [],
    restartRequired: Array.isArray(result.restartRequired) ? result.restartRequired.map(x => cleanText(x, 400)) : [],
    reauthNeeded: Array.isArray(result.reauthNeeded)
      ? result.reauthNeeded.map(x => ({ key: cleanText(x?.key, 180) }))
      : [],
  };
}

function readPackageVersion() {
  try {
    return JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version || '0.0.0';
  } catch {
    return '0.0.0';
  }
}

export class LanLink {
  constructor({
    metrics,
    vaultService,
    version = readPackageVersion(),
    fetchImpl = globalThis.fetch,
    discoveryPort = envPort('DSH_CONSOLE_LAN_DISCOVERY_PORT', DEFAULT_DISCOVERY_PORT),
    httpPort = envPort('DSH_CONSOLE_LAN_PORT', DEFAULT_LAN_PORT),
    enabled = true,
    discovery = true,
    configPath = path.join(os.homedir(), '.dsh', 'console', 'lan-config.json'),
    interfacesProvider = os.networkInterfaces,
    beaconIntervalMs = BEACON_INTERVAL_MS,
    subnetScanIntervalMs = SUBNET_SCAN_INTERVAL_MS,
    pollIntervalMs = 1500,
  } = {}) {
    if (!metrics || !vaultService) throw new Error('LanLink 需要 metrics 和 vaultService');
    this.metrics = metrics;
    this.vaultService = vaultService;
    this.version = version;
    this.fetchImpl = fetchImpl;
    this.preferredDiscoveryPort = discoveryPort;
    this.preferredHttpPort = httpPort;
    this.enabled = enabled !== false && process.env.DSH_CONSOLE_LAN !== '0';
    this.discoveryEnabled = discovery !== false;
    this.configPath = configPath;
    this.interfacesProvider = interfacesProvider;
    this.beaconIntervalMs = beaconIntervalMs;
    this.subnetScanIntervalMs = subnetScanIntervalMs;
    this.pollIntervalMs = pollIntervalMs;
    this.httpServer = null;
    this.httpPort = 0;
    this.udp = null;
    this.udpPort = 0;
    this.udpBound = false;
    this.discoveryPort = discoveryPort;
    this.discovered = new Map();
    this.incomingPairs = new Map();
    this.outgoingPairs = new Map();
    this.incomingConfigs = new Map();
    this.outgoingConfigs = new Map();
    this.extraSubnets = [];
    this.timers = [];
    this.started = false;
    this.closed = false;
    this.polling = false;
    this.scanningSubnets = false;
    this.lifecycle = new AbortController();
    this.startupError = '';
    this.discoveryError = '';
    this.configError = '';
    this.lastSubnetScanAt = 0;
    this.loadSubnetConfig();
  }

  async start() {
    if (this.started) return this.state();
    this.started = true;
    if (!this.enabled) {
      this.startupError = '局域网互联已禁用';
      return this.state();
    }
    try {
      await this.listenHttp();
    } catch (error) {
      this.startupError = cleanText(error?.message || String(error), 300);
      return this.state();
    }
    if (this.discoveryEnabled) {
      try {
        await this.openUdp();
        if (this.beaconIntervalMs > 0) {
          const timer = setInterval(() => this.broadcastBeacon(), this.beaconIntervalMs);
          timer.unref?.();
          this.timers.push(timer);
        }
        if (this.subnetScanIntervalMs > 0) {
          const timer = setInterval(() => void this.scanSubnets(), this.subnetScanIntervalMs);
          timer.unref?.();
          this.timers.push(timer);
        }
        this.broadcastBeacon();
        void this.scanSubnets();
      } catch (error) {
        this.discoveryError = cleanText(error?.message || String(error), 300);
      }
    }
    if (this.pollIntervalMs > 0) {
      const timer = setInterval(() => void this.pollOutgoing(), this.pollIntervalMs);
      timer.unref?.();
      this.timers.push(timer);
    }
    return this.state();
  }

  async listenHttp() {
    const attempt = port => new Promise((resolve, reject) => {
      const server = http.createServer((req, res) => void this.handleHttp(req, res));
      const onError = error => {
        server.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        server.off('error', onError);
        resolve(server);
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(port, '0.0.0.0');
    });

    let server;
    try {
      server = await attempt(this.preferredHttpPort);
    } catch (error) {
      if (error?.code !== 'EADDRINUSE' || this.preferredHttpPort === 0) throw error;
      server = await attempt(0);
    }
    this.httpServer = server;
    this.httpPort = server.address().port;
    server.on('error', error => {
      if (!this.closed) this.startupError = cleanText(error?.message || String(error), 300);
    });
    return server;
  }

  async openUdp() {
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    await new Promise((resolve, reject) => {
      const onError = error => {
        socket.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        socket.off('error', onError);
        resolve();
      };
      socket.once('error', onError);
      socket.once('listening', onListening);
      socket.bind(this.preferredDiscoveryPort, '0.0.0.0');
    });
    socket.on('message', (message, rinfo) => this.handleDiscoveryMessage(message, rinfo));
    socket.on('error', error => {
      if (!this.closed) this.discoveryError = cleanText(error?.message || String(error), 300);
    });
    socket.setBroadcast(true);
    socket.unref?.();
    this.udp = socket;
    this.udpPort = socket.address().port;
    this.discoveryPort = this.udpPort;
    this.udpBound = true;
  }

  localIpv4Addresses() {
    const interfaces = this.interfacesProvider() || {};
    const values = [];
    for (const list of Object.values(interfaces)) {
      for (const info of list || []) {
        if (info && !info.internal && (info.family === 'IPv4' || info.family === 4) && info.address) {
          values.push(info.address);
        }
      }
    }
    return [...new Set(values)];
  }

  localAddresses() {
    if (!this.httpPort) return [];
    return this.localIpv4Addresses()
      .filter(isPrivateAddress)
      .map(host => originFor(host, this.httpPort));
  }

  autoSubnets() {
    const interfaces = this.interfacesProvider() || {};
    const output = [];
    const seen = new Set();
    for (const [name, list] of Object.entries(interfaces)) {
      for (const info of list || []) {
        if (!info || info.internal || (info.family !== 'IPv4' && info.family !== 4)
          || !info.address || !info.netmask || !isPrivateAddress(info.address)) continue;
        const prefix = prefixFromMask(info.netmask);
        if (prefix === null) continue;
        // Large corporate networks can contain tens of thousands of hosts.
        // Cap an automatically discovered interface to its local /24.
        const targetPrefix = prefix < 24 ? 24 : prefix;
        let parsed;
        try { parsed = parseCidr(`${info.address}/${targetPrefix}`); }
        catch { continue; }
        if (seen.has(parsed.cidr)) continue;
        seen.add(parsed.cidr);
        output.push({
          cidr: parsed.cidr,
          interface: cleanText(name, 32),
          ...(targetPrefix !== prefix ? { truncated: true } : {}),
        });
      }
    }
    return output;
  }

  broadcastTargets() {
    const interfaces = this.interfacesProvider() || {};
    const targets = new Set();
    for (const list of Object.values(interfaces)) {
      for (const info of list || []) {
        if (!info || info.internal || (info.family !== 'IPv4' && info.family !== 4)
          || !info.address || !info.netmask || !isPrivateAddress(info.address)) continue;
        const prefix = prefixFromMask(info.netmask);
        if (prefix === null || prefix >= 31) continue;
        const address = ipv4ToNumber(info.address);
        const mask = (0xffffffff << (32 - prefix)) >>> 0;
        targets.add(numberToIpv4((address | (~mask >>> 0)) >>> 0));
      }
    }
    if (targets.size > 0) targets.add('255.255.255.255');
    return [...targets];
  }

  scanHosts() {
    const values = new Set();
    for (const entry of [...this.autoSubnets().map(x => x.cidr), ...this.extraSubnets]) {
      let parsed;
      try { parsed = parseCidr(entry); }
      catch { continue; }
      for (let n = parsed.first; n <= parsed.last; n++) values.add(numberToIpv4(n));
    }
    return [...values];
  }

  makePacket(kind) {
    return {
      magic: MAGIC,
      protocol: LAN_PROTOCOL,
      kind,
      id: this.metrics.deviceId,
      name: cleanText(this.metrics.deviceName, 80) || 'DSH Console',
      port: this.httpPort,
      version: this.version,
      capabilities: ['stats', 'config-sync'],
    };
  }

  sendPacket(packet, address, port) {
    if (!this.udp || !this.udpBound || !this.httpPort || this.closed) return;
    const data = Buffer.from(JSON.stringify(packet), 'utf8');
    try {
      this.udp.send(data, port, address, () => {});
    } catch {
      // Discovery is best-effort; a failed interface probe must not stop others.
    }
  }

  broadcastBeacon() {
    if (!this.udpBound || !this.httpPort) return;
    const packet = this.makePacket('beacon');
    for (const address of this.broadcastTargets()) this.sendPacket(packet, address, this.discoveryPort);
  }

  async scanSubnets() {
    if (!this.enabled || !this.udpBound || !this.httpPort || this.closed || this.scanningSubnets) return;
    this.scanningSubnets = true;
    try {
      const packet = this.makePacket('probe');
      const targets = this.scanHosts();
      let sent = 0;
      for (const address of targets) {
        this.sendPacket(packet, address, this.discoveryPort);
        sent++;
        if (sent % 64 === 0) await new Promise(resolve => setImmediate(resolve));
      }
      this.lastSubnetScanAt = Date.now();
    } finally {
      this.scanningSubnets = false;
    }
  }

  handleDiscoveryMessage(message, rinfo) {
    if (this.closed || !rinfo || !isPrivateAddress(rinfo.address)) return;
    let packet;
    try { packet = JSON.parse(message.toString('utf8')); }
    catch { return; }
    if (!isPlainObject(packet) || packet.magic !== MAGIC || packet.protocol !== LAN_PROTOCOL) return;
    if (!this.rememberDiscovered({
      id: packet.id,
      name: packet.name,
      host: rinfo.address,
      port: packet.port,
      version: packet.version,
      capabilities: packet.capabilities,
    })) return;
    if (packet.kind === 'probe') {
      this.sendPacket(this.makePacket('beacon'), rinfo.address, rinfo.port);
    }
  }

  rememberDiscovered({ id, name, host, port, version = '', capabilities = [] }) {
    if (!DEVICE_ID_RE.test(String(id || '')) || id === this.metrics.deviceId) return false;
    if (!Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535) return false;
    if (!net.isIP(String(host || '')) || !isPrivateAddress(host)) return false;
    const old = this.discovered.get(id);
    if (old && old.host !== host && Date.now() - old.lastSeen < DISCOVERY_TTL_MS) {
      // Multiple LAN interfaces may announce the same device. Prefer the most
      // recently observed reachable address.
    }
    this.discovered.set(id, {
      id,
      name: cleanText(name, 80) || 'DSH Console',
      host: cleanText(host, 64),
      port: Number(port),
      version: cleanText(version, 40),
      capabilities: Array.isArray(capabilities)
        ? capabilities.filter(x => typeof x === 'string').map(x => cleanText(x, 40)).slice(0, 12)
        : [],
      lastSeen: Date.now(),
    });
    return true;
  }

  loadSubnetConfig() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.configPath, 'utf8'));
      const values = Array.isArray(parsed?.extraSubnets) ? parsed.extraSubnets : [];
      const valid = [];
      for (const value of values) {
        if (valid.length >= MAX_EXTRA_SUBNETS) break;
        try {
          const cidr = parseCidr(value).cidr;
          if (!valid.includes(cidr)) valid.push(cidr);
        } catch {
          // Ignore a stale invalid entry instead of failing LAN startup.
        }
      }
      this.extraSubnets = valid;
    } catch (error) {
      if (error?.code !== 'ENOENT') this.configError = '读取发现子网配置失败';
    }
  }

  saveSubnetConfig() {
    try {
      fs.mkdirSync(path.dirname(this.configPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(
        this.configPath,
        JSON.stringify({ extraSubnets: this.extraSubnets }, null, 2) + '\n',
        { mode: 0o600 },
      );
    } catch (error) {
      throw new Error('保存发现子网失败: ' + (error?.message || String(error)));
    }
  }

  addSubnet(value) {
    const cidr = parseCidr(value).cidr;
    if (!this.extraSubnets.includes(cidr)) {
      if (this.extraSubnets.length >= MAX_EXTRA_SUBNETS) {
        throw new Error(`额外发现子网最多 ${MAX_EXTRA_SUBNETS} 个`);
      }
      this.extraSubnets.push(cidr);
      this.saveSubnetConfig();
      void this.scanSubnets();
    }
    return this.state();
  }

  removeSubnet(value) {
    const target = cleanText(value, 64);
    if (!this.extraSubnets.includes(target)) return this.state();
    this.extraSubnets = this.extraSubnets.filter(x => x !== target);
    this.saveSubnetConfig();
    return this.state();
  }

  state() {
    this.prune();
    const now = Date.now();
    const discovered = [...this.discovered.values()]
      .filter(item => now - item.lastSeen <= DISCOVERY_TTL_MS)
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(item => ({ ...item }));
    const pendingIncoming = [...this.incomingPairs.values()]
      .filter(item => item.status === 'pending')
      .map(item => ({
        requestId: item.requestId,
        fromId: item.from.id,
        fromName: item.from.name,
        address: item.from.address,
        port: item.from.port,
        createdAt: item.createdAt,
      }));
    const outgoingPairs = [...this.outgoingPairs.values()].map(item => ({
      requestId: item.requestId,
      targetId: item.targetId,
      targetName: item.targetName,
      targetUrl: item.targetUrl,
      status: item.status,
      error: item.error || '',
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
    }));
    const configOffers = [...this.incomingConfigs.values()].map(item => ({
      requestId: item.requestId,
      fromId: item.fromId,
      fromName: item.fromName,
      status: item.status,
      error: item.error || '',
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      summary: item.summary,
      result: item.result || null,
    }));
    const outgoingConfigs = [...this.outgoingConfigs.values()].map(item => ({
      requestId: item.requestId,
      targetId: item.targetId,
      targetName: item.targetName,
      status: item.status,
      error: item.error || '',
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      result: item.result || null,
    }));
    return {
      ok: true,
      enabled: this.enabled,
      running: Boolean(this.httpPort),
      error: this.startupError || '',
      discoveryError: this.discoveryError || '',
      configError: this.configError || '',
      protocol: LAN_PROTOCOL,
      version: this.version,
      self: { id: this.metrics.deviceId, name: this.metrics.deviceName },
      lanPort: this.httpPort || 0,
      discoveryPort: this.discoveryPort,
      localAddresses: this.localAddresses(),
      subnets: {
        auto: this.autoSubnets(),
        custom: [...this.extraSubnets],
        maxHosts: SUBNET_SCAN_MAX_HOSTS,
      },
      lastSubnetScanAt: this.lastSubnetScanAt || null,
      discovered,
      pendingIncoming,
      outgoingPairs,
      configOffers,
      outgoingConfigs,
      peers: this.metrics.peers().peers,
    };
  }

  async scan() {
    if (this.enabled && this.httpPort) {
      this.broadcastBeacon();
      await this.scanSubnets();
    }
    return this.state();
  }

  async fetchJson(url, { method = 'GET', body, headers = {}, timeoutMs = 8000 } = {}) {
    const finalHeaders = { ...headers, 'x-console-lan': '1' };
    if (body !== undefined) finalHeaders['content-type'] = 'application/json';
    const response = await this.fetchImpl(url, {
      method,
      headers: finalHeaders,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      redirect: 'error',
      signal: AbortSignal.any([this.lifecycle.signal, AbortSignal.timeout(timeoutMs)]),
    });
    let data;
    try {
      const text = await response.text();
      data = text ? JSON.parse(text) : {};
    } catch {
      const error = new Error(`设备返回了无效响应 (HTTP ${response.status})`);
      error.status = response.status;
      throw error;
    }
    if (!response.ok || data?.ok === false) {
      const error = new Error(cleanText(data?.error || `HTTP ${response.status}`, 500));
      error.status = response.status;
      throw error;
    }
    return data;
  }

  async requestPair(deviceId) {
    if (!this.enabled || !this.httpPort) throw new Error('局域网互联未启动');
    this.prune();
    const targetId = cleanText(deviceId, 100);
    const target = this.discovered.get(targetId);
    if (!target) throw new Error('设备已离线或未被发现，请重新扫描局域网');
    if (this.metrics.peers().peers.some(peer => peer.id === targetId)) {
      throw new Error('已与该设备互联，无需重复连接');
    }
    if ([...this.outgoingPairs.values()].some(item => item.targetId === targetId
      && ['requesting', 'pending', 'approved'].includes(item.status))) {
      throw new Error('已向该设备发出互联请求，请等待对方确认');
    }
    const requestId = randomBytes(16).toString('hex');
    const targetUrl = originFor(target.host, target.port);
    const entry = {
      requestId,
      targetId,
      targetName: target.name,
      targetUrl,
      status: 'requesting',
      error: '',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      expiresAt: Date.now() + PAIR_REQUEST_TTL_MS,
    };
    this.outgoingPairs.set(requestId, entry);
    try {
      await this.fetchJson(new URL('/api/console/lan/pair-request', targetUrl), {
        method: 'POST',
        body: {
          protocol: LAN_PROTOCOL,
          requestId,
          from: {
            id: this.metrics.deviceId,
            name: this.metrics.deviceName,
            port: this.httpPort,
            version: this.version,
          },
        },
      });
      entry.status = 'pending';
      entry.updatedAt = Date.now();
    } catch (error) {
      entry.status = 'error';
      entry.error = cleanText(error?.message || String(error), 400);
      entry.updatedAt = Date.now();
      throw new Error(`互联请求发送失败：${entry.error}`);
    }
    return this.state();
  }

  approvePair(requestId) {
    this.prune();
    const item = this.incomingPairs.get(String(requestId || ''));
    if (!item) throw new Error('配对请求不存在或已过期');
    if (item.status !== 'pending') throw new Error('该配对请求已处理');
    if (Date.now() > item.expiresAt) {
      item.status = 'expired';
      throw new Error('配对请求已过期，请让对方重新发起');
    }
    if (this.metrics.getPeerCredentials(item.from.id)) {
      throw new Error('该设备已与本机互联；请先在设备页移除旧连接再重新配对');
    }
    item.status = 'approved';
    item.pendingPeerToken = randomBytes(32).toString('hex');
    item.approvedAt = Date.now();
    item.updatedAt = Date.now();
    return this.state();
  }

  rejectPair(requestId) {
    const item = this.incomingPairs.get(String(requestId || ''));
    if (!item) throw new Error('配对请求不存在或已过期');
    if (item.status !== 'pending') throw new Error('该配对请求已处理');
    item.status = 'rejected';
    item.pendingPeerToken = null;
    item.updatedAt = Date.now();
    return this.state();
  }

  async pollOutgoing() {
    if (this.closed || this.polling) return;
    this.polling = true;
    try {
      this.prune();
      for (const entry of [...this.outgoingPairs.values()]) {
        if (entry.status === 'pending') {
          await this.pollPairStatus(entry).catch(error => this.recordOutgoingError(entry, error));
        } else if (entry.status === 'approved') {
          await this.confirmPair(entry).catch(error => this.recordOutgoingError(entry, error));
        }
      }
      for (const entry of [...this.outgoingConfigs.values()]) {
        if (entry.status === 'pending' || entry.status === 'applying') {
          await this.pollConfigStatus(entry).catch(error => this.recordOutgoingConfigError(entry, error));
        }
      }
    } finally {
      this.polling = false;
    }
  }

  recordOutgoingError(entry, error) {
    entry.error = cleanText(error?.message || String(error), 400);
    entry.updatedAt = Date.now();
    if (error?.status && error.status >= 400 && error.status < 500) entry.status = 'error';
  }

  recordOutgoingConfigError(entry, error) {
    entry.error = cleanText(error?.message || String(error), 400);
    entry.updatedAt = Date.now();
    if (error?.status && error.status >= 400 && error.status < 500) entry.status = 'error';
  }

  async pollPairStatus(entry) {
    if (Date.now() > entry.expiresAt) {
      entry.status = 'expired';
      entry.updatedAt = Date.now();
      return;
    }
    const url = new URL('/api/console/lan/pair-status', entry.targetUrl);
    url.searchParams.set('requestId', entry.requestId);
    const data = await this.fetchJson(url, { timeoutMs: 8000 });
    if (data.status === 'approved') {
      if (typeof data.peer?.token !== 'string' || !HEX64_RE.test(data.peer.token)) {
        throw new Error('对方返回的配对凭据无效');
      }
      entry.status = 'approved';
      entry.peerToken = data.peer.token;
      entry.updatedAt = Date.now();
      await this.confirmPair(entry);
    } else if (['rejected', 'expired', 'complete'].includes(data.status)) {
      entry.status = data.status === 'complete' ? 'done' : data.status;
      entry.updatedAt = Date.now();
    }
  }

  async confirmPair(entry) {
    if (Date.now() > entry.expiresAt) {
      entry.status = 'expired';
      entry.updatedAt = Date.now();
      return;
    }
    if (!entry.grantToken) {
      entry.grantToken = this.metrics.issueLanGrant(entry.targetId, entry.targetName);
    }
    const url = new URL('/api/console/lan/pair-confirm', entry.targetUrl);
    const data = await this.fetchJson(url, {
      method: 'POST',
      body: {
        protocol: LAN_PROTOCOL,
        requestId: entry.requestId,
        fromId: this.metrics.deviceId,
        name: this.metrics.deviceName,
        port: this.httpPort,
        token: entry.grantToken,
      },
      timeoutMs: 8000,
    });
    if (data.status !== 'complete' && data.ok !== true) throw new Error('对方未能完成配对');
    this.metrics.savePeer({
      id: entry.targetId,
      name: entry.targetName,
      url: entry.targetUrl,
      token: entry.peerToken,
      lan: true,
    });
    entry.status = 'done';
    entry.updatedAt = Date.now();
    delete entry.peerToken;
    delete entry.grantToken;
    await this.metrics.syncPeers();
  }

  async pushConfig(peerId) {
    if (!this.enabled || !this.httpPort) throw new Error('局域网互联未启动');
    const peer = this.metrics.getPeerCredentials(String(peerId || ''));
    if (!peer || !peer.lan) throw new Error('只能向已通过局域网互联的设备同步配置');
    if ([...this.outgoingConfigs.values()].some(item => item.targetId === peer.id
      && ['pending', 'applying'].includes(item.status))) {
      throw new Error('正在向该设备同步配置，请稍候');
    }
    const password = randomBytes(32).toString('base64url');
    const exported = await this.vaultService.exportBackupZip({ password });
    if (exported.zip.length > MAX_ZIP_BYTES) {
      throw new Error('配置备份超过局域网同步上限 128 MiB，请改用备份页导出或 WebDAV 同步');
    }
    const requestId = randomBytes(16).toString('hex');
    const target = new URL('/api/console/lan/config-offer', peer.url);
    const sent = await this.fetchJson(target, {
      method: 'POST',
      headers: { 'x-console-peer-token': peer.token },
      body: {
        protocol: LAN_PROTOCOL,
        requestId,
        fromId: this.metrics.deviceId,
        fromName: this.metrics.deviceName,
        password,
        zip: exported.zip.toString('base64'),
      },
      timeoutMs: 120000,
    });
    if (sent.status !== 'pending' && sent.status !== 'applied') {
      throw new Error('对方没有接受此次配置同步');
    }
    this.outgoingConfigs.set(requestId, {
      requestId,
      targetId: peer.id,
      targetName: peer.name,
      targetUrl: peer.url,
      peerToken: peer.token,
      status: 'pending',
      error: '',
      result: null,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      expiresAt: Date.now() + CONFIG_OFFER_TTL_MS,
    });
    return this.state();
  }

  async applyConfigOffer(requestId, { allowEndpointChange = false } = {}) {
    this.prune();
    const item = this.incomingConfigs.get(String(requestId || ''));
    if (!item) throw new Error('配置同步请求不存在或已过期');
    if (item.status !== 'pending') throw new Error('该配置同步已处理或正在处理');
    if (Date.now() > item.expiresAt) {
      item.status = 'expired';
      throw new Error('配置同步请求已过期');
    }
    if (item.summary.endpointChanges.length > 0 && !allowEndpointChange) {
      throw new Error('配置包含 API 端点变更，请先勾选确认后再应用');
    }
    item.status = 'applying';
    item.updatedAt = Date.now();
    try {
      const result = await this.vaultService.restoreFromLocalZip({
        zipBuffer: item.zipBuffer,
        password: item.password,
        confirm: true,
        allowEndpointChange: Boolean(allowEndpointChange),
      });
      item.result = compactRestoreResult(result);
      if (!result?.ok) throw new Error(result?.error || '应用配置失败');
      item.status = 'applied';
      item.error = '';
      item.updatedAt = Date.now();
      item.zipBuffer = null;
      item.password = '';
    } catch (error) {
      item.status = 'failed';
      item.error = cleanText(error?.message || String(error), 500);
      item.updatedAt = Date.now();
      throw error;
    }
    return this.state();
  }

  rejectConfigOffer(requestId) {
    const item = this.incomingConfigs.get(String(requestId || ''));
    if (!item) throw new Error('配置同步请求不存在或已过期');
    if (item.status !== 'pending') throw new Error('该配置同步已处理');
    item.status = 'rejected';
    item.updatedAt = Date.now();
    item.zipBuffer = null;
    item.password = '';
    return this.state();
  }

  async pollConfigStatus(entry) {
    if (Date.now() > entry.expiresAt) {
      entry.status = 'expired';
      entry.updatedAt = Date.now();
      return;
    }
    const url = new URL('/api/console/lan/config-status', entry.targetUrl);
    url.searchParams.set('requestId', entry.requestId);
    const data = await this.fetchJson(url, {
      headers: { 'x-console-peer-token': entry.peerToken },
      timeoutMs: 8000,
    });
    if (data.status === 'applied' || data.status === 'failed' || data.status === 'rejected' || data.status === 'expired') {
      entry.status = data.status;
      entry.error = data.error || '';
      entry.result = data.result || null;
      entry.updatedAt = Date.now();
      delete entry.peerToken;
    } else if (data.status === 'applying') {
      entry.status = 'applying';
      entry.updatedAt = Date.now();
    }
  }

  async receivePairRequest(req, body) {
    if (body.protocol !== LAN_PROTOCOL) throw Object.assign(new Error('协议版本不匹配'), { status: 400 });
    const requestId = String(body.requestId || '');
    if (!REQUEST_ID_RE.test(requestId)) throw Object.assign(new Error('配对请求 ID 无效'), { status: 400 });
    const from = isPlainObject(body.from) ? body.from : {};
    const fromId = cleanText(from.id, 100);
    const fromName = cleanText(from.name, 80) || 'DSH Console';
    const fromPort = Number(from.port);
    const address = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    if (!DEVICE_ID_RE.test(fromId) || fromId === this.metrics.deviceId) {
      throw Object.assign(new Error('来源设备 ID 无效'), { status: 400 });
    }
    if (!Number.isInteger(fromPort) || fromPort < 1 || fromPort > 65535 || !isPrivateAddress(address)) {
      throw Object.assign(new Error('来源设备地址无效'), { status: 400 });
    }
    if (this.metrics.getPeerCredentials(fromId)) {
      throw Object.assign(new Error('该设备已与本机互联；请先在设备页移除旧连接再重新配对'), { status: 409 });
    }
    const existing = this.incomingPairs.get(requestId);
    if (existing) {
      if (existing.from.id !== fromId) throw Object.assign(new Error('配对请求 ID 冲突'), { status: 409 });
      return { ok: true, status: existing.status === 'approved' ? 'approved' : existing.status };
    }
    if ([...this.incomingPairs.values()].some(item => item.from.id === fromId
      && ['pending', 'approved'].includes(item.status))) {
      throw Object.assign(new Error('已有来自该设备的待处理互联请求'), { status: 409 });
    }
    this.prune();
    const item = {
      requestId,
      from: {
        id: fromId,
        name: fromName,
        address,
        port: fromPort,
        url: originFor(address, fromPort),
      },
      status: 'pending',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      expiresAt: Date.now() + PAIR_REQUEST_TTL_MS,
      pendingPeerToken: null,
    };
    this.incomingPairs.set(requestId, item);
    if (this.incomingPairs.size > MAX_REQUESTS) {
      const oldest = [...this.incomingPairs.values()].sort((a, b) => a.createdAt - b.createdAt)[0];
      if (oldest) this.incomingPairs.delete(oldest.requestId);
    }
    this.rememberDiscovered({
      id: fromId,
      name: fromName,
      host: address,
      port: fromPort,
      version: from.version,
      capabilities: ['stats', 'config-sync'],
    });
    return { ok: true, status: 'pending' };
  }

  pairStatusForRemote(requestId) {
    const item = this.incomingPairs.get(String(requestId || ''));
    if (!item) throw Object.assign(new Error('配对请求不存在或已过期'), { status: 404 });
    if (Date.now() > item.expiresAt && (item.status === 'pending' || item.status === 'approved')) {
      item.status = 'expired';
      item.pendingPeerToken = null;
    }
    if (item.status === 'approved') {
      return {
        ok: true,
        status: 'approved',
        peer: {
          id: this.metrics.deviceId,
          name: this.metrics.deviceName,
          port: this.httpPort,
          token: item.pendingPeerToken,
        },
      };
    }
    return { ok: true, status: item.status };
  }

  confirmPairForRemote(req, body) {
    if (body.protocol !== LAN_PROTOCOL) throw Object.assign(new Error('协议版本不匹配'), { status: 400 });
    const requestId = String(body.requestId || '');
    const item = this.incomingPairs.get(requestId);
    if (!item) throw Object.assign(new Error('配对请求不存在或已过期'), { status: 404 });
    const fromId = cleanText(body.fromId, 100);
    const token = String(body.token || '');
    if (item.from.id !== fromId) throw Object.assign(new Error('配对来源不匹配'), { status: 403 });
    if (item.status === 'complete') return { ok: true, status: 'complete' };
    if (item.status !== 'approved' || Date.now() > item.expiresAt) {
      throw Object.assign(new Error('配对请求尚未获准或已过期'), { status: 409 });
    }
    if (!HEX64_RE.test(token)) throw Object.assign(new Error('设备授权令牌无效'), { status: 400 });
    const name = cleanText(body.name, 80) || item.from.name;
    this.metrics.registerLanGrant(fromId, name, item.pendingPeerToken);
    this.metrics.savePeer({
      id: fromId,
      name,
      url: item.from.url,
      token,
      lan: true,
    });
    item.status = 'complete';
    item.updatedAt = Date.now();
    item.pendingPeerToken = null;
    void this.metrics.syncPeers();
    return { ok: true, status: 'complete' };
  }

  async receiveConfigOffer(req, body) {
    if (body.protocol !== LAN_PROTOCOL) throw Object.assign(new Error('协议版本不匹配'), { status: 400 });
    const requestId = String(body.requestId || '');
    const fromId = cleanText(body.fromId, 100);
    const fromName = cleanText(body.fromName, 80) || 'DSH Console';
    const password = String(body.password || '');
    if (!REQUEST_ID_RE.test(requestId) || !DEVICE_ID_RE.test(fromId) || password.length < 8) {
      throw Object.assign(new Error('配置同步请求无效'), { status: 400 });
    }
    const auth = this.metrics.resolvePeerToken(req.headers['x-console-peer-token']);
    if (!auth || auth.kind !== 'grant' || auth.id !== fromId) {
      throw Object.assign(new Error('仅已局域网互联的设备可同步配置'), { status: 403 });
    }
    const zip = Buffer.from(String(body.zip || ''), 'base64');
    if (!zip.length || zip.length > MAX_ZIP_BYTES) {
      throw Object.assign(new Error('备份文件为空或过大'), { status: 400 });
    }
    this.prune();
    if (this.incomingConfigs.has(requestId)) {
      const existing = this.incomingConfigs.get(requestId);
      if (existing.fromId !== fromId) throw Object.assign(new Error('配置同步请求 ID 冲突'), { status: 409 });
      return { ok: true, requestId, status: existing.status };
    }
    let inspection;
    try {
      inspection = await this.vaultService.inspectLocalZip({ zipBuffer: zip, password });
    } catch (error) {
      throw Object.assign(new Error('无法解析同步的配置: ' + (error?.message || String(error))), { status: 400 });
    }
    if (inspection?.locked) throw Object.assign(new Error('配置同步包未成功解密'), { status: 400 });
    const item = {
      requestId,
      fromId,
      fromName,
      status: 'pending',
      error: '',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      expiresAt: Date.now() + CONFIG_OFFER_TTL_MS,
      zipBuffer: zip,
      password,
      summary: compactInspection(inspection),
      result: null,
    };
    this.incomingConfigs.set(requestId, item);
    if (this.incomingConfigs.size > MAX_REQUESTS) {
      const oldest = [...this.incomingConfigs.values()].sort((a, b) => a.createdAt - b.createdAt)[0];
      if (oldest) this.incomingConfigs.delete(oldest.requestId);
    }
    return { ok: true, requestId, status: 'pending' };
  }

  configStatusForRemote(req, requestId) {
    const item = this.incomingConfigs.get(String(requestId || ''));
    if (!item) throw Object.assign(new Error('配置同步请求不存在或已过期'), { status: 404 });
    const auth = this.metrics.resolvePeerToken(req.headers['x-console-peer-token']);
    if (!auth || auth.kind !== 'grant' || auth.id !== item.fromId) {
      throw Object.assign(new Error('当前设备无权查询配置同步状态'), { status: 403 });
    }
    return { ok: true, status: item.status, error: item.error || '', result: item.result || null };
  }

  prune() {
    const now = Date.now();
    for (const [id, item] of this.discovered) {
      if (now - item.lastSeen > DISCOVERY_TTL_MS) this.discovered.delete(id);
    }
    for (const [id, item] of this.incomingPairs) {
      if ((item.status === 'pending' || item.status === 'approved') && now > item.expiresAt) {
        item.status = 'expired';
        item.pendingPeerToken = null;
      }
      if (['rejected', 'expired', 'complete'].includes(item.status) && now - item.createdAt > COMPLETED_TTL_MS) {
        this.incomingPairs.delete(id);
      }
    }
    for (const [id, item] of this.outgoingPairs) {
      if (['requesting', 'pending', 'approved'].includes(item.status) && now > item.expiresAt) {
        item.status = 'expired';
        item.updatedAt = now;
        delete item.peerToken;
        delete item.grantToken;
      }
      if (['done', 'rejected', 'expired', 'error'].includes(item.status) && now - item.updatedAt > COMPLETED_TTL_MS) {
        this.outgoingPairs.delete(id);
      }
    }
    for (const [id, item] of this.incomingConfigs) {
      if (item.status === 'pending' && now > item.expiresAt) {
        item.status = 'expired';
        item.updatedAt = now;
        item.zipBuffer = null;
        item.password = '';
      }
      if (['rejected', 'expired', 'applied', 'failed'].includes(item.status) && now - item.updatedAt > COMPLETED_TTL_MS) {
        item.zipBuffer = null;
        item.password = '';
        this.incomingConfigs.delete(id);
      }
    }
    for (const [id, item] of this.outgoingConfigs) {
      if (item.status === 'pending' && now > item.expiresAt) {
        item.status = 'expired';
        item.updatedAt = now;
      }
      if (['applied', 'rejected', 'expired', 'failed', 'error'].includes(item.status)
        && now - item.updatedAt > COMPLETED_TTL_MS) {
        this.outgoingConfigs.delete(id);
      }
    }
  }

  async handleHttp(req, res) {
    try {
      const address = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
      if (!isPrivateAddress(address)) return sendJson(res, 403, { ok: false, error: '只接受私有局域网连接' });
      if (req.headers.origin) return sendJson(res, 403, { ok: false, error: '不接受浏览器跨源请求' });
      const url = new URL(req.url || '/', 'http://localhost');

      if (url.pathname === '/api/console/peer/export') {
        if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'GET only' });
        if (!this.metrics.checkPeer(req.headers['x-console-peer-token'])) {
          return sendJson(res, 403, { ok: false, error: '设备同步凭据无效' });
        }
        return sendJson(res, 200, this.metrics.exportPeer(
          url.searchParams.get('cursor') || '',
          url.searchParams.get('limit') || 500,
        ));
      }

      if (req.method === 'GET' && url.pathname === '/api/console/lan/pair-status') {
        this.requireLanHeader(req);
        return sendJson(res, 200, this.pairStatusForRemote(url.searchParams.get('requestId')));
      }
      if (req.method === 'GET' && url.pathname === '/api/console/lan/config-status') {
        return sendJson(res, 200, this.configStatusForRemote(req, url.searchParams.get('requestId')));
      }
      if (req.method !== 'POST') return sendJson(res, 404, { ok: false, error: '接口不存在' });
      this.requireLanHeader(req);
      if (!/^application\/json\b/i.test(String(req.headers['content-type'] || ''))) {
        return sendJson(res, 415, { ok: false, error: '仅接受 application/json' });
      }
      const isOffer = url.pathname === '/api/console/lan/config-offer';
      const body = await readJson(req, isOffer ? MAX_CONFIG_BODY : MAX_JSON_BODY);
      let result;
      if (url.pathname === '/api/console/lan/pair-request') result = await this.receivePairRequest(req, body);
      else if (url.pathname === '/api/console/lan/pair-confirm') result = this.confirmPairForRemote(req, body);
      else if (isOffer) result = await this.receiveConfigOffer(req, body);
      else return sendJson(res, 404, { ok: false, error: '接口不存在' });
      return sendJson(res, 200, result);
    } catch (error) {
      const status = Number.isInteger(error?.status) ? error.status : 400;
      if (status === 413) res.setHeader('Connection', 'close');
      return sendJson(res, status, {
        ok: false,
        error: cleanText(error?.message || String(error), 500),
      });
    }
  }

  requireLanHeader(req) {
    if (String(req.headers['x-console-lan'] || '') !== '1') {
      throw Object.assign(new Error('缺少 x-console-lan 请求头'), { status: 403 });
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    this.lifecycle.abort();
    for (const timer of this.timers) clearInterval(timer);
    this.timers = [];
    if (this.httpServer) {
      const server = this.httpServer;
      const closing = new Promise(resolve => server.close(resolve));
      server.closeAllConnections?.();
      await Promise.race([
        closing,
        new Promise(resolve => setTimeout(resolve, 1000)),
      ]);
      this.httpServer = null;
    }
    if (this.udp) {
      try { this.udp.close(); } catch {}
      this.udp = null;
    }
    this.udpBound = false;
    for (let i = 0; this.polling && i < 100; i++) {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
  }
}
