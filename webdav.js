/**
 * Minimal WebDAV client using built-in fetch.
 * Zero external dependencies. Atomic temp-PUT + SHA-256 verify + MOVE upload,
 * bounded downloads, safe XML parsing, strict URL & filename validation.
 */
import crypto from 'node:crypto';
import { sha256Hex } from './crypto.js';

export const MAX_WEBDAV_BYTES = 128 * 1024 * 1024;
export const DEFAULT_WEBDAV_URL = 'https://dav.jianguoyun.com/dav/';
const VERSION_NAME_RE = /^dsh-vault-[0-9TZ-]+-[a-f0-9]{8}\.zip$/;
const DEFAULT_TIMEOUT_MS = 30_000;

export class WebDavError extends Error {
  constructor(code, message, status) {
    super(message);
    this.name = 'WebDavError';
    this.code = code;
    if (status !== undefined) this.status = status;
  }
}

function isLoopbackHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

export function normalizeWebdavConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') {
    throw new WebDavError('INVALID_CONFIG', '请先配置 WebDAV 服务器');
  }
  const rawUrl = String(cfg.url || '').trim();
  if (!rawUrl) {
    throw new WebDavError('INVALID_URL', '请填写 WebDAV 地址');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new WebDavError('INVALID_URL', 'WebDAV 地址格式无效');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new WebDavError('INVALID_URL', 'WebDAV 地址仅支持 https:// 或 http://');
  }
  if (parsed.protocol === 'http:' && !cfg.allowInsecureHttp && !isLoopbackHost(parsed.hostname)) {
    throw new WebDavError(
      'INSECURE_URL',
      '非本机 WebDAV 地址默认要求 HTTPS；如确需内网 HTTP，请显式开启“允许 HTTP”',
    );
  }
  // Never store embedded userinfo in URL; require explicit username/password
  if (parsed.username || parsed.password) {
    throw new WebDavError('INVALID_URL', '请不要把账号或密码直接写在 WebDAV URL 中');
  }
  const rawDir = String(cfg.remoteDir || '/dsh-vault').trim();
  const segments = rawDir.split('/').filter(Boolean);
  if (segments.some((s) => s === '.' || s === '..' || s.includes('\0') || s.includes('\\'))) {
    throw new WebDavError('INVALID_DIR', 'WebDAV 目录路径不安全');
  }
  const basePath = parsed.pathname.replace(/\/+$/, '');
  const dirPath = [basePath, ...segments].filter(Boolean).join('/');
  const baseUrl = `${parsed.origin}/${dirPath.replace(/^\/+/, '')}`.replace(/\/+$/, '');
  return {
    baseUrl,
    origin: parsed.origin,
    remoteDir: '/' + segments.join('/'),
    username: String(cfg.username || ''),
    password: String(cfg.password || ''),
    allowInsecureHttp: Boolean(cfg.allowInsecureHttp),
    timeoutMs: Math.min(120_000, Math.max(3_000, Number(cfg.timeoutMs) || DEFAULT_TIMEOUT_MS)),
  };
}

export function validateVersionName(name) {
  if (typeof name !== 'string' || !VERSION_NAME_RE.test(name)) {
    throw new WebDavError('INVALID_VERSION', '备份版本文件名无效');
  }
  return name;
}

export function generateVersionName(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = [
    date.getUTCFullYear(),
    pad(date.getUTCMonth() + 1),
    pad(date.getUTCDate()),
  ].join('') + 'T' + [
    pad(date.getUTCHours()),
    pad(date.getUTCMinutes()),
    pad(date.getUTCSeconds()),
  ].join('') + 'Z';
  const id = crypto.randomBytes(4).toString('hex');
  return `dsh-vault-${stamp}-${id}.zip`;
}

function authHeaders(norm) {
  const headers = {};
  if (norm.username || norm.password) {
    const token = Buffer.from(`${norm.username}:${norm.password}`, 'utf8').toString('base64');
    headers.Authorization = `Basic ${token}`;
  }
  return headers;
}

async function davFetch(url, norm, init = {}, fetchImpl = globalThis.fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), norm.timeoutMs);
  try {
    return await fetchImpl(url, {
      ...init,
      redirect: 'manual',
      headers: {
        ...authHeaders(norm),
        ...(init.headers || {}),
      },
      signal: init.signal || controller.signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new WebDavError('TIMEOUT', 'WebDAV 请求超时');
    }
    throw new WebDavError('NETWORK_ERROR', `WebDAV 网络请求失败: ${(err && err.message) || String(err)}`);
  } finally {
    clearTimeout(timer);
  }
}

function xmlDecode(str) {
  return String(str || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function extractTag(block, localName) {
  const re = new RegExp(`<(?:[a-zA-Z0-9_-]+:)?${localName}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[a-zA-Z0-9_-]+:)?${localName}>`, 'i');
  const m = re.exec(block);
  return m ? xmlDecode(m[1].trim()) : '';
}

function parsePropfindResponses(xml) {
  const out = [];
  const blockRe = /<(?:[a-zA-Z0-9_-]+:)?response(?:\s[^>]*)?>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?response>/gi;
  let m;
  let count = 0;
  while ((m = blockRe.exec(xml)) !== null && count < 1000) {
    count++;
    const block = m[1];
    const href = extractTag(block, 'href');
    if (!href) continue;
    const rawName = decodeURIComponent(href.replace(/\/+$/, '').split('/').pop() || '');
    const sizeText = extractTag(block, 'getcontentlength');
    const lastModified = extractTag(block, 'getlastmodified');
    const etag = extractTag(block, 'getetag');
    const size = sizeText ? Number(sizeText) : 0;
    out.push({
      href,
      name: rawName,
      size: Number.isFinite(size) && size >= 0 ? size : 0,
      lastModified: lastModified || null,
      etag: etag || null,
    });
  }
  return out;
}

async function ensureDirectory(norm, fetchImpl) {
  const res = await davFetch(`${norm.baseUrl}/`, norm, {
    method: 'PROPFIND',
    headers: { Depth: '0' },
  }, fetchImpl);
  if (res.status === 200 || res.status === 207) return;
  if (res.status === 401 || res.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无访问权限', res.status);
  }
  if (res.status !== 404 && res.status !== 409) {
    throw new WebDavError('HTTP_ERROR', `WebDAV 目录检查失败 (HTTP ${res.status})`, res.status);
  }

  // Create directory path segment by segment
  const parsed = new URL(norm.baseUrl);
  const parts = parsed.pathname.split('/').filter(Boolean);
  let cur = parsed.origin;
  for (const seg of parts) {
    cur += '/' + encodeURIComponent(decodeURIComponent(seg));
    const mk = await davFetch(`${cur}/`, norm, { method: 'MKCOL' }, fetchImpl);
    if (![200, 201, 204, 301, 405].includes(mk.status)) {
      if (mk.status === 401 || mk.status === 403) {
        throw new WebDavError('AUTH_FAILED', 'WebDAV 无权创建目录', mk.status);
      }
      throw new WebDavError('MKCOL_FAILED', `WebDAV 创建目录失败 (HTTP ${mk.status})`, mk.status);
    }
  }
}

async function readBoundedBuffer(res, maxBytes = MAX_WEBDAV_BYTES) {
  const cl = Number(res.headers.get('content-length') || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new WebDavError('TOO_LARGE', '远端备份文件超出大小限制');
  }
  if (!res.body) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) throw new WebDavError('TOO_LARGE', '远端备份文件超出大小限制');
    return Buffer.from(ab);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new WebDavError('TOO_LARGE', '远端备份文件超出大小限制');
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

/**
 * Test read, write, and delete access on the configured WebDAV directory.
 */
export async function testConnection(cfg, fetchImpl = globalThis.fetch) {
  const norm = normalizeWebdavConfig(cfg);
  await ensureDirectory(norm, fetchImpl);
  const probeName = `.dsh-vault-probe-${crypto.randomBytes(6).toString('hex')}`;
  const probeUrl = `${norm.baseUrl}/${probeName}`;
  const token = `ok:${crypto.randomBytes(8).toString('hex')}`;

  const put = await davFetch(probeUrl, norm, {
    method: 'PUT',
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    body: token,
  }, fetchImpl);
  if (put.status === 401 || put.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无写入权限', put.status);
  }
  if (!put.ok && put.status !== 201 && put.status !== 204) {
    throw new WebDavError('WRITE_FAILED', `WebDAV 写入测试失败 (HTTP ${put.status})`, put.status);
  }

  try {
    const get = await davFetch(probeUrl, norm, { method: 'GET' }, fetchImpl);
    if (!get.ok) {
      throw new WebDavError('READ_FAILED', `WebDAV 读取测试失败 (HTTP ${get.status})`, get.status);
    }
    const text = (await readBoundedBuffer(get, 1024)).toString('utf8');
    if (text !== token) {
      throw new WebDavError('VERIFY_FAILED', 'WebDAV 读回内容校验不一致');
    }
  } finally {
    await davFetch(probeUrl, norm, { method: 'DELETE' }, fetchImpl).catch(() => {});
  }

  return {
    ok: true,
    baseUrl: norm.baseUrl,
    remoteDir: norm.remoteDir,
  };
}

/**
 * List available dsh-vault backup versions in the WebDAV directory.
 */
export async function listVersions(cfg, fetchImpl = globalThis.fetch) {
  const norm = normalizeWebdavConfig(cfg);
  const res = await davFetch(`${norm.baseUrl}/`, norm, {
    method: 'PROPFIND',
    headers: {
      Depth: '1',
      'Content-Type': 'application/xml; charset=utf-8',
    },
    body: '<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/><d:getlastmodified/><d:getetag/></d:prop></d:propfind>',
  }, fetchImpl);
  if (res.status === 404) return [];
  if (res.status === 401 || res.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无读取权限', res.status);
  }
  if (res.status !== 207 && !res.ok) {
    throw new WebDavError('LIST_FAILED', `WebDAV 列目录失败 (HTTP ${res.status})`, res.status);
  }
  const xml = (await readBoundedBuffer(res, 4 * 1024 * 1024)).toString('utf8');
  return parsePropfindResponses(xml)
    .filter((item) => VERSION_NAME_RE.test(item.name))
    .sort((a, b) => b.name.localeCompare(a.name));
}

/**
 * Upload a backup ZIP safely using temp PUT -> readback SHA-256 verify -> MOVE.
 */
export async function uploadVersion(cfg, zipBuffer, versionName = generateVersionName(), fetchImpl = globalThis.fetch) {
  const norm = normalizeWebdavConfig(cfg);
  validateVersionName(versionName);
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length === 0) {
    throw new WebDavError('INVALID_INPUT', '待上传备份包为空');
  }
  if (zipBuffer.length > MAX_WEBDAV_BYTES) {
    throw new WebDavError('TOO_LARGE', '备份包超出 WebDAV 上传大小限制');
  }

  await ensureDirectory(norm, fetchImpl);
  const expectedSha = sha256Hex(zipBuffer);
  const tmpName = `.tmp-${crypto.randomBytes(8).toString('hex')}.part`;
  const tmpUrl = `${norm.baseUrl}/${tmpName}`;
  const finalUrl = `${norm.baseUrl}/${versionName}`;

  const put = await davFetch(tmpUrl, norm, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: zipBuffer,
  }, fetchImpl);
  if (put.status === 401 || put.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无写入权限', put.status);
  }
  if (!put.ok && put.status !== 201 && put.status !== 204) {
    throw new WebDavError('UPLOAD_FAILED', `WebDAV 上传失败 (HTTP ${put.status})`, put.status);
  }

  try {
    // Verify uploaded temp file by downloading and checking SHA-256
    const verify = await davFetch(tmpUrl, norm, { method: 'GET' }, fetchImpl);
    if (!verify.ok) {
      throw new WebDavError('VERIFY_FAILED', `上传校验读回失败 (HTTP ${verify.status})`, verify.status);
    }
    const readBack = await readBoundedBuffer(verify, MAX_WEBDAV_BYTES);
    if (sha256Hex(readBack) !== expectedSha) {
      throw new WebDavError('VERIFY_FAILED', '上传后远端校验哈希不一致，未发布该版本');
    }

    // Move temp file into final immutable version path
    const move = await davFetch(tmpUrl, norm, {
      method: 'MOVE',
      headers: {
        Destination: finalUrl,
        Overwrite: 'F',
      },
    }, fetchImpl);
    if (![200, 201, 204].includes(move.status)) {
      throw new WebDavError('MOVE_FAILED', `WebDAV 发布版本失败 (HTTP ${move.status})`, move.status);
    }
  } catch (err) {
    await davFetch(tmpUrl, norm, { method: 'DELETE' }, fetchImpl).catch(() => {});
    throw err;
  }

  return {
    name: versionName,
    size: zipBuffer.length,
    sha256: expectedSha,
    verified: true,
    uploadedAt: new Date().toISOString(),
  };
}

/**
 * Download a version ZIP from WebDAV.
 */
export async function downloadVersion(cfg, versionName, fetchImpl = globalThis.fetch) {
  const norm = normalizeWebdavConfig(cfg);
  validateVersionName(versionName);
  const url = `${norm.baseUrl}/${versionName}`;
  const res = await davFetch(url, norm, { method: 'GET' }, fetchImpl);
  if (res.status === 404) {
    throw new WebDavError('NOT_FOUND', `远端不存在该备份版本: ${versionName}`, 404);
  }
  if (res.status === 401 || res.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无读取权限', res.status);
  }
  if (!res.ok) {
    throw new WebDavError('DOWNLOAD_FAILED', `WebDAV 下载失败 (HTTP ${res.status})`, res.status);
  }
  return readBoundedBuffer(res, MAX_WEBDAV_BYTES);
}

/**
 * Delete a version ZIP from WebDAV.
 */
export async function deleteVersion(cfg, versionName, fetchImpl = globalThis.fetch) {
  const norm = normalizeWebdavConfig(cfg);
  validateVersionName(versionName);
  const res = await davFetch(`${norm.baseUrl}/${versionName}`, norm, { method: 'DELETE' }, fetchImpl);
  if (res.status === 404) return { ok: true, deleted: false };
  if (res.status === 401 || res.status === 403) {
    throw new WebDavError('AUTH_FAILED', 'WebDAV 认证失败或无删除权限', res.status);
  }
  if (!res.ok && res.status !== 204) {
    throw new WebDavError('DELETE_FAILED', `WebDAV 删除失败 (HTTP ${res.status})`, res.status);
  }
  return { ok: true, deleted: true };
}
