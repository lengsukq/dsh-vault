/**
 * Authenticated encryption envelope & secret redaction helpers for dsh-vault.
 * Uses only Node.js built-in crypto: scrypt + AES-256-GCM with AAD-bound metadata.
 */
import crypto from 'node:crypto';

export const ENVELOPE_FORMAT = 'dsh-vault-envelope';
export const ENVELOPE_VERSION = 1;
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  keyLen: 32,
  maxmem: 64 * 1024 * 1024,
});
export const MIN_PASSWORD_LENGTH = 8;

export class VaultCryptoError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

export function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export function assertPassword(password, { requireMinLength = true } = {}) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultCryptoError('INVALID_PASSWORD', '请提供备份密码');
  }
  if (requireMinLength && password.length < MIN_PASSWORD_LENGTH) {
    throw new VaultCryptoError(
      'WEAK_PASSWORD',
      `备份密码长度至少需要 ${MIN_PASSWORD_LENGTH} 个字符`,
    );
  }
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function deriveKey(password, salt, params) {
  const N = Number(params.N);
  const r = Number(params.r);
  const p = Number(params.p);
  const keyLen = Number(params.keyLen);
  if (!Number.isInteger(N) || N < 16384 || N > 1048576 || (N & (N - 1)) !== 0) {
    throw new VaultCryptoError('INVALID_KDF', '不支持的 KDF 参数 N');
  }
  if (!Number.isInteger(r) || r < 1 || r > 32) {
    throw new VaultCryptoError('INVALID_KDF', '不支持的 KDF 参数 r');
  }
  if (!Number.isInteger(p) || p < 1 || p > 16) {
    throw new VaultCryptoError('INVALID_KDF', '不支持的 KDF 参数 p');
  }
  if (keyLen !== 32) {
    throw new VaultCryptoError('INVALID_KDF', '不支持的密钥长度');
  }
  return new Promise((resolve, reject) => {
    const maxmem = Math.max(DEFAULT_SCRYPT_PARAMS.maxmem, 256 * N * r);
    crypto.scrypt(password, salt, keyLen, { N, r, p, maxmem }, (err, key) => {
      if (err) reject(new VaultCryptoError('KDF_FAILED', '密钥派生失败'));
      else resolve(key);
    });
  });
}

/**
 * Encrypt plaintext buffer into a self-describing JSON envelope Buffer.
 * Metadata is authenticated as GCM AAD so tampering metadata breaks decryption.
 *
 * @param {Buffer} plaintext
 * @param {string} password
 * @param {Record<string, unknown>} [meta]
 * @param {{ N?: number, r?: number, p?: number }} [kdfOverride]
 * @returns {Promise<Buffer>}
 */
export async function encryptBuffer(plaintext, password, meta = {}, kdfOverride = {}) {
  assertPassword(password, { requireMinLength: true });
  if (!Buffer.isBuffer(plaintext)) {
    throw new VaultCryptoError('INVALID_INPUT', '待加密内容必须是 Buffer');
  }
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kdf = {
    name: 'scrypt',
    N: kdfOverride.N ?? DEFAULT_SCRYPT_PARAMS.N,
    r: kdfOverride.r ?? DEFAULT_SCRYPT_PARAMS.r,
    p: kdfOverride.p ?? DEFAULT_SCRYPT_PARAMS.p,
    keyLen: DEFAULT_SCRYPT_PARAMS.keyLen,
  };
  const key = await deriveKey(password, salt, kdf);
  const header = {
    format: ENVELOPE_FORMAT,
    version: ENVELOPE_VERSION,
    cipher: 'aes-256-gcm',
    kdf,
    meta: meta && typeof meta === 'object' ? meta : {},
  };
  const aad = Buffer.from(canonicalJson(header), 'utf8');
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    const envelope = {
      ...header,
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
    return Buffer.from(JSON.stringify(envelope), 'utf8');
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypt an envelope Buffer created by encryptBuffer.
 *
 * @param {Buffer} envelopeBuf
 * @param {string} password
 * @returns {Promise<{ plaintext: Buffer, meta: Record<string, unknown> }>}
 */
export async function decryptBuffer(envelopeBuf, password) {
  assertPassword(password, { requireMinLength: false });
  if (!Buffer.isBuffer(envelopeBuf) || envelopeBuf.length === 0) {
    throw new VaultCryptoError('INVALID_ENVELOPE', '加密载荷为空或格式无效');
  }
  let parsed;
  try {
    parsed = JSON.parse(envelopeBuf.toString('utf8'));
  } catch {
    throw new VaultCryptoError('INVALID_ENVELOPE', '加密载荷不是有效的 JSON 信封');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new VaultCryptoError('INVALID_ENVELOPE', '加密信封结构无效');
  }
  if (parsed.format !== ENVELOPE_FORMAT) {
    throw new VaultCryptoError('INVALID_FORMAT', '不是受支持的 dsh-vault 加密格式');
  }
  if (parsed.version !== ENVELOPE_VERSION) {
    throw new VaultCryptoError('UNSUPPORTED_VERSION', `不支持的加密版本: ${String(parsed.version)}`);
  }
  if (parsed.cipher !== 'aes-256-gcm' || !parsed.kdf || parsed.kdf.name !== 'scrypt') {
    throw new VaultCryptoError('UNSUPPORTED_CIPHER', '不支持的加密算法');
  }
  if (
    typeof parsed.salt !== 'string' ||
    typeof parsed.iv !== 'string' ||
    typeof parsed.tag !== 'string' ||
    typeof parsed.ciphertext !== 'string'
  ) {
    throw new VaultCryptoError('INVALID_ENVELOPE', '加密信封缺少必要字段');
  }
  const salt = Buffer.from(parsed.salt, 'base64');
  const iv = Buffer.from(parsed.iv, 'base64');
  const tag = Buffer.from(parsed.tag, 'base64');
  const ciphertext = Buffer.from(parsed.ciphertext, 'base64');
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) {
    throw new VaultCryptoError('INVALID_ENVELOPE', '加密信封参数长度无效');
  }
  const header = {
    format: parsed.format,
    version: parsed.version,
    cipher: parsed.cipher,
    kdf: parsed.kdf,
    meta: parsed.meta && typeof parsed.meta === 'object' ? parsed.meta : {},
  };
  const aad = Buffer.from(canonicalJson(header), 'utf8');
  const key = await deriveKey(password, salt, parsed.kdf);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return { plaintext, meta: header.meta };
  } catch {
    throw new VaultCryptoError('DECRYPT_FAILED', '备份密码错误，或备份文件已被篡改/损坏');
  } finally {
    key.fill(0);
  }
}

/**
 * Produce a safe redacted preview of a secret without leaking its full value.
 */
export function maskSecret(value) {
  if (typeof value !== 'string' || value.length === 0) return '';
  const len = [...value].length;
  if (len <= 8) return '••••••••';
  const chars = [...value];
  const prefix = chars.slice(0, 3).join('');
  const suffix = chars.slice(-3).join('');
  return `${prefix}${'•'.repeat(Math.min(12, Math.max(8, len - 6)))}${suffix}`;
}

/**
 * Strip common secret-looking keys from objects before logging or UI reporting.
 */
const SENSITIVE_KEY_RE = /^(?:password|passphrase|secret|token|api[-_]?key|authorization|cookie|private[-_]?key|access[-_]?key|client[-_]?secret)$/i;

export function redactObject(value, depth = 0) {
  if (depth > 8) return '[truncated]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value;
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactObject(item, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(k) && typeof v === 'string' && v.length > 0) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactObject(v, depth + 1);
    }
  }
  return out;
}
