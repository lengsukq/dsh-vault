/**
 * Pure-Node minimal PKZIP writer/reader for dsh-vault archives.
 * Zero external dependencies. Enforces strict bounds, CRC-32 checks, path safety,
 * and stores only non-secret manifest.json + AES-256-GCM encrypted payload.enc.
 */
import zlib from 'node:zlib';
import { encryptBuffer, decryptBuffer, sha256Hex } from './crypto.js';

export const VAULT_ARCHIVE_FORMAT = 'dsh-vault-archive';
export const VAULT_ARCHIVE_VERSION = 1;
export const MAX_ZIP_ENTRIES = 64;
export const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 160 * 1024 * 1024;

export class VaultZipError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultZipError';
    this.code = code;
  }
}

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function validateEntryName(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 512) {
    throw new VaultZipError('INVALID_PATH', '压缩包内文件名无效');
  }
  if (name.includes('\0') || name.includes('\\') || name.startsWith('/')) {
    throw new VaultZipError('UNSAFE_PATH', `拒绝不安全的压缩包路径: ${name}`);
  }
  if (/^[a-zA-Z]:/.test(name)) {
    throw new VaultZipError('UNSAFE_PATH', `拒绝含盘符的路径: ${name}`);
  }
  const parts = name.split('/');
  if (parts.some((p) => p === '..' || p === '.' || p === '')) {
    throw new VaultZipError('UNSAFE_PATH', `拒绝越界路径: ${name}`);
  }
}

function dosDateTime(date = new Date()) {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosTime = ((date.getUTCHours() & 0x1f) << 11)
    | ((date.getUTCMinutes() & 0x3f) << 5)
    | ((Math.floor(date.getUTCSeconds() / 2)) & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9)
    | (((date.getUTCMonth() + 1) & 0x0f) << 5)
    | (date.getUTCDate() & 0x1f);
  return { dosTime, dosDate };
}

/**
 * Create a standard PKZIP Buffer from [{ name, data, compress }].
 */
export function writeZip(entries) {
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_ZIP_ENTRIES) {
    throw new VaultZipError('INVALID_ENTRIES', '压缩包条目数量无效');
  }
  const seen = new Set();
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  const { dosTime, dosDate } = dosDateTime();

  for (const entry of entries) {
    validateEntryName(entry.name);
    if (seen.has(entry.name)) {
      throw new VaultZipError('DUPLICATE_ENTRY', `压缩包存在重复条目: ${entry.name}`);
    }
    seen.add(entry.name);

    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    if (raw.length > MAX_ENTRY_BYTES) {
      throw new VaultZipError('ENTRY_TOO_LARGE', `条目超出大小限制: ${entry.name}`);
    }
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const checksum = crc32(raw);
    const useDeflate = entry.compress !== false && raw.length > 64;
    const compressed = useDeflate ? zlib.deflateRawSync(raw, { level: 6 }) : raw;
    const method = useDeflate ? 8 : 0;

    // Local file header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 flag
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len

    localParts.push(lfh, nameBuf, compressed);

    // Central directory header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // made by Unix 2.0
    cdh.writeUInt16LE(20, 6); // needed
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file 0644
    cdh.writeUInt32LE(offset, 42); // relative offset

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

/**
 * Parse a PKZIP Buffer strictly into Map<string, Buffer>.
 */
export function readZip(zipBuf, { maxEntries = MAX_ZIP_ENTRIES, maxTotalBytes = MAX_TOTAL_BYTES } = {}) {
  if (!Buffer.isBuffer(zipBuf) || zipBuf.length < 22) {
    throw new VaultZipError('INVALID_ZIP', '文件不是有效的 ZIP 压缩包');
  }
  if (zipBuf.length > maxTotalBytes + 1024 * 1024) {
    throw new VaultZipError('ZIP_TOO_LARGE', 'ZIP 文件超出大小限制');
  }

  // Locate End of Central Directory (search backwards within 65557 bytes)
  const searchStart = Math.max(0, zipBuf.length - 65557);
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= searchStart; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new VaultZipError('INVALID_ZIP', '缺少 ZIP 目录结束标记');
  }

  const diskNo = zipBuf.readUInt16LE(eocdOffset + 4);
  const cdDiskNo = zipBuf.readUInt16LE(eocdOffset + 6);
  const entryCount = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  if (diskNo !== 0 || cdDiskNo !== 0) {
    throw new VaultZipError('UNSUPPORTED_ZIP', '不支持分卷 ZIP');
  }
  if (entryCount === 0 || entryCount > maxEntries) {
    throw new VaultZipError('INVALID_ENTRY_COUNT', `ZIP 条目数无效或超限: ${entryCount}`);
  }
  if (cdOffset + cdSize > eocdOffset || cdOffset > zipBuf.length) {
    throw new VaultZipError('INVALID_ZIP', 'ZIP 中央目录偏移损坏');
  }

  const files = new Map();
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < entryCount; i++) {
    if (cursor + 46 > eocdOffset || zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new VaultZipError('INVALID_ZIP', 'ZIP 中央目录条目损坏');
    }
    const versionMadeBy = zipBuf.readUInt16LE(cursor + 4);
    const flags = zipBuf.readUInt16LE(cursor + 8);
    const method = zipBuf.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuf.readUInt32LE(cursor + 16);
    const compSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const extAttrs = zipBuf.readUInt32LE(cursor + 38);
    const localOffset = zipBuf.readUInt32LE(cursor + 42);

    if (flags & 0x01) {
      throw new VaultZipError('UNSUPPORTED_ZIP', '请勿使用外部 ZIP 加密，本插件使用 AES-256-GCM 信封加密');
    }
    if (method !== 0 && method !== 8) {
      throw new VaultZipError('UNSUPPORTED_METHOD', `不支持的 ZIP 压缩方式: ${method}`);
    }
    // Reject Unix symlinks (mode 0o120000)
    if ((versionMadeBy >> 8) === 3) {
      const mode = (extAttrs >>> 16) & 0o170000;
      if (mode === 0o120000) {
        throw new VaultZipError('UNSAFE_ENTRY', '拒绝包含符号链接的压缩包');
      }
    }
    if (uncompSize > MAX_ENTRY_BYTES) {
      throw new VaultZipError('ENTRY_TOO_LARGE', 'ZIP 条目解压大小超限');
    }
    totalUncompressed += uncompSize;
    if (totalUncompressed > maxTotalBytes) {
      throw new VaultZipError('ZIP_TOO_LARGE', 'ZIP 总解压大小超限');
    }

    const nameEnd = cursor + 46 + nameLen;
    if (nameEnd + extraLen + commentLen > eocdOffset) {
      throw new VaultZipError('INVALID_ZIP', 'ZIP 目录项越界');
    }
    const name = zipBuf.subarray(cursor + 46, nameEnd).toString('utf8');
    validateEntryName(name);
    if (files.has(name)) {
      throw new VaultZipError('DUPLICATE_ENTRY', `ZIP 存在重复条目: ${name}`);
    }
    cursor = nameEnd + extraLen + commentLen;

    if (localOffset + 30 > cdOffset || zipBuf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new VaultZipError('INVALID_ZIP', 'ZIP 本地文件头损坏');
    }
    const localNameLen = zipBuf.readUInt16LE(localOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > cdOffset) {
      throw new VaultZipError('INVALID_ZIP', 'ZIP 文件数据越界');
    }
    const compData = zipBuf.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) {
      data = Buffer.from(compData);
    } else {
      try {
        data = zlib.inflateRawSync(compData, { maxOutputLength: Math.min(MAX_ENTRY_BYTES, uncompSize + 1024) });
      } catch {
        throw new VaultZipError('CORRUPT_DATA', `条目解压失败或超出预期大小: ${name}`);
      }
    }
    if (data.length !== uncompSize) {
      throw new VaultZipError('CORRUPT_DATA', `条目长度校验失败: ${name}`);
    }
    if (crc32(data) !== expectedCrc) {
      throw new VaultZipError('CORRUPT_DATA', `条目 CRC 校验失败: ${name}`);
    }
    files.set(name, data);
  }

  return files;
}

/**
 * Pack a JSON payload into an encrypted dsh-vault ZIP archive.
 * Only non-secret metadata appears in manifest.json; payload.enc is AES-256-GCM ciphertext.
 */
export async function buildVaultZip(payload, password, meta = {}, kdfOverride = {}) {
  const plaintextJson = Buffer.from(JSON.stringify(payload), 'utf8');
  // Compress plaintext before encrypting so encrypted archive stays compact
  const compressedPayload = zlib.gzipSync(plaintextJson, { level: 6 });
  const envelopeMeta = {
    format: VAULT_ARCHIVE_FORMAT,
    version: VAULT_ARCHIVE_VERSION,
    keyMode: meta.keyMode === 'local' ? 'local' : 'password',
    createdAt: meta.createdAt || new Date().toISOString(),
    deviceLabel: String(meta.deviceLabel || 'unknown'),
    dshVersion: String(meta.dshVersion || 'unknown'),
    platform: String(meta.platform || process.platform),
  };
  const encryptedPayload = await encryptBuffer(compressedPayload, password, envelopeMeta, kdfOverride);
  const payloadSha256 = sha256Hex(encryptedPayload);

  const manifest = {
    ...envelopeMeta,
    payloadFile: 'payload.enc',
    payloadSha256,
    payloadBytes: encryptedPayload.length,
    encoding: 'gzip+aes-256-gcm',
    summary: meta.summary && typeof meta.summary === 'object' ? meta.summary : {},
  };

  const zip = writeZip([
    { name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'), compress: true },
    { name: 'payload.enc', data: encryptedPayload, compress: false },
  ]);

  return {
    zip,
    manifest,
    sha256: sha256Hex(zip),
    size: zip.length,
  };
}

/**
 * Read manifest.json & encrypted payload without requiring the password.
 */
export function readVaultManifest(zipBuf) {
  const files = readZip(zipBuf);
  const manifestBuf = files.get('manifest.json');
  const encryptedPayload = files.get('payload.enc');
  if (!manifestBuf || !encryptedPayload) {
    throw new VaultZipError('INVALID_VAULT', '压缩包缺少 manifest.json 或 payload.enc');
  }
  let manifest;
  try {
    manifest = JSON.parse(manifestBuf.toString('utf8'));
  } catch {
    throw new VaultZipError('INVALID_MANIFEST', 'manifest.json 无法解析');
  }
  if (!manifest || manifest.format !== VAULT_ARCHIVE_FORMAT) {
    throw new VaultZipError('INVALID_VAULT', '不是受支持的 dsh-vault 备份包');
  }
  if (manifest.version !== VAULT_ARCHIVE_VERSION) {
    throw new VaultZipError('UNSUPPORTED_VERSION', `不支持的备份包版本: ${String(manifest.version)}`);
  }
  if (manifest.keyMode === undefined) manifest.keyMode = 'password';
  if (manifest.keyMode !== 'password' && manifest.keyMode !== 'local') {
    throw new VaultZipError('INVALID_MANIFEST', `不支持的备份密钥方式: ${String(manifest.keyMode)}`);
  }
  const actualSha = sha256Hex(encryptedPayload);
  if (manifest.payloadSha256 && manifest.payloadSha256 !== actualSha) {
    throw new VaultZipError('INTEGRITY_FAILED', '备份载荷 SHA-256 校验失败，文件可能已损坏');
  }
  return { manifest, encryptedPayload };
}

/**
 * Decrypt and parse a dsh-vault ZIP archive.
 */
export async function extractVaultZip(zipBuf, password) {
  const { manifest, encryptedPayload } = readVaultManifest(zipBuf);
  const { plaintext } = await decryptBuffer(encryptedPayload, password);
  let jsonBuf;
  try {
    jsonBuf = manifest.encoding === 'gzip+aes-256-gcm'
      ? zlib.gunzipSync(plaintext, { maxOutputLength: MAX_ENTRY_BYTES })
      : plaintext;
  } catch {
    throw new VaultZipError('CORRUPT_PAYLOAD', '备份载荷解压失败或超出大小限制');
  }
  let payload;
  try {
    payload = JSON.parse(jsonBuf.toString('utf8'));
  } catch {
    throw new VaultZipError('CORRUPT_PAYLOAD', '备份载荷 JSON 损坏');
  }
  if (!payload || typeof payload !== 'object') {
    throw new VaultZipError('CORRUPT_PAYLOAD', '备份载荷结构无效');
  }
  return { manifest, payload };
}
