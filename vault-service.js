/**
 * High-level orchestrator for dsh-vault backup, WebDAV versioning, preview,
 * transactional restore, local encrypted rollbacks, and single-operation locking.
 */
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { maskSecret, sha256Hex } from './crypto.js';
import { buildVaultZip, readVaultManifest, extractVaultZip } from './zip.js';
import {
  capture as captureProfile,
  preview as previewProfile,
  applyProfile,
  summarizeProfileForUi,
  getService,
  WEBDAV_CREDENTIAL_KEY,
} from './profile.js';
import { collectBundles, previewBundles, applyBundles } from './bundles.js';
import {
  normalizeWebdavConfig,
  testConnection as webdavTest,
  listVersions as webdavList,
  uploadVersion as webdavUpload,
  downloadVersion as webdavDownload,
  deleteVersion as webdavDelete,
  generateVersionName,
  DEFAULT_WEBDAV_URL,
} from './webdav.js';

const ROLLBACK_NAME_RE = /^rollback-[0-9TZ-]+-[a-f0-9]{8}\.zip$/;
const DEFAULT_MAX_ROLLBACKS = 10;
const LOCAL_BACKUP_KEY = 'dsh-vault/local-backup-key';

function resolveProfileDir(options = {}) {
  const dir = options.profileDir || process.env.DSH_PROFILE_DIR || '';
  return dir ? path.resolve(dir) : path.join(os.homedir(), '.dsh', 'profiles', 'web');
}

function resolveDshHome(options = {}) {
  if (options.dshHome) return path.resolve(options.dshHome);
  if (process.env.DSH_HOME) return path.resolve(process.env.DSH_HOME);
  const profileDir = resolveProfileDir(options);
  const parent = path.dirname(profileDir);
  if (path.basename(parent) === 'profiles') return path.dirname(parent);
  return path.join(os.homedir(), '.dsh');
}

function detectDshVersion(options = {}) {
  if (options.dshVersion) return String(options.dshVersion);
  const installDir = process.env.DSH_INSTALL_DIR;
  if (installDir) {
    try {
      const pkg = JSON.parse(fsSync.readFileSync(path.join(installDir, 'package.json'), 'utf8'));
      if (pkg.version) return String(pkg.version);
    } catch {
      // Ignore
    }
  }
  return '0.3.x';
}

export function createVaultService(ctx, options = {}) {
  const profileDir = resolveProfileDir(options);
  const dshHome = resolveDshHome(options);
  const configFile = options.configFile || path.join(profileDir, 'vault-config.json');
  const rollbackDir = options.rollbackDir || path.join(dshHome, 'vault-rollbacks');
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const kdfOverride = options.kdfOverride || {};
  const maxRollbacks = Number(options.maxRollbacks) || DEFAULT_MAX_ROLLBACKS;

  let busy = null;

  async function getLocalBackupKey({ create = false } = {}) {
    const credentials = getService(ctx, 'credentials');
    if (!credentials || typeof credentials.readRecord !== 'function') {
      throw new Error('当前环境缺少 credentials 服务，无法使用无密码本机备份');
    }
    let record;
    try {
      record = await credentials.readRecord(LOCAL_BACKUP_KEY);
    } catch {
      record = undefined;
    }
    if (record?.kind === 'api-key' && typeof record.key === 'string' && record.key.length > 0) {
      return record.key;
    }
    if (!create) return null;
    if (typeof credentials.modifyRecord !== 'function') {
      throw new Error('当前环境不支持创建本机备份密钥');
    }

    const candidate = crypto.randomBytes(32).toString('base64url');
    await credentials.modifyRecord(LOCAL_BACKUP_KEY, async (current) => {
      if (current?.kind === 'api-key' && typeof current.key === 'string' && current.key.length > 0) {
        return current;
      }
      return { kind: 'api-key', key: candidate };
    });
    try {
      record = await credentials.readRecord(LOCAL_BACKUP_KEY);
    } catch {
      record = undefined;
    }
    if (record?.kind === 'api-key' && typeof record.key === 'string' && record.key.length > 0) {
      return record.key;
    }
    throw new Error('未能保存本机备份密钥');
  }

  async function resolveNewBackupKey(password) {
    if (typeof password === 'string' && password.length > 0) {
      return { secret: password, keyMode: 'password' };
    }
    return { secret: await getLocalBackupKey({ create: true }), keyMode: 'local' };
  }

  async function resolveDecryptionKey(manifest, password) {
    if (manifest?.keyMode === 'local') {
      const secret = await getLocalBackupKey();
      if (!secret) {
        throw new Error('此无密码备份使用制作设备的本机密钥加密，当前设备没有该密钥，无法解密');
      }
      return secret;
    }
    if (typeof password !== 'string' || password.length === 0) {
      throw new Error('该备份设置了密码，请输入备份密码');
    }
    return password;
  }

  async function decryptVaultZip(zipBuffer, manifest, secret) {
    try {
      return await extractVaultZip(zipBuffer, secret);
    } catch (err) {
      if (manifest?.keyMode === 'local' && err?.code === 'DECRYPT_FAILED') {
        throw new Error('此无密码备份使用另一台设备或已失效的本机密钥加密，当前设备无法解密');
      }
      throw err;
    }
  }

  async function inspectVaultZip(zipBuffer, password) {
    const { manifest } = readVaultManifest(zipBuffer);
    if (manifest.keyMode !== 'local' && !password) {
      return { locked: true, manifest };
    }
    const secret = await resolveDecryptionKey(manifest, password);
    const decrypted = await decryptVaultZip(zipBuffer, manifest, secret);
    const inspection = await inspectPayload(decrypted.manifest, decrypted.payload);
    return { locked: false, keyMode: manifest.keyMode, ...inspection };
  }

  async function withLock(label, fn) {
    if (busy) {
      throw new Error(`另一个操作正在进行中（${busy}），请稍候再试。`);
    }
    busy = label;
    try {
      return await fn();
    } finally {
      busy = null;
    }
  }

  async function readLocalConfig() {
    try {
      const raw = JSON.parse(await fs.readFile(configFile, 'utf8'));
      return {
        url: String(raw?.url || ''),
        remoteDir: String(raw?.remoteDir || '/dsh-vault'),
        username: String(raw?.username || ''),
        allowInsecureHttp: Boolean(raw?.allowInsecureHttp),
        deviceLabel: String(raw?.deviceLabel || os.hostname() || 'device'),
        lastBackup: raw?.lastBackup || null,
        lastRestore: raw?.lastRestore || null,
      };
    } catch {
      return {
        url: '',
        remoteDir: '/dsh-vault',
        username: '',
        allowInsecureHttp: false,
        deviceLabel: os.hostname() || 'device',
        lastBackup: null,
        lastRestore: null,
      };
    }
  }

  async function writeLocalConfig(next) {
    await fs.mkdir(path.dirname(configFile), { recursive: true });
    const tmp = `${configFile}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(next, null, 2) + '\n', { mode: 0o600 });
    await fs.rename(tmp, configFile);
  }

  async function readWebdavPassword() {
    const credentials = getService(ctx, 'credentials');
    if (!credentials || typeof credentials.readRecord !== 'function') return '';
    try {
      const rec = await credentials.readRecord(WEBDAV_CREDENTIAL_KEY);
      if (rec && rec.kind === 'api-key' && typeof rec.key === 'string') {
        return rec.key;
      }
      return '';
    } catch {
      return '';
    }
  }

  async function saveWebdavPassword(password) {
    const credentials = getService(ctx, 'credentials');
    if (!credentials || typeof credentials.modifyRecord !== 'function') {
      throw new Error('当前环境不支持凭据服务 (credentials)，无法安全保存 WebDAV 密码');
    }
    if (!password) {
      if (typeof credentials.deleteRecord === 'function') {
        await credentials.deleteRecord(WEBDAV_CREDENTIAL_KEY);
      }
      return;
    }
    await credentials.modifyRecord(WEBDAV_CREDENTIAL_KEY, async () => ({
      kind: 'api-key',
      key: password,
    }));
  }

  async function getFullWebdavConfig() {
    const local = await readLocalConfig();
    const password = await readWebdavPassword();
    return {
      url: local.url,
      remoteDir: local.remoteDir,
      username: local.username,
      password,
      allowInsecureHttp: local.allowInsecureHttp,
    };
  }

  async function listRollbacks() {
    try {
      const entries = await fs.readdir(rollbackDir);
      const items = [];
      for (const name of entries) {
        if (!ROLLBACK_NAME_RE.test(name)) continue;
        const full = path.join(rollbackDir, name);
        const st = await fs.stat(full).catch(() => null);
        if (!st || !st.isFile()) continue;
        items.push({
          id: name,
          size: st.size,
          createdAt: st.mtime.toISOString(),
        });
      }
      return items.sort((a, b) => b.id.localeCompare(a.id));
    } catch {
      return [];
    }
  }

  async function pruneRollbacks() {
    const list = await listRollbacks();
    for (const item of list.slice(maxRollbacks)) {
      await fs.unlink(path.join(rollbackDir, item.id)).catch(() => {});
    }
  }

  async function buildSnapshot(deviceLabel) {
    const profile = await captureProfile(ctx, { homeDir: options.homeDir });
    const bundleData = await collectBundles(ctx, { profileDir, dshHome });
    const warnings = [...profile.warnings, ...bundleData.warnings];
    const summary = {
      ...profile.summary,
      bundleCount: bundleData.bundles.length,
      bundleBytes: bundleData.bundles.reduce((s, b) => s + (Number(b.totalBytes) || 0), 0),
    };
    const payload = {
      schemaVersion: 1,
      createdAt: new Date().toISOString(),
      dshVersion: detectDshVersion(options),
      platform: process.platform,
      profile,
      bundles: bundleData.bundles,
    };
    return {
      payload,
      summary,
      warnings,
      meta: {
        createdAt: payload.createdAt,
        deviceLabel: deviceLabel || os.hostname() || 'device',
        dshVersion: payload.dshVersion,
        platform: payload.platform,
        summary,
      },
    };
  }

  async function saveRollbackSnapshot(secret, deviceLabel, keyMode = 'password') {
    await fs.mkdir(rollbackDir, { recursive: true, mode: 0o700 });
    const snap = await buildSnapshot(`${deviceLabel || os.hostname()}-rollback`);
    const { zip, sha256, size } = await buildVaultZip(
      snap.payload,
      secret,
      { ...snap.meta, keyMode },
      kdfOverride,
    );
    const stamp = new Date().toISOString().replace(/[-:.]/g, '').replace(/\.\d+Z$/, 'Z');
    const id = `rollback-${stamp}-${crypto.randomBytes(4).toString('hex')}.zip`;
    const filePath = path.join(rollbackDir, id);
    await fs.writeFile(filePath, zip, { mode: 0o600 });
    await pruneRollbacks();
    return { id, sha256, size, createdAt: snap.payload.createdAt };
  }

  async function inspectPayload(manifest, payload) {
    if (!payload || typeof payload !== 'object') {
      throw new Error('备份载荷无效');
    }
    const profilePreview = await previewProfile(ctx, payload.profile || { rows: [], secrets: [] });
    const bundlePreview = await previewBundles(ctx, Array.isArray(payload.bundles) ? payload.bundles : []);
    const profileUi = summarizeProfileForUi(payload.profile || { rows: [], secrets: [] });

    const restartWarnings = [];
    const warnings = [...profilePreview.warnings, ...bundlePreview.warnings];
    const currentDshVersion = detectDshVersion(options);
    if (manifest?.dshVersion && manifest.dshVersion !== 'unknown' && manifest.dshVersion !== currentDshVersion) {
      warnings.push(`备份来自 DSH ${manifest.dshVersion}，当前环境为 ${currentDshVersion}，请确认兼容性。`);
    }
    if (manifest?.platform && manifest.platform !== process.platform) {
      warnings.push(`备份来自平台 ${manifest.platform}，当前平台为 ${process.platform}，本地路径与二进制依赖可能需要调整。`);
    }

    return {
      manifest,
      profile: profileUi,
      profilePreview,
      bundlePreview,
      changes: [...bundlePreview.changes, ...profilePreview.changes],
      warnings,
      restartWarnings,
      endpointChanges: profilePreview.endpointChanges,
      sharedRefs: profilePreview.sharedRefs,
      buildRisk: bundlePreview.buildRisk,
      secretSummary: profilePreview.secretSummary,
      reauthNeeded: profileUi.reauthNeeded,
      pluginPrivate: profileUi.pluginPrivate,
    };
  }

  async function runTransactionalRestore(zipBuffer, password, opts = {}) {
    if (!opts.confirm) {
      throw new Error('恢复操作需要用户显式确认 (confirm: true)');
    }
    const { manifest: header } = readVaultManifest(zipBuffer);
    const secret = await resolveDecryptionKey(header, password);
    const { manifest, payload } = await decryptVaultZip(zipBuffer, header, secret);
    const inspection = await inspectPayload(manifest, payload);
    if (inspection.endpointChanges.length > 0 && !opts.allowEndpointChange) {
      throw new Error(`检测到端点地址变更可能影响密钥发送目标，请勾选确认后重试：${inspection.endpointChanges.join('；')}`);
    }

    const local = await readLocalConfig();
    let rollback = null;
    if (!opts.skipRollback) {
      // Automatic rollback points belong to this device and should never
      // require remembering the password of a temporary transfer backup.
      const rollbackSecret = await getLocalBackupKey({ create: true });
      rollback = await saveRollbackSnapshot(rollbackSecret, local.deviceLabel, 'local');
    }

    const undo = [];
    const warnings = [];
    const restartRequired = [];
    try {
      const bundleWarnings = await applyBundles(
        ctx,
        Array.isArray(payload.bundles) ? payload.bundles : [],
        undo,
        { profileDir, dshHome, approvedBuilds: opts.approvedBuilds },
      );
      for (const w of bundleWarnings) {
        warnings.push(w);
        if (w.includes('重启')) restartRequired.push(w);
      }

      const profileWarnings = await applyProfile(
        ctx,
        payload.profile || { rows: [], secrets: [] },
        undo,
        { allowEndpointChange: Boolean(opts.allowEndpointChange) },
      );
      for (const w of profileWarnings) {
        warnings.push(w);
        if (w.includes('重启')) restartRequired.push(w);
      }

      await writeLocalConfig({
        ...local,
        lastRestore: {
          at: new Date().toISOString(),
          source: opts.source || 'zip',
          versionName: opts.versionName || null,
          rollbackId: rollback?.id || null,
        },
      });

      return {
        ok: true,
        restored: true,
        rolledBack: false,
        rollbackFailures: [],
        rollbackId: rollback?.id || null,
        manifest,
        warnings,
        restartRequired,
        reauthNeeded: inspection.reauthNeeded,
        secretSummary: inspection.secretSummary,
      };
    } catch (err) {
      const rollbackFailures = [];
      for (let i = undo.length - 1; i >= 0; i--) {
        try {
          await undo[i]();
        } catch (undoErr) {
          rollbackFailures.push((undoErr && undoErr.message) || String(undoErr));
        }
      }
      return {
        ok: false,
        restored: false,
        rolledBack: rollbackFailures.length === 0,
        rollbackFailures,
        rollbackId: rollback?.id || null,
        error: (err && err.message) || String(err),
        warnings,
        restartRequired,
        reauthNeeded: inspection.reauthNeeded,
      };
    }
  }

  return {
    async getStatus() {
      const local = await readLocalConfig();
      const pw = await readWebdavPassword();
      const rollbacks = await listRollbacks();
      return {
        ok: true,
        busy,
        webdav: {
          url: local.url,
          defaultUrl: DEFAULT_WEBDAV_URL,
          remoteDir: local.remoteDir,
          username: local.username,
          hasPassword: Boolean(pw),
          passwordPreview: pw ? maskSecret(pw) : '',
          allowInsecureHttp: local.allowInsecureHttp,
          configured: Boolean(local.url),
        },
        deviceLabel: local.deviceLabel,
        dshVersion: detectDshVersion(options),
        platform: process.platform,
        lastBackup: local.lastBackup,
        lastRestore: local.lastRestore,
        rollbackCount: rollbacks.length,
        rollbacks,
      };
    },

    async saveWebdavConfig(input = {}) {
      return withLock('保存 WebDAV 配置', async () => {
        const local = await readLocalConfig();
        const url = String(input.url ?? local.url).trim();
        const remoteDir = String(input.remoteDir ?? local.remoteDir ?? '/dsh-vault').trim() || '/dsh-vault';
        const username = String(input.username ?? local.username).trim();
        const allowInsecureHttp = Boolean(input.allowInsecureHttp ?? local.allowInsecureHttp);
        const deviceLabel = String(input.deviceLabel ?? local.deviceLabel ?? os.hostname()).trim() || os.hostname();

        if (url) {
          normalizeWebdavConfig({ url, remoteDir, username, password: '', allowInsecureHttp });
        }
        if (input.clearPassword === true) {
          await saveWebdavPassword('');
        } else if (typeof input.password === 'string' && input.password.length > 0) {
          await saveWebdavPassword(input.password);
        }

        await writeLocalConfig({
          ...local,
          url,
          remoteDir,
          username,
          allowInsecureHttp,
          deviceLabel,
        });
        return this.getStatus();
      });
    },

    async testWebdav() {
      const cfg = await getFullWebdavConfig();
      return webdavTest(cfg, fetchImpl);
    },

    async inspectBackup() {
      const local = await readLocalConfig();
      const snap = await buildSnapshot(local.deviceLabel);
      const profileUi = summarizeProfileForUi(snap.payload.profile);
      const bundleSummary = snap.payload.bundles.map((b) => ({
        name: b.name,
        version: b.version,
        isLocal: Boolean(b.isLocal),
        enabled: Boolean(b.enabled),
        fileCount: Array.isArray(b.files) ? b.files.length : 0,
        skippedCount: Array.isArray(b.skippedFiles) ? b.skippedFiles.length : 0,
        totalBytes: Number(b.totalBytes) || 0,
        hasDependencies: Boolean(b.hasDependencies),
      }));
      return {
        ok: true,
        summary: snap.summary,
        profile: profileUi,
        bundles: bundleSummary,
        warnings: snap.warnings,
      };
    },

    async createAndUploadBackup({ password, deviceLabel } = {}) {
      return withLock('加密并上传备份', async () => {
        const local = await readLocalConfig();
        const cfg = await getFullWebdavConfig();
        // Validate WebDAV config before heavy snapshot/crypto
        normalizeWebdavConfig(cfg);
        const snap = await buildSnapshot(deviceLabel || local.deviceLabel);
        const key = await resolveNewBackupKey(password);
        const { zip, manifest, sha256, size } = await buildVaultZip(
          snap.payload,
          key.secret,
          { ...snap.meta, keyMode: key.keyMode },
          kdfOverride,
        );

        // Local round-trip verification before upload
        const verified = await extractVaultZip(zip, key.secret);
        if (sha256Hex(Buffer.from(JSON.stringify(verified.manifest))) !== sha256Hex(Buffer.from(JSON.stringify(manifest)))) {
          throw new Error('本地加密回读校验失败，已取消上传');
        }

        const versionName = generateVersionName();
        const uploadResult = await webdavUpload(cfg, zip, versionName, fetchImpl);
        const lastBackup = {
          versionName: uploadResult.name,
          at: uploadResult.uploadedAt,
          size,
          sha256,
          summary: snap.summary,
          verified: true,
        };
        await writeLocalConfig({
          ...local,
          deviceLabel: snap.meta.deviceLabel,
          lastBackup,
        });
        return {
          ok: true,
          version: uploadResult,
          manifest,
          warnings: snap.warnings,
          summary: snap.summary,
        };
      });
    },

    async exportBackupZip({ password, deviceLabel } = {}) {
      return withLock('导出加密 ZIP', async () => {
        const local = await readLocalConfig();
        const snap = await buildSnapshot(deviceLabel || local.deviceLabel);
        const key = await resolveNewBackupKey(password);
        const { zip, manifest, sha256, size } = await buildVaultZip(
          snap.payload,
          key.secret,
          { ...snap.meta, keyMode: key.keyMode },
          kdfOverride,
        );
        const filename = generateVersionName();
        return { zip, filename, manifest, sha256, size, warnings: snap.warnings };
      });
    },

    async listRemoteVersions() {
      const cfg = await getFullWebdavConfig();
      const versions = await webdavList(cfg, fetchImpl);
      return { ok: true, versions };
    },

    async deleteRemoteVersion(versionName) {
      return withLock('删除远端版本', async () => {
        const cfg = await getFullWebdavConfig();
        return webdavDelete(cfg, versionName, fetchImpl);
      });
    },

    async inspectRemoteVersion({ versionName, password } = {}) {
      const cfg = await getFullWebdavConfig();
      const zipBuffer = await webdavDownload(cfg, versionName, fetchImpl);
      return { ok: true, versionName, ...(await inspectVaultZip(zipBuffer, password)) };
    },

    async inspectLocalZip({ zipBuffer, password } = {}) {
      return { ok: true, ...(await inspectVaultZip(zipBuffer, password)) };
    },

    async restoreFromRemote({ versionName, password, confirm, allowEndpointChange, approvedBuilds } = {}) {
      return withLock('从 WebDAV 恢复', async () => {
        const cfg = await getFullWebdavConfig();
        const zipBuffer = await webdavDownload(cfg, versionName, fetchImpl);
        return runTransactionalRestore(zipBuffer, password, {
          confirm,
          allowEndpointChange,
          approvedBuilds,
          source: 'webdav',
          versionName,
        });
      });
    },

    async restoreFromLocalZip({ zipBuffer, password, confirm, allowEndpointChange, approvedBuilds } = {}) {
      return withLock('从本地 ZIP 恢复', async () => runTransactionalRestore(zipBuffer, password, {
        confirm,
        allowEndpointChange,
        approvedBuilds,
        source: 'local-zip',
      }));
    },

    async listLocalRollbacks() {
      return { ok: true, rollbacks: await listRollbacks() };
    },

    async restoreFromRollback({ rollbackId, password, confirm } = {}) {
      if (!ROLLBACK_NAME_RE.test(String(rollbackId || ''))) {
        throw new Error('回滚点 ID 无效');
      }
      return withLock('恢复本机回滚点', async () => {
        const filePath = path.join(rollbackDir, rollbackId);
        const zipBuffer = await fs.readFile(filePath);
        return runTransactionalRestore(zipBuffer, password, {
          confirm,
          allowEndpointChange: true,
          skipRollback: true,
          source: 'rollback',
          versionName: rollbackId,
        });
      });
    },
  };
}
