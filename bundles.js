/**
 * DSH plugin bundle collection, preview, and restore.
 *
 * Packages actual files of third-party & local bundles (as base64 JSON entries)
 * while excluding:
 * - self (`dsh-vault`)
 * - installation-provided built-in bundles
 * - `node_modules`, `.git`, symlinks, sockets/FIFOs
 * - sensitive runtime files (`.env*`, `.credentials*`, `*.key`, `*.pem`, `.gw_admin`, etc.)
 *
 * Restores via `ctx.pluginManager` without bypassing compatibility checks or
 * pnpm build-script approvals.
 */
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Hex } from './crypto.js';
import { getService } from './profile.js';

export const SELF_PACKAGE = 'dsh-vault';
export const MAX_FILE_BYTES = 8 * 1024 * 1024;
export const MAX_BUNDLE_BYTES = 25 * 1024 * 1024;
export const MAX_TOTAL_BUNDLES_BYTES = 64 * 1024 * 1024;
export const MAX_FILES_PER_BUNDLE = 500;

const IGNORED_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.pnpm-store', 'dist-cache']);
const SENSITIVE_FILE_RE = /^(?:\.env(?:\..*)?|\.credentials(?:\..*)?|\.gw_admin|\.gw_password|\.npmrc|auth\.json|secrets?\.json|id_rsa.*|id_ed25519.*|.*\.(?:key|pem|p12|pfx|crt))$/i;

function isLocalSpec(spec) {
  if (typeof spec !== 'string') return false;
  return /^(?:file:|link:|\/|\.\.?\/|[a-zA-Z]:[\\/])/.test(spec.trim());
}

function validateRelPath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 512) {
    throw new Error(`无效的插件文件路径: ${String(relPath)}`);
  }
  if (relPath.includes('\0') || relPath.includes('\\') || relPath.startsWith('/')) {
    throw new Error(`拒绝不安全的插件文件路径: ${relPath}`);
  }
  if (/^[a-zA-Z]:/.test(relPath)) {
    throw new Error(`拒绝含盘符的插件文件路径: ${relPath}`);
  }
  const parts = relPath.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..')) {
    throw new Error(`拒绝越界的插件文件路径: ${relPath}`);
  }
  return parts.join('/');
}

function resolveProfileDir(options = {}) {
  const dir = options.profileDir || process.env.DSH_PROFILE_DIR || '';
  return dir ? path.resolve(dir) : '';
}

function resolveDshHome(options = {}) {
  if (options.dshHome) return path.resolve(options.dshHome);
  if (process.env.DSH_HOME) return path.resolve(process.env.DSH_HOME);
  const profileDir = resolveProfileDir(options);
  if (profileDir) {
    const parent = path.dirname(profileDir);
    if (path.basename(parent) === 'profiles') return path.dirname(parent);
  }
  return path.join(os.homedir(), '.dsh');
}

function safePackageSlug(name, version) {
  const cleaned = String(`${name || 'pkg'}-${version || '0.0.0'}`)
    .replace(/^@/, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
  return cleaned || 'pkg';
}

async function resolveBundleDir(bundle, profileDir) {
  if (bundle.source && isLocalSpec(bundle.source)) {
    const raw = bundle.source.replace(/^(?:file:|link:)/, '');
    const resolved = path.isAbsolute(raw) ? raw : (profileDir ? path.resolve(profileDir, raw) : '');
    if (resolved && fsSync.existsSync(resolved)) {
      try {
        // A `file:` source may be an installable tarball rather than a project
        // directory. The installed copy lives under profile/node_modules.
        if (fsSync.statSync(resolved).isDirectory()) return resolved;
      } catch {
        // Fall through to the installed package directory.
      }
    }
  }
  if (profileDir) {
    const nmPath = path.join(profileDir, 'node_modules', ...String(bundle.name).split('/'));
    if (fsSync.existsSync(nmPath)) {
      return nmPath;
    }
  }
  return null;
}

async function walkBundleFiles(rootDir, { maxBundleBytes = MAX_BUNDLE_BYTES, remainingTotalBytes = MAX_TOTAL_BUNDLES_BYTES } = {}) {
  const files = [];
  const skippedFiles = [];
  let bundleBytes = 0;

  async function walk(absDir, relPrefix) {
    const entries = await fs.readdir(absDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of entries) {
      if (files.length >= MAX_FILES_PER_BUNDLE) {
        skippedFiles.push({ path: `${relPrefix}${dirent.name}`, reason: '超出单包文件数量上限' });
        continue;
      }
      const absPath = path.join(absDir, dirent.name);
      const relPath = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (IGNORED_DIRS.has(dirent.name)) {
        continue;
      }
      let lst;
      try {
        lst = await fs.lstat(absPath);
      } catch {
        skippedFiles.push({ path: relPath, reason: '无法读取文件状态' });
        continue;
      }
      if (lst.isSymbolicLink()) {
        skippedFiles.push({ path: relPath, reason: '已跳过符号链接' });
        continue;
      }
      if (lst.isDirectory()) {
        await walk(absPath, relPath);
        continue;
      }
      if (!lst.isFile()) {
        skippedFiles.push({ path: relPath, reason: '仅打包常规文件' });
        continue;
      }
      if (SENSITIVE_FILE_RE.test(dirent.name)) {
        skippedFiles.push({ path: relPath, reason: '已跳过敏感文件' });
        continue;
      }
      if (lst.size > MAX_FILE_BYTES) {
        skippedFiles.push({ path: relPath, reason: `文件超出单文件上限 (${lst.size} 字节)` });
        continue;
      }
      if (bundleBytes + lst.size > maxBundleBytes || bundleBytes + lst.size > remainingTotalBytes) {
        skippedFiles.push({ path: relPath, reason: '超出插件打包大小上限' });
        continue;
      }
      const data = await fs.readFile(absPath);
      bundleBytes += data.length;
      files.push({
        path: validateRelPath(relPath),
        size: data.length,
        mode: (lst.mode & 0o111) ? 0o755 : 0o644,
        sha256: sha256Hex(data),
        base64: data.toString('base64'),
      });
    }
  }

  await walk(rootDir, '');
  return { files, skippedFiles, totalBytes: bundleBytes };
}

/**
 * Collect installed third-party & local bundles (including actual package files).
 */
export async function collectBundles(ctx, options = {}) {
  const warnings = [];
  const bundles = [];
  const pluginManager = getService(ctx, 'pluginManager');
  if (!pluginManager || typeof pluginManager.listBundles !== 'function') {
    warnings.push('当前环境未提供 pluginManager 服务，未能采集插件本体。');
    return { bundles, warnings };
  }

  const profileDir = resolveProfileDir(options);
  let listed = [];
  try {
    listed = await pluginManager.listBundles();
  } catch (err) {
    warnings.push(`读取插件包列表失败: ${(err && err.message) || String(err)}`);
    return { bundles, warnings };
  }

  let totalBytes = 0;
  for (const item of (Array.isArray(listed) ? listed : [])) {
    const name = String(item?.name || '').trim();
    if (!name || name === SELF_PACKAGE) continue;
    // Skip installation-shipped bundles unless the profile explicitly overrides/installs them
    if (!item.installed && item.availability === 'installation') continue;
    // Skip non-installed catalog entries
    if (!item.installed && !item.enabled) continue;

    const record = {
      name,
      version: item.version || null,
      source: item.source || null,
      isLocal: isLocalSpec(item.source || ''),
      enabled: Boolean(item.enabled),
      installed: Boolean(item.installed),
      official: Boolean(item.official),
      availability: item.availability || 'missing',
      hasDependencies: false,
      files: [],
      skippedFiles: [],
      totalBytes: 0,
    };

    if (item.installed && item.availability !== 'installation') {
      const bundleDir = await resolveBundleDir(record, profileDir);
      if (!bundleDir) {
        warnings.push(`插件 ${name} 未找到本地包目录，仅记录安装来源 (${record.source || '未知'})。`);
      } else {
        try {
          const pkgJsonPath = path.join(bundleDir, 'package.json');
          if (fsSync.existsSync(pkgJsonPath)) {
            const pkg = JSON.parse(await fs.readFile(pkgJsonPath, 'utf8'));
            if (!record.version && pkg.version) record.version = pkg.version;
            if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
              record.hasDependencies = true;
            }
          }
          const remaining = Math.max(0, MAX_TOTAL_BUNDLES_BYTES - totalBytes);
          const walked = await walkBundleFiles(bundleDir, {
            maxBundleBytes: MAX_BUNDLE_BYTES,
            remainingTotalBytes: remaining,
          });
          record.files = walked.files;
          record.skippedFiles = walked.skippedFiles;
          record.totalBytes = walked.totalBytes;
          totalBytes += walked.totalBytes;
          if (walked.skippedFiles.length > 0) {
            warnings.push(`插件 ${name} 跳过了 ${walked.skippedFiles.length} 个文件（符号链接、敏感文件或超出大小限制）。`);
          }
          if (record.hasDependencies) {
            warnings.push(`插件 ${name} 含有运行时 dependencies，新设备恢复时可能需要联网补装依赖（备份不包含 node_modules）。`);
          }
        } catch (err) {
          warnings.push(`打包插件 ${name} 文件失败: ${(err && err.message) || String(err)}`);
        }
      }
    }

    bundles.push(record);
  }

  return { bundles, warnings };
}

/**
 * Preview restoring plugin bundles without modifying the profile.
 */
export async function previewBundles(ctx, bundles) {
  const changes = [];
  const warnings = [];
  const toInstall = [];
  const toEnable = [];
  const toDisable = [];
  const toSkip = [];

  if (!Array.isArray(bundles)) {
    throw new Error('备份中的插件列表格式无效');
  }

  const pluginManager = getService(ctx, 'pluginManager');
  const currentList = pluginManager && typeof pluginManager.listBundles === 'function'
    ? await pluginManager.listBundles().catch(() => [])
    : [];
  const currentByName = new Map((Array.isArray(currentList) ? currentList : []).map((b) => [b.name, b]));

  for (const b of bundles) {
    if (!b || typeof b !== 'object' || !b.name) continue;
    if (b.name === SELF_PACKAGE) {
      toSkip.push(b.name);
      continue;
    }
    const cur = currentByName.get(b.name);
    const hasFiles = Array.isArray(b.files) && b.files.length > 0;
    if (!cur || !cur.installed) {
      if (hasFiles || (b.source && !b.isLocal)) {
        toInstall.push({
          name: b.name,
          version: b.version || null,
          source: hasFiles ? 'embedded-files' : b.source,
          enabled: Boolean(b.enabled),
          fileCount: hasFiles ? b.files.length : 0,
          hasDependencies: Boolean(b.hasDependencies),
        });
        changes.push(`安装插件: ${b.name}${b.version ? `@${b.version}` : ''}（${hasFiles ? `内置包文件 ${b.files.length} 个` : `来源: ${b.source}`}，${b.enabled ? '安装后启用' : '保持停用'}）`);
        if (b.hasDependencies) {
          warnings.push(`插件 ${b.name} 含外部依赖，安装时可能需要联网且可能涉及构建脚本审批。`);
        }
      } else if (cur && cur.availability === 'installation') {
        if (cur.enabled !== Boolean(b.enabled)) {
          (b.enabled ? toEnable : toDisable).push(b.name);
          changes.push(`${b.enabled ? '启用' : '停用'}内置插件: ${b.name}`);
        }
      } else {
        toSkip.push(b.name);
        warnings.push(`插件 ${b.name} 既无打包文件也无可用远程来源，已跳过自动安装。`);
      }
      continue;
    }

    // Already installed locally
    if (cur.version && b.version && cur.version !== b.version) {
      warnings.push(`插件 ${b.name} 本机版本为 ${cur.version}，备份版本为 ${b.version}；默认保留本机版本，仅同步启用状态与配置。`);
    }
    if (cur.enabled !== Boolean(b.enabled)) {
      if (b.enabled) {
        toEnable.push(b.name);
        changes.push(`启用插件: ${b.name}`);
      } else {
        toDisable.push(b.name);
        changes.push(`停用插件: ${b.name}`);
      }
    }
  }

  return {
    changes,
    warnings,
    toInstall,
    toEnable,
    toDisable,
    toSkip,
    buildRisk: toInstall.some((x) => x.hasDependencies),
  };
}

/**
 * Unpack embedded base64 bundle files into a verified persistent directory under DSH_HOME.
 */
async function unpackEmbeddedBundle(bundle, targetRoot) {
  if (!Array.isArray(bundle.files) || bundle.files.length === 0) {
    throw new Error(`插件 ${bundle.name} 缺少可解包文件`);
  }
  const hasPkgJson = bundle.files.some((f) => f && f.path === 'package.json');
  if (!hasPkgJson) {
    throw new Error(`插件 ${bundle.name} 缺少 package.json`);
  }
  let total = 0;
  const validated = [];
  for (const file of bundle.files) {
    if (!file || typeof file !== 'object') throw new Error(`插件 ${bundle.name} 含无效文件记录`);
    const rel = validateRelPath(file.path);
    const data = Buffer.from(String(file.base64 || ''), 'base64');
    if (data.length > MAX_FILE_BYTES) {
      throw new Error(`插件 ${bundle.name} 文件 ${rel} 超出大小限制`);
    }
    total += data.length;
    if (total > MAX_BUNDLE_BYTES) {
      throw new Error(`插件 ${bundle.name} 解包总大小超出限制`);
    }
    if (file.sha256 && sha256Hex(data) !== file.sha256) {
      throw new Error(`插件 ${bundle.name} 文件 ${rel} 校验哈希不一致`);
    }
    validated.push({ rel, data, mode: file.mode === 0o755 ? 0o755 : 0o644 });
  }

  // Verify package.json name matches declared bundle name
  const pkgEntry = validated.find((f) => f.rel === 'package.json');
  const pkgJson = JSON.parse(pkgEntry.data.toString('utf8'));
  if (pkgJson.name !== bundle.name) {
    throw new Error(`插件包名不匹配：预期 ${bundle.name}，实际 ${String(pkgJson.name)}`);
  }

  const digest = sha256Hex(Buffer.from(validated.map((v) => `${v.rel}:${sha256Hex(v.data)}`).join('\n'))).slice(0, 10);
  const destDir = path.join(targetRoot, `${safePackageSlug(bundle.name, bundle.version)}-${digest}`);
  const resolvedRoot = path.resolve(targetRoot);
  const resolvedDest = path.resolve(destDir);
  if (!resolvedDest.startsWith(resolvedRoot + path.sep)) {
    throw new Error('插件解包目标路径越界');
  }

  await fs.mkdir(destDir, { recursive: true });
  for (const f of validated) {
    const outPath = path.join(destDir, f.rel);
    const resolvedOut = path.resolve(outPath);
    if (!resolvedOut.startsWith(resolvedDest + path.sep)) {
      throw new Error(`拒绝越界写入: ${f.rel}`);
    }
    await fs.mkdir(path.dirname(resolvedOut), { recursive: true });
    await fs.writeFile(resolvedOut, f.data, { mode: f.mode });
  }

  return destDir;
}

/**
 * Restore plugin bundles safely through `ctx.pluginManager`, recording async rollback
 * callbacks onto `undo`.
 */
export async function applyBundles(ctx, bundles, undo, options = {}) {
  if (!Array.isArray(bundles)) {
    throw new Error('备份中的插件列表格式无效');
  }
  if (!Array.isArray(undo)) {
    throw new Error('undo 必须是数组');
  }
  const warnings = [];
  const pluginManager = getService(ctx, 'pluginManager');
  if (!pluginManager || typeof pluginManager.listBundles !== 'function') {
    warnings.push('当前环境未提供 pluginManager 服务，已跳过插件本体安装与启停。');
    return warnings;
  }

  const dshHome = resolveDshHome(options);
  const unpackRoot = path.join(dshHome, 'vault-packages');
  const approvedBuilds = Array.isArray(options.approvedBuilds) ? options.approvedBuilds : undefined;

  const currentList = await pluginManager.listBundles().catch(() => []);
  const currentByName = new Map((Array.isArray(currentList) ? currentList : []).map((b) => [b.name, b]));

  for (const b of bundles) {
    if (!b || typeof b !== 'object' || !b.name || b.name === SELF_PACKAGE) continue;
    const cur = currentByName.get(b.name);
    const hasFiles = Array.isArray(b.files) && b.files.length > 0;

    if (!cur || !cur.installed) {
      let spec = null;
      let unpackedDir = null;
      if (hasFiles) {
        unpackedDir = await unpackEmbeddedBundle(b, unpackRoot);
        spec = `file:${unpackedDir}`;
      } else if (b.source && !b.isLocal) {
        spec = b.source;
      } else if (cur && cur.availability === 'installation') {
        if (cur.enabled !== Boolean(b.enabled) && typeof pluginManager.setBundleEnabled === 'function') {
          const prevEnabled = Boolean(cur.enabled);
          undo.push(async () => {
            await pluginManager.setBundleEnabled(b.name, prevEnabled);
          });
          const res = await pluginManager.setBundleEnabled(b.name, Boolean(b.enabled));
          if (res?.application === 'restart-required') {
            warnings.push(`内置插件 ${b.name} 的启停变更需要重启 DSH 后生效。`);
          } else if (res?.application === 'failed') {
            throw new Error(`内置插件 ${b.name} 切换状态失败: ${res?.error?.diagnostic || res?.error?.code || 'unknown'}`);
          }
        }
        continue;
      } else {
        warnings.push(`跳过插件 ${b.name}：既无备份包文件也无远程安装来源。`);
        continue;
      }

      if (typeof pluginManager.installBundle !== 'function') {
        warnings.push(`pluginManager 缺少 installBundle 方法，未能安装 ${b.name}`);
        continue;
      }

      undo.push(async () => {
        if (typeof pluginManager.removeBundle === 'function') {
          await pluginManager.removeBundle(b.name).catch(() => {});
        }
      });

      const installOpts = {
        enabled: Boolean(b.enabled),
        ...(approvedBuilds && approvedBuilds.length > 0 ? { approvedBuilds } : {}),
        ...(b.version ? { expected: { name: b.name, version: b.version } } : {}),
      };
      const res = await pluginManager.installBundle(spec, installOpts);
      if (!res || res.application === 'failed' || res.application === 'cancelled') {
        const pending = Array.isArray(res?.pendingBuilds) && res.pendingBuilds.length > 0
          ? `（需要用户批准构建脚本: ${res.pendingBuilds.join(', ')}）`
          : '';
        const errCode = res?.error?.code || 'install-failed';
        const diag = res?.error?.diagnostic || '';
        throw new Error(`安装插件 ${b.name} 失败 [${errCode}]${pending}${diag ? `: ${diag}` : ''}`);
      }
      if (res.application === 'restart-required') {
        warnings.push(`插件 ${b.name} 已安装，需重启 DSH 后生效。`);
      }
      if (Array.isArray(res.warnings)) {
        for (const w of res.warnings) warnings.push(`${b.name}: ${w}`);
      }
      if (unpackedDir) {
        warnings.push(`插件 ${b.name} 已从备份文件解包至 ${unpackedDir}`);
      }
      continue;
    }

    // Already installed: synchronize enabled state only
    if (cur.enabled !== Boolean(b.enabled) && typeof pluginManager.setBundleEnabled === 'function') {
      const prevEnabled = Boolean(cur.enabled);
      undo.push(async () => {
        await pluginManager.setBundleEnabled(b.name, prevEnabled);
      });
      const res = await pluginManager.setBundleEnabled(b.name, Boolean(b.enabled));
      if (res?.application === 'failed') {
        throw new Error(`切换插件 ${b.name} 启用状态失败: ${res?.error?.diagnostic || res?.error?.code || 'unknown'}`);
      }
      if (res?.application === 'restart-required') {
        warnings.push(`插件 ${b.name} 的启停变更需要重启 DSH 后生效。`);
      }
    }
  }

  return warnings;
}
