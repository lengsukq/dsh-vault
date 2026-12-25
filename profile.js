/**
 * DSH profile configuration & static secret capture, preview, and restore.
 *
 * Security invariants:
 * - Captures actual values ONLY for DSH-managed stored credentials (`source === 'file'`)
 *   and `CredentialRecord` entries with `kind === 'api-key'`.
 * - NEVER exports `source === 'env'` (external environment variables), OAuth/device
 *   `kind === 'grant'` records, `dsh-vault/*` credentials, or `dsh-vault` itself.
 * - `preview()` and `summary` NEVER include plaintext secret values.
 * - Every mutation in `applyProfile()` pushes an async rollback function onto `undo`
 *   BEFORE modifying host state, so callers can roll back in reverse order on failure.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const SELF_PACKAGE = 'dsh-vault';
export const SELF_ENTRY_IDS = new Set(['dsh-vault', 'include:dsh-vault']);
export const SELF_CREDENTIAL_PREFIX = 'dsh-vault/';
export const WEBDAV_CREDENTIAL_KEY = 'dsh-vault/webdav';

/**
 * Read a service without requiring it in Cordis' `inject` list.
 * Direct property access on a Cordis context throws unless that service was
 * injected; `ctx.get(name)` is the supported optional-service lookup.
 */
export function getService(ctx, name) {
  if (typeof ctx?.get === 'function') return ctx.get(name);
  return ctx?.[name];
}

// Device-bound or session/pairing entries excluded from cross-device migration.
const EXCLUDED_ROW_IDS = new Set([
  'dsh-vault',
  'include:dsh-vault',
  'remote-connection',
  'include:remote-connection',
  'deepseek-account',
  'include:deepseek-account',
  'deepseek-auth',
  'include:deepseek-auth',
]);

const EXCLUDED_MODULE_NAMES = new Set([
  'dsh-vault',
  '@deepseek-ai/dsh-remote-connection',
  '@deepseek-ai/dsh-deepseek-account',
  '@deepseek-ai/dsh-deepseek-auth',
]);

const REF_KEY_RE = /^(?:apiKeyEnv|apiKeyRef|tokenEnv|tokenRef|secretEnv|secretRef|passwordEnv|authEnv|credentialRef)$/i;
const URL_KEY_RE = /^(?:baseURL|baseUrl|endpoint|url|apiBase|serverUrl)$/i;
const HEADER_KEY_RE = /^(?:headers|extraHeaders|defaultHeaders)$/i;
const ENV_NAME_RE = /^[A-Z][A-Z0-9_]{1,127}$/;

// Known third-party plugins with private storage outside cordis.patch.yml
const KNOWN_PRIVATE_PLUGINS = [
  {
    name: 'dsh-gateway-ctl',
    rowId: 'gateway-ctl',
    label: '远程网关 (dsh-gateway-ctl)',
    reason: '设备配对令牌、已配对设备和网关密码哈希与本机绑定，不会随配置迁移；换设备后请重新配置远程访问。',
    checkPaths: (home) => [path.join(home, '.dsh', 'gateway')],
  },
  {
    name: 'dsh-codex-native',
    rowId: 'dsh-codex-native',
    label: 'Codex Native',
    reason: '本机 Codex OAuth 登录授权与账号状态不会迁移，恢复后请重新登录。',
    checkPaths: (home) => [path.join(home, '.codex')],
  },
  {
    name: 'dsh-llm-antigravity-acp',
    rowId: 'llm-antigravity-acp',
    label: 'Antigravity ACP',
    reason: '模型可见列表与账号配置随 cordis.patch.yml 备份，但本地 CLI 登录态和账号目录需在新设备重新登录。',
    checkPaths: () => [],
  },
  {
    name: 'dsh-grok-search',
    rowId: 'grok-search',
    label: 'Grok Search',
    reason: '插件设置若未通过 DSH 凭据库保存，请核对其私有配置及搜索来源 API Key 是否已重新配置。',
    checkPaths: (home) => [path.join(home, '.dsh', 'grok-search')],
  },
];

function deepClone(value) {
  if (value === null || value === undefined || typeof value !== 'object') return value;
  return structuredClone(value);
}

function stableJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stableJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableJson(value[k])).join(',') + '}';
}

function normalizeRowId(entry) {
  return String(entry?.options?.id ?? entry?.patchId ?? entry?.id ?? '').trim();
}

function normalizePatchId(entry) {
  const raw = String(entry?.patchId ?? entry?.options?.id ?? entry?.id ?? '').trim();
  return raw.startsWith('include:') ? raw.slice('include:'.length) : raw;
}

function isExcludedRow(rowId, patchId, moduleName) {
  if (SELF_ENTRY_IDS.has(rowId) || SELF_ENTRY_IDS.has(patchId)) return true;
  if (EXCLUDED_ROW_IDS.has(rowId) || EXCLUDED_ROW_IDS.has(patchId)) return true;
  if (EXCLUDED_MODULE_NAMES.has(moduleName)) return true;
  return false;
}

function hasLoaderExpr(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (typeof value.__jsExpr === 'string') return true;
  if (Array.isArray(value)) return value.some((v) => hasLoaderExpr(v, seen));
  return Object.values(value).some((v) => hasLoaderExpr(v, seen));
}

function isNonEmptyPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0;
}

/**
 * Walk a config object to collect credential references, base URLs, and inline header keys.
 */
function scanConfigNode(node, prefix, out, schemaRefs = null) {
  if (node === null || node === undefined || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    node.forEach((item, i) => scanConfigNode(item, `${prefix}[${i}]`, out, schemaRefs));
    return;
  }
  for (const [k, v] of Object.entries(node)) {
    const curPath = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'string') {
      const trimmed = v.trim();
      if (trimmed && (REF_KEY_RE.test(k) || (schemaRefs && schemaRefs.has(curPath)))) {
        if (ENV_NAME_RE.test(trimmed) || !trimmed.startsWith('http')) {
          out.refs.push({ ref: trimmed, path: curPath });
        }
      }
      if (trimmed && URL_KEY_RE.test(k) && /^https?:\/\//i.test(trimmed)) {
        out.urls.push({ url: trimmed, path: curPath });
      }
    } else if (HEADER_KEY_RE.test(k) && v && typeof v === 'object' && !Array.isArray(v)) {
      const headerNames = Object.keys(v).filter((hk) => typeof v[hk] === 'string' && v[hk].length > 0);
      if (headerNames.length > 0) {
        out.headerPaths.push({ path: curPath, count: headerNames.length });
      }
    } else if (v && typeof v === 'object') {
      scanConfigNode(v, curPath, out, schemaRefs);
    }
  }
}

/**
 * Collect credential-ref paths declared via `x-cordis.role === 'credential-ref'` in JSON Schema.
 */
function extractSchemaCredentialPaths(schema, prefix = '', out = new Set(), depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 8) return out;
  if (schema['x-cordis'] && schema['x-cordis'].role === 'credential-ref' && prefix) {
    out.add(prefix);
  }
  if (Array.isArray(schema.anyOf)) {
    for (const branch of schema.anyOf) extractSchemaCredentialPaths(branch, prefix, out, depth + 1);
  }
  if (Array.isArray(schema.oneOf)) {
    for (const branch of schema.oneOf) extractSchemaCredentialPaths(branch, prefix, out, depth + 1);
  }
  if (schema.properties && typeof schema.properties === 'object') {
    for (const [k, propSchema] of Object.entries(schema.properties)) {
      const next = prefix ? `${prefix}.${k}` : k;
      extractSchemaCredentialPaths(propSchema, next, out, depth + 1);
    }
  }
  if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
    extractSchemaCredentialPaths(schema.additionalProperties, prefix ? `${prefix}.*` : '*', out, depth + 1);
  }
  return out;
}

function getRowMetadataMap(ctx) {
  const map = new Map();
  const pluginManager = getService(ctx, 'pluginManager');
  if (pluginManager && typeof pluginManager.listPlugins === 'function') {
    // Filled asynchronously by caller when needed
  }
  return map;
}

async function readPluginEnabledMap(ctx) {
  const map = new Map();
  const pm = getService(ctx, 'pluginManager');
  if (!pm || typeof pm.listPlugins !== 'function') return map;
  try {
    const list = await pm.listPlugins();
    if (Array.isArray(list)) {
      for (const item of list) {
        if (item.patchId) map.set(item.patchId, item);
        if (item.id) map.set(item.id, item);
      }
    }
  } catch {
    // Best effort: disabled state falls back to entry metadata
  }
  return map;
}

function collectDefaultRefCandidates(moduleName, override) {
  const refs = [];
  if (moduleName === '@deepseek-ai/dsh-llm-deepseek-api-key') {
    if (!override || !override.apiKeyEnv) {
      refs.push({ ref: 'DEEPSEEK_API_KEY', path: 'apiKeyEnv(default)' });
    }
  }
  return refs;
}

function inspectPrivatePlugins(rows, options = {}) {
  const home = options.homeDir || os.homedir();
  const presentRowIds = new Set(rows.map((r) => r.patchId));
  const presentModules = new Set(rows.map((r) => r.name));
  const report = [];
  for (const def of KNOWN_PRIVATE_PLUGINS) {
    if (!presentRowIds.has(def.rowId) && !presentModules.has(def.name)) continue;
    let hasLocalState = false;
    for (const p of def.checkPaths(home)) {
      try {
        if (fs.existsSync(p)) {
          hasLocalState = true;
          break;
        }
      } catch {
        // Ignore stat error
      }
    }
    report.push({
      name: def.name,
      label: def.label,
      hasLocalState,
      reason: def.reason,
    });
  }
  return report;
}

function getBaseUrlsMap(rows) {
  const map = new Map();
  for (const row of rows) {
    const urls = Array.isArray(row.baseURLs) ? row.baseURLs : [];
    for (const item of urls) {
      map.set(`${row.patchId}:${item.path}`, item.url);
    }
  }
  return map;
}

/**
 * Capture current DSH profile configuration rows, default model, and associated
 * DSH-managed static secrets.
 */
export async function capture(ctx, options = {}) {
  const warnings = [];
  const rows = [];
  const secretMap = new Map(); // ref -> entry
  const records = [];
  const reauthNeeded = [];

  const configEditor = getService(ctx, 'configEditor');
  if (!configEditor || typeof configEditor.configuration !== 'function') {
    warnings.push('当前环境未提供 configEditor 服务，无法读取配置档条目。');
  }

  const pluginMap = await readPluginEnabledMap(ctx);
  const rawConfigs = configEditor && typeof configEditor.configuration === 'function'
    ? configEditor.configuration()
    : [];

  for (const item of rawConfigs) {
    const entry = item?.entry || {};
    const rowId = normalizeRowId(entry);
    const patchId = normalizePatchId(entry);
    const moduleName = String(entry?.options?.name ?? entry?.name ?? '').trim();
    if (!patchId) continue;
    if (isExcludedRow(rowId, patchId, moduleName)) continue;

    const override = item?.override && typeof item.override === 'object' ? deepClone(item.override) : {};
    const inherited = item?.inherited && typeof item.inherited === 'object' ? deepClone(item.inherited) : {};
    const inserted = Boolean(item?.inserted);
    const pluginInfo = pluginMap.get(patchId) || pluginMap.get(rowId);
    const enabled = typeof pluginInfo?.enabled === 'boolean'
      ? pluginInfo.enabled
      : (entry?.options?.disabled !== true && entry?.disabled !== true);

    const hasDynExpr = hasLoaderExpr(override);
    if (hasDynExpr) {
      warnings.push(`插件 ${patchId} 含有 !!js 动态表达式，已以惰性标记保留，请恢复后核对。`);
    }

    const scan = { refs: [], urls: [], headerPaths: [] };
    scanConfigNode(override, '', scan);
    // Also inspect inherited apiKeyEnv if override didn't replace it (e.g., default DEEPSEEK_API_KEY)
    const inheritedScan = { refs: [], urls: [], headerPaths: [] };
    scanConfigNode(inherited, '', inheritedScan);
    for (const r of inheritedScan.refs) {
      if (!scan.refs.some((x) => x.path === r.path)) scan.refs.push(r);
    }
    for (const r of collectDefaultRefCandidates(moduleName, override)) {
      if (!scan.refs.some((x) => x.ref === r.ref)) scan.refs.push(r);
    }

    // Track ref -> owner association
    for (const r of scan.refs) {
      const owner = `${patchId}:${r.path}`;
      if (!secretMap.has(r.ref)) {
        secretMap.set(r.ref, {
          id: `ref:${r.ref}`,
          kind: 'ref',
          ref: r.ref,
          owners: [owner],
          shared: false,
          status: 'unreadable',
        });
      } else {
        const rec = secretMap.get(r.ref);
        if (!rec.owners.includes(owner)) rec.owners.push(owner);
        rec.shared = rec.owners.length > 1;
      }
    }

    // Capture rows that have explicit override, are user-inserted, or are disabled/model/mcp rows
    const shouldKeepRow = isNonEmptyPlainObject(override)
      || inserted
      || enabled === false
      || moduleName.includes('llm-')
      || moduleName.includes('mcp')
      || scan.refs.length > 0
      || scan.headerPaths.length > 0;

    if (!shouldKeepRow) continue;

    rows.push({
      id: rowId || patchId,
      patchId,
      name: moduleName,
      enabled,
      inserted,
      override,
      hasDynamicExpr: hasDynExpr,
      secretRefs: scan.refs.map((r) => r.ref),
      baseURLs: scan.urls,
      inlineHeaderCount: scan.headerPaths.reduce((sum, h) => sum + h.count, 0),
    });
  }

  // Resolve ONLY the credential refs referenced by captured rows
  const credentials = getService(ctx, 'credentials');
  const secrets = [];
  if (credentials && typeof credentials.resolve === 'function') {
    for (const entry of secretMap.values()) {
      try {
        const resolved = await credentials.resolve(entry.ref);
        if (!resolved || !resolved.value) {
          // Check describe if available to distinguish unconfigured vs unreadable
          const info = typeof credentials.describe === 'function'
            ? await credentials.describe(entry.ref).catch(() => null)
            : null;
          if (!info || !info.configured) {
            secrets.push({
              ...entry,
              status: 'missing',
              reason: '当前未保存该引用对应的密钥值',
            });
          } else {
            secrets.push({
              ...entry,
              status: 'unreadable',
              reason: '凭据已配置但无法读取明文值',
            });
            warnings.push(`密钥引用 ${entry.ref}（${entry.owners.join(', ')}）已配置但未能读取明文，未计入完整备份。`);
          }
          continue;
        }
        // Only export actual values from DSH's provider-managed writable file store
        if (resolved.source === 'file') {
          secrets.push({
            ...entry,
            value: resolved.value,
            source: resolved.source,
            status: 'included',
          });
        } else {
          secrets.push({
            ...entry,
            source: resolved.source || 'env',
            status: 'env-only',
            reason: `来自外部环境 (${resolved.source || 'env'})，仅保留引用，不导出环境变量值`,
          });
          warnings.push(`密钥引用 ${entry.ref} 来自环境变量 (${resolved.source || 'env'})，未导出实际值。`);
        }
      } catch {
        secrets.push({
          ...entry,
          status: 'unreadable',
          reason: '读取凭据服务失败',
        });
        warnings.push(`密钥引用 ${entry.ref} 读取失败，未包含实际值。`);
      }
    }

    // Enumerate CredentialRecords: export ONLY kind === 'api-key', exclude dsh-vault/* and grants
    if (typeof credentials.listRecords === 'function' && typeof credentials.readRecord === 'function') {
      try {
        const list = await credentials.listRecords();
        for (const item of (Array.isArray(list) ? list : [])) {
          const key = String(item?.key || '').trim();
          if (!key) continue;
          if (key.startsWith(SELF_CREDENTIAL_PREFIX) || key === WEBDAV_CREDENTIAL_KEY) continue;
          if (item.kind === 'grant') {
            reauthNeeded.push({
              key,
              kind: 'grant',
              reason: 'OAuth / 登录授权与设备绑定，不随备份迁移，请在新设备重新登录授权。',
            });
            continue;
          }
          if (item.kind !== 'api-key') {
            reauthNeeded.push({
              key,
              kind: String(item.kind || 'unknown'),
              reason: '不支持自动迁移的凭据记录类型。',
            });
            continue;
          }
          try {
            const record = await credentials.readRecord(key);
            if (!record || record.kind !== 'api-key') {
              secrets.push({
                id: `record:${key}`,
                kind: 'api-key-record',
                key,
                owners: [key],
                shared: false,
                status: 'unreadable',
                reason: '未能读取 api-key 记录内容',
              });
              warnings.push(`凭据记录 ${key} 未能读取，未包含实际值。`);
              continue;
            }
            const hasKey = typeof record.key === 'string' && record.key.length > 0;
            const hasEnv = record.env && typeof record.env === 'object' && Object.keys(record.env).length > 0;
            if (!hasKey && !hasEnv) continue;
            secrets.push({
              id: `record:${key}`,
              kind: 'api-key-record',
              key,
              ...(hasKey ? { value: record.key } : {}),
              ...(hasEnv ? { env: deepClone(record.env) } : {}),
              owners: [key],
              shared: false,
              status: 'included',
            });
          } catch {
            secrets.push({
              id: `record:${key}`,
              kind: 'api-key-record',
              key,
              owners: [key],
              shared: false,
              status: 'unreadable',
              reason: '读取 api-key 记录异常',
            });
            warnings.push(`凭据记录 ${key} 读取失败，未包含实际值。`);
          }
        }
      } catch {
        warnings.push('无法枚举凭据记录列表 (credentials.listRecords)，部分插件 API Key 可能未纳入备份。');
      }
    }
  } else if (secretMap.size > 0) {
    for (const entry of secretMap.values()) {
      secrets.push({
        ...entry,
        status: 'unreadable',
        reason: '当前环境未提供 credentials 服务',
      });
    }
    warnings.push('当前环境未提供 credentials 服务，未能读取已保存的密钥值。');
  }

  // Default model selection
  let defaultModel = null;
  const defaultModelSvc = getService(ctx, 'agentDefaultModel');
  if (defaultModelSvc && typeof defaultModelSvc.currentSelection === 'function') {
    try {
      const sel = defaultModelSvc.currentSelection();
      if (sel && typeof sel === 'object') {
        defaultModel = deepClone(sel);
      }
    } catch {
      warnings.push('未能读取当前默认模型选择。');
    }
  }

  const pluginPrivate = inspectPrivatePlugins(rows, options);
  for (const pp of pluginPrivate) {
    if (pp.hasLocalState) {
      warnings.push(`${pp.label}：${pp.reason}`);
    }
  }

  const summary = {
    rowCount: rows.length,
    modelProviderCount: countModelProviders(rows),
    includedSecretCount: secrets.filter((s) => s.status === 'included').length,
    envOnlySecretCount: secrets.filter((s) => s.status === 'env-only').length,
    unreadableSecretCount: secrets.filter((s) => s.status === 'unreadable').length,
    missingSecretCount: secrets.filter((s) => s.status === 'missing').length,
    reauthCount: reauthNeeded.length,
    hasDefaultModel: Boolean(defaultModel?.provider && defaultModel?.model),
  };

  return {
    rows,
    secrets,
    records,
    defaultModel,
    reauthNeeded,
    pluginPrivate,
    warnings,
    summary,
  };
}

function countModelProviders(rows) {
  let count = 0;
  for (const row of rows) {
    if (row.patchId === 'llm-pi-ai' && row.override?.providers && typeof row.override.providers === 'object') {
      count += Object.keys(row.override.providers).length;
    } else if (row.name && row.name.includes('llm-') && row.patchId !== 'llm-pi-ai') {
      count += 1;
    }
  }
  return count;
}

/**
 * Redact a captured profile summary for safe display in UI or logs (never includes plaintext secrets).
 */
export function summarizeProfileForUi(profile) {
  const safeSecrets = (Array.isArray(profile?.secrets) ? profile.secrets : []).map((s) => ({
    id: s.id,
    kind: s.kind,
    ref: s.ref || null,
    key: s.key || null,
    owners: Array.isArray(s.owners) ? s.owners : [],
    shared: Boolean(s.shared),
    status: s.status,
    source: s.source || null,
    reason: s.reason || null,
  }));
  return {
    rowCount: Array.isArray(profile?.rows) ? profile.rows.length : 0,
    modelProviderCount: countModelProviders(Array.isArray(profile?.rows) ? profile.rows : []),
    defaultModel: profile?.defaultModel ? {
      provider: profile.defaultModel.provider || null,
      model: profile.defaultModel.model || null,
      ...(profile.defaultModel.reasoningEffort ? { reasoningEffort: profile.defaultModel.reasoningEffort } : {}),
    } : null,
    secrets: safeSecrets,
    secretSummary: {
      included: safeSecrets.filter((s) => s.status === 'included').length,
      envOnly: safeSecrets.filter((s) => s.status === 'env-only').length,
      unreadable: safeSecrets.filter((s) => s.status === 'unreadable').length,
      missing: safeSecrets.filter((s) => s.status === 'missing').length,
      reauthNeeded: Array.isArray(profile?.reauthNeeded) ? profile.reauthNeeded.length : 0,
    },
    reauthNeeded: Array.isArray(profile?.reauthNeeded) ? profile.reauthNeeded : [],
    pluginPrivate: Array.isArray(profile?.pluginPrivate) ? profile.pluginPrivate : [],
    warnings: Array.isArray(profile?.warnings) ? profile.warnings : [],
  };
}

/**
 * Preview restoring a profile snapshot against the current host without mutating anything.
 * Never outputs plaintext secret values.
 */
export async function preview(ctx, profile) {
  const changes = [];
  const warnings = [];
  const endpointChanges = [];
  const sharedRefs = [];
  const rowsToAdd = [];
  const rowsToUpdate = [];
  const rowsToKeep = [];

  if (!profile || typeof profile !== 'object' || !Array.isArray(profile.rows)) {
    throw new Error('备份中的配置数据格式无效');
  }

  const configEditor = getService(ctx, 'configEditor');
  const currentConfigs = configEditor && typeof configEditor.configuration === 'function'
    ? configEditor.configuration()
    : [];
  const currentByPatchId = new Map();
  for (const item of currentConfigs) {
    const pid = normalizePatchId(item?.entry);
    if (pid) currentByPatchId.set(pid, item);
  }

  const recordEndpointChanges = (patchId, oldOverride, newOverride) => {
    const oldScan = { refs: [], urls: [], headerPaths: [] };
    const newScan = { refs: [], urls: [], headerPaths: [] };
    scanConfigNode(oldOverride, '', oldScan);
    scanConfigNode(newOverride, '', newScan);
    const oldUrlMap = new Map(oldScan.urls.map((u) => [u.path, u.url]));
    for (const u of newScan.urls) {
      const prev = oldUrlMap.get(u.path);
      if (prev === u.url) continue;
      const msg = prev === undefined
        ? `${patchId}.${u.path}: 新增端点 ${u.url}（请确认密钥发送目标安全）`
        : `${patchId}.${u.path}: 端点从 ${prev} 变更为 ${u.url}（请确认密钥发送目标安全）`;
      endpointChanges.push(msg);
      warnings.push(`⚠️ ${msg}`);
    }
  };

  const incomingIds = new Set();
  for (const row of profile.rows) {
    if (!row || typeof row !== 'object') continue;
    const patchId = String(row.patchId || '').trim();
    const moduleName = String(row.name || '').trim();
    if (!patchId || isExcludedRow(row.id, patchId, moduleName)) {
      warnings.push(`已自动跳过排除项或本机绑定项: ${patchId || 'unknown'}`);
      continue;
    }
    incomingIds.add(patchId);
    const existing = currentByPatchId.get(patchId);
    if (!existing) {
      if (row.inserted) {
        rowsToAdd.push(patchId);
        changes.push(`新增配置项: ${patchId}${moduleName ? ` (${moduleName})` : ''}`);
        recordEndpointChanges(
          patchId,
          {},
          row.override && typeof row.override === 'object' ? row.override : {},
        );
      } else {
        warnings.push(`本机缺少内置/插件行 ${patchId}，若对应插件未安装，恢复配置时可能会跳过。`);
      }
      continue;
    }

    const oldOverride = existing.override && typeof existing.override === 'object' ? existing.override : {};
    const newOverride = row.override && typeof row.override === 'object' ? row.override : {};
    if (stableJson(oldOverride) !== stableJson(newOverride)) {
      rowsToUpdate.push(patchId);
      changes.push(`更新配置项: ${patchId}`);

      // Detect endpoint/baseURL changes on rows that carry credential references
      recordEndpointChanges(patchId, oldOverride, newOverride);
    }
  }

  for (const pid of currentByPatchId.keys()) {
    if (!incomingIds.has(pid) && !isExcludedRow(pid, pid, '')) {
      rowsToKeep.push(pid);
    }
  }

  const incomingSecrets = Array.isArray(profile.secrets) ? profile.secrets : [];
  const secretSummary = {
    included: 0,
    envOnly: 0,
    unreadable: 0,
    missing: 0,
    reauthNeeded: Array.isArray(profile.reauthNeeded) ? profile.reauthNeeded.length : 0,
  };
  for (const s of incomingSecrets) {
    if (!s || typeof s !== 'object') continue;
    if (s.status === 'included') {
      secretSummary.included++;
      const label = s.kind === 'ref' ? `密钥引用 ${s.ref}` : `凭据记录 ${s.key}`;
      changes.push(`恢复${label}（归属: ${(s.owners || []).join(', ') || '未知'}）`);
      if (s.shared || (Array.isArray(s.owners) && s.owners.length > 1)) {
        sharedRefs.push(`${s.ref || s.key}: ${(s.owners || []).join(', ')}`);
        warnings.push(`共用凭据 ${s.ref || s.key} 会同时影响: ${(s.owners || []).join(', ')}`);
      }
    } else if (s.status === 'env-only') {
      secretSummary.envOnly++;
      warnings.push(`外部环境变量引用 ${s.ref} 不含明文值，请确认目标设备已配置该环境变量。`);
    } else if (s.status === 'unreadable') {
      secretSummary.unreadable++;
      warnings.push(`备份时未能读取 ${s.ref || s.key}，恢复后需手工补填。`);
    } else if (s.status === 'missing') {
      secretSummary.missing++;
    }
  }

  if (profile.defaultModel?.provider && profile.defaultModel?.model) {
    changes.push(`恢复默认模型: ${profile.defaultModel.provider} / ${profile.defaultModel.model}`);
  }

  for (const r of (Array.isArray(profile.reauthNeeded) ? profile.reauthNeeded : [])) {
    warnings.push(`需重新授权: ${r.key} (${r.reason || '登录授权不迁移'})`);
  }

  return {
    changes,
    warnings,
    endpointChanges,
    sharedRefs,
    secretSummary,
    rowsToAdd,
    rowsToUpdate,
    rowsToKeepCount: rowsToKeep.length,
  };
}

/**
 * Apply profile configuration & static secrets with full rollback registration onto `undo`.
 * Preserves local-only rows and never touches `dsh-vault` or `dsh-vault/webdav`.
 *
 * @param {any} ctx
 * @param {object} profile
 * @param {Array<() => Promise<void>>} undo
 * @param {{ allowEndpointChange?: boolean }} [options]
 * @returns {Promise<string[]>} warnings
 */
export async function applyProfile(ctx, profile, undo, options = {}) {
  if (!profile || typeof profile !== 'object' || !Array.isArray(profile.rows)) {
    throw new Error('备份中的配置数据格式无效');
  }
  if (!Array.isArray(undo)) {
    throw new Error('undo 必须是数组');
  }
  const warnings = [];
  const checkPreview = await preview(ctx, profile);
  if (checkPreview.endpointChanges.length > 0 && !options.allowEndpointChange) {
    throw new Error(`检测到端点地址变更可能影响密钥发送目标，请勾选确认后重试：${checkPreview.endpointChanges.join('；')}`);
  }

  const configEditor = getService(ctx, 'configEditor');
  const credentials = getService(ctx, 'credentials');
  const defaultModelSvc = getService(ctx, 'agentDefaultModel');

  // 1. Restore configuration rows via configEditor
  if (configEditor && typeof configEditor.configuration === 'function') {
    const findConfigItem = (patchId) => configEditor.configuration().find((c) => normalizePatchId(c.entry) === patchId);

    for (const row of profile.rows) {
      if (!row || typeof row !== 'object') continue;
      const patchId = String(row.patchId || '').trim();
      const moduleName = String(row.name || '').trim();
      if (!patchId || isExcludedRow(row.id, patchId, moduleName)) continue;

      const nextOverride = row.override && typeof row.override === 'object' ? deepClone(row.override) : {};
      const existing = findConfigItem(patchId);

      if (!existing) {
        if (row.inserted && moduleName && typeof configEditor.insert === 'function') {
          undo.push(async () => {
            const added = findConfigItem(patchId);
            if (added && typeof configEditor.remove === 'function') {
              await configEditor.remove(added.entry);
            }
          });
          await configEditor.insert({
            id: patchId,
            name: moduleName,
            config: nextOverride,
          });
        } else {
          warnings.push(`跳过缺失的配置项 ${patchId}（目标环境尚未提供该插件或行）`);
        }
        continue;
      }

      const prevOverride = existing.override && typeof existing.override === 'object'
        ? deepClone(existing.override)
        : {};
      if (stableJson(prevOverride) === stableJson(nextOverride)) continue;

      // Register rollback BEFORE mutating
      undo.push(async () => {
        const cur = findConfigItem(patchId);
        if (!cur) return;
        const restoreFn = typeof configEditor.editRow === 'function' ? configEditor.editRow : configEditor.edit;
        if (typeof restoreFn === 'function') {
          await restoreFn.call(configEditor, cur.entry, () => deepClone(prevOverride));
        }
      });

      const writeFn = typeof configEditor.editRow === 'function' ? configEditor.editRow : configEditor.edit;
      if (typeof writeFn !== 'function') {
        warnings.push(`configEditor 缺少 editRow/edit 方法，无法恢复 ${patchId}`);
        continue;
      }
      await writeFn.call(configEditor, existing.entry, () => deepClone(nextOverride));
    }
  } else {
    warnings.push('当前环境未提供 configEditor，已跳过配置项写入。');
  }

  // 2. Restore DSH-managed static secrets (actual values)
  const secrets = Array.isArray(profile.secrets) ? profile.secrets : [];
  if (secrets.length > 0 && credentials) {
    for (const secret of secrets) {
      if (!secret || typeof secret !== 'object') continue;
      if (secret.status !== 'included') {
        if (secret.status === 'env-only') {
          warnings.push(`环境变量引用 ${secret.ref} 未含值，请确认新设备已配置。`);
        } else if (secret.status === 'unreadable') {
          warnings.push(`未恢复 ${secret.ref || secret.key}：备份时未能读取明文。`);
        }
        continue;
      }

      if (secret.kind === 'ref') {
        const ref = String(secret.ref || '').trim();
        const value = typeof secret.value === 'string' ? secret.value : '';
        if (!ref || !value) continue;
        if (typeof credentials.set !== 'function') {
          warnings.push(`credentials 缺少 set 方法，未能恢复引用 ${ref}`);
          continue;
        }
        // Snapshot prior file-stored value for rollback
        let hadPrevFileValue = false;
        let prevFileValue = null;
        if (typeof credentials.resolve === 'function') {
          try {
            const cur = await credentials.resolve(ref);
            if (cur && cur.source === 'file' && typeof cur.value === 'string') {
              hadPrevFileValue = true;
              prevFileValue = cur.value;
            }
          } catch {
            // Treat as absent
          }
        }
        undo.push(async () => {
          if (hadPrevFileValue && prevFileValue !== null) {
            await credentials.set(ref, prevFileValue);
          } else if (typeof credentials.unset === 'function') {
            await credentials.unset(ref);
          }
        });
        await credentials.set(ref, value);
      } else if (secret.kind === 'api-key-record') {
        const key = String(secret.key || '').trim();
        if (!key || key.startsWith(SELF_CREDENTIAL_PREFIX) || key === WEBDAV_CREDENTIAL_KEY) continue;
        if (typeof credentials.modifyRecord !== 'function') {
          warnings.push(`credentials 缺少 modifyRecord 方法，未能恢复凭据记录 ${key}`);
          continue;
        }
        const nextRecord = {
          kind: 'api-key',
          ...(typeof secret.value === 'string' && secret.value.length > 0 ? { key: secret.value } : {}),
          ...(secret.env && typeof secret.env === 'object' ? { env: deepClone(secret.env) } : {}),
        };
        let prevRecord;
        if (typeof credentials.readRecord === 'function') {
          try {
            prevRecord = await credentials.readRecord(key);
          } catch {
            prevRecord = undefined;
          }
        }
        undo.push(async () => {
          if (prevRecord !== undefined) {
            await credentials.modifyRecord(key, async () => deepClone(prevRecord));
          } else if (typeof credentials.deleteRecord === 'function') {
            await credentials.deleteRecord(key);
          }
        });
        await credentials.modifyRecord(key, async () => deepClone(nextRecord));
      }
    }
  } else if (secrets.some((s) => s && s.status === 'included')) {
    warnings.push('当前环境未提供 credentials 服务，未能恢复已备份的密钥值。');
  }

  // 3. Restore default model selection
  if (profile.defaultModel?.provider && profile.defaultModel?.model && defaultModelSvc) {
    try {
      const prevSel = typeof defaultModelSvc.currentSelection === 'function'
        ? defaultModelSvc.currentSelection()
        : null;
      if (typeof defaultModelSvc.saveSelection === 'function') {
        undo.push(async () => {
          if (prevSel && prevSel.provider && prevSel.model) {
            await defaultModelSvc.saveSelection(deepClone(prevSel));
          }
        });
        await defaultModelSvc.saveSelection(deepClone(profile.defaultModel));
        // Verify restored default model
        const after = typeof defaultModelSvc.currentSelection === 'function'
          ? defaultModelSvc.currentSelection()
          : null;
        if (
          !after
          || after.provider !== profile.defaultModel.provider
          || after.model !== profile.defaultModel.model
        ) {
          warnings.push('默认模型已提交保存，但回读结果不一致，请检查目标模型提供商是否已启用。');
        }
      }
    } catch (err) {
      warnings.push(`默认模型恢复失败: ${(err && err.message) || String(err)}`);
    }
  }

  for (const r of (Array.isArray(profile.reauthNeeded) ? profile.reauthNeeded : [])) {
    warnings.push(`需重新授权: ${r.key}`);
  }

  return warnings;
}
