import test from 'node:test';
import assert from 'node:assert/strict';
import { capture, preview, applyProfile, WEBDAV_CREDENTIAL_KEY } from '../profile.js';

function createMockProfileCtx({ rows = [], fileCreds = {}, envCreds = {}, records = {}, defaultModel = null } = {}) {
  const rowStore = rows.map((r) => ({
    entry: { id: r.id, patchId: r.patchId, options: { id: r.patchId, name: r.name, disabled: r.enabled === false } },
    inherited: r.inherited || {},
    override: r.override || {},
    inserted: Boolean(r.inserted),
  }));
  const fileMap = new Map(Object.entries(fileCreds));
  const envMap = new Map(Object.entries(envCreds));
  const recordMap = new Map(Object.entries(records));
  let curDefaultModel = defaultModel ? structuredClone(defaultModel) : null;

  return {
    rowStore,
    fileMap,
    recordMap,
    configEditor: {
      configuration: () => rowStore.map((item) => ({
        entry: item.entry,
        inherited: structuredClone(item.inherited),
        override: structuredClone(item.override),
        inserted: item.inserted,
      })),
      async editRow(entry, change) {
        const idx = rowStore.findIndex((r) => r.entry.patchId === entry.patchId);
        if (idx < 0) throw new Error(`missing entry ${entry.patchId}`);
        rowStore[idx].override = structuredClone(change(structuredClone(rowStore[idx].override), structuredClone(rowStore[idx].inherited)));
      },
      async insert(row) {
        rowStore.push({
          entry: { id: `include:${row.id}`, patchId: row.id, options: { id: row.id, name: row.name } },
          inherited: {},
          override: structuredClone(row.config || {}),
          inserted: true,
        });
      },
      async remove(entry) {
        const idx = rowStore.findIndex((r) => r.entry.patchId === entry.patchId);
        if (idx >= 0) rowStore.splice(idx, 1);
      },
    },
    credentials: {
      async resolve(ref) {
        if (fileMap.has(ref)) return { value: fileMap.get(ref), source: 'file' };
        if (envMap.has(ref)) return { value: envMap.get(ref), source: 'env' };
        return undefined;
      },
      async describe(ref) {
        if (fileMap.has(ref)) return { configured: true, source: 'file', writable: true };
        if (envMap.has(ref)) return { configured: true, source: 'env', writable: false };
        return { configured: false, writable: true };
      },
      async set(ref, value) {
        fileMap.set(ref, value);
      },
      async unset(ref) {
        fileMap.delete(ref);
      },
      async listRecords() {
        return Array.from(recordMap.entries()).map(([key, rec]) => ({ key, kind: rec.kind }));
      },
      async readRecord(key) {
        return recordMap.has(key) ? structuredClone(recordMap.get(key)) : undefined;
      },
      async modifyRecord(key, mutate) {
        const cur = recordMap.has(key) ? structuredClone(recordMap.get(key)) : undefined;
        const next = await mutate(cur);
        if (next !== undefined) recordMap.set(key, structuredClone(next));
        return next;
      },
      async deleteRecord(key) {
        recordMap.delete(key);
      },
    },
    pluginManager: {
      async listPlugins() {
        return rowStore.map((r) => ({
          id: r.entry.id,
          patchId: r.entry.patchId,
          enabled: r.entry.options.disabled !== true,
        }));
      },
    },
    agentDefaultModel: {
      currentSelection: () => (curDefaultModel ? structuredClone(curDefaultModel) : null),
      async saveSelection(next) {
        curDefaultModel = structuredClone(next);
      },
    },
  };
}

test('capture exports file-stored secrets and api-key records, excludes env, grants, and self', async () => {
  const ctx = createMockProfileCtx({
    rows: [
      {
        id: 'include:llm-pi-ai',
        patchId: 'llm-pi-ai',
        name: '@deepseek-ai/dsh-llm-pi-ai',
        override: {
          providers: {
            customA: { apiKeyEnv: 'CUSTOM_A_KEY', baseURL: 'https://a.example/v1', api: 'openai-completions' },
            customB: { apiKeyEnv: 'CUSTOM_A_KEY', baseURL: 'https://b.example/v1', api: 'openai-completions' },
            envOnly: { apiKeyEnv: 'HOST_ENV_SECRET', baseURL: 'https://c.example/v1', api: 'openai-completions' },
          },
        },
      },
      { id: 'include:dsh-vault', patchId: 'dsh-vault', name: 'dsh-vault', override: { url: 'x' } },
      { id: 'include:remote-connection', patchId: 'remote-connection', name: '@deepseek-ai/dsh-remote-connection', override: { token: 'device-pair' } },
    ],
    fileCreds: { CUSTOM_A_KEY: 'sk-sim-file-value-111' },
    envCreds: { HOST_ENV_SECRET: 'sk-must-not-export-env' },
    records: {
      [WEBDAV_CREDENTIAL_KEY]: { kind: 'api-key', key: 'webdav-pw-must-not-export' },
      'grok-search/api': { kind: 'api-key', key: 'sk-sim-plugin-key-222' },
      'codex/oauth': { kind: 'grant', payload: { refreshToken: 'must-not-export-grant' } },
    },
    defaultModel: { provider: 'customA', model: 'gpt-sim-1' },
  });

  const snap = await capture(ctx);
  assert.equal(snap.rows.length, 1, 'dsh-vault and remote-connection must be excluded');
  const raw = JSON.stringify(snap);
  assert.ok(raw.includes('sk-sim-file-value-111'));
  assert.ok(raw.includes('sk-sim-plugin-key-222'));
  assert.ok(!raw.includes('sk-must-not-export-env'));
  assert.ok(!raw.includes('webdav-pw-must-not-export'));
  assert.ok(!raw.includes('must-not-export-grant'));

  const shared = snap.secrets.find((s) => s.ref === 'CUSTOM_A_KEY');
  assert.equal(shared.status, 'included');
  assert.equal(shared.shared, true);
  assert.equal(shared.owners.length, 2);

  const envOnly = snap.secrets.find((s) => s.ref === 'HOST_ENV_SECRET');
  assert.equal(envOnly.status, 'env-only');
  assert.equal(envOnly.value, undefined);

  assert.equal(snap.reauthNeeded.length, 1);
  assert.equal(snap.reauthNeeded[0].key, 'codex/oauth');
});

test('preview detects endpoint changes without leaking secrets; applyProfile enforces gate and rolls back', async () => {
  const sourceCtx = createMockProfileCtx({
    rows: [
      {
        id: 'include:llm-pi-ai',
        patchId: 'llm-pi-ai',
        name: '@deepseek-ai/dsh-llm-pi-ai',
        override: {
          providers: {
            customA: { apiKeyEnv: 'CUSTOM_A_KEY', baseURL: 'https://new-endpoint.example/v1' },
          },
        },
      },
    ],
    fileCreds: { CUSTOM_A_KEY: 'sk-sim-secret-alpha' },
    defaultModel: { provider: 'customA', model: 'm1' },
  });

  const targetCtx = createMockProfileCtx({
    rows: [
      {
        id: 'include:llm-pi-ai',
        patchId: 'llm-pi-ai',
        name: '@deepseek-ai/dsh-llm-pi-ai',
        override: {
          providers: {
            customA: { apiKeyEnv: 'CUSTOM_A_KEY', baseURL: 'https://old-endpoint.example/v1' },
          },
        },
      },
      {
        id: 'include:local-only',
        patchId: 'local-only',
        name: 'local-only-plugin',
        inserted: true,
        override: { flag: true },
      },
    ],
    fileCreds: { CUSTOM_A_KEY: 'sk-old-target-key' },
    defaultModel: { provider: 'local', model: 'm0' },
  });

  const snap = await capture(sourceCtx);
  const diff = await preview(targetCtx, snap);
  assert.equal(diff.endpointChanges.length, 1);
  assert.ok(!JSON.stringify(diff).includes('sk-sim-secret-alpha'), 'preview must never leak plaintext');

  // Blocked without allowEndpointChange
  const undoBlocked = [];
  await assert.rejects(() => applyProfile(targetCtx, snap, undoBlocked), /端点地址变更/);
  assert.equal(targetCtx.fileMap.get('CUSTOM_A_KEY'), 'sk-old-target-key');

  // Apply with confirmation succeeds and keeps local-only row
  const undo = [];
  await applyProfile(targetCtx, snap, undo, { allowEndpointChange: true });
  assert.equal(targetCtx.fileMap.get('CUSTOM_A_KEY'), 'sk-sim-secret-alpha');
  assert.ok(targetCtx.rowStore.some((r) => r.entry.patchId === 'local-only'));
  assert.equal(targetCtx.agentDefaultModel.currentSelection().provider, 'customA');

  // Executing undo restores prior state cleanly
  for (let i = undo.length - 1; i >= 0; i--) await undo[i]();
  assert.equal(targetCtx.fileMap.get('CUSTOM_A_KEY'), 'sk-old-target-key');
  assert.equal(targetCtx.agentDefaultModel.currentSelection().provider, 'local');
  assert.equal(
    targetCtx.rowStore.find((r) => r.entry.patchId === 'llm-pi-ai').override.providers.customA.baseURL,
    'https://old-endpoint.example/v1',
  );
});

test('capture and applyProfile read optional services through ctx.get without direct Cordis access', async () => {
  function withGetOnly(ctx, blockedNames) {
    ctx.get = (name) => ctx[name];
    return new Proxy(ctx, {
      get(target, prop, receiver) {
        if (blockedNames.includes(prop)) {
          throw new Error(`cannot get property "${String(prop)}" without inject`);
        }
        return Reflect.get(target, prop, receiver);
      },
    });
  }

  const source = withGetOnly(createMockProfileCtx({
    rows: [{
      id: 'include:llm-pi-ai',
      patchId: 'llm-pi-ai',
      name: '@deepseek-ai/dsh-llm-pi-ai',
      override: { providers: { customA: { apiKeyEnv: 'CUSTOM_A_KEY' } } },
    }],
    fileCreds: { CUSTOM_A_KEY: 'sk-source' },
    defaultModel: { provider: 'customA', model: 'm1' },
  }), ['agentDefaultModel']);

  const snap = await capture(source);
  assert.deepEqual(snap.defaultModel, { provider: 'customA', model: 'm1' });

  const target = withGetOnly(createMockProfileCtx({
    rows: [{
      id: 'include:llm-pi-ai',
      patchId: 'llm-pi-ai',
      name: '@deepseek-ai/dsh-llm-pi-ai',
      override: {},
    }],
    defaultModel: { provider: 'local', model: 'm0' },
  }), ['agentDefaultModel']);

  const undo = [];
  await applyProfile(target, snap, undo);
  assert.equal(target.get('agentDefaultModel').currentSelection().provider, 'customA');
  for (let i = undo.length - 1; i >= 0; i--) await undo[i]();
  assert.equal(target.get('agentDefaultModel').currentSelection().provider, 'local');
});

test('preview requires explicit confirmation for a new config row with an endpoint', async () => {
  const target = createMockProfileCtx({ rows: [] });
  const profile = {
    rows: [{
      id: 'include:new-endpoint-plugin',
      patchId: 'new-endpoint-plugin',
      name: 'new-endpoint-plugin',
      inserted: true,
      override: { apiBase: 'https://new-endpoint.example/v1' },
    }],
    secrets: [],
    defaultModel: null,
  };
  const diff = await preview(target, profile);
  assert.ok(diff.endpointChanges.some(message => message.includes('新增端点')));
  await assert.rejects(() => applyProfile(target, profile, []), /端点地址变更/);
});
