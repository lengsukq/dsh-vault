import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createVaultService } from '../vault-service.js';

/**
 * Start a minimal in-process WebDAV server supporting PROPFIND, MKCOL, PUT, GET, MOVE, DELETE.
 */
async function startMockWebDav() {
  const files = new Map(); // pathname -> Buffer
  const dirs = new Set(['/']);

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const auth = req.headers.authorization || '';
    const expectedAuth = 'Basic ' + Buffer.from('davuser:davpass').toString('base64');
    if (auth !== expectedAuth) {
      res.writeHead(401).end('Unauthorized');
      return;
    }

    const p = decodeURIComponent(u.pathname);
    const normDir = p.endsWith('/') ? p : p + '/';

    if (req.method === 'PROPFIND') {
      if (dirs.has(normDir)) {
        const prefix = normDir;
        const rows = [];
        for (const [fp, buf] of files.entries()) {
          if (fp.startsWith(prefix) && !fp.slice(prefix.length).includes('/')) {
            rows.push(`<d:response><d:href>${fp}</d:href><d:propstat><d:prop><d:getcontentlength>${buf.length}</d:getcontentlength><d:getlastmodified>${new Date().toUTCString()}</d:getlastmodified></d:prop></d:propstat></d:response>`);
          }
        }
        const xml = `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">${rows.join('')}</d:multistatus>`;
        res.writeHead(207, { 'Content-Type': 'application/xml' }).end(xml);
      } else {
        res.writeHead(404).end();
      }
      return;
    }
    if (req.method === 'MKCOL') {
      dirs.add(normDir);
      res.writeHead(201).end();
      return;
    }
    if (req.method === 'PUT') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      files.set(p, Buffer.concat(chunks));
      res.writeHead(201).end();
      return;
    }
    if (req.method === 'GET') {
      if (!files.has(p)) {
        res.writeHead(404).end();
        return;
      }
      const data = files.get(p);
      res.writeHead(200, { 'Content-Length': data.length }).end(data);
      return;
    }
    if (req.method === 'MOVE') {
      const destHeader = req.headers.destination || '';
      const dest = decodeURIComponent(new URL(destHeader).pathname);
      if (!files.has(p)) {
        res.writeHead(404).end();
        return;
      }
      files.set(dest, files.get(p));
      files.delete(p);
      res.writeHead(201).end();
      return;
    }
    if (req.method === 'DELETE') {
      files.delete(p);
      res.writeHead(204).end();
      return;
    }
    res.writeHead(405).end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    files,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

/**
 * Start a mock LLM API server validating the migrated Bearer API key.
 */
async function startMockLlm(expectedApiKey) {
  const server = http.createServer((req, res) => {
    if (req.headers.authorization === `Bearer ${expectedApiKey}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, model: 'sim-model' }));
    } else {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid key' }));
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/v1`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function createHostCtx(state) {
  return {
    configEditor: {
      configuration: () => state.rows.map((r) => ({
        entry: r.entry,
        inherited: structuredClone(r.inherited || {}),
        override: structuredClone(r.override || {}),
        inserted: Boolean(r.inserted),
      })),
      async editRow(entry, change) {
        const target = state.rows.find((r) => r.entry.patchId === entry.patchId);
        if (!target) throw new Error('missing row');
        target.override = structuredClone(change(structuredClone(target.override || {}), structuredClone(target.inherited || {})));
      },
      async insert(row) {
        state.rows.push({
          entry: { id: `include:${row.id}`, patchId: row.id, options: { id: row.id, name: row.name } },
          inherited: {},
          override: structuredClone(row.config || {}),
          inserted: true,
        });
      },
      async remove(entry) {
        const i = state.rows.findIndex((r) => r.entry.patchId === entry.patchId);
        if (i >= 0) state.rows.splice(i, 1);
      },
    },
    credentials: {
      async resolve(ref) {
        return state.fileCreds.has(ref) ? { value: state.fileCreds.get(ref), source: 'file' } : undefined;
      },
      async describe(ref) {
        return state.fileCreds.has(ref)
          ? { configured: true, source: 'file', writable: true }
          : { configured: false, writable: true };
      },
      async set(ref, value) { state.fileCreds.set(ref, value); },
      async unset(ref) { state.fileCreds.delete(ref); },
      async listRecords() { return Array.from(state.records.entries()).map(([key, r]) => ({ key, kind: r.kind })); },
      async readRecord(key) { return state.records.has(key) ? structuredClone(state.records.get(key)) : undefined; },
      async modifyRecord(key, mutate) {
        const cur = state.records.has(key) ? structuredClone(state.records.get(key)) : undefined;
        const next = await mutate(cur);
        if (next !== undefined) state.records.set(key, structuredClone(next));
        return next;
      },
      async deleteRecord(key) { state.records.delete(key); },
    },
    pluginManager: {
      async listBundles() { return state.bundles; },
      async listPlugins() { return state.rows.map((r) => ({ id: r.entry.id, patchId: r.entry.patchId, enabled: true })); },
      async installBundle(spec, opts) {
        if (state.failInstall) return { changed: false, application: 'failed', stage: 'install', target: opts.expected?.name || spec, error: { code: 'operation-error', diagnostic: 'simulated failure' } };
        state.bundles.push({
          name: opts.expected.name,
          version: opts.expected.version,
          source: spec,
          enabled: opts.enabled,
          installed: true,
          availability: 'profile',
        });
        return { changed: true, application: 'applied', stage: 'install', target: opts.expected.name };
      },
      async removeBundle(name) {
        const i = state.bundles.findIndex((b) => b.name === name);
        if (i >= 0) state.bundles.splice(i, 1);
      },
      async setBundleEnabled(name, enabled) {
        const b = state.bundles.find((x) => x.name === name);
        if (b) b.enabled = enabled;
        return { changed: true, application: 'applied', stage: 'enable', target: name, enabled };
      },
    },
    agentDefaultModel: {
      currentSelection: () => (state.defaultModel ? structuredClone(state.defaultModel) : null),
      async saveSelection(next) { state.defaultModel = structuredClone(next); },
    },
  };
}

test('local ZIP round trip without WebDAV credentials or network', async t => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-vault-local-'));
  t.after(() => fs.rm(tmp, { recursive: true, force: true }));
  const state = {
    rows: [], fileCreds: new Map(), bundles: [], defaultModel: null,
    records: new Map([['sim-ext/token', { kind: 'api-key', key: 'offline-test-secret' }]]),
  };
  const vault = createVaultService(createHostCtx(state), {
    profileDir: tmp, dshHome: tmp, fetchImpl: () => assert.fail('unexpected network request'),
    kdfOverride: { N: 16384, r: 8, p: 1 },
  });
  assert.equal((await vault.getStatus()).webdav.defaultUrl, 'https://dav.jianguoyun.com/dav/');
  const password = 'local-test-passphrase';
  const { zip, filename } = await vault.exportBackupZip({ password });
  assert.match(filename, /\.zip$/);
  assert.equal(zip.includes('offline-test-secret'), false);
  await fs.writeFile(path.join(tmp, filename), zip);
  const zipBuffer = await fs.readFile(path.join(tmp, filename));
  state.records.clear();
  const locked = await vault.inspectLocalZip({ zipBuffer });
  assert.equal(locked.locked, true, 'password-protected backups must still require a password');
  await assert.rejects(vault.inspectLocalZip({ zipBuffer, password: 'incorrect' }), /密码错误/);
  const preview = await vault.inspectLocalZip({ zipBuffer, password });
  assert.equal(preview.locked, false);
  assert.equal(state.records.size, 0);
  await assert.rejects(vault.restoreFromLocalZip({ zipBuffer, password }), /确认/);
  const result = await vault.restoreFromLocalZip({ zipBuffer, password, confirm: true });
  assert.equal(result.ok, true);
  assert.ok(result.rollbackId);
  assert.equal(state.records.get('sim-ext/token').key, 'offline-test-secret');
});

test('passwordless local backups use a device-local key and restore without a password', async t => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-vault-passwordless-'));
  t.after(() => fs.rm(tmp, { recursive: true, force: true }));
  const state = {
    rows: [], fileCreds: new Map(), bundles: [], defaultModel: null,
    records: new Map([['sim-ext/token', { kind: 'api-key', key: 'offline-passwordless-secret' }]]),
  };
  const vault = createVaultService(createHostCtx(state), {
    profileDir: tmp,
    dshHome: tmp,
    fetchImpl: () => assert.fail('unexpected network request'),
    kdfOverride: { N: 16384, r: 8, p: 1 },
  });

  const { zip, manifest } = await vault.exportBackupZip({});
  assert.equal(manifest.keyMode, 'local');
  const localKey = state.records.get('dsh-vault/local-backup-key');
  assert.equal(localKey.kind, 'api-key');
  assert.ok(localKey.key.length >= 32);
  assert.ok(!zip.toString('latin1').includes('offline-passwordless-secret'));
  assert.ok(!zip.toString('latin1').includes(localKey.key));

  state.records.set('sim-ext/token', { kind: 'api-key', key: 'changed-after-backup' });
  const preview = await vault.inspectLocalZip({ zipBuffer: zip });
  assert.equal(preview.locked, false);
  assert.equal(preview.keyMode, 'local');

  const restored = await vault.restoreFromLocalZip({ zipBuffer: zip, confirm: true });
  assert.equal(restored.ok, true);
  assert.ok(restored.rollbackId);
  assert.equal(state.records.get('sim-ext/token').key, 'offline-passwordless-secret');

  // The automatic rollback point must also be decryptable without a password.
  const rolledBack = await vault.restoreFromRollback({ rollbackId: restored.rollbackId, confirm: true });
  assert.equal(rolledBack.ok, true);
  assert.equal(state.records.get('sim-ext/token').key, 'changed-after-backup');

  // A backup using this device's local key cannot be restored where the key is missing.
  state.records.delete('dsh-vault/local-backup-key');
  await assert.rejects(() => vault.inspectLocalZip({ zipBuffer: zip }), /本机密钥/);
});

test('end-to-end encrypted WebDAV migration restores secrets that authenticate against mock LLM', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-vault-e2e-'));
  const simApiKey = 'sk-e2e-simulated-key-884422';
  const simPluginKey = 'gk-e2e-plugin-key-991133';
  const backupPassword = 'VaultStrongPassword!2026';
  const dav = await startMockWebDav();
  const llm = await startMockLlm(simApiKey);

  try {
    const dirA = path.join(tmp, 'profile-a');
    const dirB = path.join(tmp, 'profile-b');
    const localPkgDir = path.join(tmp, 'local-ext');
    await fs.mkdir(dirA, { recursive: true });
    await fs.mkdir(dirB, { recursive: true });
    await fs.mkdir(localPkgDir, { recursive: true });
    await fs.writeFile(path.join(localPkgDir, 'package.json'), JSON.stringify({ name: 'sim-ext', version: '0.2.0', main: 'index.js' }));
    await fs.writeFile(path.join(localPkgDir, 'index.js'), 'export default {};\n');

    const stateA = {
      rows: [
        {
          entry: { id: 'include:llm-pi-ai', patchId: 'llm-pi-ai', options: { id: 'llm-pi-ai', name: '@deepseek-ai/dsh-llm-pi-ai' } },
          override: {
            providers: {
              simGateway: {
                apiKeyEnv: 'SIM_GATEWAY_KEY',
                api: 'openai-completions',
                baseURL: llm.url,
                models: [{ id: 'sim-model' }],
              },
            },
          },
        },
      ],
      fileCreds: new Map([['SIM_GATEWAY_KEY', simApiKey]]),
      records: new Map([['sim-ext/token', { kind: 'api-key', key: simPluginKey }]]),
      bundles: [{ name: 'sim-ext', version: '0.2.0', source: `file:${localPkgDir}`, enabled: true, installed: true, availability: 'profile' }],
      defaultModel: { provider: 'simGateway', model: 'sim-model' },
    };

    const svcA = createVaultService(createHostCtx(stateA), {
      profileDir: dirA,
      dshHome: path.join(tmp, 'home-a'),
      kdfOverride: { N: 16384, r: 8, p: 1 },
    });

    await svcA.saveWebdavConfig({ url: dav.url, remoteDir: '/dsh-vault', username: 'davuser', password: 'davpass', deviceLabel: 'device-A' });
    const statusA = await svcA.getStatus();
    assert.equal(statusA.webdav.hasPassword, true);
    assert.ok(!JSON.stringify(statusA).includes('davpass'), 'status must not expose WebDAV password');

    const testRes = await svcA.testWebdav();
    assert.equal(testRes.ok, true);

    const upload = await svcA.createAndUploadBackup({ password: backupPassword });
    assert.equal(upload.ok, true);
    assert.equal(upload.version.verified, true);

    // Ensure WebDAV received ONLY encrypted bytes (no plaintext keys or WebDAV password)
    assert.ok(dav.files.size === 1);
    for (const buf of dav.files.values()) {
      const raw = buf.toString('latin1');
      assert.ok(!raw.includes(simApiKey));
      assert.ok(!raw.includes(simPluginKey));
      assert.ok(!raw.includes('davpass'));
    }

    // Delete original local plugin source directory before restoring on Profile B
    await fs.rm(localPkgDir, { recursive: true, force: true });

    const stateB = {
      rows: [
        {
          entry: { id: 'include:llm-pi-ai', patchId: 'llm-pi-ai', options: { id: 'llm-pi-ai', name: '@deepseek-ai/dsh-llm-pi-ai' } },
          override: { providers: {} },
        },
      ],
      fileCreds: new Map(),
      records: new Map(),
      bundles: [],
      defaultModel: null,
    };

    const svcB = createVaultService(createHostCtx(stateB), {
      profileDir: dirB,
      dshHome: path.join(tmp, 'home-b'),
      kdfOverride: { N: 16384, r: 8, p: 1 },
    });
    await svcB.saveWebdavConfig({ url: dav.url, remoteDir: '/dsh-vault', username: 'davuser', password: 'davpass', deviceLabel: 'device-B' });

    const versions = await svcB.listRemoteVersions();
    assert.equal(versions.versions.length, 1);
    const vName = versions.versions[0].name;
    const lockedPreview = await svcB.inspectRemoteVersion({ versionName: vName });
    assert.equal(lockedPreview.locked, true);

    // Wrong password rejected
    await assert.rejects(() => svcB.inspectRemoteVersion({ versionName: vName, password: 'WrongPassword123' }), /密码错误/);

    // Correct password preview leaks zero plaintext
    const preview = await svcB.inspectRemoteVersion({ versionName: vName, password: backupPassword });
    assert.equal(preview.ok, true);
    assert.ok(preview.endpointChanges.some(message => message.includes('新增端点')));
    assert.ok(!JSON.stringify(preview).includes(simApiKey));
    assert.ok(!JSON.stringify(preview).includes(simPluginKey));

    // Confirm restore on Profile B
    const restored = await svcB.restoreFromRemote({
      versionName: vName,
      password: backupPassword,
      confirm: true,
      allowEndpointChange: true,
    });
    assert.equal(restored.ok, true);
    assert.ok(restored.rollbackId);
    assert.equal(stateB.bundles.length, 1);
    assert.equal(stateB.bundles[0].name, 'sim-ext');
    assert.equal(stateB.records.get('sim-ext/token').key, simPluginKey);
    assert.equal(stateB.defaultModel.provider, 'simGateway');

    // Real functional verification: use Profile B's restored config + key to authenticate against mock LLM!
    const restoredProvider = stateB.rows[0].override.providers.simGateway;
    const restoredKey = stateB.fileCreds.get(restoredProvider.apiKeyEnv);
    const apiRes = await fetch(restoredProvider.baseURL, {
      headers: { Authorization: `Bearer ${restoredKey}` },
    });
    assert.equal(apiRes.status, 200);
    const apiBody = await apiRes.json();
    assert.equal(apiBody.ok, true);

    // Also verify local rollback restores Profile B back to empty pre-restore state
    const rbRes = await svcB.restoreFromRollback({ rollbackId: restored.rollbackId, confirm: true });
    assert.equal(rbRes.ok, true);
    assert.deepEqual(stateB.rows[0].override.providers, {});

    // Verify failure during bundle install triggers automatic rollback
    const stateC = {
      rows: [{ entry: { id: 'include:llm-pi-ai', patchId: 'llm-pi-ai', options: { id: 'llm-pi-ai', name: '@deepseek-ai/dsh-llm-pi-ai' } }, override: { providers: {} } }],
      fileCreds: new Map(),
      records: new Map(),
      bundles: [],
      defaultModel: null,
      failInstall: true,
    };
    const svcC = createVaultService(createHostCtx(stateC), {
      profileDir: path.join(tmp, 'profile-c'),
      dshHome: path.join(tmp, 'home-c'),
      kdfOverride: { N: 16384, r: 8, p: 1 },
    });
    await svcC.saveWebdavConfig({ url: dav.url, remoteDir: '/dsh-vault', username: 'davuser', password: 'davpass', deviceLabel: 'device-C' });
    const failRes = await svcC.restoreFromRemote({
      versionName: vName,
      password: backupPassword,
      confirm: true,
      allowEndpointChange: true,
    });
    assert.equal(failRes.ok, false);
    assert.equal(failRes.rolledBack, true);
    assert.equal(stateC.fileCreds.size, 0);
  } finally {
    await dav.close();
    await llm.close();
    await fs.rm(tmp, { recursive: true, force: true });
  }
});
