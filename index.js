/**
 * dsh-vault Host plugin entry point.
 * Mounts authenticated `/api/vault/*` routes on `webServer` for the Settings UI.
 * All mutations enforce same-origin + `x-vault-request: 1` CSRF guard and reject
 * restricted remote-paired devices. Plaintext secrets are NEVER returned or logged.
 */
import { createVaultService } from './vault-service.js';
import { ConsoleMetrics } from './console-metrics.js';
import { LanLink } from './lan.js';

export const name = 'dsh-vault';
export const inject = ['credentials', 'configEditor', 'pluginManager'];

const CSRF_HEADER = 'x-vault-request';
const MAX_JSON_BYTES = 256 * 1024;
const MAX_ZIP_UPLOAD_BYTES = 128 * 1024 * 1024;

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sameOrigin(req) {
  const raw = req.headers.origin || req.headers.referer || '';
  if (!raw) return true;
  const self = req.headers.host || '';
  const forwarded = req.headers['x-forwarded-host'] || '';
  try {
    const host = new URL(raw).host;
    return host === self || (Boolean(forwarded) && host === forwarded);
  } catch {
    return false;
  }
}

function isAuthorized(req) {
  const authHeader = String((req?.headers && req.headers['x-gw-auth']) || '').trim();
  if (!authHeader) return true;
  return authHeader === 'local' || authHeader === 'admin' || authHeader === 'session';
}

function guardMutation(req) {
  if (!isAuthorized(req)) return { ok: false, status: 403, error: '当前连接无权执行备份或恢复操作' };
  if (!sameOrigin(req)) return { ok: false, status: 403, error: '拒绝跨源请求' };
  if (String(req.headers[CSRF_HEADER] || '') !== '1') {
    return { ok: false, status: 403, error: `缺少 ${CSRF_HEADER}: 1 请求头` };
  }
  return { ok: true };
}

function readBodyBuffer(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('请求体超出大小限制'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks, total)));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const buf = await readBodyBuffer(req, MAX_JSON_BYTES);
  if (buf.length === 0) return {};
  return JSON.parse(buf.toString('utf8'));
}

function errorResponse(res, err, defaultStatus = 400) {
  const message = (err && err.message) || String(err);
  const code = err && err.code ? String(err.code) : 'VAULT_ERROR';
  sendJson(res, defaultStatus, { ok: false, code, error: message });
}

export function apply(ctx, config) {
  const service = createVaultService(ctx, config && typeof config === 'object' ? config : {});
  const metrics = new ConsoleMetrics();
  const lan = new LanLink({ metrics, vaultService: service });
  void lan.start().catch(error => console.warn('DSH Console LAN start:', error?.message));

  // DSH 0.3.0-rc.4 publishes committed, globally scoped session events.
  // A nested injection waits for the session service without delaying the Vault.
  ctx.inject(['sessions'], (sessionCtx) => {
    sessionCtx.on('session/event', (session, event) => {
      try { metrics.record(session, event); }
      catch (error) { console.warn('DSH Console event capture:', error?.message); }
    });
  });
  ctx.effect(() => async () => {
    await lan.close();
    await metrics.close();
  }, 'dsh-console: runtime');

  ctx.inject(['webServer'], (webCtx) => {
    const regJsonPost = (path, handler) => webCtx.webServer.register({
      kind: 'exact',
      path,
      handler: async (req, res) => {
        if (req.method !== 'POST') {
          sendJson(res, 405, { ok: false, error: 'POST only' });
          return;
        }
        const g = guardMutation(req);
        if (!g.ok) {
          sendJson(res, g.status, { ok: false, error: g.error });
          return;
        }
        let body;
        try {
          body = await readJsonBody(req);
        } catch {
          sendJson(res, 400, { ok: false, error: '请求体 JSON 格式无效' });
          return;
        }
        try {
          const result = await handler(body);
          sendJson(res, result && result.ok === false ? 400 : 200, result);
        } catch (err) {
          errorResponse(res, err, 400);
        }
      },
    });

    const regConsoleGet = (path, handler, peer = false) => webCtx.webServer.register({
      kind: 'exact', path,
      handler: async (req, res) => {
        if (req.method !== 'GET') return sendJson(res, 405, { ok: false, error: 'GET only' });
        if (peer) {
          if (!metrics.checkPeer(req.headers['x-console-peer-token'])) {
            return sendJson(res, 403, { ok: false, error: '设备同步凭据无效' });
          }
        } else if (!isAuthorized(req)) {
          return sendJson(res, 403, { ok: false, error: '当前连接无权查看统计信息' });
        }
        try {
          const params = Object.fromEntries(new URL(req.url, 'http://localhost').searchParams);
          sendJson(res, 200, await handler(params));
        } catch (err) { errorResponse(res, err, 400); }
      },
    });

    const disposers = [
      regConsoleGet('/api/console/overview', (q) => metrics.overview(q)),
      regConsoleGet('/api/console/requests', (q) => metrics.requests(q)),
      regConsoleGet('/api/console/export', (q) => metrics.exportRequests(q)),
      regConsoleGet('/api/console/pricing', () => metrics.prices()),
      regConsoleGet('/api/console/peers', () => metrics.peers()),
      regConsoleGet('/api/console/lan/state', () => lan.state()),
      regConsoleGet('/api/console/peer/export', (q) => metrics.exportPeer(q.cursor, q.limit), true),
      regJsonPost('/api/console/pricing/save', (body) => metrics.savePrice(body)),
      regJsonPost('/api/console/peers/save', (body) => metrics.savePeer(body)),
      regJsonPost('/api/console/peers/delete', (body) => metrics.deletePeer(body.id)),
      regJsonPost('/api/console/peers/sync', async () => {
        await metrics.syncPeers();
        return metrics.peers();
      }),
      regJsonPost('/api/console/lan/scan', () => lan.scan()),
      regJsonPost('/api/console/lan/pair/request', (body) => lan.requestPair(body.deviceId)),
      regJsonPost('/api/console/lan/pair/approve', (body) => lan.approvePair(body.requestId)),
      regJsonPost('/api/console/lan/pair/reject', (body) => lan.rejectPair(body.requestId)),
      regJsonPost('/api/console/lan/config/push', (body) => lan.pushConfig(body.peerId)),
      regJsonPost('/api/console/lan/config/apply', (body) => lan.applyConfigOffer(
        body.requestId,
        { allowEndpointChange: body.allowEndpointChange === true },
      )),
      regJsonPost('/api/console/lan/config/reject', (body) => lan.rejectConfigOffer(body.requestId)),
      regJsonPost('/api/console/lan/subnets/add', (body) => lan.addSubnet(body.cidr)),
      regJsonPost('/api/console/lan/subnets/remove', (body) => lan.removeSubnet(body.cidr)),
      regJsonPost('/api/console/device/identity', () => ({
        ok: true, ...metrics.identity(true),
      })),
      webCtx.webServer.register({
        kind: 'exact',
        path: '/api/vault/status',
        handler: async (req, res) => {
          if (!isAuthorized(req)) {
            sendJson(res, 403, { ok: false, error: '当前连接无权查看备份状态' });
            return;
          }
          try {
            sendJson(res, 200, await service.getStatus());
          } catch (err) {
            errorResponse(res, err, 500);
          }
        },
      }),

      regJsonPost('/api/vault/webdav/save', (body) => service.saveWebdavConfig(body)),
      regJsonPost('/api/vault/webdav/test', () => service.testWebdav()),
      regJsonPost('/api/vault/backup/inspect', () => service.inspectBackup()),
      regJsonPost('/api/vault/backup/upload', (body) => service.createAndUploadBackup(body)),

      webCtx.webServer.register({
        kind: 'exact',
        path: '/api/vault/backup/export',
        handler: async (req, res) => {
          if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, error: 'POST only' });
            return;
          }
          const g = guardMutation(req);
          if (!g.ok) {
            sendJson(res, g.status, { ok: false, error: g.error });
            return;
          }
          let body;
          try {
            body = await readJsonBody(req);
          } catch {
            sendJson(res, 400, { ok: false, error: '请求体 JSON 格式无效' });
            return;
          }
          try {
            const exported = await service.exportBackupZip(body);
            res.writeHead(200, {
              'Content-Type': 'application/zip',
              'Content-Disposition': `attachment; filename="${exported.filename}"`,
              'X-Vault-Sha256': exported.sha256,
              'Cache-Control': 'no-store',
              'Content-Length': exported.zip.length,
            });
            res.end(exported.zip);
          } catch (err) {
            errorResponse(res, err, 400);
          }
        },
      }),

      regJsonPost('/api/vault/versions/list', () => service.listRemoteVersions()),
      regJsonPost('/api/vault/versions/delete', (body) => service.deleteRemoteVersion(body.versionName)),
      regJsonPost('/api/vault/versions/inspect', (body) => service.inspectRemoteVersion(body)),
      regJsonPost('/api/vault/restore/remote', (body) => service.restoreFromRemote(body)),

      webCtx.webServer.register({
        kind: 'exact',
        path: '/api/vault/local/inspect',
        handler: async (req, res) => {
          if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, error: 'POST only' });
            return;
          }
          const g = guardMutation(req);
          if (!g.ok) {
            sendJson(res, g.status, { ok: false, error: g.error });
            return;
          }
          try {
            const zipBuffer = await readBodyBuffer(req, MAX_ZIP_UPLOAD_BYTES);
            const password = req.headers['x-vault-password']
              ? decodeURIComponent(String(req.headers['x-vault-password']))
              : '';
            sendJson(res, 200, await service.inspectLocalZip({ zipBuffer, password }));
          } catch (err) {
            errorResponse(res, err, 400);
          }
        },
      }),

      webCtx.webServer.register({
        kind: 'exact',
        path: '/api/vault/local/restore',
        handler: async (req, res) => {
          if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, error: 'POST only' });
            return;
          }
          const g = guardMutation(req);
          if (!g.ok) {
            sendJson(res, g.status, { ok: false, error: g.error });
            return;
          }
          try {
            const zipBuffer = await readBodyBuffer(req, MAX_ZIP_UPLOAD_BYTES);
            const password = req.headers['x-vault-password']
              ? decodeURIComponent(String(req.headers['x-vault-password']))
              : '';
            const confirm = String(req.headers['x-vault-confirm'] || '') === '1';
            const allowEndpointChange = String(req.headers['x-vault-allow-endpoint'] || '') === '1';
            const result = await service.restoreFromLocalZip({
              zipBuffer,
              password,
              confirm,
              allowEndpointChange,
            });
            sendJson(res, result && result.ok === false ? 400 : 200, result);
          } catch (err) {
            errorResponse(res, err, 400);
          }
        },
      }),

      regJsonPost('/api/vault/rollbacks/list', () => service.listLocalRollbacks()),
      regJsonPost('/api/vault/rollbacks/restore', (body) => service.restoreFromRollback(body)),
    ];

    webCtx.effect(() => () => {
      for (const dispose of disposers) {
        try {
          dispose();
        } catch {
          // Ignore teardown error
        }
      }
    }, 'dsh-vault: http routes');
  });
}
