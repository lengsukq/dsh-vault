import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ConsoleMetrics } from '../console-metrics.js';
import { LanLink, isPrivateAddress, parseCidr } from '../lan.js';
import { buildVaultZip, extractVaultZip } from '../zip.js';

const FAST_KDF = { N: 16384, r: 8, p: 1 };

function createVaultStub(label) {
  const calls = { export: 0, inspect: 0, restore: 0, lastRestore: null };
  return {
    calls,
    async exportBackupZip({ password }) {
      calls.export++;
      const built = await buildVaultZip(
        { label, sample: `config-from-${label}` },
        password,
        { deviceLabel: label, keyMode: 'password' },
        FAST_KDF,
      );
      return { ...built, filename: `${label}.zip`, warnings: [] };
    },
    async inspectLocalZip({ zipBuffer, password }) {
      calls.inspect++;
      const { manifest, payload } = await extractVaultZip(zipBuffer, password);
      return {
        ok: true,
        locked: false,
        keyMode: 'password',
        manifest,
        profile: { rowCount: 3, modelProviderCount: 2 },
        changes: [`将应用来自 ${payload.label} 的配置`],
        warnings: ['测试提醒'],
        endpointChanges: [],
        secretSummary: { included: 1 },
      };
    },
    async restoreFromLocalZip(options) {
      calls.restore++;
      calls.lastRestore = options;
      const { manifest } = await extractVaultZip(options.zipBuffer, options.password);
      return {
        ok: true,
        restored: true,
        rollbackFailures: [],
        rollbackId: 'rollback-lan-test',
        warnings: [],
        restartRequired: [],
        reauthNeeded: [],
        manifest,
        secretSummary: {},
      };
    },
  };
}

function recordSample(store) {
  store.record({ id: 'lan-sample' }, {
    type: 'assistant/message',
    time: Date.now(),
    seq: 1,
    data: {
      turn: 1,
      step: 1,
      message: { source: { provider: 'lan-provider', model: 'lan-model' } },
      usage: { inputTokens: 100, outputTokens: 50, cacheReadTokens: 25 },
    },
  });
}

test('CIDR and subnet discovery accept private overlays such as EasyTier', async t => {
  assert.equal(isPrivateAddress('10.0.111.100'), true);
  assert.equal(isPrivateAddress('100.64.10.20'), true);
  assert.equal(isPrivateAddress('8.8.8.8'), false);
  assert.equal(parseCidr('10.0.111.99/24').cidr, '10.0.111.0/24');
  assert.equal(parseCidr('10.0.111.99/24').count, 254);
  assert.throws(() => parseCidr('8.8.8.0/24'), /私有/);
  assert.throws(() => parseCidr('10.0.0.0/8'), /子网过大/);

  const tmp = await mkdtemp(join(tmpdir(), 'dsh-lan-cidr-'));
  const metrics = new ConsoleMetrics({ dataDir: join(tmp, 'metrics'), deviceName: 'cidr-test' });
  const link = new LanLink({
    metrics,
    vaultService: createVaultStub('cidr'),
    discovery: false,
    httpPort: 0,
    configPath: join(tmp, 'lan-config.json'),
    pollIntervalMs: 0,
    interfacesProvider: () => ({
      utun0: [{ family: 'IPv4', address: '10.0.111.100', netmask: '255.255.255.0', internal: false }],
      en0: [{ family: 'IPv4', address: '192.168.31.99', netmask: '255.255.255.0', internal: false }],
    }),
  });
  try {
    await link.start();
    assert.deepEqual(link.state().subnets.auto.map(x => x.cidr).sort(), ['10.0.111.0/24', '192.168.31.0/24']);
    assert.ok(link.state().discovered.length === 0);
    const added = link.addSubnet('10.0.111.99/24');
    assert.deepEqual(added.subnets.custom, ['10.0.111.0/24']);
    assert.ok(link.scanHosts().includes('10.0.111.2'));
    const removed = link.removeSubnet('10.0.111.0/24');
    assert.deepEqual(removed.subnets.custom, []);
  } finally {
    await link.close();
    await metrics.close();
    await rm(tmp, { recursive: true, force: true });
  }
});

test('unicast UDP probe discovers a peer across a subnet', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-lan-udp-'));
  const metricsA = new ConsoleMetrics({ dataDir: join(tmp, 'metrics-a'), deviceName: 'UDP A' });
  const metricsB = new ConsoleMetrics({ dataDir: join(tmp, 'metrics-b'), deviceName: 'UDP B' });
  const linkA = new LanLink({
    metrics: metricsA,
    vaultService: createVaultStub('udp-a'),
    discoveryPort: 0,
    httpPort: 0,
    configPath: join(tmp, 'lan-a.json'),
    pollIntervalMs: 0,
    beaconIntervalMs: 0,
    subnetScanIntervalMs: 0,
    interfacesProvider: () => ({}),
  });
  const linkB = new LanLink({
    metrics: metricsB,
    vaultService: createVaultStub('udp-b'),
    discoveryPort: 0,
    httpPort: 0,
    configPath: join(tmp, 'lan-b.json'),
    pollIntervalMs: 0,
    beaconIntervalMs: 0,
    subnetScanIntervalMs: 0,
    interfacesProvider: () => ({}),
  });
  try {
    await linkA.start();
    await linkB.start();
    assert.ok(linkA.udpPort > 0 && linkB.udpPort > 0);
    // The same unicast packet is sent to every host of a subnet. Probe B's
    // ephemeral UDP port directly so the test does not need a full /24.
    linkA.sendPacket(linkA.makePacket('probe'), '127.0.0.1', linkB.udpPort);
    for (let i = 0; i < 100 && !linkA.state().discovered.some(d => d.id === metricsB.deviceId); i++) {
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    const discovered = linkA.state().discovered.find(d => d.id === metricsB.deviceId);
    assert.ok(discovered);
    assert.equal(discovered.host, '127.0.0.1');
    assert.equal(discovered.port, linkB.httpPort);
  } finally {
    await linkA.close();
    await linkB.close();
    await metricsA.close();
    await metricsB.close();
    await rm(tmp, { recursive: true, force: true });
  }
});

test('LAN approval pairing connects both devices and one-click config sync applies after approval', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-lan-pair-'));
  const metricsA = new ConsoleMetrics({ dataDir: join(tmp, 'metrics-a'), deviceName: 'Device A' });
  const metricsB = new ConsoleMetrics({ dataDir: join(tmp, 'metrics-b'), deviceName: 'Device B' });
  const vaultA = createVaultStub('A');
  const vaultB = createVaultStub('B');
  const linkA = new LanLink({
    metrics: metricsA,
    vaultService: vaultA,
    discovery: false,
    httpPort: 0,
    configPath: join(tmp, 'lan-a.json'),
    pollIntervalMs: 0,
    interfacesProvider: () => ({}),
  });
  const linkB = new LanLink({
    metrics: metricsB,
    vaultService: vaultB,
    discovery: false,
    httpPort: 0,
    configPath: join(tmp, 'lan-b.json'),
    pollIntervalMs: 0,
    interfacesProvider: () => ({}),
  });
  try {
    await linkA.start();
    await linkB.start();
    linkA.rememberDiscovered({
      id: metricsB.deviceId,
      name: metricsB.deviceName,
      host: '127.0.0.1',
      port: linkB.httpPort,
      version: 'test',
    });

    await linkA.requestPair(metricsB.deviceId);
    const pending = linkB.state().pendingIncoming;
    assert.equal(pending.length, 1);
    assert.equal(pending[0].fromId, metricsA.deviceId);

    linkB.approvePair(pending[0].requestId);
    await linkA.pollOutgoing();

    const aPeer = metricsA.peers().peers.find(peer => peer.id === metricsB.deviceId);
    const bPeer = metricsB.peers().peers.find(peer => peer.id === metricsA.deviceId);
    assert.equal(aPeer?.lan, true);
    assert.equal(bPeer?.lan, true);
    assert.equal(linkA.state().outgoingPairs.find(x => x.targetId === metricsB.deviceId)?.status, 'done');

    const duplicatePairRequest = await fetch(`http://127.0.0.1:${linkB.httpPort}/api/console/lan/pair-request`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-console-lan': '1' },
      body: JSON.stringify({
        protocol: 1,
        requestId: 'b'.repeat(32),
        from: { id: metricsA.deviceId, name: 'Device A', port: linkA.httpPort },
      }),
    });
    assert.equal(duplicatePairRequest.status, 409, 'an existing peer id must not be replaced by a new request');

    recordSample(metricsB);
    await metricsA.syncPeers();
    const overview = metricsA.overview({ device: metricsB.deviceId, period: 'all' });
    assert.equal(overview.summary.requests, 1);
    assert.equal(overview.summary.inputTokens, 100);
    assert.equal(overview.summary.outputTokens, 50);

    await linkA.pushConfig(metricsB.deviceId);
    const offer = linkB.state().configOffers.find(x => x.status === 'pending');
    assert.ok(offer);
    assert.equal(offer.fromId, metricsA.deviceId);
    assert.equal(offer.summary.changes[0], '将应用来自 A 的配置');

    await linkB.applyConfigOffer(offer.requestId);
    assert.equal(vaultB.calls.restore, 1);
    assert.equal(vaultB.calls.lastRestore.confirm, true);
    assert.equal(vaultB.calls.lastRestore.allowEndpointChange, false);
    assert.equal(linkB.state().configOffers.find(x => x.requestId === offer.requestId).status, 'applied');

    await linkA.pollOutgoing();
    const outgoing = linkA.state().outgoingConfigs.find(x => x.requestId === offer.requestId);
    assert.equal(outgoing.status, 'applied');
    assert.equal(outgoing.result.rollbackId, 'rollback-lan-test');

    // Removing a peer also revokes the grant that allowed it to pull local stats.
    const peerId = metricsB.deviceId;
    const tokenUsedByBToPullA = metricsB.getPeerCredentials(metricsA.deviceId).token;
    assert.equal(metricsA.checkPeer(tokenUsedByBToPullA), true);
    metricsA.deletePeer(peerId);
    assert.equal(metricsA.checkPeer(tokenUsedByBToPullA), false);
  } finally {
    await linkA.close();
    await linkB.close();
    await metricsA.close();
    await metricsB.close();
    await rm(tmp, { recursive: true, force: true });
  }
});
