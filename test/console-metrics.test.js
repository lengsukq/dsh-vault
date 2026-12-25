import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ConsoleMetrics } from '../console-metrics.js';

function fixture(name) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-console-'));
  const store = new ConsoleMetrics({ dataDir: dir, deviceName: name });
  return { store, cleanup: async () => { await store.close(); rmSync(dir, { recursive:true, force:true }); } };
}

function sample(store, sessionId = 's1', index = 1, at = Date.now()) {
  const session = { id: sessionId };
  store.record(session, { type:'step/start', time:at, seq:index*4, data:{turn:index,step:1} });
  store.record(session, { type:'assistant/message', time:at+1000, seq:index*4+1,
    data: { turn:index,step:1, message: {source:{provider:'deepseek',model:'v4'}},
      usage:{inputTokens:100,outputTokens:50,cacheReadTokens:40,cacheWriteTokens:5,reasoningTokens:20},
      stream:[{type:'text-chunks',time0:at+250,texts:['','Hi'],dt:[60],index:0}],
    } });
  store.record(session, {type:'step/end',time:at+1005,seq:index*4+2,data:{turn:index,step:1}});
}

test('captures committed events with exact disjoint usage, TTFT and request de-duplication', async () => {
  const { store, cleanup } = fixture('mini');
  try {
    sample(store);
    sample(store);
    const v = store.overview({period:'all'});
    assert.equal(v.summary.requests,1);
    assert.equal(v.summary.inputTokens,100);
    assert.equal(v.summary.outputTokens,50);
    assert.equal(v.summary.cacheReadTokens,40);
    assert.equal(v.summary.cacheWriteTokens,5);
    assert.equal(v.summary.totalTokens,195);
    const row = store.requests({period:'all'}).requests[0];
    assert.equal(row.duration_ms,1000);
    assert.equal(row.ttft_ms,310);
    assert.equal(row.cost,null);
    assert.equal(v.summary.unpricedRequests,1);
    assert.equal(v.summary.unknownUsageRequests,0);
  } finally { await cleanup(); }
});

test('peak pricing uses model timezone and peer credentials are encrypted at rest', async () => {
  const a=fixture('mini'), b=fixture('book');
  try {
    a.store.savePrice({
      provider:'deepseek',model:'v4',inputPrice:1,outputPrice:2,
      cacheReadPrice:0.1,cacheWritePrice:0.5,currency:'CNY',
      peakStart:'09:00',peakEnd:'11:00',peakTimezone:'Asia/Shanghai',
      peakMultiplier:2,
    });
    // 02:00 UTC = 10:00 in Shanghai, inside the configured peak window.
    sample(a.store,'peak',1,Date.UTC(2026,11,21,2));
    const peak=a.store.requests({period:'all'}).requests[0];
    assert.ok(Math.abs(peak.cost - 2*(100+100+4+2.5)/1000000)<1e-12);
    a.store.savePeer({id:b.store.deviceId,name:'MacBook',url:'https://dsh.example.com',
      token:b.store.peerToken,accessToken:'private-api-token'});
    const row=a.store.db.prepare('SELECT token,access_token FROM peers').get();
    assert.match(row.token,/^enc:v1:/);
    assert.match(row.access_token,/^enc:v1:/);
    assert.equal(row.token.includes(b.store.peerToken),false);
    assert.equal(a.store.decrypt(row.token),b.store.peerToken);
    assert.equal(a.store.decrypt(row.access_token),'private-api-token');
    assert.equal(a.store.overview({period:'all'}).costByCurrency[0].currency,'CNY');
  } finally { await a.cleanup(); await b.cleanup(); }
});

test('uses per-million input, cache, output prices and does not mix currencies', async () => {
  const {store,cleanup} = fixture('mini');
  try {
    store.savePrice({provider:'deepseek',model:'v4',inputPrice:1,outputPrice:2,cacheReadPrice:0.1,cacheWritePrice:0.5,currency:'USD'});
    sample(store);
    const row=store.requests({period:'all'}).requests[0];
    const expected=(100+100+4+2.5)/1000000;
    assert.ok(Math.abs(row.cost-expected)<1e-12);
    assert.equal(store.overview({period:'all'}).costByCurrency[0].currency,'USD');
  } finally { await cleanup(); }
});

test('device summary defaults local, supports all and individual remote, and syncs without duplicates', async () => {
  const a=fixture('mini'), b=fixture('book');
  const savedFetch=globalThis.fetch;
  try {
    sample(a.store);
    sample(b.store,'remote',1,Date.now()+4);
    a.store.savePeer({id:b.store.deviceId,name:'MacBook',url:'https://dsh.example.com',token:b.store.peerToken});
    globalThis.fetch=async (url,opts)=>{
      assert.equal(opts.headers['x-console-peer-token'],b.store.peerToken);
      const parsed=new URL(url);
      const data=b.store.exportPeer(parsed.searchParams.get('cursor')||'',500);
      return new Response(JSON.stringify(data),{status:200,headers:{'Content-Type':'application/json'}});
    };
    await a.store.syncPeers();
    assert.equal(a.store.overview({period:'all'}).summary.requests,1);
    assert.equal(a.store.overview({period:'all',device:'all'}).summary.requests,2);
    assert.equal(a.store.overview({period:'all',device:b.store.deviceId}).summary.requests,1);
    await a.store.syncPeers();
    assert.equal(a.store.overview({period:'all',device:'all'}).summary.requests,2);
    assert.equal(a.store.peers().peers[0].last_error,null);
  } finally {
    globalThis.fetch=savedFetch;
    await a.cleanup();
    await b.cleanup();
  }
});

test('peer export requires unguessable token and always exports only local device records', async () => {
  const a=fixture('mini');
  try {
    sample(a.store);
    assert.equal(a.store.checkPeer('wrong'),false);
    assert.equal(a.store.checkPeer(a.store.peerToken),true);
    const grant = a.store.issueLanGrant('lan-peer-1234', 'LAN Peer');
    assert.deepEqual(a.store.resolvePeerToken(grant), { kind: 'grant', id: 'lan-peer-1234', name: 'LAN Peer' });
    assert.equal(a.store.checkPeer(grant), true);
    a.store.deletePeer('lan-peer-1234');
    assert.equal(a.store.checkPeer(grant), false);
    assert.equal(a.store.exportPeer().rows.length,1);
    assert.equal(a.store.exportPeer(a.store.exportPeer().cursor).rows.length,0);
  } finally { await a.cleanup(); }
});
