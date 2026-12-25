import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encryptBuffer,
  decryptBuffer,
  maskSecret,
  redactObject,
} from '../crypto.js';
import { buildVaultZip, readVaultManifest, extractVaultZip, writeZip, readZip } from '../zip.js';

const FAST_KDF = { N: 16384, r: 8, p: 1 };

test('encryptBuffer / decryptBuffer round-trip and tamper rejection', async () => {
  const secret = Buffer.from('{"apiKey":"sk-sim-1234567890"}', 'utf8');
  const env = await encryptBuffer(secret, 'correct-horse-99', { device: 'mac-a' }, FAST_KDF);
  assert.ok(!env.toString('utf8').includes('sk-sim-1234567890'), 'ciphertext must not contain plaintext');

  const dec = await decryptBuffer(env, 'correct-horse-99');
  assert.equal(dec.plaintext.toString('utf8'), secret.toString('utf8'));
  assert.equal(dec.meta.device, 'mac-a');

  // Wrong password
  await assert.rejects(() => decryptBuffer(env, 'wrong-password-11'), /密码错误/);

  // Tampered metadata (AAD)
  const parsed = JSON.parse(env.toString('utf8'));
  parsed.meta.device = 'evil-device';
  await assert.rejects(
    () => decryptBuffer(Buffer.from(JSON.stringify(parsed)), 'correct-horse-99'),
    /篡改|损坏/,
  );

  // Tampered ciphertext
  const parsed2 = JSON.parse(env.toString('utf8'));
  const rawCt = Buffer.from(parsed2.ciphertext, 'base64');
  rawCt[0] ^= 0xff;
  parsed2.ciphertext = rawCt.toString('base64');
  await assert.rejects(
    () => decryptBuffer(Buffer.from(JSON.stringify(parsed2)), 'correct-horse-99'),
    /篡改|损坏/,
  );

  // Weak password rejected
  await assert.rejects(() => encryptBuffer(secret, 'short', {}, FAST_KDF), /至少需要/);
});

test('maskSecret and redactObject hide sensitive values', () => {
  const masked = maskSecret('sk-test-abcdef123456');
  assert.ok(masked.includes('•'));
  assert.ok(!masked.includes('abcdef1234'));

  const redacted = redactObject({
    apiKey: 'sk-super-secret',
    nested: { password: 'pw', safe: 'hello' },
  });
  assert.equal(redacted.apiKey, '[REDACTED]');
  assert.equal(redacted.nested.password, '[REDACTED]');
  assert.equal(redacted.nested.safe, 'hello');
});

test('buildVaultZip hides secrets, validates manifest & rejects unsafe zips', async () => {
  const payload = {
    profile: { secrets: [{ ref: 'TEST_KEY', value: 'sk-simulated-ultra-secret-999' }] },
  };
  const { zip, manifest } = await buildVaultZip(
    payload,
    'backup-pass-1234',
    { deviceLabel: 'test-mac', dshVersion: '0.3.0-rc.4', summary: { includedSecretCount: 1 } },
    FAST_KDF,
  );
  assert.ok(!zip.toString('latin1').includes('sk-simulated-ultra-secret-999'), 'ZIP bytes must not contain secret');
  assert.ok(!JSON.stringify(manifest).includes('sk-simulated-ultra-secret-999'));

  const metaOnly = readVaultManifest(zip);
  assert.equal(metaOnly.manifest.deviceLabel, 'test-mac');
  assert.equal(metaOnly.manifest.keyMode, 'password');
  assert.equal(metaOnly.manifest.summary.includedSecretCount, 1);

  const extracted = await extractVaultZip(zip, 'backup-pass-1234');
  assert.equal(extracted.payload.profile.secrets[0].value, 'sk-simulated-ultra-secret-999');

  await assert.rejects(() => extractVaultZip(zip, 'bad-password-000'), /密码错误/);

  // Path traversal rejected by writeZip / readZip
  assert.throws(() => writeZip([{ name: '../evil.txt', data: Buffer.from('x') }]), /越界/);
  const goodZip = writeZip([{ name: 'a.txt', data: Buffer.from('hello world') }]);
  const map = readZip(goodZip);
  assert.equal(map.get('a.txt').toString('utf8'), 'hello world');

  // Corrupt CRC rejected
  const broken = Buffer.from(goodZip);
  const idx = broken.indexOf(Buffer.from('hello world'));
  broken[idx] ^= 0x01;
  assert.throws(() => readZip(broken), /CRC/);
});
