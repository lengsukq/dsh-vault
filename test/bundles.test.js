import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { collectBundles, previewBundles, applyBundles } from '../bundles.js';

test('collectBundles packages local files, skips secrets/symlinks/node_modules, and restores after source deletion', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-vault-bundles-'));
  try {
    const srcPlugin = path.join(tmp, 'src-my-plugin');
    const profileA = path.join(tmp, 'profile-a');
    const profileB = path.join(tmp, 'profile-b');
    await fs.mkdir(path.join(srcPlugin, 'lib'), { recursive: true });
    await fs.mkdir(path.join(srcPlugin, 'node_modules', 'ignored-dep'), { recursive: true });
    await fs.mkdir(profileA, { recursive: true });
    await fs.mkdir(profileB, { recursive: true });

    await fs.writeFile(path.join(srcPlugin, 'package.json'), JSON.stringify({
      name: 'mock-local-plugin',
      version: '1.2.3',
      type: 'module',
      main: 'lib/index.js',
    }));
    await fs.writeFile(path.join(srcPlugin, 'lib', 'index.js'), 'export const answer = 42;\n');
    await fs.writeFile(path.join(srcPlugin, '.env'), 'SECRET_ENV=do-not-pack\n');
    await fs.writeFile(path.join(srcPlugin, 'node_modules', 'ignored-dep', 'index.js'), 'ignored');
    await fs.symlink('/etc/hosts', path.join(srcPlugin, 'evil-link'));

    const ctxA = {
      pluginManager: {
        async listBundles() {
          return [
            {
              name: 'mock-local-plugin',
              version: '1.2.3',
              source: `file:${srcPlugin}`,
              enabled: true,
              installed: true,
              official: false,
              availability: 'profile',
            },
            {
              name: 'dsh-vault',
              version: '0.1.0',
              source: 'file:/self',
              enabled: true,
              installed: true,
              official: false,
              availability: 'profile',
            },
          ];
        },
      },
    };

    const collected = await collectBundles(ctxA, { profileDir: profileA, dshHome: tmp });
    assert.equal(collected.bundles.length, 1, 'self dsh-vault must be excluded');
    const b = collected.bundles[0];
    const paths = b.files.map((f) => f.path).sort();
    assert.deepEqual(paths, ['lib/index.js', 'package.json']);
    assert.ok(b.skippedFiles.some((s) => s.path === '.env'));
    assert.ok(b.skippedFiles.some((s) => s.path === 'evil-link'));

    // Delete original source dir to simulate moving to a brand-new machine!
    await fs.rm(srcPlugin, { recursive: true, force: true });

    const installed = [];
    const ctxB = {
      pluginManager: {
        async listBundles() { return installed; },
        async installBundle(spec, opts) {
          assert.ok(spec.startsWith('file:'));
          const unpackedDir = spec.slice('file:'.length);
          const content = await fs.readFile(path.join(unpackedDir, 'lib', 'index.js'), 'utf8');
          assert.equal(content, 'export const answer = 42;\n');
          installed.push({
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
          const idx = installed.findIndex((x) => x.name === name);
          if (idx >= 0) installed.splice(idx, 1);
          return { changed: true, application: 'applied', stage: 'remove', target: name };
        },
      },
    };

    const prev = await previewBundles(ctxB, collected.bundles);
    assert.equal(prev.toInstall.length, 1);

    const undo = [];
    await applyBundles(ctxB, collected.bundles, undo, { profileDir: profileB, dshHome: path.join(tmp, 'home-b') });
    assert.equal(installed.length, 1);
    assert.equal(installed[0].name, 'mock-local-plugin');

    // Rollback removes installed bundle
    for (let i = undo.length - 1; i >= 0; i--) await undo[i]();
    assert.equal(installed.length, 0);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
});

test('collectBundles falls back to the installed package when a file source is a tarball', async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'dsh-vault-bundles-tgz-'));
  try {
    const profile = path.join(tmp, 'profile');
    const tarball = path.join(tmp, 'mock-tgz-plugin-1.0.0.tgz');
    const installedDir = path.join(profile, 'node_modules', 'mock-tgz-plugin');
    await fs.mkdir(installedDir, { recursive: true });
    await fs.writeFile(tarball, 'not a directory');
    await fs.writeFile(path.join(installedDir, 'package.json'), JSON.stringify({
      name: 'mock-tgz-plugin',
      version: '1.0.0',
    }));
    await fs.writeFile(path.join(installedDir, 'index.js'), 'export default {};\n');

    const ctx = {
      get(name) {
        return name === 'pluginManager' ? this.pluginManager : undefined;
      },
      pluginManager: {
        async listBundles() {
          return [{
            name: 'mock-tgz-plugin',
            version: '1.0.0',
            source: `file:${tarball}`,
            enabled: true,
            installed: true,
            official: false,
            availability: 'profile',
          }];
        },
      },
    };

    const collected = await collectBundles(ctx, { profileDir: profile, dshHome: tmp });
    assert.deepEqual(collected.bundles[0].files.map((f) => f.path).sort(), ['index.js', 'package.json']);
    assert.ok(!collected.warnings.some((w) => w.includes('打包插件')));
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
});
