// Run from a built checkout on Linux. The files list contains exact paths, not globs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const output = 'build';
mkdirSync(output, { recursive: true });
const [packed] = JSON.parse(execFileSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', output]));
const expected = ['package.json', 'LICENSE', 'README.md', ...pkg.files];
assert.deepEqual(packed.files.map(file => file.path).sort(), expected.sort());
const archive = join(output, packed.filename);
const reference = process.argv[2];
if (reference) {
  assert.notEqual(realpathSync(archive), realpathSync(reference), 'Supply a separate build');
  assert.ok(readFileSync(archive).equals(readFileSync(reference)), 'Tarball differs from ' + reference);
} else {
  // npm 11.21.3 --omit=dev drops yaml when it is also used by development tools.
  // Give npm just the production lock entries. It takes the root name from cwd.
  const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
  delete lock.packages[''].devDependencies;
  for (const [path, info] of Object.entries(lock.packages)) {
    if (info.dev) delete lock.packages[path];
  }
  const temp = mkdtempSync(join(tmpdir(), 'sbom-'));
  let sbom;
  try {
    const cwd = join(temp, pkg.name);
    mkdirSync(cwd, { recursive: true });
    writeFileSync(join(cwd, 'package.json'), JSON.stringify(lock.packages['']));
    writeFileSync(join(cwd, 'package-lock.json'), JSON.stringify(lock));
    sbom = execFileSync('npm', ['sbom', '--package-lock-only', '--sbom-format=cyclonedx'], { cwd, encoding: 'utf8' });
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
  const { metadata, components } = JSON.parse(sbom);
  assert.equal([metadata.component.group, metadata.component.name].filter(Boolean).join('/'), pkg.name);
  assert.equal(metadata.component.version, pkg.version);
  for (const name of Object.keys(pkg.dependencies)) {
    assert.ok(components.some(c => [c.group, c.name].filter(Boolean).join('/') === name), name);
  }
  writeFileSync(join(output, packed.filename.replace(/\.tgz$/, '.cdx.json')), sbom);
}
console.log(archive, packed.entryCount, 'files,', packed.size, 'bytes');
