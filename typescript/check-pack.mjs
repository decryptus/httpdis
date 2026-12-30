import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

const {workspaces} = JSON.parse(readFileSync('package.json', 'utf8'));
for (const cwd of workspaces ?? ['.']) {
  const [pack] = JSON.parse(execFileSync('npm', ['pack','--dry-run','--json','--ignore-scripts'], {cwd}));
  const paths = pack.files.map(f => f.path);
  for (const required of ['LICENSE', 'package.json', 'README.md', 'dist/index.js', 'dist/index.d.ts']) {
    assert.ok(paths.includes(required), required);
  }
  for (const path of paths) {
    assert.match(path, /^(LICENSE|package\.json|README\.md|dist\/[a-z-]+\.(js|d\.ts))$/);
  }
  console.log(pack.name, paths);
}
