#!/usr/bin/env node
'use strict';
const {spawnSync} = require('child_process');
const {version} = require('../package.json');
const spec = 'weaverward==' + version;
const args = process.argv.slice(2);
const python = process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python'];
function run(cmd, prefix) {
  const result = spawnSync(cmd, [...prefix, ...args], {stdio: 'inherit', shell: false});
  if (result.error && result.error.code === 'ENOENT') return;
  if (result.error) console.error(result.error.message);
  process.exit(result.status ?? 1);
}
for (const cmd of python) {
  const check = spawnSync(cmd, ['-I', '-m', 'weaverward', '--version'],
                          {encoding: 'utf8', timeout: 5000});
  if (check.status === 0 && check.stdout.trim() === version)
    run(cmd, ['-I', '-m', 'weaverward']);
}
run('uvx', ['--from', spec, 'weaverward']);
run('pipx', ['run', '--spec', spec, 'weaverward']);
console.error('Install uv, pipx or run python -m pip install ' + spec);
process.exit(127);
