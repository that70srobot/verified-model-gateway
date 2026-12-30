import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const files = [];
function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (entry.name.endsWith('.mjs')) files.push(full);
  }
}
walk(process.cwd());

for (const f of files) {
  const res = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
  if (res.status !== 0) {
    console.error(`Syntax error in ${f}:\n${res.stderr}`);
    process.exit(1);
  }
}

const html = fs.readFileSync('ui/index.html', 'utf8');
const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
for (let i = 0; i < scripts.length; i++) {
  try {
    new vm.Script(scripts[i][1], { filename: `ui/index.html#script-${i + 1}` });
  } catch (err) {
    console.error(`Inline script syntax error #${i + 1}: ${err.message}`);
    process.exit(1);
  }
}

console.log(`CHECK OK: ${files.length} .mjs module(s), ${scripts.length} inline HTML script(s).`);
