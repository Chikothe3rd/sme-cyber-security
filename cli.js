#!/usr/bin/env node
// Runs on the computer you want to protect. It only reads files; the one thing it writes is the snapshot you ask for.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { findAttacks, parse } from './src/logins.js';

async function* walk(dir) {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, e.name);
    if (e.isDirectory()) yield* walk(path); else if (e.isFile()) yield path; // links are skipped, so it can't loop
  }
}
const fingerprint = path => new Promise((ok, no) => { const h = createHash('sha256'); createReadStream(path).on('data', d => h.update(d)).on('end', () => ok(h.digest('hex'))).on('error', no); });

export async function snapshot(dir, skip) {
  const files = {};
  for await (const path of walk(dir)) if (resolve(path) !== skip) files[relative(dir, path).split(sep).join('/')] = await fingerprint(path);
  return files;
}
export function compare(before, now) {
  const added = Object.keys(now).filter(f => !(f in before)); const gone = Object.keys(before).filter(f => !(f in now)); const changed = Object.keys(before).filter(f => f in now && before[f] !== now[f]);
  const total = Object.keys(before).length; const hit = gone.length + changed.length;
  // Ransomware changes or renames most files at once. Ordinary work doesn't.
  return { added, gone, changed, alarm: total >= 10 && hit / total >= 0.5 };
}

const HELP = `Lock Up: checks for a small business

  node cli.js logins <file>               look for attacks in a sign-in log
  node cli.js snapshot <folder> <file>    remember what a folder looks like now
  node cli.js compare <folder> <file>     show what changed since then

Keep the snapshot file on a different disk, so an attacker can't change it too.`;

export async function main([command, a, b], say = console.log) {
  if (command === 'logins' && a) {
    const { events, skipped } = parse(await readFile(a, 'utf8')); const found = findAttacks(events);
    say(`${events.length} sign-ins read${skipped ? `, ${skipped} lines skipped` : ''}.`);
    for (const f of found) say(`\n[${['', 'CHECK', 'ATTACK', 'BREAK-IN'][f.level]}] ${f.title}\n  ${new Date(f.time).toISOString().slice(0, 16).replace('T', ' ')}  ${f.why}\n  Do this: ${f.fix}`);
    if (!found.length) say('Nothing suspicious found.');
    return found.some(f => f.level > 1) ? 2 : 0;
  }
  if ((command === 'snapshot' || command === 'compare') && a && b) {
    if (!(await stat(a)).isDirectory()) throw new Error(`${a} isn't a folder.`);
    const now = await snapshot(a, resolve(b));
    if (command === 'snapshot') { await writeFile(b, JSON.stringify(now, null, 1), { flag: 'wx' }).catch(e => { throw e.code === 'EEXIST' ? new Error(`${b} already exists. Choose a new name, so you don't lose the old snapshot.`) : e; }); say(`Saved ${Object.keys(now).length} files to ${b}.`); return 0; }
    const r = compare(JSON.parse(await readFile(b, 'utf8')), now);
    for (const [word, list] of [['Changed', r.changed], ['Gone', r.gone], ['New', r.added]]) if (list.length) say(`${word}: ${list.length}\n${list.slice(0, 20).map(f => `  ${f}`).join('\n')}${list.length > 20 ? `\n  and ${list.length - 20} more` : ''}`);
    if (r.alarm) say('\n[WARNING] Half or more of your files changed or vanished. If you didn\'t do this, disconnect this computer from the network now.');
    if (!r.changed.length && !r.gone.length && !r.added.length) say('Nothing changed.');
    return r.alarm ? 2 : 0;
  }
  say(HELP); return command ? 1 : 0;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2)).then(c => { process.exitCode = c; }, e => { console.error(e.message); process.exitCode = 1; });
