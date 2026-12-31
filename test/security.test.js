import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { findAttacks, parse } from '../src/logins.js';
import { checkLink, checkMessage, links } from '../src/message.js';
import { checkDomain, cleanDomain, joinTXT, judge } from '../src/domain.js';
import { QUESTIONS, score } from '../src/checkup.js';
import { compare, main, snapshot } from '../cli.js';

const log = rows => parse(['time,user,address,result', ...rows].join('\n')).events;
const fails = (n, user = 'mary', ip = '203.0.113.1') => Array.from({ length: n }, (_, i) => `2026-11-18 10:0${i},${typeof user === 'function' ? user(i) : user},${ip},failed`);

test('five wrong passwords is an attack, four is a tired worker', () => {
  assert.equal(findAttacks(log(fails(4))).length, 0);
  assert.match(findAttacks(log(fails(5)))[0].title, /guessing the password for mary/);
});
test('slow mistakes across a day are not an attack', () => assert.equal(findAttacks(log(Array.from({ length: 8 }, (_, i) => `2026-11-18 ${String(8 + i).padStart(2, '0')}:00,mary,203.0.113.1,failed`))).length, 0));
test('one address trying many accounts is caught even with one try each', () => assert.match(findAttacks(log(fails(4, i => `user${i}`)))[0].title, /many accounts/));
test('a success after the guessing is the top warning', () => {
  const r = findAttacks(log([...fails(6), '2026-11-18 10:09,mary,203.0.113.1,success']));
  assert.equal(r[0].level, 3); assert.match(r[0].title, /got into mary/);
  assert.equal(findAttacks(log([...fails(6), '2026-11-18 10:09,mary,192.0.2.1,success']))[0].level, 2);
});
test('sign-ins at night are pointed out, using the time as written', () => {
  assert.match(findAttacks(log(['2026-11-18 02:00,mary,192.0.2.1,ok']))[0].title, /outside working hours/);
  assert.equal(findAttacks(log(['2026-11-18 06:00,mary,192.0.2.1,ok', '2026-11-18 19:59,mary,192.0.2.1,ok'])).length, 0);
});
test('reads Linux logs, quoted cells and Windows line endings, and counts what it can’t read', () => {
  assert.deepEqual(parse('Nov 18 02:10:05 shop sshd[9]: Failed password for invalid user admin from 203.0.113.9 port 22 ssh2', 2026).events[0], { time: Date.UTC(2026, 10, 18, 2, 10, 5), user: 'admin', ip: '203.0.113.9', ok: false });
  const r = parse('\uFEFFTime,User,IP,Status\r\n"2026-11-18 10:00","Mary",192.0.2.1,OK\r\nnonsense\r\n2026-13-40 10:00,x,y,ok\r\n');
  assert.equal(r.events.length, 1); assert.equal(r.skipped, 2);
  for (const bad of ['', 'hello', 'time,user,address,result\n']) assert.throws(() => parse(bad));
});
test('the example log shows a break-in, an attack and a late sign-in', async () => {
  const levels = findAttacks(parse(await readFile(new URL('../examples/sign-ins.csv', import.meta.url), 'utf8')).events).map(f => f.level);
  assert.equal(levels[0], 3); assert.ok(levels.includes(2) && levels.includes(1));
});

test('common scams are caught', () => {
  for (const t of ['Dear customer, your account has been suspended. Reply with your PIN to unlock it.', 'I sent K500 to your number by mistake, please return the money', 'Congratulations! You have won K10,000. Pay a processing fee to claim your prize', 'Update your details at http://zanaco-secure.xyz/login', 'Hello, we have new bank details. Please pay urgently today.'])
    assert.equal(checkMessage(t).verdict, 'scam', t);
});
test('ordinary messages are left alone', () => {
  for (const t of ['Good morning, your order of 20 bags is ready for collection at 14:00.', 'Never share your PIN with anyone. Your bank will never ask for it.', 'Please find our invoice attached. Visit https://www.zanaco.co.zm for branch hours.'])
    assert.equal(checkMessage(t).verdict, 'none', t);
});
test('a warning about PINs doesn’t excuse a request in the next sentence', () => assert.equal(checkMessage('Never share your PIN. To verify, send your PIN to this number.').verdict, 'scam'));
test('look-alike, hidden and shortened links are explained', () => {
  for (const l of ['http://zanac0.com.pay.xyz', 'https://zanaco.co.zm@evil.example/', 'http://203.0.113.5/a', 'https://xn--mtn-abc.com', 'mtn-promo.info']) assert.ok(checkLink(l).length, l);
  assert.match(checkLink('https://xn--pple-43d.com')[0].title, /look-alike letters/); assert.match(checkLink('http://a%%b.com')[0].title, /broken address/);
  for (const l of ['https://online.zanaco.co.zm/x', 'https://portal.zra.org.zm']) assert.equal(checkLink(l).length, 0, l);
  assert.deepEqual(links('Mail me at a@shop.com or see bit.ly/abc.'), ['bit.ly/abc']);
});

test('domains are cleaned, and nonsense is refused', () => {
  assert.equal(cleanDomain(' https://www.Shop.co.zm/contact?x=1 '), 'shop.co.zm'); assert.equal(cleanDomain('info@shop.co.zm'), 'shop.co.zm');
  for (const bad of ['', 'shop', 'a b.com', '-x.com', 'x.com&type=ANY']) assert.throws(() => cleanDomain(bad), undefined, bad);
});
test('email records are judged correctly', () => {
  const states = (spf, dmarc) => judge({ txt: spf, dmarc, mx: ['10 mail'] }).map(r => r.state).join();
  assert.equal(states([], []), 'bad,bad'); assert.equal(states(['v=spf1 include:x -all'], ['v=DMARC1; p=reject']), 'good,good');
  assert.equal(states(['v=spf1 +all'], ['v=DMARC1; p=none']), 'bad,warn'); assert.equal(states(['v=spf1 a', 'v=spf1 b'], ['v=DMARC1;']), 'bad,bad');
  assert.equal(states(['v=spf1 mx'], ['v=DMARC1; sp=none; p=quarantine']), 'warn,good'); assert.equal(joinTXT('"v=spf1 inc" "lude:x -all"'), 'v=spf1 include:x -all');
});
test('a missing domain and a broken lookup give different messages', async () => {
  const reply = body => async () => ({ ok: true, json: async () => body });
  await assert.rejects(checkDomain('nope.co.zm', reply({ Status: 3 })), /doesn’t exist/); await assert.rejects(checkDomain('a.co.zm', reply({ Status: 2 })), /Try again/);
  assert.equal((await checkDomain('a.co.zm', reply({ Status: 0 }))).results.length, 3);
});
test('the checkup puts the biggest gaps first, and “not sure” counts as a gap', () => {
  assert.equal(score({}).percent, null);
  const r = score({ wifi: 'no', twostep: 'unsure', updates: 'yes' });
  assert.deepEqual(r.todo.map(q => q.id), ['twostep', 'wifi']); assert.equal(r.percent, Math.round(4 / 11 * 100));
  assert.equal(score(Object.fromEntries(QUESTIONS.map(q => [q.id, 'yes']))).percent, 100);
});

test('the file check notices edits, and sounds the alarm when most files are renamed', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'lockup-'));
  try {
    for (let i = 0; i < 12; i++) await writeFile(join(dir, `f${i}.txt`), `file ${i}`);
    const before = await snapshot(dir); await writeFile(join(dir, 'f0.txt'), 'edited');
    const small = compare(before, await snapshot(dir)); assert.deepEqual(small.changed, ['f0.txt']); assert.equal(small.alarm, false);
    for (let i = 0; i < 8; i++) await rename(join(dir, `f${i}.txt`), join(dir, `f${i}.txt.locked`));
    assert.equal(compare(before, await snapshot(dir)).alarm, true);
    const out = []; const file = join(dir, 'snap.json');
    assert.equal(await main(['snapshot', dir, file], t => out.push(t)), 0); await assert.rejects(main(['snapshot', dir, file], () => {}), /already exists/);
    assert.equal(await main(['compare', dir, file], t => out.push(t)), 0); assert.equal(out.at(-1), 'Nothing changed.');
  } finally { await rm(dir, { recursive: true, force: true }); }
});
