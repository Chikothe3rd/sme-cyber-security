// Reads a sign-in log and looks for the patterns an attacker leaves behind.

const TEN_MINUTES = 10 * 60000;
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

/** Times are read as written, with no time zone change, so "02:14" in the log means 02:14 here. */
function readTime(text) {
  const m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?/.exec(text);
  if (!m) return NaN;
  const [y, mo, d, h, mi, s] = m.slice(1).map(x => Number(x ?? 0));
  return mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 ? Date.UTC(y, mo - 1, d, h, mi, s) : NaN;
}

function splitCSV(line) {
  const out = []; let cell = ''; let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) { if (c === '"' && line[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') quoted = false; else cell += c; }
    else if (c === '"') quoted = true; else if (c === ',') { out.push(cell); cell = ''; } else cell += c;
  }
  return [...out, cell].map(x => x.trim());
}

/** Accepts a CSV with time, user, address and result columns, or a Linux auth.log. Lines it can't read are counted, not hidden. */
export function parse(text, year = new Date().getFullYear()) {
  const lines = String(text).replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim());
  if (!lines.length) throw new Error('This file is empty.');
  const head = splitCSV(lines[0]).map(h => h.toLowerCase());
  const col = names => head.findIndex(h => names.includes(h));
  const at = { time: col(['time', 'date', 'datetime', 'timestamp']), user: col(['user', 'username', 'account', 'email']), ip: col(['ip', 'address', 'ip address', 'source']), result: col(['result', 'status', 'outcome']) };
  const events = []; let skipped = 0;
  if (Object.values(at).every(i => i >= 0)) {
    for (const line of lines.slice(1)) {
      const c = splitCSV(line); const time = readTime(c[at.time] ?? ''); const r = (c[at.result] ?? '').toLowerCase();
      const ok = /^(ok|success|successful|succeeded|accepted|true)$/.test(r); const bad = /^(fail|failed|failure|denied|invalid|wrong password|false)$/.test(r);
      if (Number.isNaN(time) || !c[at.user] || !(ok || bad)) skipped++; else events.push({ time, user: c[at.user].toLowerCase(), ip: c[at.ip] || 'unknown', ok });
    }
  } else {
    let sawLog = false;
    for (const line of lines) {
      const m = /^(\w{3})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) .*?sshd.*?(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)/.exec(line);
      if (m && m[1] in MONTHS) { sawLog = true; events.push({ time: Date.UTC(year, MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]), user: m[7].toLowerCase(), ip: m[8], ok: m[6] === 'Accepted' }); } else skipped++;
    }
    if (!sawLog) throw new Error('This isn’t a sign-in log the app can read. It needs the columns time, user, address and result.');
  }
  if (!events.length) throw new Error('No sign-ins could be read from this file.');
  return { events: events.sort((a, b) => a.time - b.time), skipped };
}

/** The most events that fall inside any ten-minute stretch, and which ones they are. */
function busiest(events) {
  let best = []; let start = 0;
  for (let end = 0; end < events.length; end++) { while (events[end].time - events[start].time > TEN_MINUTES) start++; if (end - start + 1 > best.length) best = events.slice(start, end + 1); }
  return best;
}
const group = (list, key) => list.reduce((m, x) => m.set(x[key], [...(m.get(x[key]) ?? []), x]), new Map());

export function findAttacks(events, { opens = 6, closes = 20 } = {}) {
  const found = [];
  for (const [ip, list] of group(events, 'ip')) {
    const burst = busiest(list.filter(e => !e.ok)); const users = [...new Set(burst.map(e => e.user))];
    const spray = users.length >= 4; const guessing = burst.length >= 5;
    if (!spray && !guessing) continue;
    const last = burst.at(-1).time; const got = list.find(e => e.ok && e.time >= burst[0].time && e.time <= last + 60 * 60000);
    if (got) found.push({ level: 3, title: `Someone may have got into ${got.user}`, time: got.time, why: `${burst.length} wrong passwords came from ${ip}, then one worked.`, fix: `Change the password for ${got.user} now, sign it out everywhere, and check what it did.` });
    else if (spray) found.push({ level: 2, title: 'One address tried many accounts', time: burst[0].time, why: `${ip} tried ${users.length} accounts in ten minutes: ${users.slice(0, 5).join(', ')}${users.length > 5 ? ' and more' : ''}.`, fix: `Block ${ip}, and turn on two-step sign-in for everyone.` });
    else found.push({ level: 2, title: `Someone is guessing the password for ${users.join(' and ')}`, time: burst[0].time, why: `${burst.length} wrong passwords from ${ip} in ten minutes.`, fix: `Block ${ip}, and lock accounts for a while after five wrong passwords.` });
  }
  const night = events.filter(e => e.ok).filter(e => { const h = new Date(e.time).getUTCHours(); return h < opens || h >= closes; });
  for (const [user, list] of group(night, 'user')) found.push({ level: 1, title: `${user} signed in outside working hours`, time: list[0].time, why: `${list.length} ${list.length === 1 ? 'time' : 'times'}, first from ${list[0].ip}.`, fix: `Ask ${user} if it was them. If not, treat it as a break-in.` });
  return found.sort((a, b) => b.level - a.level || a.time - b.time);
}
