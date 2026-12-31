// Checks the public email records of a business, which decide whether anyone can send email pretending to be it.

export function cleanDomain(text) {
  const d = String(text ?? '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^.*@/, '').replace(/^www\./, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
  if (d.length > 253 || !/^(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/.test(d)) throw new Error('Enter a web address such as mybusiness.co.zm.');
  return d;
}
/** Long text records arrive in quoted pieces that have to be joined with no space. */
export const joinTXT = data => { const parts = [...String(data).matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(m => m[1]); return parts.length ? parts.join('') : String(data); };

export function judge({ txt, dmarc, mx }) {
  const spf = txt.filter(t => /^v=spf1(\s|$)/i.test(t)); const rules = dmarc.filter(t => /^v=DMARC1\b/i.test(t)); const out = [];
  const add = (state, title, why, fix) => out.push({ state, title, why, fix });
  if (!mx.length) add('info', 'No email is set up here', 'This address doesn’t receive email. It can still be faked, so the checks below matter.');
  if (!spf.length) add('bad', 'No list of allowed senders (SPF)', 'Other mail servers can’t tell your real email from a fake.', 'Ask whoever runs your email for your SPF record, then add it where you manage your web address.');
  else if (spf.length > 1) add('bad', 'Two SPF records', 'There must be only one. With two, the check fails for everyone.', 'Join them into a single record.');
  else if (/(^|\s)\+?all(\s|$)/i.test(spf[0])) add('bad', 'SPF lets anyone send as you', 'The record ends in +all, which allows every server in the world.', 'Change the ending to -all.');
  else if (/\s[-~]all(\s|$)/i.test(spf[0]) || /\sredirect=/i.test(spf[0])) add('good', 'There is a list of allowed senders (SPF)', 'Other mail servers can check who may send your email.');
  else add('warn', 'SPF doesn’t say what to do with fakes', 'The record has no firm ending.', 'End it with -all.');
  const policy = rules.length === 1 ? /(?:^|;)\s*p\s*=\s*(none|quarantine|reject)/i.exec(rules[0])?.[1].toLowerCase() : null;
  if (!rules.length) add('bad', 'No instruction for fake email (DMARC)', 'Mail pretending to be you may reach your customers.', 'Add a DMARC record. Start with p=none to watch, then move to p=quarantine and p=reject.');
  else if (!policy) add('bad', 'The DMARC record is broken', 'Mail servers will ignore it.', 'Keep one record that starts v=DMARC1; p=quarantine.');
  else if (policy === 'none') add('warn', 'DMARC only watches', 'Fakes are reported but still delivered.', 'When your own email passes, change p=none to p=quarantine, then p=reject.');
  else add('good', 'Fake email is stopped (DMARC)', policy === 'reject' ? 'Mail servers are told to refuse it.' : 'Mail servers are told to put it in spam.');
  return out;
}

async function look(name, type, get) {
  const res = await get(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`);
  if (!res.ok) throw new Error('The lookup service isn’t answering. Try again in a minute.');
  const body = await res.json();
  if (body.Status === 3) return null;
  if (body.Status !== 0) throw new Error('That address couldn’t be looked up. Try again in a minute.');
  const code = { TXT: 16, MX: 15 }[type];
  return (body.Answer ?? []).filter(a => a.type === code).map(a => type === 'TXT' ? joinTXT(a.data) : a.data);
}
export async function checkDomain(text, get = fetch) {
  const domain = cleanDomain(text);
  const [txt, dmarc, mx] = await Promise.all([look(domain, 'TXT', get), look(`_dmarc.${domain}`, 'TXT', get), look(domain, 'MX', get)]);
  if (txt === null) throw new Error(`${domain} doesn’t exist. Check the spelling.`);
  return { domain, results: judge({ txt, dmarc: dmarc ?? [], mx: (mx ?? []).filter(m => !/^0 \.$/.test(m)) }) };
}
