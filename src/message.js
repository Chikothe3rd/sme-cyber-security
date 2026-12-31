// Points out the tricks used in scam messages. A clean result is never a promise that a message is safe.

const SHORT = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'is.gd', 'rb.gy', 'shorturl.at'];
const BRANDS = { zanaco: ['zanaco.co.zm'], mtn: ['mtn.zm', 'mtn.co.zm', 'mtn.com'], airtel: ['airtel.co.zm', 'airtel.africa', 'airtel.com'], zamtel: ['zamtel.zm', 'zamtel.co.zm'], absa: ['absa.co.zm', 'absa.africa'], stanbic: ['stanbicbank.co.zm'], fnb: ['fnbzambia.co.zm', 'fnb.co.za'], zra: ['zra.org.zm'], napsa: ['napsa.co.zm'], pacra: ['pacra.org.zm'], microsoft: ['microsoft.com', 'microsoftonline.com'], google: ['google.com'], paypal: ['paypal.com'], facebook: ['facebook.com'], whatsapp: ['whatsapp.com'] };
const RULES = [
  { points: 4, test: /\b(send|share|reply with|give|enter|confirm|provide|tell)\b[^.!?\n]{0,40}\b(pin|password|otp|one[- ]time (code|password)|cvv|secret code)\b/i, not: /\b(never|don['’]?t|do not)\b[^.!?\n]{0,25}\b(send|share|reply|give|enter|confirm|provide|tell)\b/i, title: 'It asks for a PIN, password or code', why: 'No bank, network or tax office needs these from you.' },
  { points: 4, test: /\b(sent|send|deposited|transferred)\b[^.!?\n]{0,50}\b(by mistake|wrong(ly)? (number|person)?|in error)\b|\b(reverse|return|refund) (the|my|it|this)?\s*(money|transaction|cash)\b/i, title: 'It says money was sent to you by mistake', why: 'Check your real balance yourself. If money did come in, let your network reverse it.' },
  { points: 3, test: /\b(you('| ha)?ve won|congratulations|winner|lucky draw|claim your (prize|reward|gift))\b/i, title: 'It promises a prize', why: 'You can’t win a draw you didn’t enter.' },
  { points: 3, test: /\b(new|changed|updated) (bank|account|banking) (details|number|account)\b/i, title: 'It gives new bank details', why: 'Fake suppliers do this to steal payments. Phone the supplier on a number you already had.' },
  { points: 2, test: /\b(urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?)|final (notice|warning)|act now|today only)\b/i, title: 'It rushes you', why: 'Scammers hurry you so you don’t stop to check.' },
  { points: 2, test: /\b(will be|has been|is) (blocked|suspended|closed|deactivated|locked|terminated)\b/i, title: 'It threatens to close something', why: 'Go to the real app or office yourself and check.' },
  { points: 2, test: /\b(double your|guaranteed (returns?|profits?)|\d+% (daily|weekly|per day|per week)|investment opportunity)\b/i, title: 'It promises easy profit', why: 'Guaranteed high returns are the main sign of a pyramid scheme.' },
  { points: 2, test: /\b(registration|processing|release|clearance|activation) fee\b/i, title: 'It wants a fee before you get something', why: 'Paying first for a job, loan or parcel you didn’t ask for is a common trick.' },
];

export function links(text) {
  return [...String(text).matchAll(/\bhttps?:\/\/[^\s<>"')\]]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|zm|info|xyz|top|online|site|ly|gl|cc|tk|co|shop|live|click|link|app|biz)\b(?:\/[^\s<>"')\]]*)?/gi)]
    .filter(m => text[m.index - 1] !== '@').map(m => m[0].replace(/[.,;:!?]+$/, ''));
}
const belongs = (host, domain) => host === domain || host.endsWith(`.${domain}`);

export function checkLink(raw) {
  let url; try { url = new URL(/^https?:/i.test(raw) ? raw : `http://${raw}`); } catch { return [{ points: 4, title: 'A link has a broken address', why: 'Its name isn’t valid. Scammers sometimes do this to get past checks, so don’t open it.' }]; }
  const host = url.hostname.toLowerCase().replace(/^www\./, ''); const out = [];
  if (url.username) out.push({ points: 4, title: 'A link hides where it goes', why: `Everything before the @ is a trick. It really opens ${host}.` });
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) out.push({ points: 3, title: 'A link uses numbers instead of a name', why: `Real companies don’t send links like ${host}.` });
  if (host.split('.').some(p => p.startsWith('xn--'))) out.push({ points: 4, title: 'A link uses look-alike letters', why: 'Letters from another alphabet can copy a real name exactly.' });
  if (SHORT.includes(host)) out.push({ points: 2, title: 'A link is shortened', why: `${host} hides the real address until you open it.` });
  // 0 for o and 1 for l are common swaps, so undo them before looking for a brand's name.
  const words = host.replaceAll('0', 'o').replaceAll('1', 'l').split(/[.-]/);
  for (const [brand, real] of Object.entries(BRANDS)) if (words.some(w => w === brand || (brand.length > 4 && w.includes(brand))) && !real.some(d => belongs(host, d))) { out.push({ points: 4, title: `A link pretends to be ${brand}`, why: `${host} isn’t the address we have for ${brand}.` }); break; }
  return out;
}

export function checkMessage(text) {
  text = String(text ?? '').trim();
  if (text.length < 10) throw new Error('Paste the whole message first.');
  const sentences = text.split(/(?<=[.!?\n])\s*/);
  const signs = RULES.filter(r => sentences.some(s => r.test.test(s) && !(r.not && r.not.test(s)))).map(({ points, title, why }) => ({ points, title, why }));
  for (const l of links(text)) for (const s of checkLink(l)) if (!signs.some(x => x.title === s.title)) signs.push(s);
  const points = signs.reduce((a, s) => a + s.points, 0);
  return { signs: signs.sort((a, b) => b.points - a.points), verdict: points >= 4 ? 'scam' : points >= 2 ? 'careful' : 'none' };
}
