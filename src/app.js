import { $, el, load, save } from './dom.js';
import { findAttacks, parse } from './logins.js';
import { checkMessage } from './message.js';
import { checkDomain } from './domain.js';
import { QUESTIONS, score } from './checkup.js';
import { CONTACTS, PLANS } from './incident.js';

const KEY = 'lockup-v1';
const saved = load(KEY);
let answers = saved && typeof saved === 'object' ? saved : {};
let plan = 'ransom'; let message = ''; let messageResult = null; let logResult = null; let domainResult = null; let hours = { opens: 6, closes: 20 }; let logEvents = null;

function say(text, bad = false) { $('note').textContent = text; $('note').className = bad ? 'note bad' : 'note'; }
function attempt(fn) { say(''); try { fn(); return true; } catch (e) { say(e.message, true); return false; } }
const field = (label, control) => el('label', { className: 'field' }, label, control);
const finding = (state, word, title, ...body) => el('li', { className: `finding ${state}` }, el('b', { className: 'tag', textContent: word }), el('div', {}, el('h3', { textContent: title }), body));

const pages = {
  checkup() {
    const r = score(answers);
    return [
      el('h2', { textContent: r.answered < QUESTIONS.length ? 'Ten questions to find your weak spots' : r.todo.length ? `${r.todo.length} ${r.todo.length === 1 ? 'thing' : 'things'} to lock` : 'Everything on this list is locked' }),
      el('p', { className: 'lead', textContent: r.answered < QUESTIONS.length ? `${r.answered} of ${QUESTIONS.length} answered. The most harmful gaps go to the top of your list.` : 'Work from the top. Come back in three months and check again.' }),
      el('div', { className: 'two' },
        el('ol', { className: 'plain locks' }, QUESTIONS.map(q => el('li', {}, el('fieldset', {}, el('legend', { textContent: q.ask }), el('div', { className: 'choice' }, [['yes', 'Yes'], ['no', 'No'], ['unsure', 'Not sure']].map(([v, t]) => el('label', {}, el('input', { type: 'radio', name: q.id, id: `${q.id}-${v}`, value: v, checked: answers[q.id] === v, onchange: () => attempt(() => { answers = { ...answers, [q.id]: v }; render(); save(KEY, answers); }) }), t))))))),
        el('aside', { 'aria-label': 'Your list' }, r.percent === null ? el('p', { textContent: 'Your list appears here as you answer.' }) : [el('p', { className: 'score' }, el('strong', { textContent: `${r.percent}%` }), ' of what matters is locked'), el('progress', { max: 100, value: r.percent, 'aria-label': 'Locked' }),
          el('ol', { className: 'todo' }, r.todo.map(q => el('li', {}, el('strong', { textContent: q.fix }), el('p', { textContent: q.how }), el('small', { textContent: `About ${q.time}` })))), !r.todo.length && el('p', { textContent: 'No gaps found so far.' })])),
    ];
  },
  message() {
    const r = messageResult;
    return [el('h2', { textContent: 'Is this message a scam?' }), el('p', { className: 'lead', textContent: 'Paste an SMS, WhatsApp or email. It is checked on this device and not sent anywhere.' }),
      el('div', { className: 'two' }, el('form', { className: 'stack', onsubmit: e => { e.preventDefault(); message = new FormData(e.target).get('m'); attempt(() => { messageResult = null; messageResult = checkMessage(message); }); render(); } }, field('Message', el('textarea', { name: 'm', id: 'm', required: true, maxLength: 5000, value: message })), el('button', { textContent: 'Check message' }), el('button', { type: 'button', className: 'link', textContent: 'Try an example', onclick: () => { message = 'URGENT: Your mobile money account will be blocked today. Verify at http://airtel-zm-support.xyz and confirm your PIN within 2 hours.'; messageResult = checkMessage(message); say(''); render(); } })),
        el('section', { 'aria-live': 'polite' }, r ? [el('h3', { className: `verdict ${r.verdict}`, textContent: { scam: 'This looks like a scam', careful: 'Be careful with this one', none: 'No known tricks found' }[r.verdict] }), el('ul', { className: 'plain' }, r.signs.map(s => finding(s.points > 3 ? 'bad' : 'warn', s.points > 3 ? 'Serious' : 'Warning', s.title, el('p', { textContent: s.why })))),
          el('p', { textContent: r.verdict === 'none' ? 'That doesn’t prove it is safe. If it asks for money or details, phone the person on a number you already know.' : 'Don’t reply, tap links or pay. Phone the company on a number you already know.' })] : el('p', { className: 'empty', textContent: 'The result shows each trick found, and why it matters.' })))];
  },
  logins() {
    const read = text => { const p = parse(text); logEvents = p; logResult = findAttacks(p.events, hours); };
    const hour = (name, label) => field(label, el('select', { id: name, onchange: e => { hours = { ...hours, [name]: Number(e.target.value) }; if (logEvents) logResult = findAttacks(logEvents.events, hours); render(); } }, Array.from({ length: 25 }, (_, h) => el('option', { value: h, selected: h === hours[name], textContent: `${String(h).padStart(2, '0')}:00` }))));
    return [el('h2', { textContent: 'Has anyone tried to break in?' }), el('p', { className: 'lead', textContent: 'Choose a sign-in log from your email, website or server. It is read on this device and not uploaded.' }),
      el('div', { className: 'bar' }, field('Log file', el('input', { type: 'file', id: 'file', accept: '.csv,.log,.txt', onchange: async e => { const f = e.target.files[0]; if (!f) return; if (f.size > 20e6) return say('That file is over 20 MB. Export a shorter period.', true); const text = await f.text(); logResult = logEvents = null; attempt(() => read(text)); render(); } })), hour('opens', 'Work starts'), hour('closes', 'Work ends'), el('button', { type: 'button', className: 'quiet', textContent: 'Try the example log', onclick: async () => { try { const res = await fetch('examples/sign-ins.csv'); if (!res.ok) throw new Error(); const t = await res.text(); attempt(() => read(t)); render(); } catch { say('The example couldn’t be loaded. Check your connection.', true); } } })),
      logResult ? [el('p', { textContent: `${logEvents.events.length} sign-ins read${logEvents.skipped ? `, and ${logEvents.skipped} lines skipped because they couldn’t be read` : ''}.` }), logResult.length ? el('ul', { className: 'plain' }, logResult.map(f => finding(f.level > 1 ? 'bad' : 'warn', { 3: 'Break-in', 2: 'Attack', 1: 'Check' }[f.level], f.title, el('p', { textContent: `${new Date(f.time).toLocaleString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}. ${f.why}` }), el('p', { className: 'do', textContent: f.fix })))) : el('p', { className: 'verdict none', textContent: 'Nothing suspicious found' })] : el('p', { className: 'empty', textContent: 'The file needs four columns: time, user, address and result. Linux auth.log files work too.' })];
  },
  email() {
    const r = domainResult;
    return [el('h2', { textContent: 'Can someone send email as you?' }), el('p', { className: 'lead', textContent: 'Type your business’s web address. The app looks up its public email records using Google’s lookup service.' }),
      el('form', { className: 'bar', onsubmit: async e => { e.preventDefault(); const form = e.target; const button = form.querySelector('button'); button.disabled = true; say('Looking…'); try { domainResult = { typed: new FormData(form).get('d') }; Object.assign(domainResult, await checkDomain(domainResult.typed)); say(''); } catch (x) { say(x instanceof TypeError ? 'You seem to be offline. This check needs the internet.' : x.message, true); } button.disabled = false; if (location.hash === '#email') render(); } }, field('Web address', el('input', { name: 'd', id: 'd', required: true, placeholder: 'mybusiness.co.zm', autocapitalize: 'none', spellcheck: false, value: r?.typed ?? '' })), el('button', { textContent: 'Check address' })),
      r?.results ? el('section', {}, el('h3', { textContent: r.domain }), el('ul', { className: 'plain' }, r.results.map(x => finding(x.state, { good: 'Good', warn: 'Improve', bad: 'Fix', info: 'Note' }[x.state], x.title, el('p', { textContent: x.why }), x.fix && el('p', { className: 'do', textContent: x.fix }))))) : null];
  },
  help() {
    const p = PLANS[plan];
    return [el('h2', { textContent: 'What happened?' }), el('div', { className: 'choice wide', role: 'group', 'aria-label': 'What happened' }, Object.entries(PLANS).map(([k, x]) => el('button', { type: 'button', id: `plan-${k}`, className: 'quiet', 'aria-pressed': String(k === plan), textContent: x.name, onclick: () => { plan = k; render(); } }))),
      el('div', { className: 'two' }, el('section', {}, el('h3', { textContent: 'Do these in order' }), el('ol', { className: 'plan' }, p.steps.map(s => el('li', { textContent: s })))),
        el('aside', {}, el('h3', { textContent: 'Report it' }), el('ul', { className: 'plain contacts' }, CONTACTS.map(c => el('li', {}, el('strong', { textContent: c.name }), el('p', { textContent: c.what }), c.phone && el('p', {}, el('a', { href: `tel:${c.phone}`, textContent: `Call ${c.phone}` }), ` ${c.note}`), c.email && el('p', {}, el('a', { href: `mailto:${c.email}`, textContent: c.email })), el('p', {}, el('a', { href: c.web, textContent: c.web.replace(/^https?:\/\/(www\.)?/, '').split('/')[0] })))))))];
  },
};
function render() {
  const page = pages[location.hash.slice(1)] ? location.hash.slice(1) : 'checkup'; const focus = document.activeElement?.id;
  document.querySelectorAll('header a').forEach(a => a.hash === `#${page}` ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  $('page').replaceChildren(...pages[page]().flat().filter(Boolean)); if (focus) $(focus)?.focus({ preventScroll: true });
}
addEventListener('hashchange', () => { say(''); render(); });
$('reset').onclick = () => { if (confirm('Clear your checkup answers?')) attempt(() => { answers = {}; render(); save(KEY, answers); }); };
render();
