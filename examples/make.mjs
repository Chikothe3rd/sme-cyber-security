// Makes the example log. The addresses come from ranges set aside for documentation, so they belong to nobody.
import { writeFileSync } from 'node:fs';
const rows = ['time,user,address,result']; const add = (t, u, ip, r) => rows.push(`2026-11-${t},${u},${ip},${r}`);
for (const d of ['16', '17', '18', '19']) { add(`${d} 07:52`, 'mary', '192.0.2.10', 'success'); add(`${d} 08:03`, 'john', '192.0.2.11', 'success'); add(`${d} 08:05`, 'accounts', '192.0.2.12', d === '17' ? 'failed' : 'success'); }
add('17 08:06', 'accounts', '192.0.2.12', 'success');
for (let i = 0; i < 14; i++) add(`18 02:${String(10 + Math.floor(i / 3)).padStart(2, '0')}`, 'accounts', '203.0.113.45', 'failed');
add('18 02:16', 'accounts', '203.0.113.45', 'success');
['admin', 'info', 'mary', 'john', 'sales', 'manager'].forEach((u, i) => add(`19 13:2${i}`, u, '198.51.100.7', 'failed'));
add('19 21:40', 'john', '192.0.2.77', 'success');
writeFileSync(new URL('sign-ins.csv', import.meta.url), `${rows.join('\n')}\n`);
