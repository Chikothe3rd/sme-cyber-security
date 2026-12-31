// A short checkup. Weights reflect how much harm each gap can do to a small business, and how often it is used.
export const QUESTIONS = [
  { id: 'twostep', weight: 5, ask: 'Do your email and bank accounts need a code as well as a password?', fix: 'Turn on two-step sign-in, starting with email', how: 'Whoever controls your email can reset every other password. An app such as Google Authenticator is safer than SMS.', time: '20 minutes' },
  { id: 'backup', weight: 5, ask: 'Do you have a copy of your records that isn’t always plugged in or connected?', fix: 'Keep a backup away from the computer', how: 'Copy your books, customer list and stock to a disk each week, then unplug it. Ransomware locks everything it can reach.', time: '1 hour' },
  { id: 'restore', weight: 3, ask: 'Have you opened a file from that backup in the last three months?', fix: 'Test your backup', how: 'Bring back one file. Many people find out a backup is empty on the day they need it.', time: '10 minutes' },
  { id: 'updates', weight: 4, ask: 'Do your computers and phones install updates by themselves?', fix: 'Turn on automatic updates', how: 'On Windows: Settings, then Windows Update. Most attacks use holes that were already fixed.', time: '15 minutes' },
  { id: 'shared', weight: 4, ask: 'Does each worker have their own sign-in, with no shared passwords?', fix: 'Give each person their own account', how: 'When someone leaves you can close one account, and you can see who did what.', time: '1 hour' },
  { id: 'leavers', weight: 3, ask: 'Do you close accounts the same day someone stops working for you?', fix: 'Close the accounts of people who left', how: 'Check email, the till, mobile money, social media pages and the Wi-Fi password.', time: '30 minutes' },
  { id: 'payments', weight: 5, ask: 'Do you phone to confirm before paying a new or changed account number?', fix: 'Phone before you pay new bank details', how: 'Use a number you already had, not the one in the message.', time: '5 minutes' },
  { id: 'antivirus', weight: 3, ask: 'Is virus protection running on every computer?', fix: 'Switch on virus protection', how: 'Windows Security is built in and free. Open it and look for a green tick.', time: '10 minutes' },
  { id: 'wifi', weight: 2, ask: 'Do customers use a different Wi-Fi from your till and office?', fix: 'Separate the customer Wi-Fi', how: 'Most routers have a guest network. Change the router’s own password at the same time.', time: '30 minutes' },
  { id: 'data', weight: 3, ask: 'Do you know where all your customers’ personal details are kept?', fix: 'List where customer details are kept', how: 'Zambia’s Data Protection Act covers NRC numbers, phone numbers and health details. Delete what you don’t need.', time: '1 hour' },
];
export function score(answers) {
  const done = QUESTIONS.filter(q => ['yes', 'no', 'unsure'].includes(answers[q.id]));
  const total = done.reduce((a, q) => a + q.weight, 0); const good = done.filter(q => answers[q.id] === 'yes').reduce((a, q) => a + q.weight, 0);
  return { answered: done.length, percent: total ? Math.round(good / total * 100) : null, todo: done.filter(q => answers[q.id] !== 'yes').sort((a, b) => b.weight - a.weight) };
}
