# Lock Up

Finds attacks, scams and weak spots for small businesses in Zambia, and says what to do next.

**Live demo:** https://sme-cyber-security-chikoma.vercel.app

![The results from a sign-in log](docs/screenshot.png)

## The problem

Small businesses run on email, mobile money and one or two computers, usually with nobody in charge of security. Most advice is written for large companies.

## What it does

- **Checkup:** ten questions that turn into a to-do list, biggest risk first
- **Check a message:** points out the tricks in a suspicious SMS, WhatsApp or email
- **Check sign-ins:** reads a sign-in log and finds password guessing, one address trying many accounts, break-ins and sign-ins at night
- **Check my email:** looks up whether anyone can send email pretending to be your business (SPF and DMARC)
- **I've been attacked:** steps to follow in order, with who to report to in Zambia
- **File check:** a small command-line tool that notices when most files in a folder change at once, as they do in a ransomware attack

## How attacks are found

Five wrong passwords from one address within ten minutes count as guessing. Four different accounts from one address count as trying many accounts. If a password then works from the same address within an hour, it is reported as a possible break-in.

## How it works

| File | What is in it |
| --- | --- |
| `src/logins.js` | Reads CSV and Linux sign-in logs and finds attacks |
| `src/message.js` | Scam signs, look-alike links and shortened links |
| `src/domain.js` | Email record checks |
| `src/checkup.js`, `src/incident.js` | Questions, response steps and contacts |
| `cli.js` | The same log check, plus the file check, for a computer or server |
| `test/security.test.js` | Tests |

On a computer:

```
node cli.js logins examples/sign-ins.csv
node cli.js snapshot "C:/Shop records" E:/before.json
node cli.js compare "C:/Shop records" E:/before.json
```

## Run it

```
python3 -m http.server 8000
```

Then open http://localhost:8000. Any static file server works. Tests need Node 20 or later: `npm test`.

## Privacy

Messages, logs and answers stay on the device. The email check sends only the web address to Google's public DNS service. The page's security policy blocks connections to anywhere else.

## Limits

Lock Up finds problems; it doesn't block them. It doesn't replace antivirus, a firewall or a security professional. A message with no known tricks can still be a scam. The example log uses addresses reserved for documentation, so they belong to nobody.

Contacts were checked on 31 December 2026: [ZmCIRT](https://www.cirt.zm/contact.php). The 24-hour limit for reporting a data breach comes from a Zambian law firm's guide, so get legal advice for a real case.

## How it was built

Built with help from Claude, an AI assistant.
