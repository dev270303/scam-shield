# Scam Shield

**Got a strange message? Paste it here before you tap anything.**

Every day, people lose savings to messages like *"Your SBI account will be blocked today, update KYC"*, *"Your electricity will be cut tonight, call this officer"*, or *"Earn ₹3,000 a day liking YouTube videos"*. The people most at risk are often parents and grandparents, who can't tell the tricks apart.

Scam Shield doesn't just say "spam". It **points at every trick in the message and explains it in plain words**, then tells you exactly what to do next.

- **Live:** https://dev270303.github.io/scam-shield/

## What it does

- **Marks up the message:** every suspicious phrase is highlighted. Tap one to see why it's a trick.
- **Reads links properly:** shows where a link *really* goes, and catches copycat names (`paytrn.com` for paytm, `sbi-yono-kyc.co.in-verify.xyz`), short links, raw number addresses, look-alike letters from other alphabets, cheap throwaway endings, direct APK downloads and "@" tricks.
- **Recognises about 20 scam patterns:** OTP and PIN requests, "enter PIN to receive money", KYC and PAN pressure, account blocking, electricity cut-offs, fake police and "digital arrest", parcel held, prize and lottery, small upfront fees, task jobs, guaranteed returns, screen-sharing apps, "new number, send money", "sent by mistake" refunds, instant loans, and requests to keep it secret.
- **Knows a real OTP text** ("Do not share it with anyone") is normal, so it doesn't scare people about genuine messages.
- **What to do now:** steps tailored to the scam type, plus the 1930 helpline, cybercrime.gov.in and Chakshu reporting links.
- **Warn your family** with one tap.
- **Spot the scam:** a 10-message quiz to play with parents, with an explanation after each answer.
- **Share to it:** once installed as an app on Android, it appears in the Share menu, so you can send a suspicious SMS straight to it.
- **Private:** all checks run on the device. Nothing is uploaded, so it's safe to paste anything.

## How it works

`engine.js` is a single dependency-free function, `Shield.check(text)`, that returns `{ score, verdict, hits, links, kinds }`.

1. **Phrase rules:** about 20 weighted regular expressions, each with a title and a plain-language reason.
2. **Link analysis:** for each URL it parses the host and checks it against official domains, shorteners, risky endings, brand names, and copycat spellings. Copycats are caught by undoing look-alike swaps (rn→m, 0→o, 1→l) and by edit distance of 1.
3. **Combinations:** a threat together with a non-official link, or a money lure together with a bad link, raises the score.
4. **Verdict:** 55 or above means a scam, 25 or above risky, anything above 0 means check, and 0 is clear. A genuine OTP text gets its own verdict.

It's a set of rules, not a black box, so every warning comes with a reason a person can understand. A clean result is not a guarantee: when in doubt, call the company on the number from its own website.

## Licence

MIT. Made by [Dev Agarwal](https://dev270303.github.io/).
