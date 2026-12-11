/* Scam Shield engine: finds the tricks in a message and explains each one.
   Pure functions, no network. window.Shield.check(text) -> { score, verdict, hits, links, kinds } */
(function () {
  'use strict';

  // Each rule: id, weight, regex (global, case-insensitive), title, why (plain words).
  const RULES = [
    { id: 'otp', w: 40, re: /\b(otp|one[\s-]?time[\s-]?pass(word|code)?|verification code|6[\s-]?digit code|share (the )?code|pin number|upi pin|m-?pin|cvv)\b/gi,
      t: 'Asks for a code, PIN or CVV', why: 'No bank, company or government office will ever ask you for an OTP, PIN or CVV. Anyone asking for it is trying to empty your account.' },
    { id: 'pin-to-receive', w: 45, re: /(enter (your )?(upi )?pin to (receive|get|accept|claim))|(scan (this|the) (qr|code) to (receive|get|claim))|(approve (the )?(collect|request) to (receive|get))/gi,
      t: 'Says you must enter a PIN or scan to receive money', why: 'You never need a PIN or a QR scan to receive money. A PIN only ever sends money out.' },
    { id: 'kyc', w: 25, re: /\b(kyc|pan card|aadhaar|aadhar)\b.{0,40}\b(update|expire|expired|block|blocked|suspend|link|verify|pending)\b|\b(update|complete|verify)\b.{0,25}\b(kyc|pan|aadhaar|aadhar)\b/gi,
      t: 'KYC or PAN "update" pressure', why: 'Banks don\'t block accounts over a text message. Real KYC updates happen in the bank\'s own app or branch, never through a link in an SMS.' },
    { id: 'block', w: 22, re: /\b(account|card|sim|number|wallet|connection|service|electricity|power)\b.{0,35}\b(block(ed)?|suspend(ed)?|deactivat\w+|disconnect\w*|terminat\w+|frozen|freez\w+|cut off|will be (closed|stopped))\b/gi,
      t: 'Threatens to block or cut something off', why: 'Scammers create fear so you act before thinking. Real companies send notices with your account details and give you time.' },
    { id: 'urgent', w: 14, re: /\b(urgent(ly)?|immediately|right now|within \d+ ?(min(ute)?s?|hours?|hrs?)|today only|last (chance|warning|reminder)|final (notice|warning)|act now|expires? (today|tonight|in \d+)|before midnight|asap)\b/gi,
      t: 'Rushes you', why: 'A deadline of minutes or hours is a classic pressure trick. Anything genuine can wait while you call the official number.' },
    { id: 'prize', w: 26, re: /\b(congratulations|congrats|you('ve| have)? won|winner|lottery|lucky draw|jackpot|prize|reward points? (worth|of)|cashback of|gift (card|voucher) (worth|of)|kbc|claim (your|now))\b/gi,
      t: 'Prize, lottery or reward you didn\'t enter', why: 'You can\'t win a draw you never entered. These end with a "processing fee" or a request for bank details.' },
    { id: 'fee', w: 20, re: /\b(processing|registration|clearance|delivery|customs|release|gst|tax|security|refundable) (fee|charge|amount|deposit)\b|\bpay (rs\.?|₹|inr)? ?\d+ (to|for) (receive|get|claim|release|unlock|activate)/gi,
      t: 'Asks you to pay a small fee first', why: 'Paying a fee to receive money, a prize, a parcel or a job is always a scam. The fee is the scam.' },
    { id: 'job', w: 30, re: /\b(work from home|part[\s-]?time job|earn (rs\.?|₹)? ?\d[\d,]* ?(per|\/|a) ?(day|hour|week)|daily (income|earning|payout)|lik(e|ing) (youtube |instagram )?(videos?|posts?|reels?)|rate (hotels?|products?)|simple tasks?|task[\s-]based|prepaid task|telegram (group|task))\b/gi,
      t: 'Easy-money job offer', why: '"Like videos" or "rate hotels" jobs pay a little at first, then ask you to "invest" in tasks. That money never comes back.' },
    { id: 'invest', w: 20, re: /\b(guaranteed|assured|fixed|risk[\s-]?free) (returns?|profit|income)\b|\b(double|triple) your (money|investment)\b|\b\d{2,3}% (returns?|profit) (in|per|every)\b|\b(stock|crypto|trading|ipo) tips?\b|\bvip (group|trading)\b/gi,
      t: 'Promises guaranteed or huge returns', why: 'Real investments never guarantee big returns. "VIP trading groups" are the most common way people lose large sums.' },
    { id: 'police', w: 45, re: /\b(digital arrest|arrest warrant|cbi|narcotics|ncb|enforcement directorate|\bed\b officer|cyber (cell|crime) (officer|department)|customs (officer|department)|money laundering|drugs? (found|in your parcel)|illegal (items?|parcel)|case (has been )?(registered|filed) against you|your (aadhaar|number) (is|was) used)\b/gi,
      t: 'Police, CBI or "digital arrest" threat', why: 'There is no such thing as a "digital arrest". Police never call on video to arrest you or ask for money to clear your name. Hang up.' },
    { id: 'courier', w: 18, re: /\b(parcel|package|shipment|courier|consignment|fedex|dhl|india post|bluedart)\b.{0,50}\b(held|on hold|seized|pending|undeliver\w*|failed|returned|address (issue|incomplete|incorrect)|reschedul\w*)\b/gi,
      t: 'Parcel stuck or held', why: 'Fake delivery texts send you to a payment page for a tiny fee to steal your card details.' },
    { id: 'bill', w: 22, re: /\b(electricity|power|light|gas|water) (bill|connection)\b.{0,60}\b(tonight|today|disconnect\w*|cut|not (been )?updated|pending)\b|\bcontact (our )?(electricity )?officer\b/gi,
      t: 'Electricity or gas cut-off warning', why: 'Power companies don\'t text a personal mobile number to call tonight. Check your bill in the official app instead.' },
    { id: 'remote', w: 35, re: /\b(anydesk|any desk|teamviewer|team viewer|quick ?support|rustdesk|screen ?shar\w*|install (this|the) app|download (this|the) apk|\.apk\b)\b/gi,
      t: 'Asks you to install an app or share your screen', why: 'Screen-sharing and unknown APK apps let scammers watch your OTPs and control your phone. Never install one because someone told you to.' },
    { id: 'secret', w: 16, re: /\b(do not|don't|dont) (tell|share|inform|disclose)\b.{0,30}\b(anyone|family|bank|police)\b|\bkeep (this|it) (confidential|secret)\b/gi,
      t: 'Tells you to keep it secret', why: 'Scammers isolate you so no one can warn you. A real official never says "don\'t tell your family".' },
    { id: 'family', w: 22, re: /\b(hi|hello) (mum|mom|mummy|papa|dad|maa)\b|\b(this is my new number|lost my phone|new number,? save it)\b|\bsend (me )?money (urgently|now|asap)\b/gi,
      t: '"It\'s me, new number" or urgent money from family', why: 'Call the person on their old number before sending anything. Scammers pretend to be children or friends in trouble.' },
    { id: 'refund', w: 16, re: /\b(refund|cashback|reversal|excess (payment|amount)) (of|is)? ?(rs\.?|₹|inr)? ?\d|\bsent (you )?(money|amount|rs\.?|₹) by mistake\b|\breturn (the|my) money\b/gi,
      t: 'Refund or "sent by mistake" story', why: 'Check your bank app yourself. "I sent money by mistake, please return it" is a trick, often using a fake screenshot.' },
    { id: 'creds', w: 28, re: /\b(enter|confirm|verify|update|share|send)\b.{0,25}\b(password|net ?banking|login (details|id)|card (number|details)|debit card|credit card|bank details|account number)\b/gi,
      t: 'Asks for card, password or bank details', why: 'Never type banking details on a page someone sent you. Open the bank\'s app yourself.' },
    { id: 'loan', w: 18, re: /\b(pre[\s-]?approved|instant) (loan|credit)\b|\bloan (approved|sanctioned)\b|\bno (cibil|credit) (check|score)\b/gi,
      t: 'Instant or pre-approved loan', why: 'Loan apps from SMS links often steal your contacts and photos and then blackmail you. Use only your bank or a known lender.' },
    { id: 'money', w: 6, re: /(rs\.?|₹|inr)\s?\d[\d,]*(\.\d+)?|\b\d[\d,]* ?(rs|rupees|lakh|crore)\b/gi,
      t: 'Mentions money', why: 'Money in a surprise message is a reason to slow down.' },
    { id: 'phone', w: 6, re: /(?:\+91[\s-]?)?\b[6-9]\d{9}\b/g, t: 'Asks you to call or WhatsApp a mobile number', why: 'Real companies use toll-free or official numbers. Look up the number on the company\'s own website, not the one in the message.' },
  ];

  const BRANDS = ['sbi', 'onlinesbi', 'hdfc', 'hdfcbank', 'icici', 'icicibank', 'axis', 'axisbank', 'kotak', 'pnb', 'bankofbaroda', 'yesbank', 'paytm', 'phonepe', 'googlepay', 'gpay', 'amazon', 'flipkart',
    'myntra', 'meesho', 'airtel', 'jio', 'vodafone', 'bsnl', 'indiapost', 'incometax', 'uidai', 'epfo', 'irctc', 'netflix', 'whatsapp', 'instagram', 'facebook', 'google', 'microsoft', 'apple', 'paypal', 'fedex', 'dhl', 'bluedart', 'npci', 'bhim', 'rbi', 'sebi', 'lic', 'tatapower', 'bses', 'adani'];
  const OFFICIAL = ['sbi.co.in', 'onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'kotak.com', 'pnbindia.in', 'bankofbaroda.in', 'yesbank.in', 'paytm.com', 'phonepe.com', 'pay.google.com', 'google.com',
    'amazon.in', 'amazon.com', 'flipkart.com', 'myntra.com', 'meesho.com', 'airtel.in', 'jio.com', 'myvi.in', 'bsnl.co.in', 'indiapost.gov.in', 'incometax.gov.in', 'uidai.gov.in', 'epfindia.gov.in', 'irctc.co.in',
    'netflix.com', 'whatsapp.com', 'instagram.com', 'facebook.com', 'microsoft.com', 'apple.com', 'paypal.com', 'fedex.com', 'dhl.com', 'bluedart.com', 'npci.org.in', 'rbi.org.in', 'sebi.gov.in', 'licindia.in',
    'tatapower.com', 'bsesdelhi.com', 'adanielectricity.com', 'cybercrime.gov.in', 'sancharsaathi.gov.in', 'gov.in', 'nic.in', 'youtube.com', 'linkedin.com', 'github.com', 'wikipedia.org'];
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 'cutt.ly', 't.ly', 'is.gd', 'rb.gy', 'shorturl.at', 'tiny.cc', 'ow.ly', 'rebrand.ly', 'v.gd', 'qr.ae', 's.id', 'shrtco.de', 'bitly.com', 'surl.li', 'u.to', 'goo.su', 'clck.ru', 'wa.link', 'wa.me'];
  const RISKY_TLD = ['xyz', 'top', 'club', 'online', 'site', 'icu', 'buzz', 'click', 'link', 'live', 'shop', 'store', 'vip', 'win', 'loan', 'work', 'support', 'help', 'info', 'cfd', 'sbs', 'rest', 'monster', 'cyou', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'cc', 'ws', 'su', 'fun', 'space', 'website', 'host', 'pro', 'bond', 'beauty', 'quest', 'lat'];

  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:com|in|net|org|co|xyz|top|club|online|site|icu|buzz|click|link|live|shop|store|vip|win|loan|work|support|help|info|cfd|sbs|rest|me|ly|gd|at|cc|tk|ml|ga|cf|gq|pw|ws|su|fun|space|website|host|pro|bond|io|app|ru|cn)(?:\/[^\s<>"']*)?)/gi;

  function lev(a, b) {
    const m = a.length, n = b.length; if (Math.abs(m - n) > 2) return 9;
    const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
    for (let j = 1; j <= n; j++) d[0][j] = j;
    for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[m][n];
  }
  const unconfuse = s => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');

  function checkLink(raw) {
    let u = raw.replace(/[).,;!?]+$/, '');
    const full = /^https?:\/\//i.test(u) ? u : 'http://' + u;
    let url; try { url = new URL(full); } catch { return null; }
    const host = url.hostname.toLowerCase().replace(/^www\./, '');
    const flags = [];
    let w = 0;
    const official = OFFICIAL.some(d => host === d || host.endsWith('.' + d));
    const parts = host.split('.');
    const tld = parts[parts.length - 1];
    const base = parts.length >= 2 ? parts[parts.length - 2] : host;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) { flags.push('Uses a raw number address instead of a name. Real companies never do this.'); w += 30; }
    if (host.startsWith('xn--') || host.includes('.xn--')) { flags.push('Uses look-alike letters from another alphabet to copy a real name.'); w += 35; }
    if (url.username || raw.includes('@')) { flags.push('Has an "@" in the address, which hides the real destination.'); w += 25; }
    if (host === 't.me' || host === 'telegram.me' || host === 'chat.whatsapp.com') { flags.push('Invites you into a Telegram or WhatsApp group run by strangers.'); w += 15; }
    if (SHORTENERS.includes(host)) { flags.push('A short link hides where it really goes. Don\'t open short links from strangers.'); w += 18; }
    if (!official && RISKY_TLD.includes(tld)) { flags.push(`Ends in ".${tld}", a cheap ending often used for throwaway scam sites.`); w += 15; }
    if (!official) {
      const words = host.replace(/\.[a-z]+$/, '').split(/[.-]/);
      const brand = BRANDS.find(b => words.some(x => x === b || (x.length > 4 && x.includes(b) && b.length >= 4)));
      const near = !brand && BRANDS.find(b => b.length >= 4 && words.some(x => x !== b && (unconfuse(x) === b || (b.length >= 5 && lev(unconfuse(x), b) === 1))));
      if (brand) { flags.push(`Uses the name "${brand}" but is not that company's official website.`); w += 35; }
      else if (near) { flags.push(`Looks like "${near}" with letters swapped (like rn for m, 0 for o). A classic copycat trick.`); w += 60; }
      if (parts.length >= 4) { flags.push('Has many dots in the name, often used to bury a fake brand name.'); w += 8; }
      if (/(login|verify|secure|update|kyc|account|banking|reward|claim|bonus|free|gift|refund|support|helpdesk)/.test(host)) { flags.push('Has words like "verify", "kyc" or "reward" in the site name itself.'); w += 15; }
      if ((host.match(/-/g) || []).length >= 2) { flags.push('Has several hyphens in the site name, common in fake sites.'); w += 6; }
    }
    if (/\.(apk|exe|scr|bat)(\?|$)/i.test(url.pathname)) { flags.push('Downloads an app or program file directly. Never install apps from links.'); w += 40; }
    if (url.protocol === 'http:' && /^https?:\/\//i.test(u) && !official) { flags.push('Not a secure (https) address.'); w += 5; }
    return { raw: u, host, official, flags, w, safeNote: official ? `This is ${host}, a known official site. Still, type it yourself rather than tapping links in messages.` : '' };
  }

  function check(text) {
    text = String(text || '');
    const hits = [], kinds = new Set();
    let score = 0;
    for (const r of RULES) {
      r.re.lastIndex = 0; let m, found = false;
      while ((m = r.re.exec(text))) {
        if (!m[0]) { r.re.lastIndex++; continue; }
        hits.push({ start: m.index, end: m.index + m[0].length, id: r.id });
        found = true;
      }
      if (found) { kinds.add(r.id); score += r.w; }
    }
    // a real OTP text says "do not share": that is a normal message, not a scam
    const genuineOtp = kinds.has('otp') && /\b(do not|don't|dont|never) share\b/i.test(text) && !/\b(share|send|tell|forward)\b.{0,20}\b(it|otp|code|pin)\b.{0,20}\b(with|to) (me|us|our|the (executive|agent|officer))\b/i.test(text);
    if (genuineOtp) {
      for (const id of ['otp', 'secret']) if (kinds.has(id)) { kinds.delete(id); score -= RULES.find(r => r.id === id).w; }
      for (let i = hits.length - 1; i >= 0; i--) if (hits[i].id === 'otp' || hits[i].id === 'secret') hits.splice(i, 1);
    }
    // phone only matters if paired with a call/whatsapp ask
    if (kinds.has('phone') && !/\b(call|whatsapp|contact|dial|message|sms)\b/i.test(text)) { kinds.delete('phone'); score -= 6; for (let i = hits.length - 1; i >= 0; i--) if (hits[i].id === 'phone') hits.splice(i, 1); }
    const links = [];
    URL_RE.lastIndex = 0; let m;
    while ((m = URL_RE.exec(text))) {
      const l = checkLink(m[0]); if (!l) continue;
      links.push(l); hits.push({ start: m.index, end: m.index + l.raw.length, id: l.flags.length ? 'link-bad' : 'link' });
      score += Math.min(60, l.w);
      if (l.flags.length) kinds.add('link-bad');
    }
    // combinations that almost always mean fraud
    if (links.some(l => !l.official) && (kinds.has('kyc') || kinds.has('block') || kinds.has('bill'))) score += 20;
    if (kinds.has('urgent') && kinds.size >= 3) score += 10;
    if (kinds.has('link-bad') && ['job', 'prize', 'invest', 'fee', 'creds', 'loan', 'refund'].some(k => kinds.has(k))) score += 15;
    if (!links.length && kinds.size === 1 && (kinds.has('money') || kinds.has('phone'))) score = Math.min(score, 8);
    score = Math.max(0, Math.min(100, Math.round(score)));
    if (genuineOtp && score < 25) return { score: 5, verdict: 'otp', hits: [], links, kinds: [...kinds], rules: [] };
    const verdict = score >= 55 ? 'scam' : score >= 25 ? 'risky' : score > 0 ? 'careful' : 'clear';
    // merge overlapping hits so highlighting is clean
    hits.sort((a, b) => a.start - b.start || b.end - a.end);
    const merged = [];
    for (const h of hits) { const last = merged[merged.length - 1]; if (last && h.start < last.end) { if (h.end > last.end) last.end = h.end; continue; } merged.push({ ...h }); }
    return { score, verdict, hits: merged, links, kinds: [...kinds], rules: RULES.filter(r => kinds.has(r.id)) };
  }

  window.Shield = { check, checkLink, RULES };
})();
