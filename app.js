(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  let toastT;
  const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(toastT); toastT = setTimeout(() => $('toast').hidden = true, 2600); };

  const SAMPLES = [
    ['🏦 Bank KYC', 'Dear Customer, your SBI YONO account will be BLOCKED today. Please update your PAN card KYC immediately by clicking http://sbi-yono-kyc.co.in-verify.xyz/login or call 9123456780.'],
    ['⚡ Power cut', 'Dear consumer your electricity power will be disconnected tonight at 9:30 pm because your previous month bill was not updated. Please contact our electricity officer immediately 8240123456. Thank you.'],
    ['💼 Easy job', 'Hello! We are hiring part time. Earn ₹3000-₹8000 per day by liking YouTube videos, simple tasks from home. Contact HR on WhatsApp: wa.me/919812345678'],
    ['📦 Parcel', 'IndiaPost: Your parcel is on hold due to an incomplete address. Update within 12 hours or it will be returned: https://indiapost-in.top/track'],
    ['👮 CBI call', 'This is officer Sharma from CBI. A parcel with drugs was found in your name and a case is registered against you. You are under digital arrest. Do not tell anyone in your family. Join the video call now.'],
    ['✅ Real OTP', '482910 is your OTP for login to HDFC Bank NetBanking. Valid for 5 mins. Do not share it with anyone. -HDFC Bank'],
  ];

  /* ---------- check ---------- */
  const VERDICT = {
    scam: ['Very likely a scam', 'Don\'t tap the links, don\'t call the number, don\'t reply.', 'Stop'],
    risky: ['Suspicious. Be careful.', 'It uses tricks scammers use. Check with the company directly before doing anything.', 'Careful'],
    careful: ['Probably fine, but check', 'Only a small warning sign. If it asks for anything, verify it yourself first.', 'Mostly OK'],
    clear: ['No warning signs found', 'Nothing here matches common scam tricks. Still, never share OTPs or PINs with anyone.', 'Looks OK'],
    otp: ['A normal OTP message', 'This looks like a genuine one-time code. Use it only on a page you opened yourself. If someone calls asking for it, that call is the scam.', 'OTP'],
  };
  const TODO = {
    otp: 'Never read this code out to anyone. Bank staff will never ask for it.',
    'pin-to-receive': 'Don\'t enter your UPI PIN. You only enter a PIN to send money, never to receive it.',
    kyc: 'Open your bank\'s own app or visit the branch. Ignore links in the message.',
    block: 'Call the official number printed on your card, bill or the company\'s website, not the one in the message.',
    bill: 'Check your bill in your power company\'s official app or website.',
    prize: 'Delete it. You can\'t win a draw you didn\'t enter.',
    fee: 'Don\'t pay anything to "unlock" money, a prize, a parcel or a job.',
    job: 'Don\'t pay or "invest" for tasks. Block the sender.',
    invest: 'Only invest through a SEBI-registered broker you found yourself.',
    police: 'Hang up. Police never arrest anyone over a video call or ask for money. Tell your family right away.',
    remote: 'Don\'t install any app or share your screen. If you already did, uninstall it and switch off mobile data.',
    secret: 'Tell someone you trust right now. Secrecy is the scammer\'s tool.',
    family: 'Call the person on their old number before you send anything.',
    refund: 'Check your bank app yourself. Don\'t "return" money because of a screenshot.',
    creds: 'Never type card or banking details on a page someone sent you.',
    loan: 'Don\'t install loan apps from links. Use your bank instead.',
    courier: 'Track the parcel on the courier\'s official website by typing it yourself.',
    'link-bad': 'Don\'t open the link. If you already did, don\'t type anything on that page.',
  };

  const RULE = Object.fromEntries(window.Shield.RULES.map(r => [r.id, r]));
  let last = null;
  function run() {
    const text = $('msg').value.trim();
    $('clearBtn').hidden = !text;
    if (!text) { $('result').hidden = true; return; }
    const r = window.Shield.check(text); last = { text, r };
    const [title, sub, kicker] = VERDICT[r.verdict];
    $('result').hidden = false;
    $('result').className = 'result ' + r.verdict;
    $('vTitle').textContent = title; $('vSub').textContent = sub; $('vKicker').textContent = kicker;
    // meter
    const len = 157.1, pct = r.verdict === 'otp' ? 0.05 : r.score / 100;
    $('mBar').style.strokeDasharray = `${(pct * len).toFixed(1)} 200`;
    countTo($('mScore'), r.verdict === 'otp' ? 0 : r.score);
    // highlighted message
    let html = '', pos = 0;
    r.hits.forEach((h, i) => {
      html += esc(text.slice(pos, h.start));
      html += `<mark class="${h.id === 'link' ? 'ok' : ''}" data-h="${i}" tabindex="0">${esc(text.slice(h.start, h.end))}</mark>`;
      pos = h.end;
    });
    html += esc(text.slice(pos));
    $('marked').innerHTML = html; $('explain').hidden = true;
    // reasons
    const rules = r.rules.filter(x => x.id !== 'money' || r.rules.length === 1);
    const badLinks = r.links.filter(l => l.flags.length);
    $('whyCard').hidden = !rules.length && !badLinks.length;
    $('whyH').textContent = r.verdict === 'scam' ? 'What gave it away' : 'Warning signs';
    $('whys').innerHTML = rules.map(x => `<li><b>${esc(x.t)}</b><span>${esc(x.why)}</span></li>`).join('')
      + (badLinks.length ? `<li><b>${badLinks.length === 1 ? 'The link is dodgy' : 'The links are dodgy'}</b><span>See below for exactly why.</span></li>` : '');
    // links
    $('linkCard').hidden = !r.links.length;
    $('links').innerHTML = r.links.map(l => `<li class="${l.flags.length ? 'bad' : l.official ? 'good' : ''}"><code>${esc(l.raw)}</code>
      <p class="host">Really goes to: <b>${esc(l.host)}</b></p>
      ${l.flags.length ? `<ul>${l.flags.map(f => `<li>${esc(f)}</li>`).join('')}</ul>` : `<p class="fine">${esc(l.safeNote || 'No obvious tricks in this address. Still, open sites by typing them yourself.')}</p>`}</li>`).join('');
    // to do
    const steps = [];
    r.kinds.forEach(k => TODO[k] && steps.push(TODO[k]));
    if (r.verdict === 'otp') steps.unshift(TODO.otp);
    if (r.verdict === 'scam' || r.verdict === 'risky') steps.push('Report the sender and delete the message. Block the number.', 'If you already paid or shared details, call 1930 or your bank right now. The first hour matters most.');
    if (!steps.length) steps.push('If it asks you to pay, log in or share anything, verify it yourself through the official app or website first.');
    $('todo').innerHTML = [...new Set(steps)].map(s => `<li>${esc(s)}</li>`).join('');
    $('help').hidden = !(r.verdict === 'scam' || r.verdict === 'risky');
    requestAnimationFrame(() => $('result').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' }));
  }
  function countTo(el, to) {
    const from = +el.textContent || 0, t0 = performance.now();
    const step = t => { const k = Math.min(1, (t - t0) / 600); el.textContent = Math.round(from + (to - from) * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  }
  $('marked').addEventListener('click', e => {
    const m = e.target.closest('mark'); if (!m) return;
    const h = last.r.hits[+m.dataset.h];
    let t, why;
    if (h.id === 'link' || h.id === 'link-bad') {
      const l = last.r.links.find(l => last.text.slice(h.start, h.end).startsWith(l.raw.slice(0, 12)));
      t = h.id === 'link' ? 'A link' : 'A dodgy link'; why = l ? (l.flags[0] || l.safeNote || 'No obvious tricks in this address.') : '';
    } else { const r = RULE[h.id]; t = r.t; why = r.why; }
    $('marked').querySelectorAll('mark.on').forEach(x => x.classList.remove('on')); m.classList.add('on');
    $('explain').innerHTML = `<b>${esc(t)}</b>${esc(why)}`; $('explain').hidden = false;
  });
  $('marked').addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('mark')) e.target.click(); });
  $('goBtn').addEventListener('click', run);
  $('msg').addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run(); });
  let typingT; $('msg').addEventListener('input', () => { clearTimeout(typingT); $('clearBtn').hidden = !$('msg').value; if (!$('result').hidden) typingT = setTimeout(run, 400); });
  $('clearBtn').addEventListener('click', () => { $('msg').value = ''; $('result').hidden = true; $('clearBtn').hidden = true; $('msg').focus(); });
  $('pasteBtn').addEventListener('click', async () => {
    try { const t = await navigator.clipboard.readText(); if (t) { $('msg').value = t; run(); } else toast('Your clipboard is empty'); }
    catch { $('msg').focus(); toast('Long-press the box and choose Paste'); }
  });
  $('samples').innerHTML = SAMPLES.map((s, i) => `<button data-s="${i}">${s[0]}</button>`).join('');
  $('samples').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (!b) return; $('msg').value = SAMPLES[+b.dataset.s][1]; run(); });
  $('shareBtn').addEventListener('click', async () => {
    if (!last) return;
    const r = last.r, reasons = r.rules.filter(x => x.id !== 'money').slice(0, 3).map(x => '• ' + x.t).join('\n');
    const short = last.text.length > 160 ? last.text.slice(0, 157) + '…' : last.text;
    const txt = `⚠️ Watch out for this message:\n\n"${short}"\n\n${r.verdict === 'scam' ? 'It\'s a scam.' : r.verdict === 'risky' ? 'It looks like a scam.' : 'Be careful with it.'}${reasons ? '\n' + reasons : ''}\n\nNever share OTP or PIN. Check any message here: ${location.origin + location.pathname}`;
    if (navigator.share) { try { await navigator.share({ text: txt }); } catch {} }
    else { try { await navigator.clipboard.writeText(txt); toast('Warning copied. Paste it in your family group.'); } catch { toast('Could not copy'); } }
  });

  /* ---------- quiz ---------- */
  const QUIZ = [
    ['VK-HDFCBK', 'Rs.1,250.00 debited from a/c **4821 on 09-12 to VPA swiggy@icici. Not you? Call the number on your card -HDFC Bank', 'real', 'A normal debit alert: it has a masked account number, the merchant, and the bank\'s toll-free number. It asks you for nothing.'],
    ['+91 98xxxxxx21', 'Dear user your account KYC has expired and will be suspended in 24 hrs. Update now: bit.ly/kyc-upd8', 'scam', 'A mobile number, a KYC threat, a deadline and a short link. Four tricks in one line.'],
    ['AX-AMAZON', 'Your order of "boAt Airdopes 141" has been delivered. Rate your experience in the Amazon app.', 'real', 'Sent from a business sender ID, no link to tap, no request. It points you to the app you already have.'],
    ['+44 7700 900123', 'Hi Mum, I dropped my phone in the toilet 😭 this is my new number. Can you pay a bill for me urgently? I\'ll pay you back tomorrow', 'scam', 'The "new number, send money" trick. Call your child on their old number first.'],
    ['JM-TRAI', 'TRAI: Your mobile number will be disconnected in 2 hours due to illegal activity. Press 9 to speak to an officer.', 'scam', 'TRAI never disconnects numbers itself or calls people. It\'s a fear trick that leads to a fake "police" call.'],
    ['BZ-IPPBNK', 'Your IPPB a/c will be blocked today. Pls update PAN: ippb-in.online/pan', 'scam', 'A real bank sender name can be faked, but the link gives it away: ".online" is not India Post Payments Bank\'s site.'],
    ['VM-EPFOHO', 'Dear member, your contribution of Rs 3,600 for Nov-2026 has been credited to your PF account.', 'real', 'A simple information message. No link, no deadline, nothing to do.'],
    ['+91 7065xxxx12', 'Congratulations! Your mobile number won ₹25,00,000 in KBC lottery. To claim, WhatsApp Rana Pratap on 7065xxxx12 and pay ₹12,500 GST.', 'scam', 'A lottery you never entered and a "GST" fee to unlock the prize. Classic.'],
    ['Unknown', 'Work from home: earn ₹500 per task by reviewing hotels on Google Maps. Join our Telegram group for daily payouts!', 'scam', 'Task jobs pay small amounts first, then ask you to "prepay" bigger tasks. That money is gone.'],
    ['JD-ICICIT', 'OTP 774520 for txn of INR 49,999 at AMAZON PAY. Valid 3 mins. Do NOT share OTP with anyone, incl. bank staff.', 'real', 'A genuine OTP text. But if you didn\'t start this payment, someone has your card details: call your bank.'],
  ];
  let qi = 0, qs = 0, answered = false;
  const order = QUIZ.map((_, i) => i).sort(() => Math.random() - 0.5);
  function showQ() {
    if (qi >= QUIZ.length) {
      const pct = qs / QUIZ.length;
      $('qCard').innerHTML = `<div class="q-end"><div class="q-big">${qs}/${QUIZ.length}</div><h2>${pct === 1 ? 'Perfect. Scammers hate you.' : pct >= 0.7 ? 'Sharp eyes!' : 'Good practice. The tricks get easier to spot.'}</h2>
        <p>Share it with someone who gets lots of these messages.</p><div class="q-end-b"><button class="go" id="qShare">Challenge your family</button><button class="ghost" id="qAgain">Play again</button></div></div>`;
      $('qAgain').onclick = () => location.reload();
      $('qShare').onclick = async () => { const t = `I scored ${qs}/10 spotting scam messages. Can you beat me? ${location.origin + location.pathname}#quiz`; if (navigator.share) navigator.share({ text: t }).catch(() => {}); else { await navigator.clipboard.writeText(t); toast('Copied, paste it in your family group'); } };
      return;
    }
    const [from, msg] = QUIZ[order[qi]];
    $('qNum').textContent = `${qi + 1} / ${QUIZ.length}`; $('qScore').textContent = `Score ${qs}`;
    $('qFrom').textContent = from; $('qMsg').textContent = msg; $('qAns').hidden = true; $('qBtns').hidden = false; answered = false;
  }
  $('qBtns').addEventListener('click', e => {
    const b = e.target.closest('[data-a]'); if (!b || answered) return; answered = true;
    const [, , truth, why] = QUIZ[order[qi]], right = b.dataset.a === truth;
    if (right) qs++;
    $('qBtns').hidden = true; $('qAns').hidden = false;
    $('qAns').className = 'q-ans ' + (right ? 'right' : 'wrong');
    $('qAns').innerHTML = `<b>${right ? 'Correct!' : 'Not quite.'} It's ${truth === 'scam' ? 'a scam' : 'genuine'}.</b><p>${esc(why)}</p><button class="go" id="qNext">${qi + 1 === QUIZ.length ? 'See my score' : 'Next message →'}</button>`;
    $('qScore').textContent = `Score ${qs}`;
    $('qNext').onclick = () => { qi++; showQ(); };
    try { navigator.vibrate && navigator.vibrate(right ? 20 : [30, 60, 30]); } catch {}
  });

  /* ---------- tabs ---------- */
  function tab(t) {
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
    $('check').hidden = t !== 'check'; $('quiz').hidden = t !== 'quiz';
    if (t === 'quiz' && !answered && qi === 0) showQ();
  }
  document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => { tab(b.dataset.tab); history.replaceState(null, '', b.dataset.tab === 'quiz' ? '#quiz' : location.pathname); }));

  /* ---------- start: shared text (installed app share target) or #quiz ---------- */
  const q = new URLSearchParams(location.search);
  const shared = [q.get('title'), q.get('text'), q.get('url')].filter(Boolean).join('\n');
  if (shared) { $('msg').value = shared; run(); }
  if (location.hash === '#quiz') tab('quiz');
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
})();
