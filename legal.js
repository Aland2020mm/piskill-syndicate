'use strict';
// Full-page legal documents served at /privacy, /terms and /trademark for Pi Developer Portal review.
// The same topics also appear in the in-app footer modals.
const UPDATED = 'December 14, 2026';
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const DOCS = {
  privacy: {
    title: 'Privacy Policy',
    intro: 'PiSkill Syndicate is an independent community app for Pioneers. This policy explains what the app handles, where it is stored and what you control.',
    sections: [
      ['What stays on your device', ['Your trust data, skill credentials, deals, audit log, language choice and alert preference are stored in your own browser storage. The ECDSA P-256 signing key used for ledger entries is generated in your browser and cannot be exported.', 'Backups you download stay on your device. "Reset local data" in the Trust tab erases this browser storage.']],
      ['What the server receives', ['When the app server is running, the browser sends it the records needed for escrow and ledger verification: bounties, escrow states, skill credential hashes and signed ledger entries. The server validates each field, rebuilds every record from validated values and stores it in its state file. It stores SHA-256 digests of your work, never the work itself.', 'The server returns HMAC-SHA256 receipts and certificates so that records can be checked later. It does not sell, rent or share this data.']],
      ['Pi Network sign-in and payments', ['Inside Pi Browser, the app asks Pi Network for your username, payment permission and wallet address. The access token Pi gives the app is sent to our server once, which asks the Pi Platform API who you are and then issues a signed session token that expires after 12 hours. The access token is not stored.', 'Payments are created through the Pi SDK. The server approves and completes them with the Pi Platform API. The app never asks for, sees or stores your wallet passphrase.']],
      ['Security', ['The app uses a Content Security Policy, rate limits, strict input validation and removal of angle brackets and control characters from text. User text and shared-link data are displayed as plain text. A link you share contains only the bounty or passport you choose, plus a checksum, and anyone who has the link can read it.']],
      ['No tracking', ['The app uses no advertising, analytics or third-party tracking scripts. The only external script is the Pi SDK from sdk.minepi.com.']],
      ['Your choices', ['You can erase browser data at any time from the Trust tab. To ask about records held by the server, contact the project through its GitHub repository.']],
      ['Children', ['The app is intended for Pi Network users and is not directed at children.']],
      ['Changes', ['If this policy changes, the date above changes with it.']]
    ]
  },
  terms: {
    title: 'Terms of Service',
    intro: 'These terms apply to your use of PiSkill Syndicate. By using the app you agree to them.',
    sections: [
      ['The service', ['Bounties are agreements between pioneers. PiSkill Syndicate provides proof-of-skill checks, escrow tracking, SHA-256 work proofs and a signed trust ledger. It is not a bank, an exchange or a custodian.']],
      ['Payments and fees', ['Inside Pi Browser, payments go through the Pi SDK and are approved and completed by the app server through the Pi Platform API. In Sandbox Demo mode, payments are simulated and no real Pi moves. Fees are shown before you pay: a 0.1 Pi listing fee at posting and a 0.5% protocol treasury fee per payment (minimum 0.01 Pi).', 'Escrow release is tracked by the app and is not held by a smart contract. Server payouts are disabled unless the operator enables them.']],
      ['Escrow, proofs and disputes', ['Escrow states follow a fixed order: OPEN, PI_LOCKED, PROOF_SUBMITTED, BUYER_REVIEW, VERIFIED_RELEASED, with DISPUTE_OPEN and JURY_RESOLVED as the arbitration branch. Disputes are decided by a five-juror vote, and in demo mode jurors 1 to 4 are simulated.', 'The hash-chained, signed audit log makes edits to records detectable, but it cannot stop someone who rewrites an entire local record. It is tamper-evident, not tamper-proof.']],
      ['Credentials and trust score', ['Credentials show a quiz result and are not a professional certification. Skill checks are graded in the browser, so credentials are self-attested. The trust score is a demo measure, not a guarantee of a person\'s reliability.']],
      ['Your conduct', ['Do not post illegal, deceptive or harmful work. Do not try to farm trust through fake accounts or circular deals. Follow Pi Network rules.']],
      ['No warranty', ['The app is provided as is, without warranties, under the MIT License. Use it at your own risk. To the extent the law allows, the contributors are not liable for losses arising from its use.']],
      ['Changes', ['These terms may change. Continued use after a change means you accept it.']]
    ]
  },
  trademark: {
    title: 'Pi Trademark Notice',
    intro: 'PiSkill Syndicate is an independent community application built for the Pi Ecosystem.',
    sections: [
      ['Trademarks', ['Pi, Pi Network and the Pi logo are trademarks of their respective owners.']],
      ['Independence', ['This app is not endorsed by or affiliated with the Pi Core Team. All graphics here are original. Payment calls use the Pi SDK inside Pi Browser.']]
    ]
  }
};

const CSS = 'html,body{margin:0;background:#0B0E14;color:#efe6d2;font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}main{max-width:720px;margin:0 auto;padding:20px 16px 48px}a{color:#F3C64F}h1{font:700 28px Georgia,serif;color:#F3C64F;margin:8px 0}h2{font:700 20px Georgia,serif;color:#f6edd8;margin:28px 0 6px}p{color:#cfc6b0;margin:6px 0 12px}header{border-bottom:1px solid #3a3322;background:#0B0E14}header div{max-width:720px;margin:0 auto;padding:6px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px}header b{font:700 18px Georgia,serif;color:#F3C64F}.nav a{display:inline-flex;align-items:center;min-height:44px;padding:0 10px}small{color:#9a917c}';

function page(key) {
  const d = DOCS[key]; if (!d) return '';
  const body = d.sections.map(s => '<section><h2>' + esc(s[0]) + '</h2>' + s[1].map(p => '<p>' + esc(p) + '</p>').join('') + '</section>').join('');
  const nav = [['privacy', 'Privacy'], ['terms', 'Terms'], ['trademark', 'Trademark']].map(x => '<a href="/' + x[0] + '">' + x[1] + '</a>').join('');
  return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><meta name="theme-color" content="#0B0E14"><title>' + esc(d.title) + ' - PiSkill Syndicate</title><meta name="description" content="' + esc(d.title) + ' for PiSkill Syndicate, an independent Pi Network community app."><link rel="icon" href="/logo.svg" type="image/svg+xml"><style>' + CSS + '</style></head><body><header><div><b>PiSkill Syndicate</b><span class="nav"><a href="/">App</a>' + nav + '</span></div></header><main><h1>' + esc(d.title) + '</h1><small>Last updated: ' + UPDATED + '</small><p>' + esc(d.intro) + '</p>' + body + '<p><small>&copy; 2026 PiSkill Syndicate Contributors &middot; MIT License &middot; piskill-syndicate.vercel.app</small></p></main></body></html>';
}
module.exports = { page, DOCS };
