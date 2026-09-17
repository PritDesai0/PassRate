import { escapeHtml } from './utils.js';
import { runPasswordAnalysis } from './analyzer.js';

/* ============================================================
   PASSRATE BOTTOM-RIGHT SECURITY ASSISTANT CHATBOT
   ============================================================ */

const KNOWLEDGE_BASE = [
  {
    keywords: ['hi', 'hello', 'hey', 'start', 'help', 'who are you'],
    response: `👋 <strong>Hello! I'm your PassRate Security Assistant.</strong><br/><br/>You can ask me questions about password security, entropy calculation, breach checks, passphrases, or how to use any PassRate feature!`
  },
  {
    keywords: ['strong', 'good password', 'best password', 'make strong', 'create password'],
    response: `🔑 <strong>Key Principles of a Strong Password:</strong><br/>
• <strong>Length:</strong> Aim for 16+ characters (length dominates entropy math).<br/>
• <strong>Diversity:</strong> Mix uppercase, lowercase, numbers, and symbols.<br/>
• <strong>Uniqueness:</strong> Never reuse passwords across multiple sites.<br/>
• <strong>Randomness:</strong> Avoid dictionary words, names, dates, or keyboard walks (<code style="color:var(--accent)">qwerty</code>).<br/><br/>
💡 <em>Tip: Use PassRate's <strong>Generate</strong> tab to create cryptographically secure passwords or passphrases!</em>`
  },
  {
    keywords: ['passphrase', 'words', 'eff', 'wordlist', 'pass phrase'],
    response: `📖 <strong>What is a Passphrase?</strong><br/>
A passphrase combines multiple random words (e.g. <code style="color:var(--accent)">correct-horse-battery-staple</code>).<br/><br/>
• <strong>Why it's better:</strong> Passphrases leverage extreme length to achieve massive information entropy (80+ bits), making brute-force attacks mathematically impossible while remaining easy for human memory.<br/>
• Try our <strong>EFF Passphrase Generator</strong> in the Generate tab!`
  },
  {
    keywords: ['entropy', 'bit', 'bits', 'math', 'calculate', 'shannon'],
    response: `🧮 <strong>How Entropy (Bits) is Calculated:</strong><br/>
Information entropy measures mathematical unpredictability in bits:<br/>
<code style="color:var(--accent)">E = Length × log2(Charset Size)</code><br/><br/>
• <strong>&lt; 40 bits:</strong> Very Weak (Vulnerable to instant offline cracking).<br/>
• <strong>40 – 60 bits:</strong> Moderate (Resists online logins).<br/>
• <strong>60 – 80 bits:</strong> Strong (Resists standard GPU rigs).<br/>
• <strong>80+ bits:</strong> Extremely Strong (Resists cloud GPU arrays).`
  },
  {
    keywords: ['breach', 'hibp', 'pwned', 'k-anonymity', 'hash', 'sha1', 'privacy', 'leaked'],
    response: `🛡️ <strong>How PassRate Checks Leaks Privately:</strong><br/>
PassRate uses <strong>k-Anonymity</strong> via HaveIBeenPwned:<br/>
1. Your password is hashed with SHA-1 locally on your device.<br/>
2. Only the first 5 hex characters of the hash are sent to the HIBP API.<br/>
3. The server responds with matching hash suffixes, which PassRate compares locally.<br/><br/>
🔒 <em>Your plain password and full hash NEVER leave your browser!</em>`
  },
  {
    keywords: ['email', 'leak', 'email check', 'dark web', 'breach check'],
    response: `✉️ <strong>Email Data Leak Checker:</strong><br/>
Switch to the <strong>Email Leak Check</strong> tab to verify if your email address was compromised in public dark web database dumps.<br/><br/>
If your email is found, immediately change passwords on affected services and enable Two-Factor Authentication (2FA).`
  },
  {
    keywords: ['compare', 'comparison', 'differential', 'side by side'],
    response: `⚖️ <strong>Side-by-Side Password Comparison:</strong><br/>
Use the <strong>Compare</strong> tab to evaluate your current password (A) against a proposed replacement (B). PassRate calculates live score deltas (<code style="color:#10b981">+35%</code>) and entropy gains (<code style="color:#10b981">+24 bits</code>).`
  },
  {
    keywords: ['bulk', 'batch', '500', 'csv', 'txt', 'export', 'formula'],
    response: `📊 <strong>Bulk Password Analyzer & Exports:</strong><br/>
In the Analyze tab, select <strong>Bulk Password Analyzer</strong> to audit up to 500 passwords at once.<br/><br/>
• You can export audit reports as TXT or CSV.<br/>
• CSV exports automatically sanitize formula triggers (<code style="color:var(--accent);">=</code>, <code style="color:var(--accent);">+</code>, <code style="color:var(--accent);">-</code>, <code style="color:var(--accent);">@</code>) for safety.`
  },
  {
    keywords: ['phonetic', 'speakable', 'pronounce'],
    response: `🗣️ <strong>Phonetic Passwords:</strong><br/>
Phonetic passwords use alternating consonant-vowel syllable structures (e.g. <code style="color:var(--accent)">Kov-Taz-92!</code>). They are engineered for voice readability and human memory when credentials must be spoken or recalled without notes.`
  },
  {
    keywords: ['2fa', 'mfa', 'two factor', 'authenticator', 'manager', 'bitwarden', '1password'],
    response: `🔐 <strong>Recommended Security Stack:</strong><br/>
1. <strong>Password Manager:</strong> Use Bitwarden, 1Password, or KeePassXC to generate and store unique credentials.<br/>
2. <strong>2FA/MFA:</strong> Enable TOTP Authenticator apps (Aegis, Ente, 1Password) or hardware keys (YubiKey) on critical accounts.`
  }
];

export function initChatbot() {
  const toggleBtn = document.getElementById('chatbot-toggle');
  const panel = document.getElementById('chatbot-panel');
  const closeBtn = document.getElementById('chatbot-close');
  const sendBtn = document.getElementById('chatbot-send');
  const inputEl = document.getElementById('chatbot-input');
  const messagesEl = document.getElementById('chatbot-messages');

  if (!toggleBtn || !panel) return;

  toggleBtn.addEventListener('click', () => {
    panel.classList.toggle('hidden');
    if (!panel.classList.contains('hidden')) {
      if (inputEl) inputEl.focus();
      hideBadge();
    }
  });

  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      panel.classList.add('hidden');
    });
  }

  if (sendBtn && inputEl) {
    sendBtn.addEventListener('click', handleUserMessage);
    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') handleUserMessage();
    });
  }

  // Quick suggestion chips
  document.querySelectorAll('.chatbot-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const q = chip.getAttribute('data-question');
      if (q && inputEl) {
        inputEl.value = q;
        handleUserMessage();
      }
    });
  });

  function hideBadge() {
    const badge = document.getElementById('chatbot-badge');
    if (badge) badge.style.display = 'none';
  }

  function handleUserMessage() {
    const text = (inputEl.value || '').trim();
    if (!text) return;

    appendMessage('user', text);
    inputEl.value = '';

    // Typing indicator
    const typingId = appendTypingIndicator();

    setTimeout(() => {
      removeTypingIndicator(typingId);
      const reply = generateBotResponse(text);
      appendMessage('bot', reply);
    }, 400);
  }

  function appendMessage(sender, htmlContent) {
    if (!messagesEl) return;
    const msgDiv = document.createElement('div');
    msgDiv.className = `chatbot-msg chatbot-msg-${sender}`;

    if (sender === 'bot') {
      msgDiv.innerHTML = `
        <div class="chatbot-avatar">🤖</div>
        <div class="chatbot-bubble">${htmlContent}</div>
      `;
    } else {
      msgDiv.innerHTML = `
        <div class="chatbot-bubble">${escapeHtml(htmlContent)}</div>
      `;
    }

    messagesEl.appendChild(msgDiv);
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  function appendTypingIndicator() {
    if (!messagesEl) return null;
    const id = 'typing-' + Date.now();
    const div = document.createElement('div');
    div.id = id;
    div.className = 'chatbot-msg chatbot-msg-bot';
    div.innerHTML = `
      <div class="chatbot-avatar">🤖</div>
      <div class="chatbot-bubble typing-dots">
        <span>.</span><span>.</span><span>.</span>
      </div>
    `;
    messagesEl.appendChild(div);
    messagesEl.scrollTop = messagesEl.scrollHeight;
    return id;
  }

  function removeTypingIndicator(id) {
    if (!id) return;
    const el = document.getElementById(id);
    if (el) el.remove();
  }

  function generateBotResponse(userQuery) {
    const query = userQuery.toLowerCase().trim();

    // 1. Direct password check evaluation (if user typed a password or asked to evaluate)
    if (query.length >= 3 && !query.includes(' ') && !query.startsWith('how') && !query.startsWith('what') && !query.startsWith('why')) {
      const analysis = runPasswordAnalysis(userQuery);
      return `🔍 <strong>Instant Password Security Audit:</strong><br/>
• <strong>Password:</strong> <code style="color:var(--text-main); font-weight:600;">${escapeHtml(userQuery)}</code><br/>
• <strong>Strength:</strong> <span style="font-weight:600; color:${getStrengthColor(analysis.strength)}">${analysis.strength} (${analysis.score}/100)</span><br/>
• <strong>Entropy:</strong> ${analysis.entropy} bits<br/>
• <strong>Issues/Feedback:</strong> ${analysis.feedback.length > 0 ? analysis.feedback.join(' ') : 'Passes basic security checks.'}<br/><br/>
💡 <em>Tip: Test passphrases or longer passwords in the <strong>Analyze</strong> tab!</em>`;
    }

    // 2. Knowledge base matching
    for (const kb of KNOWLEDGE_BASE) {
      if (kb.keywords.some(kw => query.includes(kw))) {
        return kb.response;
      }
    }

    // 3. Fallback answer
    return `🤔 <strong>Great Question!</strong><br/><br/>
For the best security:<br/>
• Use 16+ characters or a 4-word passphrase.<br/>
• Avoid personal names, dates, or repetitive patterns.<br/>
• Check your passwords for known dark web leaks in the <strong>Analyze</strong> tab.<br/><br/>
Feel free to ask about <em>entropy, passphrases, breach checks, 2FA, or bulk reports!</em>`;
  }

  function getStrengthColor(strength) {
    if (strength === 'Very Weak') return '#ef4444';
    if (strength === 'Weak') return '#f97316';
    if (strength === 'Moderate') return '#eab308';
    if (strength === 'Strong') return '#10b981';
    return '#06b6d4';
  }
}
