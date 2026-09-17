/**
 * PassRate — js/ui.js
 * User Interface Event Binding, Tab Navigation, Theme Manager, and DOM Renderer.
 * Replaces all inline event handlers (onclick) with safe DOM event listeners.
 * Uses textContent and safe DOM sanitization for render outputs.
 */

'use strict';

import { showToast, escapeHtml } from './utils.js';
import { runPasswordAnalysis, strengthColor } from './analyzer.js';
import { checkPasswordBreachHIBP } from './breach.js';
import { generateRandomPassword } from './generator.js';
import { generatePassphrase } from './passphrase.js';
import { generatePhoneticPassword } from './phonetic.js';
import { comparePasswords } from './comparison.js';
import { exportPasswordsTxt, exportPasswordsCsv } from './export.js';

let currentGenMode = 'random';
let currentBulkBatchPasswords = [];

let emailBreachData = null;
let emailCategoryFilter = 'all';
let emailSearchTerm = '';

/* ============================================================
   THEME MANAGER
   ============================================================ */
export function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  try {
    localStorage.setItem('passrate-theme', theme);
  } catch (e) {}

  const toggleBtn = document.getElementById('theme-toggle');
  if (toggleBtn) {
    const isDark = theme === 'dark';
    const label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
    toggleBtn.setAttribute('title', label);
    toggleBtn.setAttribute('aria-label', label);
  }
}

export function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  setTheme(next);
  showToast(`Switched to ${next} theme`, 'info', 2000);
}

/* ============================================================
   TAB MANAGER
   ============================================================ */
export function switchTab(name) {
  if (!name) return;
  const tabs = ['analyze', 'generate', 'compare', 'email-leak', 'about', 'faq', 'contact'];
  const cleanName = String(name).replace(/^nav-/, '').replace(/^tab-/, '').trim();
  const validTab = tabs.includes(cleanName) ? cleanName : 'analyze';

  tabs.forEach(t => {
    const section = document.getElementById('tab-' + t);
    const navBtn = document.getElementById('nav-' + t);
    const isMatch = (t === validTab);

    if (section) {
      if (isMatch) {
        section.classList.remove('hidden');
        section.classList.add('active');
        section.style.display = 'block';
      } else {
        section.classList.remove('active');
        section.classList.add('hidden');
        section.style.display = 'none';
      }
    }
    if (navBtn) {
      if (isMatch) {
        navBtn.classList.add('active');
      } else {
        navBtn.classList.remove('active');
      }
    }
  });

  try {
    if (window.history && window.history.replaceState && window.location.protocol !== 'file:') {
      window.history.replaceState(null, '', '#' + validTab);
    }
  } catch (e) {}

  try {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } catch (e) {
    window.scrollTo(0, 0);
  }
}

/* ============================================================
   GENERATOR SLIDERS & MODE TOGGLE
   ============================================================ */
export function switchGenMode(mode) {
  currentGenMode = mode;
  ['random', 'passphrase', 'phonetic', 'bulk'].forEach(m => {
    const btn = document.getElementById('gen-mode-' + m);
    const ctrl = document.getElementById('gen-controls-' + m);
    if (btn) btn.classList.toggle('active', m === mode);
    if (ctrl) ctrl.classList.toggle('hidden', m !== mode);
  });

  const singleRes = document.getElementById('gen-result');
  const bulkRes = document.getElementById('bulk-result-container');

  if (mode === 'bulk') {
    if (singleRes) singleRes.style.display = 'none';
    if (bulkRes) bulkRes.classList.remove('hidden');
    document.getElementById('generate-btn-text').textContent = 'Generate Bulk Batch';
    generateBulkBatch();
  } else {
    if (bulkRes) bulkRes.classList.add('hidden');
    const labelMap = {
      random: 'Generate Password',
      passphrase: 'Generate Passphrase',
      phonetic: 'Generate Phonetic Password'
    };
    document.getElementById('generate-btn-text').textContent = labelMap[mode] || 'Generate Password';
  }
}

export function updateLengthDisplay(val) {
  const display = document.getElementById('gen-length-display');
  if (display) display.textContent = val;
  const slider = document.getElementById('gen-length');
  if (slider) {
    const pct = ((val - slider.min) / (slider.max - slider.min)) * 100;
    slider.style.setProperty('--val', pct + '%');
  }
}



export function updatePhoneticDisplay(val) {
  const display = document.getElementById('gen-phonetic-display');
  if (display) display.textContent = val;
  const slider = document.getElementById('gen-phonetic-len');
  if (slider) {
    const pct = ((val - slider.min) / (slider.max - slider.min)) * 100;
    slider.style.setProperty('--val', pct + '%');
  }
}

/* ============================================================
   PASSWORD GENERATION TRIGGER
   ============================================================ */
export function handleGenerateAction() {
  if (currentGenMode === 'bulk') {
    generateBulkBatch();
    return;
  }

  let pwd = '';
  let phoneticInfo = null;
  let passphraseInfo = null;

  try {
    if (currentGenMode === 'passphrase') {
      passphraseInfo = generatePassphrase({
        numWords: document.getElementById('gen-words')?.value,
        theme: document.getElementById('gen-wordlist')?.value,
        separator: document.getElementById('gen-separator')?.value,
        casing: document.getElementById('gen-pass-casing')?.value,
        userWord: document.getElementById('gen-user-word')?.value,
        addNumber: document.getElementById('gen-pass-number')?.checked,
        addSymbol: document.getElementById('gen-pass-symbol')?.checked
      });
      pwd = passphraseInfo.passphrase;
    } else if (currentGenMode === 'phonetic') {
      phoneticInfo = generatePhoneticPassword({
        length: document.getElementById('gen-phonetic-len')?.value,
        style: document.getElementById('gen-phonetic-style')?.value,
        separator: document.getElementById('gen-phonetic-sep')?.value,
        casing: document.getElementById('gen-phonetic-casing')?.value,
        userRoot: document.getElementById('gen-phonetic-user')?.value,
        addNumber: document.getElementById('gen-phonetic-num')?.checked,
        addSymbol: document.getElementById('gen-phonetic-sym')?.checked
      });
      pwd = phoneticInfo.password;
    } else {
      pwd = generateRandomPassword({
        length: document.getElementById('gen-length')?.value,
        useUpper: document.getElementById('gen-upper')?.checked,
        useLower: document.getElementById('gen-lower')?.checked,
        useDigits: document.getElementById('gen-digits')?.checked,
        useSymbols: document.getElementById('gen-symbols')?.checked,
        avoidAmbiguous: document.getElementById('gen-ambiguous')?.checked
      });
    }
  } catch (err) {
    const errorMsg = err.message || 'Generation error';
    const genResult = document.getElementById('gen-result');
    const genPwdText = document.getElementById('gen-password-text');
    const guideEl = document.getElementById('gen-pronunciation-guide');
    const labelEl = document.getElementById('gen-strength-label');
    const entEl = document.getElementById('gen-entropy-label');
    const fill = document.getElementById('gen-meter-fill');
    const copyBtn = document.getElementById('copy-btn');

    if (genResult) genResult.style.display = '';
    if (genPwdText) {
      genPwdText.textContent = `⚠️ ${errorMsg}`;
      genPwdText.style.color = '#ef4444';
    }
    if (copyBtn) copyBtn.style.display = 'none';
    if (labelEl) {
      labelEl.textContent = 'Validation Warning';
      labelEl.style.color = '#ef4444';
    }
    if (entEl) entEl.textContent = '—';
    if (fill) {
      fill.style.width = '0%';
      fill.style.background = '#ef4444';
    }
    if (guideEl) {
      guideEl.classList.remove('hidden');
      guideEl.innerHTML = `<span class="warning-text" style="color:#ef4444;">⚠️ ${escapeHtml(errorMsg)}</span>`;
    }
    return;
  }

  if (!pwd) return;

  // Single Result Render
  const genResult = document.getElementById('gen-result');
  const genPwdText = document.getElementById('gen-password-text');
  const copyBtn = document.getElementById('copy-btn');
  if (genPwdText) {
    genPwdText.textContent = pwd;
    genPwdText.style.color = '';
  }
  if (copyBtn) copyBtn.style.display = '';
  genResult.style.display = '';

  // Warnings / Guides
  const guideEl = document.getElementById('gen-pronunciation-guide');
  if (currentGenMode === 'phonetic' && phoneticInfo) {
    guideEl.classList.remove('hidden');
    guideEl.innerHTML = `🗣️ <strong>Pronunciation Guide:</strong> Speak as <span class="pronunciation-text">"${escapeHtml(phoneticInfo.guide)}"</span><br/><small class="text-muted">${escapeHtml(phoneticInfo.note)}</small>`;
  } else if (currentGenMode === 'passphrase' && passphraseInfo && passphraseInfo.warningMessage) {
    guideEl.classList.remove('hidden');
    guideEl.innerHTML = `<span class="warning-text">${escapeHtml(passphraseInfo.warningMessage)}</span>`;
  } else {
    guideEl.classList.add('hidden');
  }

  // Analyze generated password
  const r = runPasswordAnalysis(pwd);
  const color = strengthColor(r.strength);

  const fill = document.getElementById('gen-meter-fill');
  fill.style.width = r.score + '%';
  fill.style.background = r.strength === 'Very Strong'
    ? 'linear-gradient(90deg, #10b981, #06b6d4)'
    : color;

  document.getElementById('gen-strength-label').textContent = r.strength;
  document.getElementById('gen-strength-label').style.color = color;
  document.getElementById('gen-entropy-label').textContent  = r.entropy + ' bits estimated entropy';
}

/* ============================================================
   BULK GENERATION
   ============================================================ */
function generateBulkBatch() {
  const qty = parseInt(document.getElementById('gen-bulk-quantity')?.value) || 10;
  const style = document.getElementById('gen-bulk-style')?.value || 'random';

  currentBulkBatchPasswords = [];

  try {
    for (let i = 0; i < qty; i++) {
      let pwd = '';
      if (style === 'passphrase') {
        pwd = generatePassphrase({
          numWords: 4,
          theme: 'eff',
          separator: '-',
          casing: 'title',
          addNumber: true,
          addSymbol: true
        }).passphrase;
      } else if (style === 'phonetic') {
        pwd = generatePhoneticPassword({
          length: 4,
          style: 'syllable',
          separator: '-',
          casing: 'title',
          addNumber: true,
          addSymbol: true
        }).password;
      } else {
        let useUpper = document.getElementById('gen-upper')?.checked;
        let useLower = document.getElementById('gen-lower')?.checked;
        let useDigits = document.getElementById('gen-digits')?.checked;
        let useSymbols = document.getElementById('gen-symbols')?.checked;
        if (!useUpper && !useLower && !useDigits && !useSymbols) {
          throw new Error('Select at least one character set.');
        }
        pwd = generateRandomPassword({
          length: parseInt(document.getElementById('gen-length')?.value) || 16,
          useUpper,
          useLower,
          useDigits,
          useSymbols,
          avoidAmbiguous: document.getElementById('gen-ambiguous')?.checked ?? false
        });
      }

      if (pwd) {
        const r = runPasswordAnalysis(pwd);
        currentBulkBatchPasswords.push({
          password: pwd,
          entropy: r.entropy,
          score: r.score,
          strength: r.strength
        });
      }
    }
  } catch (err) {
    const container = document.getElementById('bulk-result-container');
    const listEl = document.getElementById('bulk-passwords-list');
    const copyBulkBtn = document.getElementById('btn-copy-bulk');
    const exportTxtBtn = document.getElementById('btn-export-txt');
    const exportCsvBtn = document.getElementById('btn-export-csv');

    if (container) container.classList.remove('hidden');
    if (copyBulkBtn) copyBulkBtn.style.display = 'none';
    if (exportTxtBtn) exportTxtBtn.style.display = 'none';
    if (exportCsvBtn) exportCsvBtn.style.display = 'none';
    if (listEl) {
      listEl.innerHTML = `<div class="feedback-banner" style="color:#ef4444; border-color:rgba(239,68,68,0.3); background-color:rgba(239,68,68,0.08);">⚠️ ${escapeHtml(err.message || 'Generation error')}</div>`;
    }
    return;
  }

  renderBulkResults();
}

export function renderBulkResults() {
  const container = document.getElementById('bulk-result-container');
  const listEl = document.getElementById('bulk-passwords-list');
  const countLabel = document.getElementById('bulk-count-label');
  const copyBulkBtn = document.getElementById('btn-copy-bulk');
  const exportTxtBtn = document.getElementById('btn-export-txt');
  const exportCsvBtn = document.getElementById('btn-export-csv');

  if (!container || !listEl) return;

  container.classList.remove('hidden');
  if (copyBulkBtn) copyBulkBtn.style.display = '';
  if (exportTxtBtn) exportTxtBtn.style.display = '';
  if (exportCsvBtn) exportCsvBtn.style.display = '';
  if (countLabel) countLabel.textContent = currentBulkBatchPasswords.length;

  listEl.innerHTML = '';
  currentBulkBatchPasswords.forEach((item, idx) => {
    const card = document.createElement('div');
    card.className = 'card bulk-item-card';

    const left = document.createElement('div');
    left.className = 'bulk-item-left';

    const pwdSpan = document.createElement('span');
    pwdSpan.className = 'bulk-pwd-text';
    pwdSpan.textContent = `${idx + 1}. ${item.password}`;

    left.appendChild(pwdSpan);

    const right = document.createElement('div');
    right.className = 'bulk-item-right';

    const tagSpan = document.createElement('span');
    tagSpan.className = 'bulk-strength-tag';
    tagSpan.style.color = strengthColor(item.strength);
    tagSpan.textContent = `${item.strength} (${item.entropy} bits)`;

    const copyBtn = document.createElement('button');
    copyBtn.className = 'action-btn-mono bulk-copy-single';
    copyBtn.style.padding = '0.25rem 0.5rem';
    copyBtn.style.fontSize = '0.75rem';
    copyBtn.title = 'Copy password';
    copyBtn.textContent = 'COPY';
    copyBtn.addEventListener('click', () => {
      navigator.clipboard.writeText(item.password).then(() => {
        copyBtn.textContent = '✓ COPIED';
        copyBtn.style.color = '#10b981';
        copyBtn.style.borderColor = '#10b981';
        setTimeout(() => {
          copyBtn.textContent = 'COPY';
          copyBtn.style.color = '';
          copyBtn.style.borderColor = '';
        }, 1500);
      });
    });

    right.appendChild(tagSpan);
    right.appendChild(copyBtn);

    card.appendChild(left);
    card.appendChild(right);
    listEl.appendChild(card);
  });
}

export function handleCopyGeneratedPassword(e) {
  const pwd = document.getElementById('gen-password-text')?.textContent;
  if (!pwd) return;
  const copyBtn = e?.currentTarget || document.getElementById('copy-btn');
  navigator.clipboard.writeText(pwd).then(() => {
    if (copyBtn) {
      const origText = copyBtn.textContent;
      copyBtn.textContent = '✓ COPIED';
      copyBtn.style.color = '#10b981';
      copyBtn.style.borderColor = '#10b981';
      setTimeout(() => {
        copyBtn.textContent = origText || 'COPY';
        copyBtn.style.color = '';
        copyBtn.style.borderColor = '';
      }, 1500);
    }
  });
}

export function handleCopyAllBulk(e) {
  if (currentBulkBatchPasswords.length === 0) return;
  const content = currentBulkBatchPasswords.map(p => p.password).join('\n');
  const copyBtn = e?.currentTarget || document.getElementById('btn-copy-bulk');
  navigator.clipboard.writeText(content).then(() => {
    if (copyBtn) {
      const origText = copyBtn.textContent;
      copyBtn.textContent = '✓ COPIED';
      copyBtn.style.color = '#10b981';
      copyBtn.style.borderColor = '#10b981';
      setTimeout(() => {
        copyBtn.textContent = origText || 'COPY ALL';
        copyBtn.style.color = '';
        copyBtn.style.borderColor = '';
      }, 1500);
    }
  });
}

export function handleExportBulkTxt() {
  if (currentBulkBatchPasswords.length === 0) return;
  exportPasswordsTxt(currentBulkBatchPasswords);
  showToast('Exported TXT file', 'success', 2000);
}

export function handleExportBulkCsv() {
  if (currentBulkBatchPasswords.length === 0) return;
  exportPasswordsCsv(currentBulkBatchPasswords);
  showToast('Exported CSV file (Formula Injection Protected)', 'success', 2000);
}

/* ============================================================
   REAL-TIME PASSWORD ANALYSIS RENDERING
   ============================================================ */
let analysisDebounceTimer = null;

export function handlePasswordInput(value) {
  clearTimeout(analysisDebounceTimer);
  analysisDebounceTimer = setTimeout(() => {
    const personalData = {
      name: document.getElementById('personal-name')?.value,
      nickname: document.getElementById('personal-nickname')?.value,
      birthdate: document.getElementById('personal-birthdate')?.value
    };

    const res = runPasswordAnalysis(value, personalData);
    renderAnalysisOutput(res, value);
  }, 100);
}

function addTraceLog(msg) {
  const traceLog = document.getElementById('trace-log');
  if (!traceLog) return;
  const now = new Date();
  const ts = `[${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}:${String(now.getSeconds()).padStart(2,'0')}]`;
  const div = document.createElement('div');
  div.className = 'trace-line';
  div.innerHTML = `<span class="trace-ts">${ts}</span><span class="trace-msg">${escapeHtml(msg)}</span>`;
  traceLog.appendChild(div);
  traceLog.scrollTop = traceLog.scrollHeight;
}

function renderAnalysisOutput(res, rawPwd) {
  // Score & Gauge
  const scoreVal = document.getElementById('strength-score-val') || document.getElementById('strength-score');
  const labelVal = document.getElementById('strength-label-val') || document.getElementById('strength-label');
  const meterFill = document.getElementById('meter-fill');
  const scalePin = document.getElementById('scale-pin');
  const card = document.getElementById('input-card');

  // Legacy fallback elements
  const legacyScore = document.getElementById('strength-score');
  const legacyLabel = document.getElementById('strength-label');
  if (legacyScore) legacyScore.textContent = res.score;
  if (legacyLabel) {
    legacyLabel.textContent = rawPwd ? res.strength : '—';
    legacyLabel.style.color = rawPwd ? strengthColor(res.strength) : '';
  }

  if (scoreVal) scoreVal.textContent = res.score;
  if (labelVal) {
    labelVal.textContent = rawPwd ? res.strength : '—';
    labelVal.style.color = rawPwd ? strengthColor(res.strength) : '';
  }

  if (meterFill) {
    meterFill.style.width = rawPwd ? res.score + '%' : '0%';
    meterFill.style.background = rawPwd ? strengthColor(res.strength) : '';
  }

  if (scalePin) {
    scalePin.style.left = rawPwd ? res.score + '%' : '0%';
    scalePin.style.color = rawPwd ? strengthColor(res.strength) : 'var(--accent)';
  }

  if (card) {
    card.className = 'card input-card ' + (rawPwd ? 'strength-' + res.strength.toLowerCase().replace(' ', '-') : '');
  }

  // Meta items
  const entropyVal = document.getElementById('entropy-val') || document.getElementById('entropy-value');
  const lengthVal = document.getElementById('length-val') || document.getElementById('length-value');
  const charsetVal = document.getElementById('charset-val') || document.getElementById('charset-value');
  const uniqueVal = document.getElementById('unique-val') || document.getElementById('unique-chars-val');

  const legEntropy = document.getElementById('entropy-value');
  const legLength = document.getElementById('length-value');
  const legCharset = document.getElementById('charset-value');
  const legUnique = document.getElementById('unique-chars-val');
  if (legEntropy) legEntropy.textContent = rawPwd ? `${res.entropy} bits` : '—';
  if (legLength) legLength.textContent = rawPwd ? `${res.length} chars` : '—';
  if (legCharset) legCharset.textContent = rawPwd ? `${res.charset} symbols` : '—';
  if (legUnique) legUnique.textContent = rawPwd ? `${res.uniqueChars} chars` : '—';

  if (entropyVal) entropyVal.textContent = rawPwd ? `${res.entropy} bits` : '—';
  if (lengthVal) lengthVal.textContent = rawPwd ? `${res.length} chars` : '—';
  if (charsetVal) charsetVal.textContent = rawPwd ? `${res.charset} symbols` : '—';
  if (uniqueVal) uniqueVal.textContent = rawPwd ? `${res.uniqueChars} chars` : '—';

  // Feedback Text
  const feedbackEl = document.getElementById('feedback-banner');
  if (feedbackEl) {
    if (!rawPwd) {
      feedbackEl.innerHTML = `<span style="color:var(--text-muted);">Type a password above to initiate live analysis.</span>`;
    } else if (res.feedback && res.feedback.length > 0) {
      feedbackEl.innerHTML = res.feedback.map(item => `<div class="feedback-item-line" style="margin-bottom:0.35rem; line-height:1.4;">${escapeHtml(item)}</div>`).join('');
    } else {
      feedbackEl.innerHTML = `<div class="feedback-item-line">Analyzed successfully.</div>`;
    }
  }

  // Breakdown Pills
  const setBreakdown = (id, count) => {
    const el = document.getElementById(id);
    if (el) el.textContent = count;
  };

  setBreakdown('b-upper', res.breakdown.uppercase);
  setBreakdown('b-lower', res.breakdown.lowercase);
  setBreakdown('b-digits', res.breakdown.digits);
  setBreakdown('b-symbols', res.breakdown.symbols);

  // Recommendations List
  const recsBox = document.getElementById('recommendations-box');
  const recsList = document.getElementById('recommendations-list');
  if (recsList) {
    if (!rawPwd || res.recommendations.length === 0) {
      if (recsBox) recsBox.style.display = 'none';
    } else {
      if (recsBox) recsBox.style.display = '';
      recsList.innerHTML = '';
      res.recommendations.forEach(rec => {
        const li = document.createElement('li');
        li.textContent = rec;
        recsList.appendChild(li);
      });
    }
  }

  if (rawPwd) {
    addTraceLog(`Scanned len=${res.length}, entropy=${res.entropy}b, rating="${res.strength}" (${res.score}/100)`);
  }

  // Trigger live HIBP k-anonymity breach lookup if password length >= 4
  if (rawPwd && rawPwd.length >= 4) {
    runHIBPCheck(rawPwd);
  } else {
    resetHIBPBadge();
  }
}

let hibpDebounceTimer = null;
async function runHIBPCheck(pwd) {
  clearTimeout(hibpDebounceTimer);
  const badge = document.getElementById('hibp-badge');
  const message = document.getElementById('hibp-message');
  const icon = document.getElementById('hibp-icon');

  if (badge) {
    badge.className = 'hibp-badge checking';
    badge.textContent = 'Checking HIBP...';
  }

  hibpDebounceTimer = setTimeout(async () => {
    const res = await checkPasswordBreachHIBP(pwd);
    if (badge) {
      badge.className = `hibp-badge ${res.status}`;
      badge.textContent = res.badge;
    }
    if (message) message.innerHTML = res.message;
    if (icon) icon.textContent = res.icon;
  }, 400);
}

function resetHIBPBadge() {
  const badge = document.getElementById('hibp-badge');
  const message = document.getElementById('hibp-message');
  const icon = document.getElementById('hibp-icon');
  if (badge) {
    badge.className = 'hibp-badge idle';
    badge.textContent = 'Ready';
  }
  if (message) message.textContent = 'Queries 10+ Billion breach entries safely using k-Anonymity 5-char SHA-1 prefixing.';
  if (icon) icon.textContent = '🛡️';
}

/* ============================================================
   SIDE-BY-SIDE COMPARISON ENGINE
   ============================================================ */
export function handleComparisonInput() {
  const pwdA = document.getElementById('cmp-pwd-a')?.value || '';
  const pwdB = document.getElementById('cmp-pwd-b')?.value || '';

  const personalData = {
    name: document.getElementById('personal-name')?.value,
    nickname: document.getElementById('personal-nickname')?.value,
    birthdate: document.getElementById('personal-birthdate')?.value
  };

  const comp = comparePasswords(pwdA, pwdB, personalData);

  // Update A
  document.getElementById('cmp-score-a').textContent = pwdA ? comp.resA.score + '%' : '0%';
  document.getElementById('cmp-label-a').textContent = pwdA ? comp.resA.strength : '—';
  document.getElementById('cmp-label-a').style.color = pwdA ? strengthColor(comp.resA.strength) : '';
  document.getElementById('cmp-meter-a').style.width = pwdA ? comp.resA.score + '%' : '0%';
  document.getElementById('cmp-meter-a').style.background = pwdA ? strengthColor(comp.resA.strength) : '';
  document.getElementById('cmp-entropy-a').textContent = pwdA ? comp.resA.entropy + ' bits' : '—';
  document.getElementById('cmp-length-a').textContent = pwdA ? comp.resA.length + ' chars' : '—';
  document.getElementById('cmp-charset-a').textContent = pwdA ? comp.resA.charset + ' symbols' : '—';

  // Update B
  document.getElementById('cmp-score-b').textContent = pwdB ? comp.resB.score + '%' : '0%';
  document.getElementById('cmp-label-b').textContent = pwdB ? comp.resB.strength : '—';
  document.getElementById('cmp-label-b').style.color = pwdB ? strengthColor(comp.resB.strength) : '';
  document.getElementById('cmp-meter-b').style.width = pwdB ? comp.resB.score + '%' : '0%';
  document.getElementById('cmp-meter-b').style.background = pwdB ? strengthColor(comp.resB.strength) : '';
  document.getElementById('cmp-entropy-b').textContent = pwdB ? comp.resB.entropy + ' bits' : '—';
  document.getElementById('cmp-length-b').textContent = pwdB ? comp.resB.length + ' chars' : '—';
  document.getElementById('cmp-charset-b').textContent = pwdB ? comp.resB.charset + ' symbols' : '—';

  // Verdict & Deltas
  const deltaScoreEl = document.getElementById('cmp-delta-score');
  const deltaEntropyEl = document.getElementById('cmp-delta-entropy');
  const verdictEl = document.getElementById('cmp-verdict');
  const listEl = document.getElementById('cmp-improvements-list');

  if (!pwdA || !pwdB) {
    deltaScoreEl.textContent = '0%';
    deltaEntropyEl.textContent = '+0 bits';
    verdictEl.textContent = 'Enter passwords in both fields above to compare';
    verdictEl.style.color = 'var(--text-muted)';
    listEl.innerHTML = '<li>Type passwords in both fields above to view live security diff.</li>';
    return;
  }

  deltaScoreEl.textContent = (comp.deltaScore >= 0 ? '+' : '') + comp.deltaScore + '%';
  deltaScoreEl.style.color = comp.deltaScore > 0 ? '#10b981' : comp.deltaScore < 0 ? '#ef4444' : 'var(--text-muted)';

  deltaEntropyEl.textContent = (comp.deltaEntropy >= 0 ? '+' : '') + comp.deltaEntropy + ' bits';
  deltaEntropyEl.style.color = comp.deltaEntropy > 0 ? '#10b981' : comp.deltaEntropy < 0 ? '#ef4444' : 'var(--text-muted)';

  verdictEl.textContent = comp.verdict;
  verdictEl.style.color = comp.verdictType === 'better' ? '#10b981' : comp.verdictType === 'worse' ? '#ef4444' : 'var(--text-muted)';

  listEl.innerHTML = '';
  comp.points.forEach(pt => {
    const li = document.createElement('li');
    li.innerHTML = pt.text;
    listEl.appendChild(li);
  });
}

/* ============================================================
   EMAIL DATA LEAK CHECKER
   ============================================================ */
export let bulkEmailResultsData = [];

export async function fetchSingleEmailBreach(email) {
  let dataResult = null;
  // 1. Local server proxy lookup
  try {
    const proxyRes = await fetch(`/api/breach/email?email=${encodeURIComponent(email)}`);
    if (proxyRes.ok) {
      dataResult = await proxyRes.json();
    }
  } catch (err) {
    // Silent fallback
  }

  // 2. Direct client-side API lookup fallback
  if (!dataResult) {
    try {
      const directRes = await fetch(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email)}`);
      if (directRes.ok) {
        const raw = await directRes.json();
        if (raw && raw.ExposedBreaches && Array.isArray(raw.ExposedBreaches.breaches_details)) {
          const list = raw.ExposedBreaches.breaches_details;
          const breaches = list.map(b => {
            const dataItems = (b.xposed_data || '').split(';').map(x => x.trim()).filter(Boolean);
            const hasPassword = dataItems.some(d => d.toLowerCase().includes('password'));
            const hasFinancial = dataItems.some(d => d.toLowerCase().includes('credit') || d.toLowerCase().includes('bank') || d.toLowerCase().includes('payment'));
            return {
              name: b.breach || 'Unknown Breach',
              domain: b.domain || '',
              date: b.xposed_date || 'Unknown',
              records: b.xposed_records || 0,
              description: b.details || '',
              logo: b.logo || '',
              exposedData: dataItems,
              passwordRisk: b.password_risk || 'unknown',
              riskLevel: (b.password_risk === 'plaintext' || hasFinancial) ? 'High Risk' : 'Moderate Risk',
              hasPassword,
              hasFinancial
            };
          });
          dataResult = { email, count: breaches.length, breaches, source: 'Direct API' };
        } else {
          dataResult = { email, count: 0, breaches: [], source: 'Direct API' };
        }
      } else if (directRes.status === 404) {
        dataResult = { email, count: 0, breaches: [], source: 'Direct API' };
      }
    } catch (directErr) {
      console.error('Direct email breach lookup failed:', directErr);
    }
  }

  return dataResult || { email, count: 0, breaches: [], source: 'Error', error: true };
}

export async function handleEmailLeakSubmit(e) {
  if (e) {
    if (typeof e.preventDefault === 'function') e.preventDefault();
  }

  const singleErrEl = document.getElementById('single-email-error');
  const bulkErrEl = document.getElementById('bulk-email-error');
  if (singleErrEl) singleErrEl.classList.add('hidden');
  if (bulkErrEl) bulkErrEl.classList.add('hidden');

  const isBulkMode = document.getElementById('email-mode-bulk')?.classList.contains('active');
  if (isBulkMode) {
    await handleBulkEmailLeakSubmit();
    return;
  }

  const input = document.getElementById('email-leak-input');
  const email = (input ? input.value : '').trim().toLowerCase();

  if (!email || !email.includes('@')) {
    if (singleErrEl) {
      singleErrEl.textContent = '⚠️ Please enter at least one valid email address in the box.';
      singleErrEl.classList.remove('hidden');
    }
    return;
  }

  const loading = document.getElementById('email-leak-loading');
  const container = document.getElementById('email-leak-results');
  const searchBtn = document.getElementById('email-search-btn');

  if (loading) loading.classList.remove('hidden');
  if (container) {
    container.classList.add('hidden');
    container.innerHTML = '';
  }
  if (searchBtn) searchBtn.disabled = true;

  const dataResult = await fetchSingleEmailBreach(email);

  if (dataResult && !dataResult.error) {
    emailBreachData = dataResult;
    emailCategoryFilter = 'all';
    emailSearchTerm = '';
    renderEmailResults(dataResult);
  } else {
    if (container) {
      container.classList.remove('hidden');
      container.innerHTML = `
        <div class="card email-result-card clean-card">
          <div class="result-header red-header">
            <div class="result-icon-badge error-icon">⚠️</div>
            <div>
              <h2 class="result-title">Unable to Complete Leak Check</h2>
              <p class="result-sub">Could not connect to breach database. Please verify network connectivity or check back shortly.</p>
            </div>
          </div>
        </div>
      `;
    }
  }

  if (loading) loading.classList.add('hidden');
  if (searchBtn) searchBtn.disabled = false;
}

export async function handleBulkEmailLeakSubmit() {
  const bulkErrEl = document.getElementById('bulk-email-error');
  if (bulkErrEl) bulkErrEl.classList.add('hidden');

  const textarea = document.getElementById('bulk-email-input');
  const rawText = (textarea ? textarea.value : '').trim();

  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const matches = rawText.match(emailRegex) || [];
  const emails = Array.from(new Set(matches.map(e => e.toLowerCase())));

  if (emails.length === 0) {
    if (bulkErrEl) {
      bulkErrEl.textContent = '⚠️ Please enter at least one valid email address in the box.';
      bulkErrEl.classList.remove('hidden');
    }
    return;
  }

  const progressCard = document.getElementById('bulk-email-progress-card');
  const progressBar = document.getElementById('bulk-progress-bar');
  const progressCount = document.getElementById('bulk-progress-count');
  const progressCurrent = document.getElementById('bulk-progress-current-email');
  const resultsContainer = document.getElementById('bulk-email-results');
  const singleResultsContainer = document.getElementById('email-leak-results');
  const searchBtn = document.getElementById('bulk-email-search-btn');

  if (singleResultsContainer) singleResultsContainer.classList.add('hidden');
  if (resultsContainer) {
    resultsContainer.classList.add('hidden');
    resultsContainer.innerHTML = '';
  }

  if (progressCard) progressCard.classList.remove('hidden');
  if (searchBtn) searchBtn.disabled = true;

  bulkEmailResultsData = [];
  const total = emails.length;

  for (let i = 0; i < total; i++) {
    const email = emails[i];
    const pct = Math.round(((i + 1) / total) * 100);

    if (progressBar) progressBar.style.width = `${pct}%`;
    if (progressCount) progressCount.textContent = `${i + 1} / ${total}`;
    if (progressCurrent) progressCurrent.textContent = `Scanning target (${i + 1}/${total}): ${email}`;

    const res = await fetchSingleEmailBreach(email);
    bulkEmailResultsData.push(res);

    if (i < total - 1) {
      await new Promise(r => setTimeout(r, 200));
    }
  }

  if (progressCard) progressCard.classList.add('hidden');
  if (searchBtn) searchBtn.disabled = false;

  renderBulkEmailResults(bulkEmailResultsData);
}

let bulkFilterCategory = 'all';
let bulkSearchQuery = '';

export function updateBulkEmailCount() {
  const textarea = document.getElementById('bulk-email-input');
  const countTag = document.getElementById('bulk-email-detected-count');
  if (!textarea || !countTag) return;

  const rawText = textarea.value || '';
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const matches = rawText.match(emailRegex) || [];
  const uniqueEmails = new Set(matches.map(e => e.toLowerCase()));
  countTag.textContent = `${uniqueEmails.size} email${uniqueEmails.size === 1 ? '' : 's'} detected`;
}

export function renderBulkEmailResults(results) {
  const container = document.getElementById('bulk-email-results');
  if (!container) return;
  container.classList.remove('hidden');

  let cleanCount = 0;
  let breachedCount = 0;
  let totalBreaches = 0;

  results.forEach(r => {
    if (r.count > 0) {
      breachedCount++;
      totalBreaches += r.count;
    } else {
      cleanCount++;
    }
  });

  const renderTableRows = () => {
    const tbody = document.getElementById('bulk-table-tbody');
    if (!tbody) return;

    const filtered = results.filter(r => {
      const isBreached = r.count > 0;
      if (bulkFilterCategory === 'exposed' && !isBreached) return false;
      if (bulkFilterCategory === 'clean' && isBreached) return false;
      if (bulkSearchQuery) {
        const q = bulkSearchQuery.toLowerCase();
        const matchEmail = r.email.toLowerCase().includes(q);
        const matchBreach = (r.breaches || []).some(b => b.name.toLowerCase().includes(q) || (b.domain && b.domain.toLowerCase().includes(q)));
        if (!matchEmail && !matchBreach) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align:center; padding:2rem; color:var(--text-muted);">
            No email results match your search or filter criteria.
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map((r, idx) => {
      const isBreached = r.count > 0;
      const badgeClass = isBreached ? 'status-breached' : 'status-clean';
      const badgeText = isBreached ? `🚨 EXPOSED (${r.count})` : '🛡️ CLEAN';
      const rowClass = isBreached ? 'bulk-row-breached' : 'bulk-row-clean';
      
      const hasHighRisk = isBreached && (r.breaches || []).some(b => b.riskLevel === 'High Risk');
      const riskClass = !isBreached ? 'risk-clean' : hasHighRisk ? 'risk-high' : 'risk-med';
      const riskText = !isBreached ? 'Clean' : hasHighRisk ? 'High Risk' : 'Moderate Risk';

      const maxVisibleBreaches = 10;
      let breachPillsHtml = '';

      if (!isBreached) {
        breachPillsHtml = '<span style="color:var(--text-muted); font-size:0.8rem;">No breaches detected</span>';
      } else {
        const breaches = r.breaches || [];
        const displayList = breaches.slice(0, maxVisibleBreaches);
        const remainingCount = breaches.length - maxVisibleBreaches;

        const itemsHtml = displayList.map(b => {
          const logoEl = b.logo
            ? `<img src="${escapeHtml(b.logo)}" alt="${escapeHtml(b.name)}" class="breach-pill-logo-img" onerror="this.style.display='none'; this.nextElementSibling.style.display='inline-flex';" /><span class="breach-pill-logo-fallback" style="display:none">${escapeHtml(b.name.charAt(0))}</span>`
            : `<span class="breach-pill-logo-fallback">${escapeHtml(b.name.charAt(0))}</span>`;

          return `<span class="breach-pill-item-logo">${logoEl}<span>${escapeHtml(b.name)}</span></span>`;
        }).join('');

        if (remainingCount > 0) {
          breachPillsHtml = `${itemsHtml}<button type="button" class="breach-see-more-btn" onclick="window.toggleBulkEmailRow(${idx})"><span>+${remainingCount} More (Click to see all details ▾)</span></button>`;
        } else {
          breachPillsHtml = itemsHtml;
        }
      }

      const breachDetailCardsHtml = (r.breaches || []).map(b => {
        const logoHtml = b.logo
          ? `<img src="${escapeHtml(b.logo)}" alt="${escapeHtml(b.name)}" class="breach-logo" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';" /><div class="breach-logo-fallback" style="display:none">${escapeHtml(b.name.charAt(0))}</div>`
          : `<div class="breach-logo-fallback">${escapeHtml(b.name.charAt(0))}</div>`;

        const dataTags = (b.exposedData || []).map(d => {
          const lower = d.toLowerCase();
          let tagClass = 'data-tag-general';
          if (lower.includes('password')) tagClass = 'data-tag-password';
          else if (lower.includes('credit') || lower.includes('bank') || lower.includes('payment')) tagClass = 'data-tag-financial';
          else if (lower.includes('ip') || lower.includes('location')) tagClass = 'data-tag-location';
          else if (lower.includes('phone') || lower.includes('date of birth')) tagClass = 'data-tag-personal';
          return `<span class="data-tag ${tagClass}">${escapeHtml(d)}</span>`;
        }).join('');

        return `
          <div class="card breach-card" style="background:var(--card-bg); border:1px solid var(--border);">
            <div class="breach-card-top" style="margin-bottom:0.5rem;">
              <div class="breach-identity">
                ${logoHtml}
                <div>
                  <h3 class="breach-title" style="font-size:1rem; margin:0;">${escapeHtml(b.name)}</h3>
                  ${b.domain ? `<a href="https://${escapeHtml(b.domain)}" target="_blank" rel="noopener noreferrer" class="breach-domain-link" style="font-size:0.75rem;">${escapeHtml(b.domain)} ↗</a>` : ''}
                </div>
              </div>
              <div class="breach-meta-badges">
                <span class="breach-risk-badge ${b.riskLevel === 'High Risk' ? 'risk-high' : 'risk-med'}">${escapeHtml(b.riskLevel)}</span>
                <span class="breach-date-badge" style="font-size:0.75rem;">📅 ${escapeHtml(b.date)}</span>
              </div>
            </div>
            <div class="breach-stats-row" style="font-size:0.78rem; margin-bottom:0.5rem; color:var(--text-muted);">
              <span>Compromised Records: <strong>${b.records > 0 ? b.records.toLocaleString() : 'Undisclosed'}</strong></span>
              ${b.passwordRisk && b.passwordRisk !== 'unknown' ? `<span> | Hashing: <strong class="mono">${escapeHtml(b.passwordRisk)}</strong></span>` : ''}
            </div>
            <div class="exposed-data-section" style="margin-bottom:0.5rem;">
              <span class="exposed-data-label" style="font-size:0.75rem; font-weight:600; color:var(--text-muted); display:block; margin-bottom:0.25rem;">Exposed Data:</span>
              <div class="exposed-tags-flex" style="display:flex; flex-wrap:wrap; gap:0.2rem;">${dataTags}</div>
            </div>
            ${b.description ? `<div class="breach-description" style="font-size:0.8rem; color:var(--text-muted); margin-top:0.4rem; line-height:1.4;"><p style="margin:0;">${b.description}</p></div>` : ''}
          </div>
        `;
      }).join('');

      return `
        <tr class="${rowClass}">
          <td style="text-align:center;"><strong>${idx + 1}</strong></td>
          <td><strong class="user-email-tag">${escapeHtml(r.email)}</strong></td>
          <td><span class="bulk-status-badge ${badgeClass}">${badgeText}</span></td>
          <td><span class="risk-tag ${riskClass}">${riskText}</span></td>
          <td style="max-width: 340px; word-break: break-word;">${breachPillsHtml}</td>
          <td>
            ${isBreached ? `<button type="button" class="bulk-details-toggle" onclick="window.toggleBulkEmailRow(${idx})">View Details ▾</button>` : '<span style="color:var(--text-muted);">-</span>'}
          </td>
        </tr>
        <tr id="bulk-detail-row-${idx}" class="hidden" style="background-color: var(--surface);">
          <td colspan="6" style="padding:1.25rem;">
            <div style="font-weight:600; margin-bottom:0.75rem; color:var(--accent); display:flex; justify-content:space-between; align-items:center;">
              <span>🔍 Deep Breach Audit for ${escapeHtml(r.email)}</span>
              <span class="badge-mono">${r.count} Breach Source${r.count > 1 ? 's' : ''}</span>
            </div>
            <div class="breaches-grid" style="grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap:1rem;">
              ${breachDetailCardsHtml}
            </div>
          </td>
        </tr>
      `;
    }).join('');
  };

  container.innerHTML = `
    <div class="card email-result-card">
      <div class="result-header flex-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:1rem;">
        <div>
          <h2 class="result-title">Bulk Email Audit Summary Report</h2>
          <p class="result-sub">Comprehensive leak search report for <strong>${results.length}</strong> email target${results.length > 1 ? 's' : ''}.</p>
        </div>
        <button type="button" class="email-search-btn" id="bulk-export-csv-btn">
          <span>📥 EXPORT CSV REPORT</span>
        </button>
      </div>

      <div class="summary-metrics-grid margin-top-1">
        <div class="metric-card"><span class="metric-label">Total Targets</span><span class="metric-value blue-text">${results.length}</span></div>
        <div class="metric-card"><span class="metric-label">Clean Emails</span><span class="metric-value green-text">${cleanCount}</span></div>
        <div class="metric-card danger-metric"><span class="metric-label">Exposed Emails</span><span class="metric-value red-text">${breachedCount}</span></div>
        <div class="metric-card danger-metric"><span class="metric-label">Total Breaches</span><span class="metric-value yellow-text">${totalBreaches}</span></div>
      </div>

      <div class="breaches-controls-bar margin-top-1" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem;">
        <div class="search-filter-box" style="flex:1; min-width:240px;">
          <input type="text" id="bulk-search-input" class="password-input search-input" placeholder="Search bulk results by email or domain..." style="width:100%;" />
        </div>
        <div class="category-pills" style="display:flex; gap:0.4rem;">
          <button class="pill-btn active" id="bulk-pill-all">All (${results.length})</button>
          <button class="pill-btn" id="bulk-pill-exposed">🚨 Exposed (${breachedCount})</button>
          <button class="pill-btn" id="bulk-pill-clean">🛡️ Clean (${cleanCount})</button>
        </div>
      </div>

      <div class="bulk-table-container">
        <table class="bulk-email-table">
          <thead>
            <tr>
              <th style="width:40px; text-align:center;">#</th>
              <th>Target Email</th>
              <th>Status</th>
              <th>Risk Tier</th>
              <th>Discovered Breaches</th>
              <th style="width:110px;">Actions</th>
            </tr>
          </thead>
          <tbody id="bulk-table-tbody"></tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('bulk-export-csv-btn')?.addEventListener('click', exportBulkEmailCsv);

  const searchInput = document.getElementById('bulk-search-input');
  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      bulkSearchQuery = e.target.value;
      renderTableRows();
    });
  }

  const setBulkPill = (cat, btnId) => {
    bulkFilterCategory = cat;
    ['bulk-pill-all', 'bulk-pill-exposed', 'bulk-pill-clean'].forEach(id => {
      document.getElementById(id)?.classList.remove('active');
    });
    document.getElementById(btnId)?.classList.add('active');
    renderTableRows();
  };

  document.getElementById('bulk-pill-all')?.addEventListener('click', () => setBulkPill('all', 'bulk-pill-all'));
  document.getElementById('bulk-pill-exposed')?.addEventListener('click', () => setBulkPill('exposed', 'bulk-pill-exposed'));
  document.getElementById('bulk-pill-clean')?.addEventListener('click', () => setBulkPill('clean', 'bulk-pill-clean'));

  renderTableRows();
}

export function exportBulkEmailCsv() {
  if (!bulkEmailResultsData || bulkEmailResultsData.length === 0) {
    showToast('No bulk email data available to export.', 'warning');
    return;
  }

  let csvContent = 'Email,Status,Breach Count,Breached Services,Leaked Data Types\n';
  bulkEmailResultsData.forEach(r => {
    const isBreached = r.count > 0;
    const status = isBreached ? 'Exposed' : 'Clean';
    const count = r.count;
    const services = isBreached ? `"${r.breaches.map(b => b.name.replace(/"/g, '""')).join('; ')}"` : 'None';
    const allData = new Set();
    if (isBreached) {
      r.breaches.forEach(b => (b.exposedData || []).forEach(d => allData.add(d)));
    }
    const dataTypes = allData.size > 0 ? `"${Array.from(allData).join('; ')}"` : 'None';

    csvContent += `"${r.email}",${status},${count},${services},${dataTypes}\n`;
  });

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', `passrate_bulk_email_leak_report_${Date.now()}.csv`);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  showToast('Bulk email leak audit report exported successfully!', 'success');
}
          </div>
        </div>
      `;
    }
  }

  if (loading) loading.classList.add('hidden');
  if (searchBtn) searchBtn.disabled = false;
}

function formatXposedOrNot(email, list) {
  const breaches = list.map(b => {
    const dataItems = (b.xposed_data || '').split(';').map(x => x.trim()).filter(Boolean);
    const hasPassword = dataItems.some(d => d.toLowerCase().includes('password'));
    const hasFinancial = dataItems.some(d => d.toLowerCase().includes('credit') || d.toLowerCase().includes('bank') || d.toLowerCase().includes('payment'));

    return {
      name: b.breach || 'Unknown Breach',
      domain: b.domain || '',
      date: b.xposed_date || 'Unknown',
      records: b.xposed_records || 0,
      description: b.details || '',
      logo: b.logo || '',
      exposedData: dataItems,
      passwordRisk: b.password_risk || 'unknown',
      riskLevel: (b.password_risk === 'plaintext' || hasFinancial) ? 'High Risk' : 'Moderate Risk',
      hasPassword,
      hasFinancial
    };
  });
  return { email, count: breaches.length, breaches };
}

function formatDirectHIBP(email, raw) {
  const breaches = raw.map(b => {
    const dataItems = b.DataClasses || [];
    const hasPassword = dataItems.some(d => d.toLowerCase().includes('password'));
    const hasFinancial = dataItems.some(d => d.toLowerCase().includes('credit') || d.toLowerCase().includes('bank') || d.toLowerCase().includes('payment'));

    return {
      name: b.Title || b.Name,
      domain: b.Domain || '',
      date: b.BreachDate ? b.BreachDate.substring(0, 4) : 'Unknown',
      records: b.PwnCount || 0,
      description: b.Description || '',
      logo: b.LogoPath || '',
      exposedData: dataItems,
      passwordRisk: hasPassword ? 'easytocrack' : 'unknown',
      riskLevel: hasPassword ? 'High Risk' : 'Moderate Risk',
      hasPassword,
      hasFinancial
    };
  });
  return { email, count: breaches.length, breaches };
}

function renderEmailResults(data) {
  const container = document.getElementById('email-leak-results');
  if (!container) return;

  container.classList.remove('hidden');

  if (data.count === 0) {
    container.innerHTML = `
      <div class="card email-result-card clean-card">
        <div class="result-header green-header">
          <div class="result-icon-badge safe-icon">🛡️</div>
          <div>
            <div class="clean-badge">NOT FOUND IN KNOWN BREACHES</div>
            <h2 class="result-title">No Breaches Detected</h2>
            <p class="result-sub">No known data leaks associated with <strong class="user-email-tag">${escapeHtml(data.email)}</strong> were found in checked database dumps.</p>
          </div>
        </div>
        <div class="clean-reassurance-box">
          <h4 class="reassurance-heading">🛡️ Security Guidance:</h4>
          <ul class="reassurance-list">
            <li><strong>Use Unique Passwords:</strong> Never reuse your email password on secondary websites.</li>
            <li><strong>Enable Two-Factor Authentication (2FA):</strong> Secure your primary inbox using an authenticator app.</li>
          </ul>
        </div>
      </div>
    `;
    return;
  }

  const allData = new Set();
  let pwdCount = 0;
  let finCount = 0;

  data.breaches.forEach(b => {
    b.exposedData.forEach(d => allData.add(d));
    if (b.hasPassword) pwdCount++;
    if (b.hasFinancial) finCount++;
  });

  container.innerHTML = `
    <div class="card email-result-card breached-summary-card">
      <div class="result-header red-header">
        <div class="result-icon-badge breached-icon">🚨</div>
        <div>
          <div class="breached-alert-badge">⚠️ BREACH MATCH FOUND</div>
          <h2 class="result-title">Found in <span class="breach-count-highlight">${data.count}</span> Data Breach${data.count > 1 ? 'es' : ''}</h2>
          <p class="result-sub">Compromised records associated with <strong class="user-email-tag">${escapeHtml(data.email)}</strong> exist in public dumps.</p>
        </div>
      </div>
      <div class="summary-metrics-grid margin-top-1">
        <div class="metric-card danger-metric">
          <span class="metric-label">Total Leaks</span>
          <span class="metric-value red-text">${data.count} Sites</span>
        </div>
        <div class="metric-card danger-metric">
          <span class="metric-label">Exposed Data Types</span>
          <span class="metric-value yellow-text">${allData.size} Items</span>
        </div>
        <div class="metric-card danger-metric">
          <span class="metric-label">Password Leaks</span>
          <span class="metric-value ${pwdCount > 0 ? 'red-text' : 'green-text'}">${pwdCount > 0 ? `${pwdCount} Exposed` : 'None'}</span>
        </div>
      </div>
    </div>

    <div class="breaches-controls-bar">
      <div class="search-filter-box">
        <input type="text" id="breach-search-input" class="password-input search-input" placeholder="Filter by domain or breach name..." />
      </div>
      <div class="category-pills">
        <button class="pill-btn active" id="pill-all">All (${data.count})</button>
        <button class="pill-btn" id="pill-passwords">🔑 Passwords (${pwdCount})</button>
        <button class="pill-btn" id="pill-financial">💳 Financial (${finCount})</button>
      </div>
    </div>

    <div id="breaches-list-grid" class="breaches-grid"></div>
  `;

  // Bind filter events dynamically
  document.getElementById('breach-search-input')?.addEventListener('input', (e) => {
    emailSearchTerm = e.target.value.toLowerCase();
    renderBreachesGrid();
  });

  document.getElementById('pill-all')?.addEventListener('click', () => setBreachFilter('all'));
  document.getElementById('pill-passwords')?.addEventListener('click', () => setBreachFilter('passwords'));
  document.getElementById('pill-financial')?.addEventListener('click', () => setBreachFilter('financial'));

  renderBreachesGrid();
}

function setBreachFilter(category) {
  emailCategoryFilter = category;
  ['all', 'passwords', 'financial'].forEach(cat => {
    const btn = document.getElementById('pill-' + cat);
    if (btn) btn.classList.toggle('active', cat === category);
  });
  renderBreachesGrid();
}

function renderBreachesGrid() {
  const grid = document.getElementById('breaches-list-grid');
  if (!grid || !emailBreachData) return;

  const filtered = emailBreachData.breaches.filter(b => {
    const matchSearch = !emailSearchTerm ||
      b.name.toLowerCase().includes(emailSearchTerm) ||
      b.domain.toLowerCase().includes(emailSearchTerm);

    if (!matchSearch) return false;
    if (emailCategoryFilter === 'passwords') return b.hasPassword;
    if (emailCategoryFilter === 'financial') return b.hasFinancial;
    return true;
  });

  grid.innerHTML = '';

  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'card empty-breaches-card';
    empty.textContent = 'No data breaches match your search criteria.';
    grid.appendChild(empty);
    return;
  }

  filtered.forEach(b => {
    const card = document.createElement('div');
    card.className = 'card breach-card';

    const logoHtml = b.logo
      ? `<img src="${escapeHtml(b.logo)}" alt="${escapeHtml(b.name)}" class="breach-logo" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';" />
         <div class="breach-logo-fallback" style="display:none">${escapeHtml(b.name.charAt(0))}</div>`
      : `<div class="breach-logo-fallback">${escapeHtml(b.name.charAt(0))}</div>`;

    const dataTags = b.exposedData.map(d => {
      const lower = d.toLowerCase();
      let tagClass = 'data-tag-general';
      if (lower.includes('password')) tagClass = 'data-tag-password';
      else if (lower.includes('credit') || lower.includes('bank') || lower.includes('payment')) tagClass = 'data-tag-financial';
      else if (lower.includes('ip') || lower.includes('location')) tagClass = 'data-tag-location';
      else if (lower.includes('phone') || lower.includes('date of birth')) tagClass = 'data-tag-personal';
      return `<span class="data-tag ${tagClass}">${escapeHtml(d)}</span>`;
    }).join('');

    card.innerHTML = `
      <div class="breach-card-top">
        <div class="breach-identity">
          ${logoHtml}
          <div>
            <h3 class="breach-title">${escapeHtml(b.name)}</h3>
            ${b.domain ? `<a href="https://${escapeHtml(b.domain)}" target="_blank" rel="noopener noreferrer" class="breach-domain-link">${escapeHtml(b.domain)} ↗</a>` : ''}
          </div>
        </div>
        <div class="breach-meta-badges">
          <span class="breach-risk-badge ${b.riskLevel === 'High Risk' ? 'risk-high' : 'risk-med'}">${escapeHtml(b.riskLevel)}</span>
          <span class="breach-date-badge">📅 ${escapeHtml(b.date)}</span>
        </div>
      </div>
      <div class="breach-stats-row">
        <span>Compromised Records: <strong>${b.records > 0 ? b.records.toLocaleString() : 'Undisclosed'}</strong></span>
        ${b.passwordRisk && b.passwordRisk !== 'unknown' ? `<span>Password Hashing: <strong class="mono">${escapeHtml(b.passwordRisk)}</strong></span>` : ''}
      </div>
      <div class="exposed-data-section">
        <span class="exposed-data-label">Exposed Data:</span>
        <div class="exposed-tags-flex">${dataTags}</div>
      </div>
      <div class="breach-description"><p>${b.description}</p></div>
      <div class="breach-action-box">
        <h5 class="action-box-title">🛡️ Security Action Checklist:</h5>
        <ul class="action-checklist">
          <li>🔑 <strong>Change Password:</strong> Update credentials for ${escapeHtml(b.name)} and any reused sites.</li>
          <li>🔐 <strong>Enable 2FA:</strong> Activate 2FA on ${escapeHtml(b.domain || b.name)} immediately.</li>
        </ul>
      </div>
    `;

    grid.appendChild(card);
  });
}
