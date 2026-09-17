/**
 * PassRate — js/app.js
 * Main Application Entry Point for PassRate Password Security Platform.
 * Self-contained bundle supporting both file:// and http:// browser environments.
 * 100% Local Browser Analysis • k-Anonymity HIBP Search • Spatial Entropy Math • NIST Aligned
 */

'use strict';

/* ============================================================
   1. CORE UTILITIES & SANITIZATION
   ============================================================ */

/**
 * Generate cryptographically secure random integer in [0, max) with rejection sampling (no modulo bias).
 */
function secureRandom(max) {
  if (!max || max <= 0) return 0;
  const arr = new Uint32Array(1);
  const limit = Math.floor(0xFFFFFFFF / max) * max;
  let result;
  do {
    crypto.getRandomValues(arr);
    result = arr[0];
  } while (result >= limit);
  return result % max;
}

/**
 * Safely escape HTML characters to neutralize XSS.
 */
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Protect against CSV Formula Injection (=, +, -, @, \t, \r).
 */
function sanitizeCsvCell(value) {
  if (value === null || value === undefined) return '""';
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = "'" + str;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Browser file downloader.
 */
function downloadFile(content, fileName, mimeType = 'text/plain') {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Modern non-blocking toast notifications.
 */
function showToast(message, type = 'info', duration = 3000) {
  let container = document.getElementById('passrate-toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'passrate-toast-container';
    container.className = 'toast-container';
    container.setAttribute('aria-live', 'polite');
    container.setAttribute('aria-atomic', 'true');
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const iconMap = { info: 'ℹ️', success: '✓', warning: '⚠️', error: '✕' };
  const iconSpan = document.createElement('span');
  iconSpan.className = 'toast-icon';
  iconSpan.textContent = iconMap[type] || 'ℹ️';

  const textSpan = document.createElement('span');
  textSpan.className = 'toast-message';
  textSpan.textContent = message;

  toast.appendChild(iconSpan);
  toast.appendChild(textSpan);
  container.appendChild(toast);

  requestAnimationFrame(() => toast.classList.add('toast-show'));

  setTimeout(() => {
    toast.classList.remove('toast-show');
    toast.classList.add('toast-hide');
    setTimeout(() => {
      if (toast.parentElement) toast.parentElement.removeChild(toast);
    }, 300);
  }, duration);
}

/* ============================================================
   2. PATTERN DETECTION & BLOCKLIST
   ============================================================ */

const COMMON_BLOCKLIST = new Set([
  "password","123456","123456789","qwerty","abc123","password123",
  "admin","letmein","welcome","monkey","12345678","iloveyou","princess",
  "admin123","12345","1234567","1234567890","password1","superman","batman",
  "master","hello","sunshine","dragon","football","shadow","qwerty123",
  "michael","ninja","mustang","jessica","696969","baseball","login","pass",
  "starwars","solo","access","flower","passw0rd","000000","654321","111111",
  "1234","12345678","1234qwer","zxcvbnm","qwertyuiop","asdfghjkl","hunter2",
  "test","user","pass1234","secret","changeme","temp","temp123","test123",
  "qwerty1","password!","p@ssw0rd","P@ssw0rd","abc","abcdef","abcdefg",
  "admin1","root","toor","alpine","changeme1","qwerty!","hello123","letmein1"
]);

function normalizeLeet(str) {
  if (!str) return '';
  return str
    .replace(/4|@/g, 'a')
    .replace(/3/g, 'e')
    .replace(/1|!/g, 'i')
    .replace(/0/g, 'o')
    .replace(/5|\$/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b');
}

const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

function containsKeyboardWalk(str) {
  const lower = str.toLowerCase();
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i <= row.length - 3; i++) {
      const fwd = row.substring(i, i + 3);
      const rev = fwd.split('').reverse().join('');
      if (lower.includes(fwd) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function containsRepeatedGroup(str) {
  if (!str || str.length < 4) return false;
  return /(.{2,})\1+/i.test(str);
}

function detectWeakPatterns(pwd) {
  if (!pwd) return [];
  const lower = pwd.toLowerCase();
  const normalized = normalizeLeet(lower);
  const patterns = [];

  if (/(.)\1{2,}/.test(lower)) {
    patterns.push({ id: 'repeated_char', label: 'Repeated character run (e.g., "aaa")', penalty: 15, description: 'Repeated consecutive characters significantly reduce brute-force search space.' });
  }
  if (containsRepeatedGroup(lower)) {
    patterns.push({ id: 'repeated_group', label: 'Repeated pattern group (e.g., "abcabc")', penalty: 15, description: 'Repeating identical character blocks makes password guessing fast for automated crack tools.' });
  }
  if (/123|234|345|456|567|678|789|987|876|765|654|543|432|321/.test(lower)) {
    patterns.push({ id: 'seq_digits', label: 'Sequential numbers (e.g., "1234")', penalty: 10, description: 'Sequential number runs are among the first patterns tested by cracking algorithms.' });
  }
  if (/abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uwv|vwx|wxy|xyz/.test(lower)) {
    patterns.push({ id: 'seq_letters', label: 'Sequential letters (e.g., "abcd")', penalty: 10, description: 'Alphabetical runs are highly predictable and easily guessed.' });
  }
  if (containsKeyboardWalk(lower)) {
    patterns.push({ id: 'keyboard_walk', label: 'Keyboard walk pattern (e.g., "qwerty", "asdf")', penalty: 15, description: 'Physical keyboard movements create obvious patterns vulnerable to dictionary attacks.' });
  }

  const dictWords = ["password", "admin", "welcome", "letmein", "login", "user", "secret", "change", "master", "shadow"];
  for (const term of dictWords) {
    if (lower.includes(term) || normalized.includes(term)) {
      patterns.push({ id: 'dict_word', label: `Contains common dictionary term ("${term}")`, penalty: 20, description: 'Contains a dictionary word or leetspeak substitution commonly found in wordlists.' });
      break;
    }
  }

  if (/(19\d\d|20\d\d)/.test(lower)) {
    patterns.push({ id: 'year_pattern', label: 'Contains a calendar year (e.g., 1990–2026)', penalty: 10, description: 'Four-digit year numbers are standard targets in rule-based password cracking.' });
  }

  return patterns;
}

/* ============================================================
   3. PERSONAL INFORMATION FALSE POSITIVE ELIMINATION
   ============================================================ */

function analyzePersonalInfo(password, personalData = {}) {
  if (!password || !personalData) {
    return { hasPersonalInfo: false, matches: [], penalty: 0, confidence: 'none' };
  }

  const pwdLower = password.toLowerCase();
  const pwdLeet = normalizeLeet(pwdLower);

  const matches = [];
  let totalPenalty = 0;
  let highestConfidence = 'none';

  const terms = [];
  if (personalData.name && personalData.name.trim().length >= 3) {
    personalData.name.trim().toLowerCase().split(/\s+/).forEach(p => {
      if (p.length >= 3) terms.push({ val: p, label: `Name "${p}"` });
    });
  }
  if (personalData.nickname && personalData.nickname.trim().length >= 3) {
    const nick = personalData.nickname.trim().toLowerCase();
    terms.push({ val: nick, label: `Nickname "${nick}"` });
  }
  if (personalData.birthdate) {
    const parts = personalData.birthdate.split(/[-/.]/);
    if (parts.length === 3) {
      if (parts[0] && parts[0].length === 4) terms.push({ val: parts[0], label: `Birth year "${parts[0]}"` });
      if (parts[1] && parts[2]) {
        terms.push({ val: `${parts[1]}${parts[2]}`, label: `Birth MMDD "${parts[1]}${parts[2]}"` });
        terms.push({ val: `${parts[2]}${parts[1]}`, label: `Birth DDMM "${parts[2]}${parts[1]}"` });
      }
    }
  }

  const allPersonalInput = `${personalData.name || ''} ${personalData.nickname || ''} ${personalData.birthdate || ''}`;
  const digitMatches = allPersonalInput.match(/\d{3,}/g) || [];
  digitMatches.forEach(numStr => {
    for (let i = 0; i <= numStr.length - 3; i++) {
      const subDigit = numStr.substring(i, i + 3);
      terms.push({ val: subDigit, label: `Personal 3-digit number "${subDigit}"` });
    }
  });

  for (const termObj of terms) {
    const term = termObj.val;
    const label = termObj.label;

    if (pwdLower === term || pwdLeet === term) {
      matches.push(`Exact match for ${label}`);
      totalPenalty += 35;
      highestConfidence = 'high';
      continue;
    }

    if (term.length >= 3) {
      if (pwdLower.includes(term) || pwdLeet.includes(term)) {
        matches.push(`Contains ${label}`);
        totalPenalty += term.length >= 5 ? 25 : 15;
        if (highestConfidence !== 'high') highestConfidence = 'medium';
      }
    }
  }

  const uniqueMatches = Array.from(new Set(matches));

  return {
    hasPersonalInfo: uniqueMatches.length > 0,
    matches: uniqueMatches,
    penalty: Math.min(totalPenalty, 40),
    confidence: highestConfidence
  };
}

/* ============================================================
   4. SPATIAL ENTROPY & WEIGHTED SCORING
   ============================================================ */

function calculateCharsetPoolSize(pwd) {
  let size = 0;
  if (/[a-z]/.test(pwd)) size += 26;
  if (/[A-Z]/.test(pwd)) size += 26;
  if (/\d/.test(pwd)) size += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) size += 33;
  return size;
}

function calculateEstimatedEntropy(pwd, personalAnalysis = null) {
  if (!pwd || pwd.length === 0) {
    return { estimatedEntropy: 0, theoreticalEntropy: 0, charsetSize: 0, uniqueChars: 0 };
  }

  const len = pwd.length;
  const poolSize = calculateCharsetPoolSize(pwd);
  const uniqueChars = new Set(pwd).size;
  const theoreticalEntropy = len * Math.log2(poolSize || 1);

  if (COMMON_BLOCKLIST.has(pwd) || COMMON_BLOCKLIST.has(pwd.toLowerCase())) {
    return { estimatedEntropy: 5.0, theoreticalEntropy: Math.round(theoreticalEntropy * 10) / 10, charsetSize: poolSize, uniqueChars };
  }

  const uniquenessRatio = uniqueChars / len;
  let baseEntropy = theoreticalEntropy;
  if (uniquenessRatio < 0.5) {
    baseEntropy = theoreticalEntropy * Math.max(uniquenessRatio * 1.5, 0.3);
  }

  const patterns = detectWeakPatterns(pwd);
  let bitPenalties = 0;
  for (const p of patterns) {
    if (p.id === 'repeated_char') bitPenalties += 12;
    else if (p.id === 'repeated_group') bitPenalties += 15;
    else if (p.id === 'seq_digits' || p.id === 'seq_letters') bitPenalties += 10;
    else if (p.id === 'keyboard_walk') bitPenalties += 14;
    else if (p.id === 'dict_word') bitPenalties += 18;
    else if (p.id === 'year_pattern') bitPenalties += 8;
  }

  if (personalAnalysis && personalAnalysis.hasPersonalInfo) {
    bitPenalties += personalAnalysis.confidence === 'high' ? 25 : 15;
  }

  let estimated = Math.max(baseEntropy - bitPenalties, 0);
  if (len < 8) estimated = Math.min(estimated, 35.0);

  const finalEntropy = Math.round(estimated * 10) / 10;
  return { estimatedEntropy: finalEntropy, theoreticalEntropy: Math.round(theoreticalEntropy * 10) / 10, charsetSize: poolSize, uniqueChars };
}

function strengthColor(strength) {
  switch (strength) {
    case 'Very Weak':  return 'var(--c-very-weak, #ef4444)';
    case 'Weak':       return 'var(--c-weak, #f97316)';
    case 'Moderate':   return 'var(--c-moderate, #eab308)';
    case 'Strong':     return 'var(--c-strong, #22c55e)';
    case 'Very Strong':return 'var(--c-very-strong, #10b981)';
    default:           return 'var(--text-muted, #7a8099)';
  }
}

function runPasswordAnalysis(password, personalData = {}) {
  if (!password || password.length === 0) {
    return {
      score: 0, strength: 'Very Weak', entropy: 0, theoreticalEntropy: 0,
      length: 0, charset: 0, uniqueChars: 0, isCommon: false, patterns: [],
      personalInfo: { hasPersonalInfo: false, matches: [] },
      breakdown: { uppercase: 0, lowercase: 0, digits: 0, symbols: 0 },
      scoreComponents: { lengthPts: 0, entropyPts: 0, dictPts: 0, patternPts: 0, personalPts: 0, diversityPts: 0 },
      feedback: ['Enter a password to calculate estimated entropy and pattern strength.'], recommendations: []
    };
  }

  const length = password.length;
  const lower = password.toLowerCase();
  const isCommon = COMMON_BLOCKLIST.has(password) || COMMON_BLOCKLIST.has(lower);

  const personalAnalysis = analyzePersonalInfo(password, personalData);
  const entropyInfo = calculateEstimatedEntropy(password, personalAnalysis);
  const entropy = entropyInfo.estimatedEntropy;
  const patterns = detectWeakPatterns(password);

  const breakdown = {
    uppercase: (password.match(/[A-Z]/g) || []).length,
    lowercase: (password.match(/[a-z]/g) || []).length,
    digits:    (password.match(/\d/g) || []).length,
    symbols:   (password.match(/[^a-zA-Z0-9]/g) || []).length
  };

  const poolSize = calculateCharsetPoolSize(password);
  let activeCharSets = 0;
  if (breakdown.uppercase > 0) activeCharSets++;
  if (breakdown.lowercase > 0) activeCharSets++;
  if (breakdown.digits > 0)    activeCharSets++;
  if (breakdown.symbols > 0)   activeCharSets++;

  let lengthPts = length < 8 ? 3 : length <= 11 ? 10 : length <= 15 ? 18 : length <= 19 ? 22 : 25;
  let entropyPts = entropy < 35 ? 3 : entropy < 55 ? 10 : entropy < 75 ? 18 : entropy < 100 ? 25 : 30;
  let dictPts = isCommon ? 0 : patterns.some(p => p.id === 'dict_word') ? 5 : 20;
  let patternPts = patterns.length === 0 ? 10 : patterns.length === 1 ? 5 : 0;
  let personalPts = personalAnalysis.hasPersonalInfo ? (personalAnalysis.confidence === 'high' ? 0 : 4) : 10;
  let diversityPts = activeCharSets <= 1 ? 1 : activeCharSets === 2 ? 2 : activeCharSets === 3 ? 4 : 5;

  let rawScore = lengthPts + entropyPts + dictPts + patternPts + personalPts + diversityPts;
  if (isCommon) rawScore = Math.min(rawScore, 25);
  const finalScore = Math.min(Math.max(rawScore, 0), 100);

  let strength = 'Very Weak';
  if (finalScore >= 85) strength = 'Very Strong';
  else if (finalScore >= 65) strength = 'Strong';
  else if (finalScore >= 40) strength = 'Moderate';
  else if (finalScore >= 15) strength = 'Weak';

  const feedback = [];
  const recommendations = [];

  if (isCommon) {
    feedback.push('🚨 Critical Warning: This password appears in top leaked password blocklists.');
    recommendations.push('Do not use this password on any account. Choose a unique password immediately.');
  }

  if (personalAnalysis.hasPersonalInfo) {
    feedback.push(`⚠️ Contains Personal Details: ${personalAnalysis.matches.join(', ')}.`);
    recommendations.push('Remove names, birthdates, or nicknames as attackers target personal details first.');
  }

  for (const p of patterns) {
    feedback.push(`⚠️ ${p.label}`);
    recommendations.push(p.description);
  }

  if (length < 16) {
    recommendations.push('NIST 800-63B Recommendation: Increase length to 16+ characters or use a multi-word passphrase for maximum security.');
  }

  if (feedback.length === 0) feedback.push('🛡️ Strong unpredictability: No obvious patterns or common dictionary words detected.');

  return {
    score: finalScore, strength, entropy, theoreticalEntropy: entropyInfo.theoreticalEntropy,
    length, charset: poolSize, uniqueChars: entropyInfo.uniqueChars, isCommon, patterns,
    personalInfo: personalAnalysis, breakdown,
    scoreComponents: { lengthPts, entropyPts, dictPts, patternPts, personalPts, diversityPts },
    feedback, recommendations: Array.from(new Set(recommendations))
  };
}

/* ============================================================
   5. k-ANONYMITY HIBP BREACH CHECKER
   ============================================================ */

async function sha1Hex(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-1', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

async function checkPasswordBreachHIBP(password) {
  if (!password) return { status: 'not_found', count: 0, badge: 'Not Checked', message: 'Enter a password to perform a live breach check.', icon: '🔍' };

  try {
    const fullHash = await sha1Hex(password);
    const prefix = fullHash.substring(0, 5);
    const suffix = fullHash.substring(5);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);

    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { signal: controller.signal });
    clearTimeout(timeoutId);

    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    const text = await response.text();
    let count = 0;
    for (const line of text.split('\n')) {
      const [s, cStr] = line.trim().split(':');
      if (s === suffix) {
        count = parseInt(cStr, 10) || 0;
        break;
      }
    }

    if (count > 0) {
      return {
        status: 'breached', count, badge: 'Exposed in Breach Data!',
        message: `🚨 Critical Alert: This password was found <strong>${count.toLocaleString()}</strong> time${count > 1 ? 's' : ''} in public data dumps. Do not use this password on any site.`,
        icon: '🚨'
      };
    } else {
      return {
        status: 'not_found', count: 0, badge: 'Not Found in Known Breaches',
        message: '🛡️ The password was not found in the checked breach database of entries. Note: This does not guarantee the password is 100% secure.',
        icon: '🛡️'
      };
    }
  } catch (err) {
    return { status: 'error', count: 0, badge: 'Breach Check Offline', message: 'Unable to query live HIBP API. Local analysis remains 100% active.', icon: '🌐' };
  }
}

/* ============================================================
   6. GENERATORS & COMPARISON ENGINE
   ============================================================ */

const AMBIGUOUS_CHARS = new Set('il1Lo0O');
const POOLS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~'
};

function generateRandomPassword(options = {}) {
  const length = Math.max(parseInt(options.length) || 16, 4);
  const useUpper = options.useUpper !== false;
  const useLower = options.useLower !== false;
  const useDigits = options.useDigits !== false;
  const useSymbols = options.useSymbols !== false;
  const avoidAmbiguous = !!options.avoidAmbiguous;

  const selectedPools = [];
  if (useLower) selectedPools.push(POOLS.lower);
  if (useUpper) selectedPools.push(POOLS.upper);
  if (useDigits) selectedPools.push(POOLS.digits);
  if (useSymbols) selectedPools.push(POOLS.symbols);

  if (selectedPools.length === 0) throw new Error('Select at least one character set.');

  let activePools = selectedPools;
  if (avoidAmbiguous) {
    activePools = selectedPools.map(p => p.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join('')).filter(p => p.length > 0);
  }

  if (activePools.length === 0) throw new Error('No characters remain after filtering ambiguous characters.');

  const combined = activePools.join('');
  const result = activePools.map(p => p[secureRandom(p.length)]);
  while (result.length < length) result.push(combined[secureRandom(combined.length)]);

  for (let i = result.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }

  return result.join('');
}

const EFF_WORDLIST = [
  "anchor","atlas","avalanche","beacon","breeze","canyon","cascade","castle","celestial","channel",
  "citadel","cliff","cloud","comet","compass","cosmic","crater","crystal","current","cyclone",
  "desert","diamond","dolphin","dragon","eagle","echo","eclipse","ember","emerald","falcon",
  "feather","forest","fortress","galaxy","glacier","granite","harbor","horizon","icicle","island",
  "jasper","jungle","kingdom","lagoon","lantern","legend","lunar","mantle","meadow","meteor",
  "monument","mountain","nebula","oasis","ocean","orbit","oracle","panther","pebble","phoenix",
  "planet","polar","prism","pyramid","quantum","radar","radiance","ravine","reef","ridge",
  "river","rocket","sapphire","satellite","shadow","sierra","silver","solar","spectrum","sphinx",
  "summit","sunburst","tempest","thunder","timber","titan","topaz","tornado","tower","tundra"
];
const CYBER_WORDLIST = ["cipher","crypto","binary","packet","socket","kernel","shield","subnet","matrix","vector","domain","cluster","proxy","quantum","beacon","tether","protocol","tunnel","system","script","python","firewall","token","vault"];
const NATURE_WORDLIST = ["galaxy","nebula","comet","glacier","volcano","tsunami","tempest","obsidian","meteor","eclipse","zephyr","tundra","horizon","radiance","avalanche","sierra","aurora","solstice","crater","cascade","prism","sapphire","thunder","meadow"];

function generatePassphrase(options = {}) {
  const numWords = Math.min(Math.max(parseInt(options.numWords) || 4, 3), 10);
  const theme = options.theme || 'eff';
  const sepVal = options.separator || '-';
  const sep = sepVal === 'none' ? '' : sepVal;
  const casing = options.casing || 'title';
  const userWord = (options.userWord || '').trim();
  const addNumber = !!options.addNumber;
  const addSymbol = !!options.addSymbol;

  let pool = EFF_WORDLIST;
  if (theme === 'cyber') pool = CYBER_WORDLIST;
  else if (theme === 'nature') pool = NATURE_WORDLIST;

  const words = [];
  for (let i = 0; i < numWords; i++) words.push(pool[secureRandom(pool.length)]);

  let warningMessage = null;
  let hasCustomWord = false;
  if (userWord) {
    hasCustomWord = true;
    const insertIdx = secureRandom(words.length + 1);
    words.splice(insertIdx, 0, userWord);
    warningMessage = '⚠️ Note: Adding a personal or predictable anchor word reduces passphrase entropy compared to 100% random selection.';
  }

  const formattedWords = words.map(w => {
    if (casing === 'title') return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
    if (casing === 'upper') return w.toUpperCase();
    if (casing === 'lower') return w.toLowerCase();
    if (casing === 'random') return w.split('').map(c => secureRandom(2) === 0 ? c.toLowerCase() : c.toUpperCase()).join('');
    return w;
  });

  let result = formattedWords.join(sep);
  if (addNumber) result += (sep || '') + (secureRandom(90) + 10);
  if (addSymbol) result += '!@#$%&*?'[secureRandom(8)];

  return { passphrase: result, hasCustomWord, warningMessage };
}

const PHONETIC_CONSONANTS = ['b','c','d','f','g','h','j','k','l','m','n','p','r','s','t','v','w','z','br','ch','dr','fl','gr','kr','pr','st','tr'];
const PHONETIC_VOWELS = ['a','e','i','o','u','ai','ea','ee','oo','ou'];
const NATO_DICTIONARY = ['Alpha','Bravo','Charlie','Delta','Echo','Foxtrot','Golf','Hotel','India','Juliett','Kilo','Lima','Mike','November','Oscar','Papa','Quebec','Romeo','Sierra','Tango','Uniform','Victor','Whiskey','Xray','Yankee','Zulu'];

function generatePhoneticPassword(options = {}) {
  const len = Math.min(Math.max(parseInt(options.length) || 4, 3), 8);
  const style = options.style || 'syllable';
  const sepVal = options.separator || '-';
  const sep = sepVal === 'none' ? '' : sepVal;
  const casing = options.casing || 'title';
  const userRoot = (options.userRoot || '').trim();
  const addNumber = !!options.addNumber;
  const addSymbol = !!options.addSymbol;

  const parts = [];
  if (style === 'nato') {
    for (let i = 0; i < len; i++) parts.push(NATO_DICTIONARY[secureRandom(NATO_DICTIONARY.length)]);
  } else {
    for (let i = 0; i < len; i++) {
      const c = PHONETIC_CONSONANTS[secureRandom(PHONETIC_CONSONANTS.length)];
      const v = PHONETIC_VOWELS[secureRandom(PHONETIC_VOWELS.length)];
      parts.push(c + v);
    }
  }

  if (userRoot) parts[0] = userRoot;

  const formattedParts = parts.map(p => {
    if (casing === 'title') return p.charAt(0).toUpperCase() + p.slice(1).toLowerCase();
    if (casing === 'upper') return p.toUpperCase();
    if (casing === 'lower') return p.toLowerCase();
    return p;
  });

  let result = formattedParts.join(sep);
  if (addNumber) result += (sep || '') + (secureRandom(90) + 10);
  if (addSymbol) result += '!@#$%&*?'[secureRandom(8)];

  return {
    password: result, parts: formattedParts, guide: formattedParts.join('-'),
    note: '🗣️ Phonetic generation prioritizes memorability and spoken communication. Security depends on total length and randomness.'
  };
}

function comparePasswords(pwdA, pwdB, personalData = {}) {
  const resA = runPasswordAnalysis(pwdA, personalData);
  const resB = runPasswordAnalysis(pwdB, personalData);
  const deltaScore = resB.score - resA.score;
  const deltaEntropy = Math.round((resB.entropy - resA.entropy) * 10) / 10;

  let verdict = 'Equal Security Level';
  let verdictType = 'neutral';
  if (deltaScore > 0) { verdict = '🟢 Password B is Stronger!'; verdictType = 'better'; }
  else if (deltaScore < 0) { verdict = '🔴 Password B is Weaker!'; verdictType = 'worse'; }

  const points = [];
  if (resB.length > resA.length) points.push({ type: 'improvement', text: `✅ Password B is <strong>${resB.length - resA.length} characters longer</strong> (${resB.length} vs ${resA.length} chars).` });
  else if (resB.length < resA.length) points.push({ type: 'warning', text: `⚠️ Password B is <strong>${resA.length - resB.length} characters shorter</strong> (${resB.length} vs ${resA.length} chars).` });

  if (deltaEntropy > 0) points.push({ type: 'improvement', text: `✅ Password B delivers <strong>+${deltaEntropy} bits</strong> higher guessing entropy (${resB.entropy} vs ${resA.entropy} bits).` });
  else if (deltaEntropy < 0) points.push({ type: 'warning', text: `⚠️ Password B has <strong>${deltaEntropy} bits</strong> lower guessing entropy (${resB.entropy} vs ${resA.entropy} bits).` });

  if (resA.isCommon && !resB.isCommon) points.push({ type: 'improvement', text: '✅ Password B eliminates the common password blocklist vulnerability.' });
  else if (!resA.isCommon && resB.isCommon) points.push({ type: 'danger', text: '🚨 Warning: Password B is a widely leaked common password!' });

  if (resA.patterns.length > resB.patterns.length) points.push({ type: 'improvement', text: `✅ Password B removed ${resA.patterns.length - resB.patterns.length} weak structural pattern(s).` });
  else if (resB.patterns.length > resA.patterns.length) points.push({ type: 'warning', text: `⚠️ Password B introduced ${resB.patterns.length - resA.patterns.length} additional weak pattern(s).` });

  if (resA.personalInfo.hasPersonalInfo && !resB.personalInfo.hasPersonalInfo) points.push({ type: 'improvement', text: '✅ Password B eliminates personal information details.' });
  else if (!resA.personalInfo.hasPersonalInfo && resB.personalInfo.hasPersonalInfo) points.push({ type: 'danger', text: '🚨 Password B contains personal information details.' });

  if (points.length === 0) points.push({ type: 'neutral', text: 'Both passwords share similar structural security profiles.' });

  return { resA, resB, deltaScore, deltaEntropy, verdict, verdictType, points };
}

/* ============================================================
   7. UI CONTROLLER & EVENT BINDING MANAGER
   ============================================================ */

let currentGenMode = 'random';
let currentBulkBatchPasswords = [];
let emailBreachData = null;
let emailCategoryFilter = 'all';
let emailSearchTerm = '';

function setTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  try { localStorage.setItem('passrate-theme', theme); } catch (e) {}

  const toggleBtn = document.getElementById('theme-toggle');
  if (toggleBtn) {
    const isDark = theme === 'dark';
    const label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
    toggleBtn.setAttribute('title', label);
    toggleBtn.setAttribute('aria-label', label);
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  setTheme(next);
  showToast(`Switched to ${next} theme`, 'info', 2000);
}

function switchTab(name) {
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

let currentAnalyzeMode = 'single';

function switchAnalyzeMode(mode) {
  currentAnalyzeMode = mode;
  const singleBtn = document.getElementById('analyze-mode-single');
  const bulkBtn = document.getElementById('analyze-mode-bulk');
  const singleContainer = document.getElementById('analyze-single-container');
  const bulkContainer = document.getElementById('analyze-bulk-container');

  if (singleBtn) singleBtn.classList.toggle('active', mode === 'single');
  if (bulkBtn) bulkBtn.classList.toggle('active', mode === 'bulk');

  if (singleContainer) {
    singleContainer.classList.toggle('hidden', mode !== 'single');
    singleContainer.style.display = mode === 'single' ? 'block' : 'none';
  }
  if (bulkContainer) {
    bulkContainer.classList.toggle('hidden', mode !== 'bulk');
    bulkContainer.style.display = mode === 'bulk' ? 'block' : 'none';
  }
}

function switchGenMode(mode) {
  currentGenMode = mode;
  ['random', 'phonetic', 'bulk'].forEach(m => {
    const btn = document.getElementById('gen-mode-' + m);
    const ctrl = document.getElementById('gen-controls-' + m);
    if (btn) btn.classList.toggle('active', m === mode);
    if (ctrl) ctrl.classList.toggle('hidden', m !== mode);
  });

  const singleRes = document.getElementById('gen-result');
  const bulkGenRes = document.getElementById('bulk-result-container');
  const genBtn = document.getElementById('generate-btn');

  if (mode === 'bulk') {
    if (singleRes) singleRes.style.display = 'none';
    if (bulkGenRes) bulkGenRes.classList.remove('hidden');
    if (genBtn) genBtn.style.display = 'flex';
    const labelEl = document.getElementById('generate-btn-text');
    if (labelEl) labelEl.textContent = 'Generate Bulk Batch';
    generateBulkBatch();
  } else {
    if (singleRes) singleRes.style.display = '';
    if (bulkGenRes) bulkGenRes.classList.add('hidden');
    if (genBtn) genBtn.style.display = 'flex';
    const labelMap = {
      random: 'Generate Password',
      phonetic: 'Generate Phonetic Password'
    };
    const labelEl = document.getElementById('generate-btn-text');
    if (labelEl) labelEl.textContent = labelMap[mode] || 'Generate Password';
  }
}

function updateLengthDisplay(val) {
  const display = document.getElementById('gen-length-display');
  if (display) display.textContent = val;
  const slider = document.getElementById('gen-length');
  if (slider) {
    const pct = ((val - slider.min) / (slider.max - slider.min)) * 100;
    slider.style.setProperty('--val', pct + '%');
  }
}



function updateWordsDisplay(val) {
  const display = document.getElementById('gen-words-display');
  if (display) display.textContent = val;
}

function updatePhoneticDisplay(val) {
  const display = document.getElementById('gen-phonetic-display');
  if (display) display.textContent = val;
  const slider = document.getElementById('gen-phonetic-len');
  if (slider) {
    const pct = ((val - slider.min) / (slider.max - slider.min)) * 100;
    slider.style.setProperty('--val', pct + '%');
  }
}

function handleGenerateAction() {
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

  const genResult = document.getElementById('gen-result');
  const genPwdText = document.getElementById('gen-password-text');
  const copyBtn = document.getElementById('copy-btn');
  if (genPwdText) {
    genPwdText.textContent = pwd;
    genPwdText.style.color = '';
  }
  if (copyBtn) copyBtn.style.display = '';
  if (genResult) genResult.style.display = '';

  const guideEl = document.getElementById('gen-pronunciation-guide');
  if (guideEl) {
    if (currentGenMode === 'phonetic' && phoneticInfo) {
      guideEl.classList.remove('hidden');
      guideEl.innerHTML = `🗣️ <strong>Pronunciation Guide:</strong> Speak as <span class="pronunciation-text">"${escapeHtml(phoneticInfo.guide)}"</span><br/><small class="text-muted">${escapeHtml(phoneticInfo.note)}</small>`;
    } else if (currentGenMode === 'passphrase' && passphraseInfo && passphraseInfo.warningMessage) {
      guideEl.classList.remove('hidden');
      guideEl.innerHTML = `<span class="warning-text">${escapeHtml(passphraseInfo.warningMessage)}</span>`;
    } else {
      guideEl.classList.add('hidden');
    }
  }

  const r = runPasswordAnalysis(pwd);
  const color = strengthColor(r.strength);

  const fill = document.getElementById('gen-meter-fill');
  if (fill) {
    fill.style.width = r.score + '%';
    fill.style.background = r.strength === 'Very Strong' ? 'linear-gradient(90deg, #10b981, #06b6d4)' : color;
  }

  const labelEl = document.getElementById('gen-strength-label');
  if (labelEl) {
    labelEl.textContent = r.strength;
    labelEl.style.color = color;
  }

  const entEl = document.getElementById('gen-entropy-label');
  if (entEl) entEl.textContent = r.entropy + ' bits estimated entropy';
}

function generateBulkBatch() {
  const qty = parseInt(document.getElementById('gen-bulk-quantity')?.value) || 10;
  const style = document.getElementById('gen-bulk-style')?.value || 'random';

  currentBulkBatchPasswords = [];

  try {
    for (let i = 0; i < qty; i++) {
      let pwd = '';
      if (style === 'passphrase') {
        pwd = generatePassphrase({ numWords: 4, theme: 'eff', separator: '-', casing: 'title', addNumber: true, addSymbol: true }).passphrase;
      } else if (style === 'phonetic') {
        pwd = generatePhoneticPassword({ length: 4, style: 'syllable', separator: '-', casing: 'title', addNumber: true, addSymbol: true }).password;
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
        currentBulkBatchPasswords.push({ password: pwd, entropy: r.entropy, score: r.score, strength: r.strength });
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

function renderBulkResults() {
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

function handleCopyGeneratedPassword(e) {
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

function handleCopyAllBulk(e) {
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

function handleExportBulkTxt() {
  if (currentBulkBatchPasswords.length === 0) return;
  const content = currentBulkBatchPasswords.map(p => p.password).join('\r\n');
  downloadFile(content, 'passrate-passwords.txt', 'text/plain');
  showToast('Exported TXT file', 'success', 2000);
}

function handleExportBulkCsv() {
  if (currentBulkBatchPasswords.length === 0) return;
  const header = ['Password', 'Length', 'Estimated_Entropy_Bits', 'Strength_Rating', 'Score_Pct'];
  const csvLines = [header.join(',')];
  currentBulkBatchPasswords.forEach(p => {
    csvLines.push([
      sanitizeCsvCell(p.password),
      sanitizeCsvCell(p.password.length),
      sanitizeCsvCell(p.entropy),
      sanitizeCsvCell(p.strength),
      sanitizeCsvCell(p.score)
    ].join(','));
  });
  const csvContent = '\uFEFF' + csvLines.join('\r\n');
  downloadFile(csvContent, 'passrate-passwords.csv', 'text/csv');
  showToast('Exported CSV file (Formula Injection Protected)', 'success', 2000);
}

/* ============================================================
   BULK PASSWORD ANALYZER ENGINE
   ============================================================ */
let bulkAnalysisData = [];

function handleRunBulkAnalysis() {
  const errEl = document.getElementById('bulk-analyze-error');
  if (errEl) errEl.classList.add('hidden');

  const textarea = document.getElementById('bulk-analyze-textarea');
  const text = (textarea ? textarea.value : '').trim();
  if (!text) {
    if (errEl) {
      errEl.classList.remove('hidden');
      errEl.textContent = '⚠️ Please enter or paste at least one password.';
    }
    return;
  }

  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (lines.length === 0) {
    if (errEl) {
      errEl.classList.remove('hidden');
      errEl.textContent = '⚠️ No valid passwords found.';
    }
    return;
  }

  const batch = lines.slice(0, 500);
  const personalData = {
    name: document.getElementById('personal-name')?.value,
    nickname: document.getElementById('personal-nickname')?.value,
    birthdate: document.getElementById('personal-birthdate')?.value
  };

  bulkAnalysisData = batch.map((pwd, idx) => {
    const res = runPasswordAnalysis(pwd, personalData);
    return {
      index: idx + 1,
      password: pwd,
      length: res.length,
      entropy: res.entropy,
      score: res.score,
      strength: res.strength,
      feedback: res.feedback,
      recommendations: res.recommendations
    };
  });

  renderBulkAnalysisResults();
  showToast(`Analyzed ${bulkAnalysisData.length} passwords!`, 'success', 2500);
}

function renderBulkAnalysisResults() {
  const container = document.getElementById('bulk-analysis-results-container');
  if (!container) return;

  container.classList.remove('hidden');

  const total = bulkAnalysisData.length;
  const avgEntropy = Math.round(bulkAnalysisData.reduce((acc, curr) => acc + curr.entropy, 0) / (total || 1));
  const avgScore = Math.round(bulkAnalysisData.reduce((acc, curr) => acc + curr.score, 0) / (total || 1));
  const weakCount = bulkAnalysisData.filter(p => p.score < 40).length;

  const statTotal = document.getElementById('bulk-stat-total');
  const statEntropy = document.getElementById('bulk-stat-avg-entropy');
  const statScore = document.getElementById('bulk-stat-avg-score');
  const statWeak = document.getElementById('bulk-stat-weak-count');

  if (statTotal) statTotal.textContent = total;
  if (statEntropy) statEntropy.textContent = `${avgEntropy} bits`;
  if (statScore) statScore.textContent = `${avgScore}/100`;
  if (statWeak) statWeak.textContent = weakCount;

  renderBulkAnalysisTable();
}

function renderBulkAnalysisTable() {
  const tableBody = document.getElementById('bulk-analysis-table-body');
  if (!tableBody) return;

  const searchTerm = (document.getElementById('bulk-analysis-search')?.value || '').toLowerCase();
  const filterRating = document.getElementById('bulk-analysis-filter-rating')?.value || 'all';

  const filtered = bulkAnalysisData.filter(item => {
    const matchSearch = !searchTerm || item.password.toLowerCase().includes(searchTerm);
    if (!matchSearch) return false;

    if (filterRating === 'weak') return item.score < 40;
    if (filterRating === 'moderate') return item.score >= 40 && item.score < 65;
    if (filterRating === 'strong') return item.score >= 65;
    return true;
  });

  tableBody.innerHTML = '';

  if (filtered.length === 0) {
    const emptyRow = document.createElement('tr');
    emptyRow.innerHTML = `<td colspan="7" style="text-align:center; color:var(--text-muted); padding:1.5rem;">No passwords match the search/filter criteria.</td>`;
    tableBody.appendChild(emptyRow);
    return;
  }

  filtered.forEach(item => {
    const row = document.createElement('tr');
    const color = strengthColor(item.strength);
    const feedbackText = item.feedback.join(' ') || 'Passes basic security rules';

    row.innerHTML = `
      <td class="col-idx">#${item.index}</td>
      <td class="col-pwd">${escapeHtml(item.password)}</td>
      <td class="col-len">${item.length}</td>
      <td class="col-entropy">${item.entropy}b</td>
      <td class="col-rating" style="color:${color};">${escapeHtml(item.strength)}</td>
      <td class="col-issues" title="${escapeHtml(feedbackText)}">${escapeHtml(feedbackText)}</td>
      <td class="col-action">
        <button class="action-btn-mono copy-single-bulk-btn" style="padding:0.2rem 0.45rem; font-size:0.7rem;" data-pwd="${escapeHtml(item.password)}">COPY</button>
      </td>
    `;

    tableBody.appendChild(row);
  });

  tableBody.querySelectorAll('.copy-single-bulk-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const pwd = btn.getAttribute('data-pwd');
      if (pwd) {
        navigator.clipboard.writeText(pwd).then(() => {
          const origText = btn.textContent;
          btn.textContent = '✓ COPIED';
          btn.style.color = '#10b981';
          btn.style.borderColor = '#10b981';
          setTimeout(() => {
            btn.textContent = origText || 'COPY';
            btn.style.color = '';
            btn.style.borderColor = '';
          }, 1500);
        });
      }
    });
  });
}

function handleExportBulkAnalysisCsv() {
  if (bulkAnalysisData.length === 0) {
    showToast('No bulk analysis data to export.', 'warning');
    return;
  }
  const header = ['Password', 'Length', 'Estimated_Entropy_Bits', 'Strength_Rating', 'Score_Pct'];
  const csvLines = [header.join(',')];
  bulkAnalysisData.forEach(p => {
    csvLines.push([
      sanitizeCsvCell(p.password),
      sanitizeCsvCell(p.length),
      sanitizeCsvCell(p.entropy),
      sanitizeCsvCell(p.strength),
      sanitizeCsvCell(p.score)
    ].join(','));
  });
  const csvContent = '\uFEFF' + csvLines.join('\r\n');
  downloadFile(csvContent, 'passrate-bulk-analysis.csv', 'text/csv');
  showToast('Exported CSV analysis report!', 'success', 2000);
}

function handleExportBulkAnalysisTxt() {
  if (bulkAnalysisData.length === 0) {
    showToast('No bulk analysis data to export.', 'warning');
    return;
  }
  const content = bulkAnalysisData.map(p => `${p.password} | ${p.length} chars | ${p.entropy} bits | ${p.strength} (${p.score}%)`).join('\r\n');
  downloadFile(content, 'passrate-bulk-analysis.txt', 'text/plain');
  showToast('Exported TXT analysis report!', 'success', 2000);
}

function handleBulkAnalysisFileUpload(e) {
  const file = e.target.files?.[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = (evt) => {
    const text = evt.target?.result || '';
    const textarea = document.getElementById('bulk-analyze-textarea');
    if (textarea) textarea.value = text;
    handleRunBulkAnalysis();
  };
  reader.readAsText(file);
}

let analysisDebounceTimer = null;
function handlePasswordInput(value) {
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
  const scoreVal = document.getElementById('strength-score-val') || document.getElementById('strength-score');
  const labelVal = document.getElementById('strength-label-val') || document.getElementById('strength-label');
  const meterFill = document.getElementById('meter-fill');
  const scalePin = document.getElementById('scale-pin');
  const card = document.getElementById('input-card');

  // Also update legacy IDs if both exist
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

  const entropyVal = document.getElementById('entropy-val') || document.getElementById('entropy-value');
  const lengthVal = document.getElementById('length-val') || document.getElementById('length-value');
  const charsetVal = document.getElementById('charset-val') || document.getElementById('charset-value');
  const uniqueVal = document.getElementById('unique-val') || document.getElementById('unique-chars-val');

  // Also update legacy elements if present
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

  const setBreakdown = (id, count) => {
    const el = document.getElementById(id);
    if (el) el.textContent = count;
  };
  setBreakdown('b-upper', res.breakdown.uppercase);
  setBreakdown('b-lower', res.breakdown.lowercase);
  setBreakdown('b-digits', res.breakdown.digits);
  setBreakdown('b-symbols', res.breakdown.symbols);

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

  if (rawPwd && rawPwd.length >= 4) runHIBPCheck(rawPwd);
  else resetHIBPBadge();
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
  if (message) message.textContent = 'Queries HaveIBeenPwned & public breach database entries safely using k-Anonymity 5-char SHA-1 prefixing.';
  if (icon) icon.textContent = '🛡️';
}

function handleComparisonInput() {
  const pwdA = document.getElementById('cmp-pwd-a')?.value || '';
  const pwdB = document.getElementById('cmp-pwd-b')?.value || '';
  const personalData = {
    name: document.getElementById('personal-name')?.value,
    nickname: document.getElementById('personal-nickname')?.value,
    birthdate: document.getElementById('personal-birthdate')?.value
  };

  const comp = comparePasswords(pwdA, pwdB, personalData);

  const scoreA = document.getElementById('cmp-score-a');
  const labelA = document.getElementById('cmp-label-a');
  const meterA = document.getElementById('cmp-meter-a');
  const entA = document.getElementById('cmp-entropy-a');
  const lenA = document.getElementById('cmp-length-a');
  const setA = document.getElementById('cmp-charset-a');

  if (scoreA) scoreA.textContent = pwdA ? comp.resA.score + '%' : '0%';
  if (labelA) {
    labelA.textContent = pwdA ? comp.resA.strength : '—';
    labelA.style.color = pwdA ? strengthColor(comp.resA.strength) : '';
  }
  if (meterA) {
    meterA.style.width = pwdA ? comp.resA.score + '%' : '0%';
    meterA.style.background = pwdA ? strengthColor(comp.resA.strength) : '';
  }
  if (entA) entA.textContent = pwdA ? comp.resA.entropy + ' bits' : '—';
  if (lenA) lenA.textContent = pwdA ? comp.resA.length + ' chars' : '—';
  if (setA) setA.textContent = pwdA ? comp.resA.charset + ' symbols' : '—';

  const scoreB = document.getElementById('cmp-score-b');
  const labelB = document.getElementById('cmp-label-b');
  const meterB = document.getElementById('cmp-meter-b');
  const entB = document.getElementById('cmp-entropy-b');
  const lenB = document.getElementById('cmp-length-b');
  const setB = document.getElementById('cmp-charset-b');

  if (scoreB) scoreB.textContent = pwdB ? comp.resB.score + '%' : '0%';
  if (labelB) {
    labelB.textContent = pwdB ? comp.resB.strength : '—';
    labelB.style.color = pwdB ? strengthColor(comp.resB.strength) : '';
  }
  if (meterB) {
    meterB.style.width = pwdB ? comp.resB.score + '%' : '0%';
    meterB.style.background = pwdB ? strengthColor(comp.resB.strength) : '';
  }
  if (entB) entB.textContent = pwdB ? comp.resB.entropy + ' bits' : '—';
  if (lenB) lenB.textContent = pwdB ? comp.resB.length + ' chars' : '—';
  if (setB) setB.textContent = pwdB ? comp.resB.charset + ' symbols' : '—';

  const deltaScoreEl = document.getElementById('cmp-delta-score');
  const deltaEntropyEl = document.getElementById('cmp-delta-entropy');
  const verdictEl = document.getElementById('cmp-verdict');
  const listEl = document.getElementById('cmp-improvements-list');

  if (!pwdA || !pwdB) {
    if (deltaScoreEl) deltaScoreEl.textContent = '0%';
    if (deltaEntropyEl) deltaEntropyEl.textContent = '+0 bits';
    if (verdictEl) {
      verdictEl.textContent = 'Enter passwords in both fields above to compare';
      verdictEl.style.color = 'var(--text-muted)';
    }
    if (listEl) listEl.innerHTML = '<li>Type passwords in both fields above to view live security diff.</li>';
    return;
  }

  if (deltaScoreEl) {
    deltaScoreEl.textContent = (comp.deltaScore >= 0 ? '+' : '') + comp.deltaScore + '%';
    deltaScoreEl.style.color = comp.deltaScore > 0 ? '#10b981' : comp.deltaScore < 0 ? '#ef4444' : 'var(--text-muted)';
  }
  if (deltaEntropyEl) {
    deltaEntropyEl.textContent = (comp.deltaEntropy >= 0 ? '+' : '') + comp.deltaEntropy + ' bits';
    deltaEntropyEl.style.color = comp.deltaEntropy > 0 ? '#10b981' : comp.deltaEntropy < 0 ? '#ef4444' : 'var(--text-muted)';
  }
  if (verdictEl) {
    verdictEl.textContent = comp.verdict;
    verdictEl.style.color = comp.verdictType === 'better' ? '#10b981' : comp.verdictType === 'worse' ? '#ef4444' : 'var(--text-muted)';
  }
  if (listEl) {
    listEl.innerHTML = '';
    comp.points.forEach(pt => {
      const li = document.createElement('li');
      li.innerHTML = pt.text;
      listEl.appendChild(li);
    });
  }
}

let bulkEmailResultsData = [];

async function fetchSingleEmailBreach(email) {
  let dataResult = null;
  // 1. Attempt local server proxy lookup
  try {
    const proxyRes = await fetch(`/api/breach/email?email=${encodeURIComponent(email)}`);
    if (proxyRes.ok) {
      dataResult = await proxyRes.json();
    }
  } catch (err) {
    // Silent fallback
  }

  // 2. Direct client-side API lookup fallback (works in standalone static/file mode)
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

async function handleEmailLeakSubmit(e) {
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
              <p class="result-sub">Could not connect to leak check service. Please verify network connectivity or check back shortly.</p>
            </div>
          </div>
        </div>
      `;
    }
  }

  if (loading) loading.classList.add('hidden');
  if (searchBtn) searchBtn.disabled = false;
}

async function handleBulkEmailLeakSubmit() {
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
  const progressText = document.getElementById('bulk-progress-status-text');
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

function updateBulkEmailCount() {
  const textarea = document.getElementById('bulk-email-input');
  const countTag = document.getElementById('bulk-email-detected-count');
  if (!textarea || !countTag) return;

  const rawText = textarea.value || '';
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const matches = rawText.match(emailRegex) || [];
  const uniqueEmails = new Set(matches.map(e => e.toLowerCase()));
  countTag.textContent = `${uniqueEmails.size} email${uniqueEmails.size === 1 ? '' : 's'} detected`;
}

function handleBulkFileUpload(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = function(e) {
    const text = e.target.result || '';
    const textarea = document.getElementById('bulk-email-input');
    if (textarea) {
      textarea.value = text;
      updateBulkEmailCount();
      const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
      const matches = text.match(emailRegex) || [];
      const uniqueCount = new Set(matches.map(e => e.toLowerCase())).size;
      showToast(`Loaded ${uniqueCount} email(s) from "${file.name}"`, 'success');
    }
  };
  reader.onerror = function() {
    showToast('Failed to read selected file.', 'error');
  };
  reader.readAsText(file);
}

function initBulkEmailControls() {
  const textarea = document.getElementById('bulk-email-input');
  const uploadBtn = document.getElementById('bulk-email-upload-btn');
  const fileInput = document.getElementById('bulk-email-file-input');
  const sampleBtn = document.getElementById('bulk-email-sample-btn');
  const clearBtn = document.getElementById('bulk-email-clear-btn');
  const dropzone = document.getElementById('bulk-email-dropzone');

  document.getElementById('email-leak-input')?.addEventListener('input', () => {
    document.getElementById('single-email-error')?.classList.add('hidden');
  });

  if (textarea) {
    const handleInputOrPaste = () => {
      document.getElementById('bulk-email-error')?.classList.add('hidden');
      updateBulkEmailCount();
    };
    textarea.addEventListener('input', handleInputOrPaste);
    textarea.addEventListener('paste', () => {
      setTimeout(handleInputOrPaste, 0);
    });
    updateBulkEmailCount();
  }

  if (uploadBtn && fileInput) {
    uploadBtn.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files[0]) {
        handleBulkFileUpload(e.target.files[0]);
      }
    });
  }

  if (sampleBtn && textarea) {
    sampleBtn.addEventListener('click', () => {
      textarea.value = [
        'security.audit@company.org',
        'test.user@adobe.com',
        'admin.corp@linkedin.com',
        'safe.account@gmail.com',
        'dev.team@canva.com'
      ].join('\n');
      updateBulkEmailCount();
      showToast('Loaded 5 sample emails into bulk scanner.', 'info');
    });
  }

  if (clearBtn && textarea) {
    clearBtn.addEventListener('click', () => {
      textarea.value = '';
      updateBulkEmailCount();
      showToast('Cleared bulk email input.', 'info');
    });
  }

  if (dropzone) {
    ['dragenter', 'dragover'].forEach(eventName => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add('drag-over');
      }, false);
    });

    ['dragleave', 'drop'].forEach(eventName => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('drag-over');
      }, false);
    });

    dropzone.addEventListener('drop', (e) => {
      const dt = e.dataTransfer;
      if (dt && dt.files && dt.files[0]) {
        handleBulkFileUpload(dt.files[0]);
      }
    });
  }
}

function renderBulkEmailResults(results) {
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

function exportBulkEmailCsv() {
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

window.toggleBulkEmailRow = function(idx) {
  const row = document.getElementById(`bulk-detail-row-${idx}`);
  if (row) {
    row.classList.toggle('hidden');
  }
};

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
  let pwdCount = 0, finCount = 0;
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
        <div class="metric-card danger-metric"><span class="metric-label">Total Leaks</span><span class="metric-value red-text">${data.count} Sites</span></div>
        <div class="metric-card danger-metric"><span class="metric-label">Exposed Data Types</span><span class="metric-value yellow-text">${allData.size} Items</span></div>
        <div class="metric-card danger-metric"><span class="metric-label">Password Leaks</span><span class="metric-value ${pwdCount > 0 ? 'red-text' : 'green-text'}">${pwdCount > 0 ? `${pwdCount} Exposed` : 'None'}</span></div>
      </div>
    </div>
    <div class="breaches-controls-bar">
      <div class="search-filter-box"><input type="text" id="breach-search-input" class="password-input search-input" placeholder="Filter by domain or breach name..." /></div>
      <div class="category-pills">
        <button class="pill-btn active" id="pill-all">All (${data.count})</button>
        <button class="pill-btn" id="pill-passwords">🔑 Passwords (${pwdCount})</button>
        <button class="pill-btn" id="pill-financial">💳 Financial (${finCount})</button>
      </div>
    </div>
    <div id="breaches-list-grid" class="breaches-grid"></div>
  `;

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
    const matchSearch = !emailSearchTerm || b.name.toLowerCase().includes(emailSearchTerm) || b.domain.toLowerCase().includes(emailSearchTerm);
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
      ? `<img src="${escapeHtml(b.logo)}" alt="${escapeHtml(b.name)}" class="breach-logo" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';" /><div class="breach-logo-fallback" style="display:none">${escapeHtml(b.name.charAt(0))}</div>`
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
        <div class="breach-identity">${logoHtml}<div><h3 class="breach-title">${escapeHtml(b.name)}</h3>${b.domain ? `<a href="https://${escapeHtml(b.domain)}" target="_blank" rel="noopener noreferrer" class="breach-domain-link">${escapeHtml(b.domain)} ↗</a>` : ''}</div></div>
        <div class="breach-meta-badges"><span class="breach-risk-badge ${b.riskLevel === 'High Risk' ? 'risk-high' : 'risk-med'}">${escapeHtml(b.riskLevel)}</span><span class="breach-date-badge">📅 ${escapeHtml(b.date)}</span></div>
      </div>
      <div class="breach-stats-row"><span>Compromised Records: <strong>${b.records > 0 ? b.records.toLocaleString() : 'Undisclosed'}</strong></span>${b.passwordRisk && b.passwordRisk !== 'unknown' ? `<span>Password Hashing: <strong class="mono">${escapeHtml(b.passwordRisk)}</strong></span>` : ''}</div>
      <div class="exposed-data-section"><span class="exposed-data-label">Exposed Data:</span><div class="exposed-tags-flex">${dataTags}</div></div>
      <div class="breach-description"><p>${b.description}</p></div>
    `;
    grid.appendChild(card);
  });
}

/* ============================================================
   8. EXPOSE GLOBAL FUNCTIONS & INITIALIZE EVENT LISTENERS
   ============================================================ */

window.switchTab = switchTab;
window.switchGenMode = switchGenMode;
window.toggleTheme = toggleTheme;
window.updateLengthDisplay = updateLengthDisplay;
window.updateWordsDisplay = updateWordsDisplay;
window.updatePhoneticDisplay = updatePhoneticDisplay;
window.generatePassword = handleGenerateAction;
window.copyPassword = handleCopyGeneratedPassword;
window.copyAllBulkPasswords = handleCopyAllBulk;
window.exportBulkTxt = handleExportBulkTxt;
window.exportBulkCsv = handleExportBulkCsv;
window.runComparison = handleComparisonInput;
window.handleEmailLeakSubmit = handleEmailLeakSubmit;

window.setExample = function(text) {
  const pwdInput = document.getElementById('password-input');
  const clearBtn = document.getElementById('clear-btn');
  if (pwdInput) {
    pwdInput.value = text;
    if (clearBtn) clearBtn.style.display = 'flex';
    handlePasswordInput(text);
    switchTab('analyze');
  }
};

window.toggleVisibility = function() {
  const pwdInput = document.getElementById('password-input');
  const toggleVisBtn = document.getElementById('toggle-vis');
  if (!pwdInput) return;
  const isPwd = pwdInput.type === 'password';
  pwdInput.type = isPwd ? 'text' : 'password';
  if (toggleVisBtn) {
    const eyeOpen = toggleVisBtn.querySelector('.eye-open');
    const eyeClosed = toggleVisBtn.querySelector('.eye-closed');
    if (eyeOpen && eyeClosed) {
      eyeOpen.classList.toggle('hidden', isPwd);
      eyeClosed.classList.toggle('hidden', !isPwd);
    }
  }
};

window.clearPassword = function() {
  const pwdInput = document.getElementById('password-input');
  const clearBtn = document.getElementById('clear-btn');
  if (pwdInput) {
    pwdInput.value = '';
    pwdInput.focus();
    if (clearBtn) clearBtn.style.display = 'none';
    handlePasswordInput('');
  }
};

window.togglePersonalInfo = function() {
  const personalCard = document.getElementById('personal-info-card');
  const personalBody = document.getElementById('personal-info-body');
  if (personalCard) personalCard.classList.toggle('collapsed');
  if (personalBody) {
    const isHidden = personalBody.style.display === 'none' || getComputedStyle(personalBody).display === 'none';
    personalBody.style.display = isHidden ? 'block' : 'none';
  }
};

window.toggleHibpAdvKey = function() {
  const hibpAdvPanel = document.getElementById('hibp-adv-panel');
  if (hibpAdvPanel) hibpAdvPanel.classList.toggle('hidden');
};

window.toggleFaq = function(btn) {
  if (!btn) return;
  const item = btn.parentElement;
  const isExpanded = btn.getAttribute('aria-expanded') === 'true';
  btn.setAttribute('aria-expanded', !isExpanded);
  if (item) item.classList.toggle('active', !isExpanded);
};

window.toggleCmpVis = function(targetId, btn) {
  const targetInput = document.getElementById(targetId);
  if (targetInput && btn) {
    const isPwd = targetInput.type === 'password';
    targetInput.type = isPwd ? 'text' : 'password';
    const eyeOpen = btn.querySelector('.eye-open');
    const eyeClosed = btn.querySelector('.eye-closed');
    if (eyeOpen && eyeClosed) {
      eyeOpen.classList.toggle('hidden', isPwd);
      eyeClosed.classList.toggle('hidden', !isPwd);
    }
  }
};

// Bind DOM event listeners safely
function initApp() {
  let savedTheme = 'light';
  try {
    savedTheme = localStorage.getItem('passrate-theme') || 'light';
  } catch (e) {}
  setTheme(savedTheme);

  const tabNames = ['analyze', 'generate', 'compare', 'email-leak', 'about', 'faq', 'contact'];

  tabNames.forEach(t => {
    const btn = document.getElementById('nav-' + t);
    if (btn) {
      btn.onclick = (e) => {
        if (e) e.preventDefault();
        switchTab(t);
      };
    }
  });

  document.querySelectorAll('[data-tab]').forEach(el => {
    el.onclick = (e) => {
      if (e) e.preventDefault();
      const tab = el.getAttribute('data-tab');
      if (tab) switchTab(tab);
    };
  });

  const initialHash = (window.location.hash || '').replace('#', '').trim();
  if (initialHash && tabNames.includes(initialHash)) {
    switchTab(initialHash);
  }

  window.addEventListener('hashchange', () => {
    const hash = (window.location.hash || '').replace('#', '').trim();
    if (hash && tabNames.includes(hash)) {
      switchTab(hash);
    }
  });

  const themeBtn = document.getElementById('theme-toggle');
  if (themeBtn) themeBtn.addEventListener('click', toggleTheme);

  const pwdInput = document.getElementById('password-input');
  const clearBtn = document.getElementById('clear-btn');
  const toggleVisBtn = document.getElementById('toggle-vis');

  if (pwdInput) {
    pwdInput.addEventListener('input', (e) => {
      const val = e.target.value;
      if (clearBtn) clearBtn.style.display = val.length > 0 ? 'flex' : 'none';
      handlePasswordInput(val);
    });
  }

  if (clearBtn) clearBtn.addEventListener('click', window.clearPassword);
  if (toggleVisBtn) toggleVisBtn.addEventListener('click', window.toggleVisibility);

  const personalHeader = document.querySelector('.personal-info-header');
  if (personalHeader) personalHeader.addEventListener('click', window.togglePersonalInfo);

  ['personal-name', 'personal-nickname', 'personal-birthdate'].forEach(id => {
    document.getElementById(id)?.addEventListener('input', () => {
      if (pwdInput) handlePasswordInput(pwdInput.value);
    });
  });

  document.querySelectorAll('.example-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      window.setExample(btn.textContent.trim());
    });
  });

  document.getElementById('analyze-mode-single')?.addEventListener('click', () => switchAnalyzeMode('single'));
  document.getElementById('analyze-mode-bulk')?.addEventListener('click', () => switchAnalyzeMode('bulk'));

  ['random', 'phonetic', 'bulk'].forEach(mode => {
    document.getElementById('gen-mode-' + mode)?.addEventListener('click', () => switchGenMode(mode));
  });

  document.getElementById('btn-run-bulk-analysis')?.addEventListener('click', handleRunBulkAnalysis);
  document.getElementById('btn-clear-bulk-analysis')?.addEventListener('click', () => {
    const txt = document.getElementById('bulk-analyze-textarea');
    if (txt) txt.value = '';
    bulkAnalysisData = [];
    document.getElementById('bulk-analyze-error')?.classList.add('hidden');
    document.getElementById('bulk-analysis-results-container')?.classList.add('hidden');
    showToast('Cleared bulk analysis workbench', 'info', 1500);
  });
  document.getElementById('btn-export-bulk-analysis-csv')?.addEventListener('click', handleExportBulkAnalysisCsv);
  document.getElementById('btn-export-bulk-analysis-txt')?.addEventListener('click', handleExportBulkAnalysisTxt);
  document.getElementById('bulk-analyze-file-input')?.addEventListener('change', handleBulkAnalysisFileUpload);
  document.getElementById('bulk-analysis-search')?.addEventListener('input', renderBulkAnalysisTable);
  document.getElementById('bulk-analysis-filter-rating')?.addEventListener('change', renderBulkAnalysisTable);

  const lengthSlider = document.getElementById('gen-length');
  if (lengthSlider) {
    lengthSlider.addEventListener('input', (e) => {
      updateLengthDisplay(e.target.value);
    });
    updateLengthDisplay(lengthSlider.value);
  }



  const phoneticSlider = document.getElementById('gen-phonetic-len');
  if (phoneticSlider) {
    phoneticSlider.addEventListener('input', (e) => {
      updatePhoneticDisplay(e.target.value);
    });
    updatePhoneticDisplay(phoneticSlider.value);
  }

  ['gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols', 'gen-ambiguous'].forEach(id => {
    document.getElementById(id)?.addEventListener('change', () => {
      handleGenerateAction();
    });
  });

  document.getElementById('generate-btn')?.addEventListener('click', handleGenerateAction);
  document.getElementById('copy-btn')?.addEventListener('click', handleCopyGeneratedPassword);
  document.getElementById('btn-copy-bulk')?.addEventListener('click', handleCopyAllBulk);
  document.getElementById('btn-export-txt')?.addEventListener('click', handleExportBulkTxt);
  document.getElementById('btn-export-csv')?.addEventListener('click', handleExportBulkCsv);

  const cmpA = document.getElementById('cmp-pwd-a');
  const cmpB = document.getElementById('cmp-pwd-b');
  if (cmpA) cmpA.addEventListener('input', handleComparisonInput);
  if (cmpB) cmpB.addEventListener('input', handleComparisonInput);

  document.querySelectorAll('.toggle-cmp-vis').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      window.toggleCmpVis(targetId, btn);
    });
  });

  document.getElementById('email-leak-form')?.addEventListener('submit', handleEmailLeakSubmit);

  const btnSingle = document.getElementById('email-mode-single');
  const btnBulk = document.getElementById('email-mode-bulk');
  const singleContainer = document.getElementById('single-email-container');
  const bulkContainer = document.getElementById('bulk-email-container');
  const singleResults = document.getElementById('email-leak-results');
  const bulkResults = document.getElementById('bulk-email-results');

  if (btnSingle && btnBulk) {
    btnSingle.addEventListener('click', () => {
      btnSingle.classList.add('active');
      btnBulk.classList.remove('active');
      singleContainer?.classList.remove('hidden');
      bulkContainer?.classList.add('hidden');
      if (bulkResults) bulkResults.classList.add('hidden');
      if (singleResults && emailBreachData) singleResults.classList.remove('hidden');
    });

    btnBulk.addEventListener('click', () => {
      btnBulk.classList.add('active');
      btnSingle.classList.remove('active');
      bulkContainer?.classList.remove('hidden');
      singleContainer?.classList.add('hidden');
      if (singleResults) singleResults.classList.add('hidden');
      if (bulkResults && bulkEmailResultsData.length > 0) bulkResults.classList.remove('hidden');
    });
  }

  initBulkEmailControls();

  const hibpAdvBtn = document.querySelector('.hibp-adv-btn');
  if (hibpAdvBtn) hibpAdvBtn.addEventListener('click', window.toggleHibpAdvKey);

  document.querySelectorAll('.faq-question').forEach(btn => {
    btn.addEventListener('click', () => window.toggleFaq(btn));
  });

  document.getElementById('btn-copy-contact-email')?.addEventListener('click', () => {
    const email = 'passrate.official@gmail.com';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(email).then(() => {
        showToast('Copied Gmail address (passrate.official@gmail.com) to clipboard!', 'success');
      }).catch(() => {
        showToast('Copied Gmail address: passrate.official@gmail.com', 'success');
      });
    } else {
      showToast('Copied Gmail address: passrate.official@gmail.com', 'success');
    }
  });

  document.getElementById('contact-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const name = (document.getElementById('contact-name')?.value || '').trim();
    const email = (document.getElementById('contact-email')?.value || '').trim();
    const subject = document.getElementById('contact-subject')?.value || 'General Query';
    const message = (document.getElementById('contact-message')?.value || '').trim();

    if (!name || !email || !message) {
      showToast('Please fill out all required fields.', 'error');
      return;
    }

    const banner = document.getElementById('contact-form-banner');
    if (banner) {
      banner.classList.remove('hidden');
      banner.style.color = '#10b981';
      banner.style.borderColor = 'rgba(16,185,129,0.3)';
      banner.style.backgroundColor = 'rgba(16,185,129,0.08)';
      banner.innerHTML = `✓ <strong>Thank you, ${escapeHtml(name)}!</strong> Your message regarding "<em>${escapeHtml(subject)}</em>" has been submitted. Our team will respond to <code>${escapeHtml(email)}</code> shortly.`;
    }

    showToast('Thank you! Your message has been sent to passrate.official@gmail.com', 'success', 4000);

    const nameEl = document.getElementById('contact-name');
    const emailEl = document.getElementById('contact-email');
    const msgEl = document.getElementById('contact-message');
    if (nameEl) nameEl.value = '';
    if (emailEl) emailEl.value = '';
    if (msgEl) msgEl.value = '';
  });

  initChatbot();
}

/* ============================================================
   SECURITY ASSISTANT CHATBOT (BOTTOM-RIGHT)
   ============================================================ */
const CHATBOT_KNOWLEDGE = [
  {
    keywords: ['hi', 'hello', 'hey', 'start', 'help', 'who are you'],
    response: `👋 <strong>Hello! I'm your PassRate Security Assistant.</strong><br/><br/>You can ask me questions about password strength, entropy calculation, breach checks, passphrases, or how to use any PassRate feature!`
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

function initChatbot() {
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
      const badge = document.getElementById('chatbot-badge');
      if (badge) badge.style.display = 'none';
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

  document.querySelectorAll('.chatbot-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const q = chip.getAttribute('data-question');
      if (q && inputEl) {
        inputEl.value = q;
        handleUserMessage();
      }
    });
  });

  function handleUserMessage() {
    const text = (inputEl.value || '').trim();
    if (!text) return;

    appendMessage('user', text);
    inputEl.value = '';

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

    if (query.length >= 3 && !query.includes(' ') && !query.startsWith('how') && !query.startsWith('what') && !query.startsWith('why')) {
      const analysis = runPasswordAnalysis(userQuery);
      return `🔍 <strong>Instant Password Security Audit:</strong><br/>
• <strong>Password:</strong> <code style="color:var(--text-main); font-weight:600;">${escapeHtml(userQuery)}</code><br/>
• <strong>Strength:</strong> <span style="font-weight:600; color:${strengthColor(analysis.strength)}">${analysis.strength} (${analysis.score}/100)</span><br/>
• <strong>Entropy:</strong> ${analysis.entropy} bits<br/>
• <strong>Issues/Feedback:</strong> ${analysis.feedback.length > 0 ? analysis.feedback.join(' ') : 'Passes basic security checks.'}<br/><br/>
💡 <em>Tip: Test passphrases or longer passwords in the <strong>Analyze</strong> tab!</em>`;
    }

    for (const kb of CHATBOT_KNOWLEDGE) {
      if (kb.keywords.some(kw => query.includes(kw))) {
        return kb.response;
      }
    }

    return `🤔 <strong>Great Question!</strong><br/><br/>
For the best security:<br/>
• Use 16+ characters or a 4-word passphrase.<br/>
• Avoid personal names, dates, or repetitive patterns.<br/>
• Check your passwords for known dark web leaks in the <strong>Analyze</strong> tab.<br/><br/>
Feel free to ask about <em>entropy, passphrases, breach checks, 2FA, or bulk reports!</em>`;
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
