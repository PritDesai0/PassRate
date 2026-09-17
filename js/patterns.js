/**
 * PassRate — js/patterns.js
 * Comprehensive pattern detection engine:
 * Detects common passwords, repeated runs, repeated chunks, sequential runs,
 * QWERTY keyboard walks, dates/years, leetspeak mutations, and common dictionary terms.
 */

'use strict';

export const COMMON_BLOCKLIST = new Set([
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

/**
 * Decode common leetspeak substitutions to reveal base words.
 * @param {string} str
 * @returns {string}
 */
export function normalizeLeet(str) {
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

/**
 * Keyboard layout sequences for walk detection
 */
const KEYBOARD_ROWS = [
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1234567890"
];

/**
 * Check if a string contains QWERTY keyboard walks of length >= 3
 * @param {string} str
 * @returns {boolean}
 */
function containsKeyboardWalk(str) {
  const lower = str.toLowerCase();
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i <= row.length - 3; i++) {
      const fwd = row.substring(i, i + 3);
      const rev = fwd.split('').reverse().join('');
      if (lower.includes(fwd) || lower.includes(rev)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Check for repeated character groups (e.g. "abcabcabc" or "121212")
 * @param {string} str
 * @returns {boolean}
 */
function containsRepeatedGroup(str) {
  if (!str || str.length < 4) return false;
  return /(.{2,})\1+/i.test(str);
}

/**
 * Detect all weak patterns in a password string.
 * @param {string} pwd
 * @returns {{label: string, penalty: number, description: string}[]}
 */
export function detectWeakPatterns(pwd) {
  if (!pwd) return [];
  const lower = pwd.toLowerCase();
  const normalized = normalizeLeet(lower);
  const patterns = [];

  // 1. Repeated character runs (e.g. "aaa", "1111")
  if (/(.)\1{2,}/.test(lower)) {
    patterns.push({
      id: 'repeated_char',
      label: 'Repeated character run (e.g., "aaa")',
      penalty: 15,
      description: 'Repeated consecutive characters significantly reduce brute-force search space.'
    });
  }

  // 2. Repeated character chunk groups (e.g., "abcabc", "121212")
  if (containsRepeatedGroup(lower)) {
    patterns.push({
      id: 'repeated_group',
      label: 'Repeated pattern group (e.g., "abcabc")',
      penalty: 15,
      description: 'Repeating identical character blocks makes password guessing fast for automated crack tools.'
    });
  }

  // 3. Sequential digits (e.g. "1234", "9876")
  if (/123|234|345|456|567|678|789|987|876|765|654|543|432|321/.test(lower)) {
    patterns.push({
      id: 'seq_digits',
      label: 'Sequential numbers (e.g., "1234")',
      penalty: 10,
      description: 'Sequential number runs are among the first patterns tested by cracking algorithms.'
    });
  }

  // 4. Sequential letters (e.g. "abcd", "zyxw")
  if (/abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz/.test(lower)) {
    patterns.push({
      id: 'seq_letters',
      label: 'Sequential letters (e.g., "abcd")',
      penalty: 10,
      description: 'Alphabetical runs are highly predictable and easily guessed.'
    });
  }

  // 5. QWERTY keyboard walk
  if (containsKeyboardWalk(lower)) {
    patterns.push({
      id: 'keyboard_walk',
      label: 'Keyboard walk pattern (e.g., "qwerty", "asdf")',
      penalty: 15,
      description: 'Physical keyboard movements create obvious patterns vulnerable to dictionary attacks.'
    });
  }

  // 6. Common dictionary terms or leetspeak mutations
  const dictionaryTerms = ["password", "admin", "welcome", "letmein", "login", "user", "secret", "change", "master", "shadow"];
  for (const term of dictionaryTerms) {
    if (lower.includes(term) || normalized.includes(term)) {
      patterns.push({
        id: 'dict_word',
        label: `Contains common dictionary term ("${term}")`,
        penalty: 20,
        description: 'Contains a dictionary word or leetspeak substitution commonly found in wordlists.'
      });
      break;
    }
  }

  // 7. Date or Year pattern (e.g., "1998", "2024", "2026", "120599")
  if (/(19\d\d|20\d\d)/.test(lower)) {
    patterns.push({
      id: 'year_pattern',
      label: 'Contains a calendar year (e.g., 1990–2026)',
      penalty: 10,
      description: 'Four-digit year numbers are standard targets in rule-based password cracking.'
    });
  }

  return patterns;
}
