/**
 * PassRate — Comprehensive Automated Security & Core Engine Test Runner
 * Run using: node test/test-security.js
 */

import assert from 'assert/strict';

import { secureRandom, escapeHtml, sanitizeCsvCell } from '../js/utils.js';
import { runPasswordAnalysis } from '../js/analyzer.js';
import { calculateEstimatedEntropy } from '../js/entropy.js';
import { analyzePersonalInfo } from '../js/personal-info.js';
import { generateRandomPassword } from '../js/generator.js';
import { generatePassphrase } from '../js/passphrase.js';
import { generatePhoneticPassword } from '../js/phonetic.js';
import { comparePasswords } from '../js/comparison.js';

let passedCount = 0;
let totalCount = 0;

function test(name, fn) {
  totalCount++;
  try {
    fn();
    passedCount++;
    console.log(`  ✓ ${name}`);
  } catch (err) {
    console.error(`  ❌ ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

console.log('\n==================================================');
console.log('  PassRate Security & Core Engine Test Suite');
console.log('==================================================\n');

// 1. Utilities & Sanitization
console.log('[1/7] Testing Utility & Sanitization Functions...');

test('secureRandom produces numbers within bounds [0, max)', () => {
  for (let i = 0; i < 100; i++) {
    const val = secureRandom(10);
    assert.ok(val >= 0 && val < 10, `val ${val} out of range [0, 10)`);
  }
  assert.equal(secureRandom(0), 0);
  assert.equal(secureRandom(-5), 0);
});

test('escapeHtml sanitizes dangerous XSS HTML characters', () => {
  const input = '<script>alert("xss")</script>&"\'';
  const expected = '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&amp;&quot;&#039;';
  assert.equal(escapeHtml(input), expected);
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(undefined), '');
});

test('sanitizeCsvCell prevents CSV Formula Injection for =, +, -, @, tab, cr', () => {
  assert.equal(sanitizeCsvCell('=1+2'), '"\'=1+2"');
  assert.equal(sanitizeCsvCell('+cmd|'), '"\'+cmd|"');
  assert.equal(sanitizeCsvCell('-100'), '"\'-100"');
  assert.equal(sanitizeCsvCell('@SUM(A1:A10)'), '"\'@SUM(A1:A10)"');
  assert.equal(sanitizeCsvCell('NormalText'), '"NormalText"');
  assert.equal(sanitizeCsvCell('Text"With"Quotes'), '"Text""With""Quotes"');
});

// 2. Personal Information False Positive Elimination
console.log('\n[2/7] Testing Personal Info False Positive Elimination...');

test('analyzePersonalInfo ignores short substrings (e.g. "Rahul" vs "Crystal")', () => {
  const personalData = { name: 'Rahul Sharma', nickname: 'Raj', birthdate: '1995-05-20' };
  
  // Short 2-letter substring "al" in "Crystal" should NOT trigger personal info hit
  const res1 = analyzePersonalInfo('CrystalPass!99', personalData);
  assert.equal(res1.hasPersonalInfo, false, 'Should NOT trigger false positive for short 2-letter substring "al" in "Crystal"');

  // Exact name "Rahul" embedded in password SHOULD be detected
  const res2 = analyzePersonalInfo('MyRahul2024!', personalData);
  assert.equal(res2.hasPersonalInfo, true, 'Should detect exact name token "Rahul"');
  assert.ok(res2.matches.some(m => m.toLowerCase().includes('rahul')));
});

test('analyzePersonalInfo evaluates birthdates and nicknames accurately', () => {
  const pData = { nickname: 'Speedy', birthdate: '1990-12-25' };
  
  const res1 = analyzePersonalInfo('Password1990', pData);
  assert.equal(res1.hasPersonalInfo, true);
  assert.ok(res1.matches.some(m => m.includes('1990')));

  const res2 = analyzePersonalInfo('SpeedyPass!', pData);
  assert.equal(res2.hasPersonalInfo, true);
  assert.ok(res2.matches.some(m => m.toLowerCase().includes('speedy')));
});

// 3. Spatial Entropy Estimation & Floor Removal
console.log('\n[3/7] Testing Spatial Entropy Calculation (No Artificial Floor)...');

test('calculateEstimatedEntropy calculates pattern-adjusted entropy without artificial floor', () => {
  const commonEntropy = calculateEstimatedEntropy('123456').estimatedEntropy;
  assert.ok(commonEntropy <= 10.0, `Common password entropy should be <= 10 bits, got ${commonEntropy}`);

  const strongEntropy = calculateEstimatedEntropy('xK9#mQ2!vP7$zL1@').estimatedEntropy;
  assert.ok(strongEntropy > 70, `Strong password entropy should be > 70 bits, got ${strongEntropy}`);
});

// 4. Password Strength Analyzer & Weighted Scoring
console.log('\n[4/7] Testing Weighted Scoring Model & NIST Alignment...');

test('runPasswordAnalysis outputs strength ratings, breakdowns, and recommendations', () => {
  const weakRes = runPasswordAnalysis('password123');
  assert.ok(['Very Weak', 'Weak'].includes(weakRes.strength), `Expected weak rating, got ${weakRes.strength}`);
  assert.ok(weakRes.score < 50);

  const strongRes = runPasswordAnalysis('W7#mK!vQ2&nPxL9@');
  assert.ok(['Strong', 'Very Strong'].includes(strongRes.strength), `Expected strong rating, got ${strongRes.strength}`);
  assert.ok(strongRes.score >= 80);
});

// 5. Password Generators & Edge Cases
console.log('\n[5/7] Testing Password Generators & Edge Cases...');

test('generateRandomPassword respects character pool selections and ambiguous char filtering', () => {
  const pwd = generateRandomPassword({
    length: 20,
    useUpper: true,
    useLower: true,
    useDigits: true,
    useSymbols: true,
    avoidAmbiguous: true
  });
  assert.equal(pwd.length, 20);
  assert.ok(!/[l1IO0]/.test(pwd), 'Should avoid ambiguous characters when enabled');
});

test('generateRandomPassword throws when all pools are unselected', () => {
  assert.throws(() => {
    generateRandomPassword({
      useUpper: false,
      useLower: false,
      useDigits: false,
      useSymbols: false
    });
  }, /Select at least one character set/);
});

test('generatePassphrase includes custom user anchor word and emits unpredictability warning', () => {
  const res = generatePassphrase({
    numWords: 4,
    theme: 'eff',
    separator: '-',
    casing: 'title',
    userWord: 'MyVault',
    addNumber: true,
    addSymbol: true
  });

  assert.ok(res.passphrase.includes('MyVault'), 'Passphrase should contain user anchor word');
  assert.ok(res.warningMessage.includes('unpredictability'), 'Should include warning message regarding custom anchor word predictability');
});

test('generatePhoneticPassword creates pronounceable passwords with spoken guides', () => {
  const resSyllable = generatePhoneticPassword({
    length: 4,
    style: 'syllable',
    separator: '-',
    casing: 'title',
    addNumber: true,
    addSymbol: true
  });
  assert.ok(resSyllable.password.length > 5);
  assert.ok(resSyllable.guide.length > 0);

  const resNato = generatePhoneticPassword({
    length: 3,
    style: 'nato',
    separator: '-',
    casing: 'title'
  });
  assert.equal(resNato.password.split('-').length, 3);
});

// 6. Side-by-Side Comparison Engine
console.log('\n[6/7] Testing Side-by-Side Comparison Engine...');

test('comparePasswords computes score and entropy deltas accurately', () => {
  const comp = comparePasswords('password123', 'X9#mK!vQ2&nPxL9@');
  assert.ok(comp.deltaScore > 0, 'New password should score higher');
  assert.ok(comp.deltaEntropy > 0, 'New password should have higher entropy');
  assert.equal(comp.verdictType, 'better');
});

// Summary
console.log('\n==================================================');
console.log(`  Tests Passed: ${passedCount} / ${totalCount}`);
console.log('==================================================\n');
