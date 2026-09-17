/**
 * PassRate — js/analyzer.js
 * Comprehensive Password Strength Analysis Engine.
 * Implements transparent weighted scoring prioritizing Length (25%), Unpredictability (30%),
 * Common Password/Dictionary checks (20%), Pattern detection (10%), Personal Info (10%),
 * and Character Diversity (5%).
 * NIST 800-63B aligned: Prioritizes overall length & passphrase entropy over rigid character rules.
 */

'use strict';

import { COMMON_BLOCKLIST, detectWeakPatterns } from './patterns.js';
import { analyzePersonalInfo } from './personal-info.js';
import { calculateEstimatedEntropy, calculateCharsetPoolSize } from './entropy.js';

/**
 * Return color corresponding to strength label
 * @param {string} strength
 * @returns {string}
 */
export function strengthColor(strength) {
  switch (strength) {
    case 'Very Weak':  return 'var(--c-very-weak, #ef4444)';
    case 'Weak':       return 'var(--c-weak, #f97316)';
    case 'Moderate':   return 'var(--c-moderate, #eab308)';
    case 'Strong':     return 'var(--c-strong, #22c55e)';
    case 'Very Strong':return 'var(--c-very-strong, #10b981)';
    default:           return 'var(--text-muted, #7a8099)';
  }
}

/**
 * Main password analysis function.
 * @param {string} password The password to analyze
 * @param {Object} personalData Optional user personal information
 * @returns {Object} Comprehensive analysis object
 */
export function runPasswordAnalysis(password, personalData = {}) {
  if (!password || password.length === 0) {
    return {
      score: 0,
      strength: 'Very Weak',
      entropy: 0,
      theoreticalEntropy: 0,
      length: 0,
      charset: 0,
      uniqueChars: 0,
      isCommon: false,
      patterns: [],
      personalInfo: { hasPersonalInfo: false, matches: [] },
      breakdown: { uppercase: 0, lowercase: 0, digits: 0, symbols: 0 },
      scoreComponents: { lengthPts: 0, entropyPts: 0, dictPts: 0, patternPts: 0, personalPts: 0, diversityPts: 0 },
      feedback: ['Enter a password to begin real-time analysis.'],
      recommendations: []
    };
  }

  const length = password.length;
  const lower = password.toLowerCase();
  const isCommon = COMMON_BLOCKLIST.has(password) || COMMON_BLOCKLIST.has(lower);

  // 1. Personal Information Check
  const personalAnalysis = analyzePersonalInfo(password, personalData);

  // 2. Estimated Entropy Calculation
  const entropyInfo = calculateEstimatedEntropy(password, personalAnalysis);
  const entropy = entropyInfo.estimatedEntropy;

  // 3. Pattern Detection
  const patterns = detectWeakPatterns(password);

  // 4. Character Composition Breakdown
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

  // --- SCORING WEIGHT CALCULATIONS (Total 100 Points) ---

  // Component A: Length (25% Weight)
  let lengthPts = 0;
  if (length < 8) lengthPts = 3;
  else if (length <= 11) lengthPts = 10;
  else if (length <= 15) lengthPts = 18;
  else if (length <= 19) lengthPts = 22;
  else lengthPts = 25;

  // Component B: Unpredictability / Entropy (30% Weight)
  let entropyPts = 0;
  if (entropy < 35) entropyPts = 3;
  else if (entropy < 55) entropyPts = 10;
  else if (entropy < 75) entropyPts = 18;
  else if (entropy < 100) entropyPts = 25;
  else entropyPts = 30;

  // Component C: Common Password / Dictionary (20% Weight)
  let dictPts = 20;
  if (isCommon) {
    dictPts = 0;
  } else if (patterns.some(p => p.id === 'dict_word')) {
    dictPts = 5;
  }

  // Component D: Pattern Analysis (10% Weight)
  let patternPts = 10;
  if (patterns.length === 1) patternPts = 5;
  else if (patterns.length >= 2) patternPts = 0;

  // Component E: Personal Information (10% Weight)
  let personalPts = 10;
  if (personalAnalysis.hasPersonalInfo) {
    personalPts = personalAnalysis.confidence === 'high' ? 0 : 4;
  }

  // Component F: Character Diversity (5% Weight)
  let diversityPts = 1;
  if (activeCharSets === 2) diversityPts = 2;
  else if (activeCharSets === 3) diversityPts = 4;
  else if (activeCharSets === 4) diversityPts = 5;

  // Raw Total Score
  let rawScore = lengthPts + entropyPts + dictPts + patternPts + personalPts + diversityPts;

  // Critical Overrides: Known common password cannot exceed 25 points (Weak)
  if (isCommon) {
    rawScore = Math.min(rawScore, 25);
  }

  const finalScore = Math.min(Math.max(rawScore, 0), 100);

  // Strength Band Mapping
  let strength = 'Very Weak';
  if (finalScore >= 85) strength = 'Very Strong';
  else if (finalScore >= 65) strength = 'Strong';
  else if (finalScore >= 40) strength = 'Moderate';
  else if (finalScore >= 15) strength = 'Weak';

  // Feedback & NIST-Aligned Recommendations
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

  if (feedback.length === 0) {
    feedback.push('🛡️ Strong unpredictability: No obvious patterns or common dictionary words detected.');
  }

  return {
    score: finalScore,
    strength: strength,
    entropy: entropy,
    theoreticalEntropy: entropyInfo.theoreticalEntropy,
    length: length,
    charset: poolSize,
    uniqueChars: entropyInfo.uniqueChars,
    isCommon: isCommon,
    patterns: patterns,
    personalInfo: personalAnalysis,
    breakdown: breakdown,
    scoreComponents: {
      lengthPts,
      entropyPts,
      dictPts,
      patternPts,
      personalPts,
      diversityPts
    },
    feedback: feedback,
    recommendations: Array.from(new Set(recommendations))
  };
}
