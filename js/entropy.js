/**
 * PassRate — js/entropy.js
 * Pattern-aware Estimated Entropy Calculator (zxcvbn-style spatial guessing estimator).
 * Does not assume uniform randomness; accounts for structural predictability, dictionary words,
 * repeated patterns, keyboard walks, and character uniqueness.
 */

'use strict';

import { COMMON_BLOCKLIST, detectWeakPatterns } from './patterns.js';

/**
 * Determine pool size R based on character variety present.
 * @param {string} pwd
 * @returns {number}
 */
export function calculateCharsetPoolSize(pwd) {
  let size = 0;
  if (/[a-z]/.test(pwd)) size += 26;
  if (/[A-Z]/.test(pwd)) size += 26;
  if (/\d/.test(pwd))    size += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) size += 33;
  return size;
}

/**
 * Calculate pattern-aware Estimated Entropy in bits without artificial lower bounds.
 * @param {string} pwd The password
 * @param {Object} personalAnalysis Result from analyzePersonalInfo
 * @returns {{estimatedEntropy: number, theoreticalEntropy: number, displayLabel: string, explanation: string, charsetSize: number, uniqueChars: number}}
 */
export function calculateEstimatedEntropy(pwd, personalAnalysis = null) {
  if (!pwd || pwd.length === 0) {
    return {
      estimatedEntropy: 0,
      theoreticalEntropy: 0,
      displayLabel: 'Estimated Entropy',
      explanation: 'Empty password has 0 bits of entropy.',
      charsetSize: 0,
      uniqueChars: 0
    };
  }

  const len = pwd.length;
  const poolSize = calculateCharsetPoolSize(pwd);
  const uniqueChars = new Set(pwd).size;
  const theoreticalEntropy = len * Math.log2(poolSize || 1);

  // Common blocklist check: guessing entropy is essentially low (~5-8 bits)
  if (COMMON_BLOCKLIST.has(pwd) || COMMON_BLOCKLIST.has(pwd.toLowerCase())) {
    return {
      estimatedEntropy: 5.0,
      theoreticalEntropy: Math.round(theoreticalEntropy * 10) / 10,
      displayLabel: 'Estimated Entropy',
      explanation: 'Widely leaked common password — extremely low guessing entropy.',
      charsetSize: poolSize,
      uniqueChars: uniqueChars
    };
  }

  // Calculate base entropy accounting for repetition
  const uniquenessRatio = uniqueChars / len;
  let baseEntropy = theoreticalEntropy;

  // Uniqueness penalty: if character diversity ratio < 0.5, reduce base entropy
  if (uniquenessRatio < 0.5) {
    baseEntropy = theoreticalEntropy * Math.max(uniquenessRatio * 1.5, 0.3);
  }

  // Deduct bit entropy for detected structural patterns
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

  // Deduct bit entropy if personal info is present
  if (personalAnalysis && personalAnalysis.hasPersonalInfo) {
    bitPenalties += personalAnalysis.confidence === 'high' ? 25 : 15;
  }

  // Calculate final estimated entropy cleanly without artificial floor
  let estimated = Math.max(baseEntropy - bitPenalties, 0);

  // Cap estimated entropy if length is under 8 chars
  if (len < 8) {
    estimated = Math.min(estimated, 35.0);
  }

  const finalEntropy = Math.round(estimated * 10) / 10;

  return {
    estimatedEntropy: finalEntropy,
    theoreticalEntropy: Math.round(theoreticalEntropy * 10) / 10,
    displayLabel: 'Estimated Entropy',
    explanation: `Estimated guessing entropy is ${finalEntropy} bits (Theoretical max: ${Math.round(theoreticalEntropy)} bits). Accounts for length, character pools, and structural pattern predictability.`,
    charsetSize: poolSize,
    uniqueChars: uniqueChars
  };
}
