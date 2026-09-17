/**
 * PassRate — js/comparison.js
 * Side-by-Side Password Comparison & Security Differential Engine.
 * Analyzes two passwords simultaneously to quantify entropy gains, length differences,
 * structural pattern removal, and personal info risks.
 */

'use strict';

import { runPasswordAnalysis } from './analyzer.js';

/**
 * Compare two passwords side-by-side.
 * @param {string} pwdA First/Current Password
 * @param {string} pwdB Second/Proposed Password
 * @param {Object} personalData Optional user personal info
 * @returns {Object} Comprehensive comparison diff object
 */
export function comparePasswords(pwdA, pwdB, personalData = {}) {
  const resA = runPasswordAnalysis(pwdA, personalData);
  const resB = runPasswordAnalysis(pwdB, personalData);

  const deltaScore = resB.score - resA.score;
  const deltaEntropy = Math.round((resB.entropy - resA.entropy) * 10) / 10;

  let verdict = 'Equal Security Level';
  let verdictType = 'neutral'; // 'better', 'worse', 'neutral'

  if (deltaScore > 0) {
    verdict = '🟢 Password B is Stronger!';
    verdictType = 'better';
  } else if (deltaScore < 0) {
    verdict = '🔴 Password B is Weaker!';
    verdictType = 'worse';
  }

  const comparisonPoints = [];

  // 1. Length Differential
  if (resB.length > resA.length) {
    comparisonPoints.push({
      type: 'improvement',
      text: `✅ Password B is <strong>${resB.length - resA.length} characters longer</strong> (${resB.length} vs ${resA.length} chars).`
    });
  } else if (resB.length < resA.length) {
    comparisonPoints.push({
      type: 'warning',
      text: `⚠️ Password B is <strong>${resA.length - resB.length} characters shorter</strong> (${resB.length} vs ${resA.length} chars).`
    });
  }

  // 2. Entropy Differential
  if (deltaEntropy > 0) {
    comparisonPoints.push({
      type: 'improvement',
      text: `✅ Password B delivers <strong>+${deltaEntropy} bits</strong> higher guessing entropy (${resB.entropy} vs ${resA.entropy} bits).`
    });
  } else if (deltaEntropy < 0) {
    comparisonPoints.push({
      type: 'warning',
      text: `⚠️ Password B has <strong>${deltaEntropy} bits</strong> lower guessing entropy (${resB.entropy} vs ${resA.entropy} bits).`
    });
  }

  // 3. Common Password Blocklist Status
  if (resA.isCommon && !resB.isCommon) {
    comparisonPoints.push({
      type: 'improvement',
      text: `✅ Password B eliminates the common password blocklist vulnerability.`
    });
  } else if (!resA.isCommon && resB.isCommon) {
    comparisonPoints.push({
      type: 'danger',
      text: `🚨 Warning: Password B is a widely leaked common password!`
    });
  }

  // 4. Pattern Count Comparison
  if (resA.patterns.length > resB.patterns.length) {
    comparisonPoints.push({
      type: 'improvement',
      text: `✅ Password B removed ${resA.patterns.length - resB.patterns.length} weak structural pattern(s).`
    });
  } else if (resB.patterns.length > resA.patterns.length) {
    comparisonPoints.push({
      type: 'warning',
      text: `⚠️ Password B introduced ${resB.patterns.length - resA.patterns.length} additional weak pattern(s).`
    });
  }

  // 5. Personal Information Detection Comparison
  if (resA.personalInfo.hasPersonalInfo && !resB.personalInfo.hasPersonalInfo) {
    comparisonPoints.push({
      type: 'improvement',
      text: `✅ Password B eliminates personal information details.`
    });
  } else if (!resA.personalInfo.hasPersonalInfo && resB.personalInfo.hasPersonalInfo) {
    comparisonPoints.push({
      type: 'danger',
      text: `🚨 Password B contains personal information details.`
    });
  }

  if (comparisonPoints.length === 0) {
    comparisonPoints.push({
      type: 'neutral',
      text: 'Both passwords share similar structural security profiles.'
    });
  }

  return {
    resA,
    resB,
    deltaScore,
    deltaEntropy,
    verdict,
    verdictType,
    points: comparisonPoints
  };
}
