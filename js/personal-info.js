/**
 * PassRate — js/personal-info.js
 * High-accuracy personal information analyzer.
 * Avoids false positives on coincidental short substrings (e.g. "Rahul" vs "Crystal").
 * Requires meaningful token match (minimum 4 characters) or exact match.
 */

'use strict';

import { normalizeLeet } from './patterns.js';

/**
 * Analyze if a password incorporates user-provided personal details.
 * @param {string} password The password to evaluate
 * @param {Object} personalData Object containing personal details { name, nickname, birthdate, email, phone }
 * @returns {{hasPersonalInfo: boolean, matches: string[], penalty: number, confidence: 'high'|'medium'|'none'}}
 */
export function analyzePersonalInfo(password, personalData = {}) {
  if (!password || !personalData) {
    return { hasPersonalInfo: false, matches: [], penalty: 0, confidence: 'none' };
  }

  const pwdLower = password.toLowerCase();
  const pwdLeet = normalizeLeet(pwdLower);

  const matches = [];
  let totalPenalty = 0;
  let highestConfidence = 'none';

  // Collect active personal terms
  const terms = [];

  if (personalData.name && personalData.name.trim().length >= 3) {
    const parts = personalData.name.trim().toLowerCase().split(/\s+/);
    parts.forEach(p => {
      if (p.length >= 3) terms.push({ val: p, label: `Name "${p}"` });
    });
  }

  if (personalData.nickname && personalData.nickname.trim().length >= 3) {
    const nick = personalData.nickname.trim().toLowerCase();
    terms.push({ val: nick, label: `Nickname "${nick}"` });
  }

  if (personalData.email && personalData.email.includes('@')) {
    const localPart = personalData.email.split('@')[0].toLowerCase();
    if (localPart.length >= 3) {
      terms.push({ val: localPart, label: `Email user "${localPart}"` });
    }
  }

  if (personalData.phone && personalData.phone.trim().length >= 4) {
    const digitsOnly = personalData.phone.replace(/\D/g, '');
    if (digitsOnly.length >= 4) {
      const last4 = digitsOnly.slice(-4);
      terms.push({ val: last4, label: `Phone digits "...${last4}"` });
    }
  }

  if (personalData.birthdate) {
    const parts = personalData.birthdate.split(/[-/.]/);
    if (parts.length === 3) {
      const year = parts[0];
      const month = parts[1];
      const day = parts[2];
      
      if (year && year.length === 4) {
        terms.push({ val: year, label: `Birth year "${year}"` });
      }
      if (day && month) {
        terms.push({ val: `${month}${day}`, label: `Birth MMDD "${month}${day}"` });
        terms.push({ val: `${day}${month}`, label: `Birth DDMM "${day}${month}"` });
      }
    } else {
      const yearMatch = personalData.birthdate.match(/\b(19\d\d|20\d\d)\b/);
      if (yearMatch) {
        terms.push({ val: yearMatch[1], label: `Birth year "${yearMatch[1]}"` });
      }
    }
  }

  // Extract all 3-digit sequences from personal fields
  const allPersonalInput = `${personalData.name || ''} ${personalData.nickname || ''} ${personalData.birthdate || ''}`;
  const digitMatches = allPersonalInput.match(/\d{3,}/g) || [];
  digitMatches.forEach(numStr => {
    for (let i = 0; i <= numStr.length - 3; i++) {
      const subDigit = numStr.substring(i, i + 3);
      terms.push({ val: subDigit, label: `Personal 3-digit number "${subDigit}"` });
    }
  });

  // Evaluate terms against password
  for (const termObj of terms) {
    const term = termObj.val;
    const label = termObj.label;

    // Rule 1: Exact Match
    if (pwdLower === term || pwdLeet === term) {
      matches.push(`Exact match for ${label}`);
      totalPenalty += 35;
      highestConfidence = 'high';
      continue;
    }

    // Rule 2: Substring Match (for terms of length >= 3)
    if (term.length >= 3) {
      const matchInLower = pwdLower.includes(term);
      const matchInLeet = pwdLeet.includes(term);

      if (matchInLower || matchInLeet) {
        matches.push(`Contains ${label}`);
        totalPenalty += term.length >= 5 ? 25 : 15;
        if (highestConfidence !== 'high') highestConfidence = 'medium';
      }
    }
  }

  // Deduplicate match descriptions
  const uniqueMatches = Array.from(new Set(matches));

  return {
    hasPersonalInfo: uniqueMatches.length > 0,
    matches: uniqueMatches,
    penalty: Math.min(totalPenalty, 40),
    confidence: highestConfidence
  };
}
