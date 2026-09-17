/**
 * PassRate — js/generator.js
 * Cryptographically Secure Random Password Generator.
 * Uses Web Crypto API with rejection sampling to eliminate modulo bias.
 * Guarantees fair character pool distribution and Fisher-Yates shuffling.
 */

'use strict';

import { secureRandom } from './utils.js';

const AMBIGUOUS_CHARS = new Set('il1Lo0O');

const POOLS = {
  lower:   'abcdefghijklmnopqrstuvwxyz',
  upper:   'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits:  '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~'
};

/**
 * Generate a cryptographically secure random password.
 * @param {Object} options
 * @param {number} options.length Password length
 * @param {boolean} options.useUpper Include A-Z
 * @param {boolean} options.useLower Include a-z
 * @param {boolean} options.useDigits Include 0-9
 * @param {boolean} options.useSymbols Include symbols
 * @param {boolean} options.avoidAmbiguous Filter out ambiguous chars (il1Lo0O)
 * @returns {string}
 */
export function generateRandomPassword(options = {}) {
  const length = Math.max(parseInt(options.length) || 16, 4);
  const useUpper = options.useUpper !== false;
  const useLower = options.useLower !== false;
  const useDigits = options.useDigits !== false;
  const useSymbols = options.useSymbols !== false;
  const avoidAmbiguous = !!options.avoidAmbiguous;

  const selectedPools = [];
  if (useLower)   selectedPools.push(POOLS.lower);
  if (useUpper)   selectedPools.push(POOLS.upper);
  if (useDigits)  selectedPools.push(POOLS.digits);
  if (useSymbols) selectedPools.push(POOLS.symbols);

  if (selectedPools.length === 0) {
    throw new Error('Select at least one character set.');
  }

  // Filter out ambiguous characters if requested
  let activePools = selectedPools;
  if (avoidAmbiguous) {
    activePools = selectedPools.map(p => p.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join(''));
    activePools = activePools.filter(p => p.length > 0);
  }

  if (activePools.length === 0) {
    throw new Error('No characters remain after filtering ambiguous characters.');
  }

  const combinedCharset = activePools.join('');

  // 1. Guarantee at least one character from each enabled pool
  const result = activePools.map(pool => pool[secureRandom(pool.length)]);

  // 2. Fill remainder randomly from combined charset using rejection sampling
  while (result.length < length) {
    result.push(combinedCharset[secureRandom(combinedCharset.length)]);
  }

  // 3. Fisher-Yates shuffle using secureRandom
  for (let i = result.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }

  return result.join('');
}
