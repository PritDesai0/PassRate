/**
 * PassRate — js/phonetic.js
 * Phonetic Pronounceable Password Generator.
 * Combines alternating Consonant-Vowel syllables or NATO voice codes using crypto.getRandomValues.
 * Includes explicit memorability vs security disclaimers.
 */

'use strict';

import { secureRandom } from './utils.js';

const PHONETIC_CONSONANTS = ['b','c','d','f','g','h','j','k','l','m','n','p','r','s','t','v','w','z','br','ch','dr','fl','gr','kr','pr','st','tr'];
const PHONETIC_VOWELS = ['a','e','i','o','u','ai','ea','ee','oo','ou'];

const NATO_DICTIONARY = [
  'Alpha','Bravo','Charlie','Delta','Echo','Foxtrot','Golf','Hotel','India','Juliett',
  'Kilo','Lima','Mike','November','Oscar','Papa','Quebec','Romeo','Sierra','Tango',
  'Uniform','Victor','Whiskey','Xray','Yankee','Zulu'
];

/**
 * Generate a secure pronounceable password.
 * @param {Object} options
 * @param {number} options.length Syllables/words count (3 to 8)
 * @param {'syllable'|'nato'} options.style
 * @param {string} options.separator '-', '.', '_', ' ', 'none'
 * @param {'title'|'lower'|'upper'} options.casing
 * @param {string} options.userRoot Custom prefix root
 * @param {boolean} options.addNumber
 * @param {boolean} options.addSymbol
 * @returns {{password: string, parts: string[], guide: string, note: string}}
 */
export function generatePhoneticPassword(options = {}) {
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
    for (let i = 0; i < len; i++) {
      parts.push(NATO_DICTIONARY[secureRandom(NATO_DICTIONARY.length)]);
    }
  } else {
    for (let i = 0; i < len; i++) {
      const c = PHONETIC_CONSONANTS[secureRandom(PHONETIC_CONSONANTS.length)];
      const v = PHONETIC_VOWELS[secureRandom(PHONETIC_VOWELS.length)];
      parts.push(c + v);
    }
  }

  if (userRoot) {
    parts[0] = userRoot;
  }

  const formattedParts = parts.map(p => {
    if (casing === 'title') {
      return p.charAt(0).toUpperCase() + p.slice(1).toLowerCase();
    } else if (casing === 'upper') {
      return p.toUpperCase();
    } else if (casing === 'lower') {
      return p.toLowerCase();
    }
    return p;
  });

  let result = formattedParts.join(sep);
  if (addNumber) {
    const num = secureRandom(90) + 10;
    result += (sep || '') + num;
  }
  if (addSymbol) {
    const symbols = '!@#$%&*?';
    result += symbols[secureRandom(symbols.length)];
  }

  const guide = formattedParts.join('-');

  return {
    password: result,
    parts: formattedParts,
    guide: guide,
    note: '🗣️ Phonetic generation prioritizes memorability and spoken communication. Overall security depends on total character length and search space randomness.'
  };
}
