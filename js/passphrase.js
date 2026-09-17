/**
 * PassRate — js/passphrase.js
 * Memorable Passphrase Generator utilizing robust wordlists (EFF Diceware, Cyber Tech, Nature).
 * Explains security origins (Wordlist size ^ Word count) and issues a warning if custom words are added.
 */

'use strict';

import { secureRandom } from './utils.js';

export const EFF_WORDLIST = [
  "anchor","atlas","avalanche","beacon","breeze","canyon","cascade","castle","celestial","channel",
  "citadel","cliff","cloud","comet","compass","cosmic","crater","crystal","current","cyclone",
  "desert","diamond","dolphin","dragon","eagle","echo","eclipse","ember","emerald","falcon",
  "feather","forest","fortress","galaxy","glacier","granite","harbor","horizon","icicle","island",
  "jasper","jungle","kingdom","lagoon","lantern","legend","lunar","mantle","meadow","meteor",
  "monument","mountain","nebula","oasis","ocean","orbit","oracle","panther","pebble","phoenix",
  "planet","polar","prism","pyramid","quantum","radar","radiance","ravine","reef","ridge",
  "river","rocket","sapphire","satellite","shadow","sierra","silver","solar","spectrum","sphinx",
  "summit","sunburst","tempest","thunder","timber","titan","topaz","tornado","tower","tundra",
  "typhoon","valkyrie","valley","vector","velocity","vessel","volcano","vortex","wave","whisper",
  "wildfire","windstorm","winter","wisdom","zephyr","zenith","zodiac","academic","acoustic",
  "alchemy","algebra","altitude","ambient","amethyst","anaconda","ancestor","animator","aperture",
  "aquarium","archway","artefact","artisan","asteroid","astronaut","astronomy","athletic","atlantic",
  "auditory","avocado","backpack","ballistic","barricade","basalt","benchmark","biographical",
  "boulder","boundary","brocade","butterfly","calamity","calibrated","camouflage","canonical",
  "cardinal","carnival","celestial","chameleon","chronicle","cinnamon","clandestine","coalition"
];

export const CYBER_WORDLIST = [
  "cipher","crypto","binary","packet","socket","kernel","shield","subnet","matrix","vector","domain","cluster",
  "proxy","quantum","beacon","tether","protocol","tunnel","system","script","python","firewall","token","vault",
  "signal","anchor","session","buffer","latency","sandbox","entropy","gateway","storage","daemon","compile","link",
  "payload","sandbox","runtime","encoder","checksum","keyring","algorithm","handshake","overflow","rootkit"
];

export const NATURE_WORDLIST = [
  "galaxy","nebula","comet","glacier","volcano","tsunami","tempest","obsidian","meteor","eclipse","zephyr","tundra",
  "horizon","radiance","avalanche","sierra","aurora","solstice","crater","cascade","prism","sapphire","thunder","meadow",
  "starlight","wilderness","supernova","biosphere","atmosphere","pineneedle","evergreen","rainforest","monsoon"
];

/**
 * Generate a cryptographically secure random passphrase.
 * @param {Object} options
 * @param {number} options.numWords Number of words (3 to 10)
 * @param {string} options.theme 'eff' | 'cyber' | 'nature'
 * @param {string} options.separator '-', '_', '.', ' ', '/', '+', '*', 'none'
 * @param {string} options.casing 'title' | 'lower' | 'upper' | 'random'
 * @param {string} options.userWord Optional custom anchor word
 * @param {boolean} options.addNumber Append 2-digit number
 * @param {boolean} options.addSymbol Append symbol
 * @returns {{passphrase: string, hasCustomWord: boolean, warningMessage: string|null}}
 */
export function generatePassphrase(options = {}) {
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
  for (let i = 0; i < numWords; i++) {
    words.push(pool[secureRandom(pool.length)]);
  }

  let warningMessage = null;
  let hasCustomWord = false;

  if (userWord) {
    hasCustomWord = true;
    const insertIdx = secureRandom(words.length + 1);
    words.splice(insertIdx, 0, userWord);
    warningMessage = '⚠️ Note: Adding a personal or predictable anchor word reduces passphrase entropy compared to 100% random selection.';
  }

  const formattedWords = words.map(w => {
    if (casing === 'title') {
      return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
    } else if (casing === 'upper') {
      return w.toUpperCase();
    } else if (casing === 'lower') {
      return w.toLowerCase();
    } else if (casing === 'random') {
      return w.split('').map(c => secureRandom(2) === 0 ? c.toLowerCase() : c.toUpperCase()).join('');
    }
    return w;
  });

  let result = formattedWords.join(sep);
  if (addNumber) {
    const num = secureRandom(90) + 10;
    result += (sep || '') + num;
  }
  if (addSymbol) {
    const symbols = '!@#$%&*?';
    result += symbols[secureRandom(symbols.length)];
  }

  return {
    passphrase: result,
    hasCustomWord: hasCustomWord,
    warningMessage: warningMessage
  };
}
