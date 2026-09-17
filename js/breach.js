/**
 * PassRate — js/breach.js
 * Privacy-Safe HIBP Password Breach Checker using k-Anonymity (5-char SHA-1 prefixing).
 * Plaintext passwords and full hashes NEVER leave the browser client.
 * Provides accurate security terminology ("Not Found in Known Breaches").
 */

'use strict';

/**
 * Compute uppercase SHA-1 hex hash of a string using Web Crypto API.
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha1Hex(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-1', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/**
 * Perform a privacy-safe k-Anonymity HIBP breach query.
 * @param {string} password
 * @returns {Promise<{status: 'breached'|'not_found'|'error', count: number, badge: string, message: string, icon: string}>}
 */
export async function checkPasswordBreachHIBP(password) {
  if (!password) {
    return {
      status: 'not_found',
      count: 0,
      badge: 'Not Checked',
      message: 'Enter a password to perform a live breach check.',
      icon: '🔍'
    };
  }

  try {
    const fullHash = await sha1Hex(password);
    const prefix = fullHash.substring(0, 5);
    const suffix = fullHash.substring(5);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);

    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      signal: controller.signal,
      headers: {
        'Accept': 'text/plain'
      }
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`HIBP HTTP ${response.status}`);
    }

    const text = await response.text();
    const lines = text.split('\n');
    let count = 0;

    for (const line of lines) {
      const [s, cStr] = line.trim().split(':');
      if (s === suffix) {
        count = parseInt(cStr, 10) || 0;
        break;
      }
    }

    if (count > 0) {
      return {
        status: 'breached',
        count: count,
        badge: 'Exposed in Breach Data!',
        message: `🚨 Critical Alert: This password was found <strong>${count.toLocaleString()}</strong> time${count > 1 ? 's' : ''} in public data dumps. Do not use this password on any site.`,
        icon: '🚨'
      };
    } else {
      return {
        status: 'not_found',
        count: 0,
        badge: 'Not Found in Known Breaches',
        message: '🛡️ The password was not found in the checked breach database of 10+ billion entries. Note: This does not guarantee the password is 100% secure.',
        icon: '🛡️'
      };
    }
  } catch (err) {
    console.warn('HIBP breach lookup fallback:', err.message);
    return {
      status: 'error',
      count: 0,
      badge: 'Breach Check Offline',
      message: 'Unable to query live HIBP API (offline or network blocked). Local pattern analysis remains 100% active.',
      icon: '🌐'
    };
  }
}
