/**
 * PassRate — js/utils.js
 * Core utilities: Cryptographically secure random generation (unbiased rejection sampling),
 * HTML escaping, CSV formula injection protection, file downloads, and toast notifications.
 */

'use strict';

/**
 * Generate a cryptographically secure random integer in [0, max) with rejection sampling
 * to eliminate modulo bias.
 * @param {number} max Upper bound (exclusive)
 * @returns {number}
 */
export function secureRandom(max) {
  if (!max || max <= 0) return 0;
  const arr = new Uint32Array(1);
  const limit = Math.floor(0xFFFFFFFF / max) * max;
  let result;
  do {
    crypto.getRandomValues(arr);
    result = arr[0];
  } while (result >= limit);
  return result % max;
}

/**
 * Safely escape HTML characters to prevent XSS.
 * @param {string} str
 * @returns {string}
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Sanitize a string cell for CSV export to protect against CSV Formula Injection.
 * Prevents execution of formulas starting with =, +, -, @, \t, \r in Microsoft Excel / LibreOffice.
 * @param {string|number} value
 * @returns {string}
 */
export function sanitizeCsvCell(value) {
  if (value === null || value === undefined) return '""';
  let str = String(value);
  
  // If string starts with risky formula trigger characters, prefix with single quote
  if (/^[=+\-@\t\r]/.test(str)) {
    str = "'" + str;
  }
  
  // Escape internal double quotes by doubling them
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Trigger browser download of text/data blob safely.
 * @param {string} content
 * @param {string} fileName
 * @param {string} mimeType
 */
export function downloadFile(content, fileName, mimeType = 'text/plain') {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Display a modern, non-blocking toast notification.
 * @param {string} message Toast text
 * @param {'info'|'success'|'warning'|'error'} type Notification type
 * @param {number} duration Display time in milliseconds
 */
export function showToast(message, type = 'info', duration = 3000) {
  let container = document.getElementById('passrate-toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'passrate-toast-container';
    container.className = 'toast-container';
    container.setAttribute('aria-live', 'polite');
    container.setAttribute('aria-atomic', 'true');
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const iconMap = {
    info: 'ℹ️',
    success: '✓',
    warning: '⚠️',
    error: '✕'
  };

  const iconSpan = document.createElement('span');
  iconSpan.className = 'toast-icon';
  iconSpan.textContent = iconMap[type] || 'ℹ️';

  const textSpan = document.createElement('span');
  textSpan.className = 'toast-message';
  textSpan.textContent = message;

  toast.appendChild(iconSpan);
  toast.appendChild(textSpan);
  container.appendChild(toast);

  // Trigger smooth slide-in
  requestAnimationFrame(() => {
    toast.classList.add('toast-show');
  });

  setTimeout(() => {
    toast.classList.remove('toast-show');
    toast.classList.add('toast-hide');
    setTimeout(() => {
      if (toast.parentElement) {
        toast.parentElement.removeChild(toast);
      }
    }, 300);
  }, duration);
}
