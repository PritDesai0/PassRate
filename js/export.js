/**
 * PassRate — js/export.js
 * Password Exporter Module for TXT and CSV downloads.
 * Implements strict CSV formula injection protection to sanitize cells starting with =, +, -, @, \t, \r.
 */

'use strict';

import { downloadFile, sanitizeCsvCell } from './utils.js';

/**
 * Export a list of passwords to plain TXT format.
 * @param {Array<{password: string}>} passwordList
 * @param {string} fileName
 */
export function exportPasswordsTxt(passwordList = [], fileName = 'passrate-passwords.txt') {
  if (!passwordList || passwordList.length === 0) return;
  const content = passwordList.map(p => typeof p === 'string' ? p : p.password).join('\r\n');
  downloadFile(content, fileName, 'text/plain');
}

/**
 * Export password batch to CSV format with formula injection protection.
 * @param {Array<{password: string, entropy: number, score: number, strength: string}>} passwordList
 * @param {string} fileName
 */
export function exportPasswordsCsv(passwordList = [], fileName = 'passrate-passwords.csv') {
  if (!passwordList || passwordList.length === 0) return;

  const header = ['Password', 'Length', 'Estimated_Entropy_Bits', 'Strength_Rating', 'Score_Pct'];
  const csvLines = [header.join(',')];

  for (const item of passwordList) {
    const pwd = typeof item === 'string' ? item : item.password;
    const len = pwd ? pwd.length : 0;
    const entropy = item.entropy !== undefined ? item.entropy : '';
    const strength = item.strength || '';
    const score = item.score !== undefined ? item.score : '';

    const row = [
      sanitizeCsvCell(pwd),
      sanitizeCsvCell(len),
      sanitizeCsvCell(entropy),
      sanitizeCsvCell(strength),
      sanitizeCsvCell(score)
    ];

    csvLines.push(row.join(','));
  }

  const csvContent = '\uFEFF' + csvLines.join('\r\n'); // UTF-8 BOM prefix for Excel compatibility
  downloadFile(csvContent, fileName, 'text/csv');
}
