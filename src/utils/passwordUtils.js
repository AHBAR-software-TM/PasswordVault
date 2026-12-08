import * as Crypto from 'expo-crypto';

const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const NUMBERS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}?';
const ALL_CHARACTERS = UPPERCASE + LOWERCASE + NUMBERS + SYMBOLS;

async function randomIndex(max) {
 const bytes = await Crypto.getRandomBytesAsync(4);
 const value = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
 const limit = Math.floor(0x100000000 / max) * max;
 if (value >= limit) return randomIndex(max);
 return value % max;
}

export async function generatePassword(length = 20) {
 const size = Math.max(12, Math.min(64, Number(length) || 20));
 const groups = [UPPERCASE, LOWERCASE, NUMBERS, SYMBOLS];
 const result = [];

 for (const group of groups) {
 result.push(group[await randomIndex(group.length)]);
 }
 while (result.length < size) {
 result.push(ALL_CHARACTERS[await randomIndex(ALL_CHARACTERS.length)]);
 }

 for (let i = result.length - 1; i > 0; i -= 1) {
 const j = await randomIndex(i + 1);
 [result[i], result[j]] = [result[j], result[i]];
 }
 return result.join('');
}

export function filterPasswords(entries, query) {
 const normalizedQuery = query.trim().toLowerCase();
 if (!normalizedQuery) return entries;
 return entries.filter((entry) =>
 entry.website.toLowerCase().includes(normalizedQuery) ||
 entry.username.toLowerCase().includes(normalizedQuery)
 );
}

export function validatePasswordEntry(entry) {
 return Boolean(
 entry &&
 typeof entry.website === 'string' && entry.website.trim() &&
//  typeof entry.username === 'string' && entry.username.trim() &&
 typeof entry.password === 'string' && entry.password.length
 );
}
