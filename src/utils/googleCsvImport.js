import { File } from 'expo-file-system';
import { validatePasswordEntry } from './passwordUtils';

const REQUIRED_HEADERS = ['name', 'url', 'username', 'password', 'note'];

function parseCsvRows(source) {
 const text = String(source ?? '').replace(/^\uFEFF/, '');
 const rows = [];
 let row = [];
 let field = '';
 let quoted = false;
 let closedQuote = false;

 for (let index = 0; index < text.length; index += 1) {
 const character = text[index];
 if (quoted) {
 if (character === '"') {
 if (text[index + 1] === '"') {
 field += '"';
 index += 1;
 } else {
 quoted = false;
 closedQuote = true;
 }
 } else {
 field += character;
 }
 continue;
 }

 if (closedQuote && character !== ',' && character !== '\r' && character !== '\n' && character !== ' ' && character !== '\t') {
 throw new Error('The CSV file contains an invalid quote or field separator.');
 }
 if (character === '"') {
 if (field.length !== 0 || closedQuote) throw new Error('The CSV file contains an invalid quoted field.');
 quoted = true;
 } else if (character === ',') {
 row.push(field);
 field = '';
 closedQuote = false;
 } else if (character === '\r' || character === '\n') {
 if (character === '\r' && text[index + 1] === '\n') index += 1;
 row.push(field);
 if (row.some((value) => value.trim() !== '')) rows.push(row);
 row = [];
 field = '';
 closedQuote = false;
 } else {
 if (closedQuote && (character === ' ' || character === '\t')) continue;
 field += character;
 }
 }

 if (quoted) throw new Error('The CSV file contains an unterminated quoted field.');
 if (field.length || row.length || closedQuote) {
 row.push(field);
 if (row.some((value) => value.trim() !== '')) rows.push(row);
 }
 return rows;
}

export function parseGooglePasswordCsv(source) {
 const rows = parseCsvRows(source);
 if (rows.length < 2) throw new Error('The CSV file has no password entries.');

 const headers = rows[0].map((header) => header.trim().toLowerCase());
 const indexes = {};
 REQUIRED_HEADERS.forEach((header) => {
 const index = headers.indexOf(header);
 if (index === -1) throw new Error(`The CSV file is missing the required "${header}" column.`);
 indexes[header] = index;
 });

 const entries = rows.slice(1).map((values, rowIndex) => {
 const get = (header) => String(values[indexes[header]] ?? '');
 const name = get('name');
 const url = get('url');
 const username = get('username');
 const password = get('password');
 const notes = get('notes');
 const entry = {
 website: url.trim() || name.trim(),
 username,
 password,
 name,
 notes,
 };
 if (!validatePasswordEntry(entry)) {
 throw new Error(`CSV row ${rowIndex + 2} is missing a website/name, or password. No entries were imported.`);
 }

 if (!entry.username || typeof entry.username !== 'string' || !entry.username.trim()) {
 entry.username = '<Empty>';
 }
 return entry;
 });

 if (!entries.length) throw new Error('The CSV file has no password entries.');
 return entries;
}

export async function pickGooglePasswordCsv(onStage, onPickerState) {
 onStage?.('Choose your Google Password Manager CSV file.');
 let file;
 onPickerState?.(true);
 try {
 file = await File.pickFileAsync();
 } finally {
 onPickerState?.(false);
 }
 if (!file) return null;
 onStage?.('Reading and validating CSV entries…');
 return parseGooglePasswordCsv(await file.text());
}
