import { Directory, File } from 'expo-file-system';
import { encryptVaultWithKey, decryptVault } from './vaultCrypto';
import { validatePasswordEntry } from './passwordUtils';

const BACKUP_FORMAT = 'password-vault-encrypted-backup';
const BACKUP_VERSION = 2;

export async function exportEncryptedBackup(entries, masterPassword, currentEnvelope, fileName, onProgress, onStage, onPickerState) {
 const verified = await decryptVault(currentEnvelope, masterPassword, onProgress);
 let backupEnvelope;
 try {
 onStage?.('Encrypting backup…');
 backupEnvelope = await encryptVaultWithKey(entries, verified.key, verified.salt, verified.params);
 } finally {
 verified.key.fill(0);
 verified.salt.fill(0);
 }
 const backup = {
 format: BACKUP_FORMAT,
 version: BACKUP_VERSION,
 exportedAt: new Date().toISOString(),
 vault: backupEnvelope,
 };
 onStage?.('Choose the folder where the backup will be saved.');
 let directory;
 onPickerState?.(true);
 try {
 directory = await Directory.pickDirectoryAsync();
 } finally {
 onPickerState?.(false);
 }
 if (!directory) return null;
 onStage?.('Writing encrypted backup file…');
 const safeName = String(fileName || '').trim().replace(/\.json$/i, '');
 if (!safeName || /[\\/:*?\"<>|]/.test(safeName) || safeName === '.' || safeName === '..') {
 throw new Error('Enter a valid file name without file path characters.');
 }
 const file = directory.createFile(`${safeName}.json`, 'application/json');
 file.write(JSON.stringify(backup), { encoding: 'utf8' });
 return file.uri;
}

export async function pickAndDecryptBackup(sourcePassword, onProgress, onStage, onPickerState) {
 onStage?.('Choose an encrypted backup file.');
 let file;
 onPickerState?.(true);
 try {
 file = await File.pickFileAsync(undefined, 'application/json');
 } finally {
 onPickerState?.(false);
 }
 if (!file) return null;
 onStage?.('Reading backup file…');
 const raw = await file.text();
 let backup;
 try { backup = JSON.parse(raw); } catch (parseError) { throw new Error('Unsupported backup format.'); }
 if (!backup || backup.format !== BACKUP_FORMAT || backup.version !== BACKUP_VERSION || !backup.vault) {
 throw new Error('Unsupported backup format.');
 }
 if (typeof sourcePassword !== 'string' || !sourcePassword) throw new Error('Enter the source vault master password.');
 onStage?.('Decrypting and validating backup…');
 const result = await decryptVault(backup.vault, sourcePassword, onProgress);
 try {
 const invalidIndex = result.entries.findIndex((entry) => !validatePasswordEntry(entry) || typeof entry.id !== 'string' || !entry.id.trim());
 if (invalidIndex !== -1) throw new Error(`Backup entry ${invalidIndex + 1} is incomplete or invalid. No vault data was changed.`);
 return result.entries;
 } finally {
 if (result.key && typeof result.key.fill === 'function') result.key.fill(0);
 if (result.salt && typeof result.salt.fill === 'function') result.salt.fill(0);
 }
}
