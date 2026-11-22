import forge from 'node-forge';
import QuickCrypto, { Buffer } from 'react-native-quick-crypto';

const FORMAT_VERSION = 2;
export const KDF_ITERATIONS = 310000;
export const MIN_KDF_ITERATIONS = 100000;
export const MAX_KDF_ITERATIONS = 2000000;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const AAD = 'password-vault:encrypted-records:v2';
const KDF_NAME = 'PBKDF2-SHA256-NFKC-UTF8';

function validateIterations(iterations) {
 return Number.isSafeInteger(iterations) && iterations >= MIN_KDF_ITERATIONS && iterations <= MAX_KDF_ITERATIONS;
}

function encodeMasterPassword(masterPassword) {
 if (typeof masterPassword !== 'string') throw new Error('Invalid master password.');
 const utf8Password = forge.util.encodeUtf8(masterPassword.normalize('NFKC'));
 return Buffer.from(utf8Password, 'binary');
}

export function deriveVaultKey(masterPassword, salt, iterations = KDF_ITERATIONS, onProgress) {
 if (!Buffer.isBuffer(salt) || salt.length !== SALT_BYTES || !validateIterations(iterations)) {
 return Promise.reject(new Error('Invalid key derivation parameters.'));
 }
 const passwordBytes = encodeMasterPassword(masterPassword);
 return new Promise((resolve, reject) => {
 let settled = false;
 const clearPassword = () => {
 if (settled) return;
 settled = true;
 passwordBytes.fill(0);
 };
 try {
 if (typeof onProgress === 'function') onProgress({ indeterminate: true, stage: 'deriving' });
 QuickCrypto.pbkdf2(passwordBytes, salt, iterations, KEY_BYTES, 'sha256', (error, derivedKey) => {
 clearPassword();
 if (error) { reject(error); return; }
 if (!derivedKey || derivedKey.length !== KEY_BYTES) { reject(new Error('Native key derivation returned an invalid key.')); return; }
 try {
 if (typeof onProgress === 'function') onProgress({ completed: iterations, total: iterations });
 resolve(derivedKey);
 } catch (progressError) {
 derivedKey.fill(0);
 reject(progressError);
 }
 });
 } catch (error) {
 clearPassword();
 reject(error);
 }
 });
}

export async function createEncryptedVault(entries, masterPassword, iterations = KDF_ITERATIONS, onProgress) {
 if (typeof masterPassword !== 'string' || masterPassword.length < 12) {
 throw new Error('Master password must contain at least 12 characters.');
 }
 if (!validateIterations(iterations)) throw new Error('Choose an iteration count between 100,000 and 2,000,000.');
 const salt = QuickCrypto.randomBytes(SALT_BYTES);
 const key = await deriveVaultKey(masterPassword, salt, iterations, onProgress);
 try {
 return await encryptVaultWithKey(entries, key, salt, iterations);
 } finally {
 key.fill(0);
 }
}

export async function encryptVaultWithKey(entries, key, salt, iterations = KDF_ITERATIONS) {
 if (!validateIterations(iterations)) throw new Error('Invalid vault iteration count.');
 if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES || !Buffer.isBuffer(salt) || salt.length !== SALT_BYTES) {
 throw new Error('Invalid encryption key or salt.');
 }
 const iv = QuickCrypto.randomBytes(IV_BYTES);
 const cipher = QuickCrypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
 cipher.setAAD(Buffer.from(AAD, 'utf8'));
 const plaintext = Buffer.from(JSON.stringify(entries), 'utf8');
 let ciphertext;
 let tag;
 try {
 ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
 tag = cipher.getAuthTag();
 } finally {
 plaintext.fill(0);
 }
 return {
 version: FORMAT_VERSION,
 algorithm: 'AES-256-GCM',
 kdf: KDF_NAME,
 iterations,
 salt: salt.toString('base64'),
 iv: iv.toString('base64'),
 ciphertext: ciphertext.toString('base64'),
 tag: tag.toString('base64'),
 };
}

export async function decryptVault(envelope, masterPassword, onProgress) {
 if (!envelope || envelope.version !== FORMAT_VERSION || envelope.algorithm !== 'AES-256-GCM' || envelope.kdf !== KDF_NAME ||
 !validateIterations(envelope.iterations) || typeof envelope.salt !== 'string' || typeof envelope.iv !== 'string' ||
 typeof envelope.ciphertext !== 'string' || typeof envelope.tag !== 'string') {
 throw new Error('The encrypted vault format is invalid or unsupported. This app version cannot open vaults encrypted with the previous key-derivation format. Use the previous app version to export your entries before upgrading.');
 }
 const salt = Buffer.from(envelope.salt, 'base64');
 const iv = Buffer.from(envelope.iv, 'base64');
 const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
 const tag = Buffer.from(envelope.tag, 'base64');
 if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
 throw new Error('The encrypted vault metadata is invalid.');
 }
 const key = await deriveVaultKey(masterPassword, salt, envelope.iterations, onProgress);
 let plaintext;
 try {
 const decipher = QuickCrypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
 decipher.setAAD(Buffer.from(AAD, 'utf8'));
 decipher.setAuthTag(tag);
 plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
 const entries = JSON.parse(plaintext.toString('utf8'));
 if (!Array.isArray(entries)) throw new Error('The decrypted vault data is invalid.');
 return { entries, key, salt };
 } catch (error) {
 key.fill(0);
 throw new Error('Incorrect master password or damaged vault.');
 } finally {
 if (plaintext) plaintext.fill(0);
 }
}
