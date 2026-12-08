import QuickCrypto, { Buffer } from 'react-native-quick-crypto';
import * as Crypto from 'expo-crypto';

const FORMAT_VERSION = 3;
export const KDF_NAME = 'Argon2id';
export const DEFAULT_ARGON2_PARAMS = Object.freeze({ m: 65536, t: 3, p: 1 });
export const MIN_ARGON2_PARAMS = Object.freeze({ m: 19456, t: 2, p: 1 });
export const MAX_ARGON2_PARAMS = Object.freeze({ m: 262144, t: 10, p: 4 });
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;

function validateParams(params) {
 return Boolean(params && Number.isSafeInteger(params.m) && params.m >= MIN_ARGON2_PARAMS.m && params.m <= MAX_ARGON2_PARAMS.m &&
 Number.isSafeInteger(params.t) && params.t >= MIN_ARGON2_PARAMS.t && params.t <= MAX_ARGON2_PARAMS.t &&
 Number.isSafeInteger(params.p) && params.p >= MIN_ARGON2_PARAMS.p && params.p <= MAX_ARGON2_PARAMS.p &&
 params.m >= 8 * params.p);
}

function passwordBytes(masterPassword) {
 if (typeof masterPassword !== 'string') throw new Error('Invalid master password.');
 return Buffer.from(masterPassword.normalize('NFKC'), 'utf8');
}

function decodeBase64(value, expectedLength, label) {
 if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
 throw new Error(`Unsupported vault format: invalid ${label}.`);
 }
 const decoded = Buffer.from(value, 'base64');
 if (decoded.toString('base64') !== value || (expectedLength !== undefined && decoded.length !== expectedLength)) {
 decoded.fill(0);
 throw new Error(`Unsupported vault format: invalid ${label}.`);
 }
 return decoded;
}

function validateEnvelope(envelope) {
 if (!envelope || envelope.version !== FORMAT_VERSION || envelope.algorithm !== 'AES-256-GCM' || envelope.kdf !== KDF_NAME ||
 !validateParams({ m: envelope.m, t: envelope.t, p: envelope.p }) ||
 typeof envelope.salt !== 'string' || typeof envelope.iv !== 'string' ||
 typeof envelope.ciphertext !== 'string' || typeof envelope.tag !== 'string') {
 throw new Error('Unsupported vault format. This app can only open vaults using the current Argon2id format.');
 }
}

function makeAad(params, salt) {
 return Buffer.from(JSON.stringify({ version: FORMAT_VERSION, kdf: KDF_NAME, m: params.m, t: params.t, p: params.p, salt }), 'utf8');
}

export function deriveVaultKey(masterPassword, salt, params = DEFAULT_ARGON2_PARAMS, onProgress) {
 if (!Buffer.isBuffer(salt) || salt.length < SALT_BYTES || !validateParams(params)) {
 return Promise.reject(new Error('Invalid Argon2id parameters.'));
 }
 let input;
 try { input = passwordBytes(masterPassword); } catch (error) { return Promise.reject(error); }
 return new Promise((resolve, reject) => {
 let settled = false;
 const clearInput = () => {
 if (settled) return;
 settled = true;
 input.fill(0);
 };
 try {
 onProgress?.({ indeterminate: true, stage: 'deriving' });
 QuickCrypto.argon2('argon2id', {
 message: input,
 nonce: salt,
 parallelism: params.p,
 tagLength: KEY_BYTES,
 memory: params.m,
 passes: params.t,
 version: 0x13,
 }, (error, derivedKey) => {
 clearInput();
 if (error) { reject(new Error('Native Argon2id key derivation failed.')); return; }
 if (!derivedKey || derivedKey.length !== KEY_BYTES) {
 derivedKey?.fill?.(0);
 reject(new Error('Native Argon2id returned an invalid key.'));
 return;
 }
 try {
 onProgress?.({ finished: true });
 resolve(derivedKey);
 } catch (progressError) {
 derivedKey.fill(0);
 reject(progressError);
 }
 });
 } catch (error) {
 clearInput();
 reject(new Error('Native Argon2id key derivation failed.'));
 }
 });
}

export async function encryptVaultWithKey(entries, key, salt, params = DEFAULT_ARGON2_PARAMS) {
 if (!validateParams(params) || !Buffer.isBuffer(key) || key.length !== KEY_BYTES || !Buffer.isBuffer(salt) || salt.length !== SALT_BYTES) {
 throw new Error('Invalid vault encryption parameters.');
 }
 const iv = Buffer.from(await Crypto.getRandomBytesAsync(IV_BYTES));
 const saltText = salt.toString('base64');
 const cipher = QuickCrypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
 cipher.setAAD(makeAad(params, saltText));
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
 m: params.m,
 t: params.t,
 p: params.p,
 salt: saltText,
 iv: iv.toString('base64'),
 ciphertext: ciphertext.toString('base64'),
 tag: tag.toString('base64'),
 };
}

export async function createEncryptedVault(entries, masterPassword, onProgress) {
 if (typeof masterPassword !== 'string' || masterPassword.length < 12) {
 throw new Error('Master password must contain at least 12 characters.');
 }
 const params = { ...DEFAULT_ARGON2_PARAMS };
 const salt = Buffer.from(await Crypto.getRandomBytesAsync(SALT_BYTES));
 const key = await deriveVaultKey(masterPassword, salt, params, onProgress);
 try {
 const envelope = await encryptVaultWithKey(entries, key, salt, params);
 return { envelope, key, salt, params };
 } catch (error) {
 key.fill(0);
 salt.fill(0);
 throw error;
 }
}

export async function decryptVault(envelope, masterPassword, onProgress) {
 validateEnvelope(envelope);
 const params = { m: envelope.m, t: envelope.t, p: envelope.p };
 const salt = decodeBase64(envelope.salt, SALT_BYTES, 'salt');
 const iv = decodeBase64(envelope.iv, IV_BYTES, 'nonce');
 const ciphertext = decodeBase64(envelope.ciphertext, undefined, 'ciphertext');
 const tag = decodeBase64(envelope.tag, TAG_BYTES, 'authentication tag');
 const key = await deriveVaultKey(masterPassword, salt, params, onProgress);
 let plaintext;
 try {
 const decipher = QuickCrypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
 decipher.setAAD(makeAad(params, envelope.salt));
 decipher.setAuthTag(tag);
 plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
 const entries = JSON.parse(plaintext.toString('utf8'));
 if (!Array.isArray(entries)) throw new Error('Invalid vault contents.');
 return { entries, key, salt, params };
 } catch (error) {
 key.fill(0);
 salt.fill(0);
 throw new Error('Incorrect master password or damaged vault.');
 } finally {
 iv.fill(0);
 ciphertext.fill(0);
 tag.fill(0);
 if (plaintext) plaintext.fill(0);
 }
}
