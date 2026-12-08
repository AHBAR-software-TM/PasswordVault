import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, Alert, AppState, Platform, ScrollView, Text, TextInput, TouchableOpacity, View } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import AddPasswordForm from '../components/AddPasswordForm';
import PasswordItem from '../components/PasswordItem';
import SearchBar from '../components/SearchBar';
import { filterPasswords, validatePasswordEntry } from '../utils/passwordUtils';
import { createEncryptedVault, decryptVault, encryptVaultWithKey, DEFAULT_ARGON2_PARAMS } from '../utils/vaultCrypto';
import { exportEncryptedBackup, pickAndDecryptBackup } from '../utils/vaultBackup';
import { pickGooglePasswordCsv } from '../utils/googleCsvImport';
import styles, { colors } from '../styles/styles';

const ENCRYPTED_KEY = 'password_vault_encrypted_v1';
const LEGACY_KEY = 'password_vault_entries_v1';

function validateVaultEntries(entries) {
 if (!Array.isArray(entries)) throw new Error('Vault data must be a list.');
 const invalidIndex = entries.findIndex((entry) =>
 !validatePasswordEntry(entry) || typeof entry.id !== 'string' || !entry.id.trim()
 );
 if (invalidIndex !== -1) {
 throw new Error(`Vault entry ${invalidIndex + 1} is incomplete or has no valid ID. The original data has been preserved.`);
 }
 return entries;
}

export default function VaultScreen() {
 const [phase, setPhase] = useState('checking');
 const [entries, setEntries] = useState([]);
 const [query, setQuery] = useState('');
 const [masterPassword, setMasterPassword] = useState('');
 const [confirmation, setConfirmation] = useState('');
 const [masterVisible, setMasterVisible] = useState(false);
 const [confirmationVisible, setConfirmationVisible] = useState(false);
 const [kdfProgress, setKdfProgress] = useState(null);
 const [error, setError] = useState('');
 const [busy, setBusy] = useState(false);
 const [editingEntry, setEditingEntry] = useState(null);
 const [backupPassword, setBackupPasswordState] = useState('');
 const backupPasswordRef = useRef('');
 const setBackupPassword = (value) => { backupPasswordRef.current = value; setBackupPasswordState(value); };
 const [backupPasswordVisible, setBackupPasswordVisible] = useState(false);
 const [backupFileName, setBackupFileName] = useState('password-vault-backup');
 const [backupProgress, setBackupProgress] = useState(null);
 const [screen, setScreen] = useState('vault');
 const pickerInProgressRef = useRef(false);
 const keyRef = useRef(null);
 const saltRef = useRef(null);
 const envelopeRef = useRef(null);
 const legacyRef = useRef(null);
 const paramsRef = useRef(DEFAULT_ARGON2_PARAMS);
 const phaseRef = useRef('checking');

 const moveTo = (next) => { phaseRef.current = next; setPhase(next); };

 useEffect(() => {
 let active = true;
 (async () => {
 try {
 if (Platform.OS === 'web') throw new Error('SecureStore is only supported on native Android and iOS in this app.');
 const encrypted = await SecureStore.getItemAsync(ENCRYPTED_KEY);
 const legacy = await SecureStore.getItemAsync(LEGACY_KEY);
 if (!active) return;
 if (encrypted) {
 const envelope = JSON.parse(encrypted);
 envelopeRef.current = envelope;
 moveTo('unlock');
 } else if (legacy !== null) {
 setError('An older plaintext vault was found. Automatic plaintext migration is disabled. Open it with the previous app version and export an encrypted backup before upgrading, or reset this device vault to start fresh.');
 moveTo('storage-error');
 } else {
 legacyRef.current = [];
 moveTo('setup');
 }
 } catch (loadError) {
 if (active) { setError(loadError.message || 'Vault storage could not be read. Existing data has not been changed.'); moveTo('storage-error'); }
 }
 })();
 return () => { active = false; };
 }, []);

 const lock = () => {
 setScreen('vault');
 setBackupProgress(null);
 if (keyRef.current && typeof keyRef.current.fill === 'function') keyRef.current.fill(0);
 if (saltRef.current && typeof saltRef.current.fill === 'function') saltRef.current.fill(0);
 keyRef.current = null;
 saltRef.current = null;
 setEntries([]);
 setQuery('');
 setEditingEntry(null);
 setMasterPassword('');
 setConfirmation('');
 setBackupPassword('');
 setBackupPasswordVisible(false);
 setMasterVisible(false);
 setConfirmationVisible(false);
 setKdfProgress(null);
 setError('');
 if (envelopeRef.current) moveTo('unlock');
 else moveTo('setup');
 };

 useEffect(() => {
 const subscription = AppState.addEventListener('change', (state) => {
 if (state !== 'active' && phaseRef.current === 'unlocked' && !pickerInProgressRef.current) lock();
 });
 return () => subscription.remove();
 }, []);

 const handleSetup = async () => {
 if (masterPassword.length < 12) { setError('Use a master password with at least 12 characters.'); return; }
 if (masterPassword !== confirmation) { setError('The master passwords do not match.'); return; }
 setBusy(true); setError(''); setKdfProgress({ indeterminate: true, stage: 'deriving' });
 let createdSerialized = null;
 let created = null;
 try {
 const initialEntries = [];
 created = await createEncryptedVault(initialEntries, masterPassword, setKdfProgress);
 const envelope = created.envelope;
 const serialized = JSON.stringify(envelope);
 createdSerialized = serialized;
 await SecureStore.setItemAsync(ENCRYPTED_KEY, serialized);
 const readBack = await SecureStore.getItemAsync(ENCRYPTED_KEY);
 if (readBack !== serialized) throw new Error('Encrypted vault verification failed. No previous data was changed.');
 envelopeRef.current = envelope;
 paramsRef.current = created.params;
 keyRef.current = created.key;
 saltRef.current = created.salt;
 created = null;
 setEntries([]);
 setMasterPassword(''); setConfirmation(''); setKdfProgress(null); moveTo('unlocked');
 } catch (saveError) {
 if (created?.key) created.key.fill(0);
 if (created?.salt) created.salt.fill(0);
 let rollbackUnverified = false;
 if (createdSerialized !== null) {
 try {
 const currentValue = await SecureStore.getItemAsync(ENCRYPTED_KEY);
 if (currentValue === createdSerialized) {
 await SecureStore.deleteItemAsync(ENCRYPTED_KEY);
 const afterRollback = await SecureStore.getItemAsync(ENCRYPTED_KEY);
 if (afterRollback !== null) rollbackUnverified = true;
 } else if (currentValue !== null) {
 rollbackUnverified = true;
 }
 } catch (rollbackError) {
 rollbackUnverified = true;
 }
 }
 setError(rollbackUnverified
 ? 'Vault setup could not be verified and its temporary encrypted data could not be safely rolled back. Keep the original plaintext data and check device storage before retrying.'
 : (saveError.message || 'Could not create the encrypted vault. Your previous data has not been removed.'));
 }
 finally { setBusy(false); }
 };

 const handleUnlock = async () => {
 if (!masterPassword) { setError('Enter your master password.'); return; }
 setBusy(true); setError('');
 setKdfProgress({ indeterminate: true, stage: 'deriving' });
 try {
 const result = await decryptVault(envelopeRef.current, masterPassword, setKdfProgress);
 const validatedEntries = validateVaultEntries(result.entries);
 keyRef.current = result.key;
 saltRef.current = result.salt;
 paramsRef.current = result.params;
 setEntries(validatedEntries);
 setMasterPassword(''); setKdfProgress(null); moveTo('unlocked');
 } catch (unlockError) {
 setKdfProgress(null);
 setError(unlockError.message?.startsWith('Unsupported vault format')
 ? 'Unsupported vault format. This app now requires Argon2id vaults. Use the previous app version to export an encrypted backup before upgrading.'
 : 'Could not unlock the vault. Check the master password or verify that the stored vault is intact.');
 }
 finally { setBusy(false); }
 };

 const persist = async (nextEntries) => {
 if (!keyRef.current || !saltRef.current) { setError('The vault is locked. Unlock it before making changes.'); return false; }
 try {
 const envelope = await encryptVaultWithKey(nextEntries, keyRef.current, saltRef.current, paramsRef.current);
 const serialized = JSON.stringify(envelope);
 await SecureStore.setItemAsync(ENCRYPTED_KEY, serialized);
 const readBack = await SecureStore.getItemAsync(ENCRYPTED_KEY);
 if (readBack !== serialized) throw new Error('Encrypted vault read-back verification failed.');
 envelopeRef.current = envelope;
 setEntries(nextEntries); setError(''); return true;
 } catch (saveError) { setError('The encrypted save could not be verified. Reopen the vault and check which version was saved before making further changes.'); return false; }
 };

 const handleAddOrUpdate = async (entry) => {
 const nextEntries = editingEntry
 ? entries.map((item) => item.id === editingEntry.id ? { ...item, ...entry } : item)
 : [{ ...entry, id: `entry-${Date.now()}-${Math.random().toString(36).slice(2)}` }, ...entries];
 const saved = await persist(nextEntries);
 if (saved) { setEditingEntry(null); if (!editingEntry) Alert.alert('Saved', 'Your password entry was encrypted and saved.'); }
 return saved;
 };

 const handleDelete = async (id) => { await persist(entries.filter((entry) => entry.id !== id)); };

 const updateBackupStage = (label) => setBackupProgress((current) => ({ ...(current || {}), label, indeterminate: true }));
 const setPickerInProgress = (value) => { pickerInProgressRef.current = value; };

 const handleExportBackup = async () => {
 if (!keyRef.current || phaseRef.current !== 'unlocked') return;
 if (!backupFileName.trim()) { setError('Enter a file name for the backup.'); return; }
 setBusy(true); setError(''); setBackupProgress({ label: 'Verifying master password…', indeterminate: true });
 try {
 const uri = await exportEncryptedBackup(entries, backupPasswordRef.current, envelopeRef.current, backupFileName, (progress) => setBackupProgress({ label: 'Verifying master password…', ...progress }), updateBackupStage, setPickerInProgress);
 if (!uri) { setBackupProgress(null); return; }
 setBackupPassword('');
 setBackupProgress({ label: 'Backup saved successfully.', finished: true });
 Alert.alert('Backup saved', `Your encrypted backup was saved as ${backupFileName.trim()}.json in the folder you selected.`);
 } catch (backupError) {
 setBackupProgress(null);
 setError(backupError.message || 'The encrypted backup could not be exported.');
 } finally { setBusy(false); }
 };

 const handleImportBackup = async () => {
 if (!backupPassword) { setError('Enter the source backup master password.'); return; }
 setBusy(true); setError(''); setBackupProgress({ label: 'Preparing backup import…', indeterminate: true });
 try {
 const imported = await pickAndDecryptBackup(backupPassword, (progress) => setBackupProgress({ label: 'Decrypting and validating backup…', ...progress }), updateBackupStage, setPickerInProgress);
 if (!imported) { setBackupProgress(null); return; }
 setBackupProgress({ label: 'Backup validated. Waiting for merge confirmation…', completed: 1, total: 1 });
 const confirmed = await new Promise((resolve) => Alert.alert(
 'Merge encrypted backup?',
 `Import ${imported.length} entries into this vault? Existing entries will be kept; duplicate IDs will be assigned new IDs.`,
 [{ text: 'Cancel', style: 'cancel', onPress: () => resolve(false) }, { text: 'Merge entries', onPress: () => resolve(true) }],
 { cancelable: true, onDismiss: () => resolve(false) }
 ));
 if (!confirmed) { setBackupProgress(null); return; }
 setBackupProgress({ label: 'Saving merged vault…', indeterminate: true });
 const usedIds = new Set(entries.map((entry) => entry.id));
 const merged = imported.map((entry, index) => {
 let id = entry.id;
 if (usedIds.has(id)) {
 let suffix = 1;
 do { id = `${entry.id}-import-${Date.now()}-${index}-${suffix++}`; } while (usedIds.has(id));
 }
 usedIds.add(id);
 return { ...entry, id };
 });
 const saved = await persist([...merged, ...entries]);
 if (saved) { setBackupPassword(''); setBackupProgress({ label: 'Import complete.', finished: true }); Alert.alert('Import complete', `${imported.length} entries were merged. Your existing entries were preserved.`); }
 else { setBackupProgress(null); }
 } catch (importError) {
 setBackupProgress(null);
 setError(importError.message || 'The backup could not be imported. Existing vault data was not intentionally changed.');
 } finally { setBackupPassword(''); setBusy(false); }
 };

 const handleImportGoogleCsv = async () => {
 if (!keyRef.current || phaseRef.current !== 'unlocked') return;
 setBusy(true); setError(''); setBackupProgress({ label: 'Preparing Google CSV import…', indeterminate: true });
 try {
 const imported = await pickGooglePasswordCsv(updateBackupStage, setPickerInProgress);
 if (!imported) { setBackupProgress(null); return; }
 setBackupProgress({ label: 'CSV validated. Waiting for merge confirmation…', completed: 1, total: 1 });
 const confirmed = await new Promise((resolve) => Alert.alert(
 'Import Google passwords?',
 'Import ' + imported.length + ' entries from this CSV? All existing vault entries will be kept.',
 [{ text: 'Cancel', style: 'cancel', onPress: () => resolve(false) }, { text: 'Import entries', onPress: () => resolve(true) }],
 { cancelable: true, onDismiss: () => resolve(false) }
 ));
 if (!confirmed) { setBackupProgress(null); return; }
 setBackupProgress({ label: 'Merging imported entries…', indeterminate: true });
 const usedIds = new Set(entries.map((entry) => entry.id));
 const merged = imported.map((entry, index) => {
 let id;
 do { id = 'google-csv-' + Date.now() + '-' + index + '-' + Math.random().toString(36).slice(2); } while (usedIds.has(id));
 usedIds.add(id);
 return { ...entry, id };
 });
 const saved = await persist([...merged, ...entries]);
 if (saved) {
 setBackupProgress({ label: 'Google CSV import complete.', finished: true });
 Alert.alert('Import complete', imported.length + ' Google password entries were imported. Your existing entries were preserved.');
 } else {
 setBackupProgress(null);
 }
 } catch (importError) {
 setBackupProgress(null);
 setError(importError.message || 'The Google password CSV could not be imported. Existing vault data was not intentionally changed.');
 } finally {
 setBusy(false);
 }
 };

 const handleResetVault = () => {
 Alert.alert('Reset this vault?', 'This permanently deletes the encrypted vault and any remaining legacy vault data from this device. Export an encrypted backup first if you may need these entries. This cannot be undone.', [
 { text: 'Cancel', style: 'cancel' },
 { text: 'Delete vault', style: 'destructive', onPress: async () => {
 if (busy) return;
 setBusy(true); setError('');
 try {
 await SecureStore.deleteItemAsync(LEGACY_KEY);
 await SecureStore.deleteItemAsync(ENCRYPTED_KEY);
 const [remainingLegacy, remainingEncrypted] = await Promise.all([
 SecureStore.getItemAsync(LEGACY_KEY), SecureStore.getItemAsync(ENCRYPTED_KEY),
 ]);
 if (remainingLegacy !== null || remainingEncrypted !== null) throw new Error('Storage deletion could not be verified. The vault has not been reset in the app. Retry after checking device storage.');
 if (keyRef.current && typeof keyRef.current.fill === 'function') keyRef.current.fill(0);
 if (saltRef.current && typeof saltRef.current.fill === 'function') saltRef.current.fill(0);
 keyRef.current = null; saltRef.current = null; envelopeRef.current = null; legacyRef.current = [];
 paramsRef.current = DEFAULT_ARGON2_PARAMS;
 setEntries([]); setQuery(''); setEditingEntry(null); setMasterPassword(''); setConfirmation('');
 setBackupPassword(''); setBackupPasswordVisible(false);
 setBackupProgress(null); setScreen('vault'); setBackupFileName('password-vault-backup');
 setMasterVisible(false); setConfirmationVisible(false); setKdfProgress(null); setError('');
 moveTo('setup');
 } catch (resetError) {
 setError(resetError.message || 'The vault could not be safely reset.');
 } finally { setBusy(false); }
 } },
 ]);
 };

 const filteredEntries = useMemo(() => filterPasswords(entries, query), [entries, query]);

 if (phase === 'checking') return <View style={[styles.screen, { justifyContent: 'center' }]}><ActivityIndicator size="large" color={colors.primary} /><Text style={styles.emptyText}>Checking secure storage...</Text></View>;

 if (phase !== 'unlocked') {
 const setup = phase === 'setup';
 return (
 <View style={[styles.screen, { justifyContent: 'center' }]}>
 <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
 <View style={styles.header}>
 <Text style={styles.eyebrow}>PERSONAL SECURITY</Text>
 <Text style={styles.title}>Password Vault</Text>
 <Text style={styles.subtitle}>{phase === 'storage-error' ? 'Secure storage is unavailable.' : setup ? 'Create a master password to encrypt and protect your saved logins.' : 'Unlock your encrypted vault to continue.'}</Text>
 </View>
 {phase === 'storage-error' ? <><Text style={styles.error}>{error}</Text><Text style={styles.emptyText}>If you understand that reset permanently deletes any vault data stored on this device, you can reset it and create a new vault.</Text><TouchableOpacity style={[styles.smallButton, { alignSelf: 'flex-start', marginTop: 10 }]} onPress={handleResetVault} disabled={busy} accessibilityRole="button"><Text style={[styles.smallButtonText, { color: colors.danger || '#B42318' }]}>Reset and delete this vault</Text></TouchableOpacity></> : <>
 <Text style={styles.sectionTitle}>{setup ? 'Create master password' : 'Master password'}</Text>
 <View style={styles.passwordFieldContainer}>
 <TextInput style={[styles.input, styles.passwordFieldInput]} value={masterPassword} onChangeText={setMasterPassword} placeholder="Master password (12+ characters)" placeholderTextColor={colors.muted} secureTextEntry={!masterVisible} autoCapitalize="none" autoCorrect={false} editable={!busy} />
 <TouchableOpacity style={styles.passwordVisibilityButton} onPress={() => setMasterVisible((visible) => !visible)} disabled={busy} accessibilityRole="button" accessibilityLabel={masterVisible ? 'Hide master password' : 'Show master password'} accessibilityState={{ selected: masterVisible }}><Text style={styles.passwordVisibilityIcon}>{masterVisible ? '◉' : '◎'}</Text></TouchableOpacity>
 </View>
 {setup && <>
 <View style={styles.passwordFieldContainer}>
 <TextInput style={[styles.input, styles.passwordFieldInput]} value={confirmation} onChangeText={setConfirmation} placeholder="Confirm master password" placeholderTextColor={colors.muted} secureTextEntry={!confirmationVisible} autoCapitalize="none" autoCorrect={false} editable={!busy} />
 <TouchableOpacity style={styles.passwordVisibilityButton} onPress={() => setConfirmationVisible((visible) => !visible)} disabled={busy} accessibilityRole="button" accessibilityLabel={confirmationVisible ? 'Hide confirmation password' : 'Show confirmation password'} accessibilityState={{ selected: confirmationVisible }}><Text style={styles.passwordVisibilityIcon}>{confirmationVisible ? '◉' : '◎'}</Text></TouchableOpacity>
 </View>
 <Text style={styles.fieldLabel}>Key derivation</Text>
 <Text style={styles.emptyText}>Argon2id · 64 MiB memory · 3 passes · 1 lane. These secure defaults are stored with the encrypted vault.</Text>
 </>}
 {!!error && <Text style={styles.error}>{error}</Text>}
 {busy && kdfProgress && <View style={{ marginBottom: 14 }}>
 <Text style={styles.fieldLabel}>Deriving encryption key</Text>
 <View style={{ flexDirection: 'row', alignItems: 'center', marginTop: 8 }}><ActivityIndicator color={colors.primary} /><Text style={[styles.emptyText, { marginLeft: 10 }]}>Secure native Argon2id key derivation in progress…</Text></View>
 </View>}
 <TouchableOpacity style={styles.primaryButton} onPress={setup ? handleSetup : handleUnlock} disabled={busy} accessibilityRole="button"><Text style={styles.primaryButtonText}>{busy ? 'Please wait...' : setup ? 'Encrypt and create vault' : 'Unlock vault'}</Text></TouchableOpacity>
 <Text style={styles.emptyText}>Your master password is never saved. If you forget it, this app cannot recover your encrypted entries.</Text>
 {setup && <Text style={styles.emptyText}>Choose a unique passphrase and keep it somewhere safe. A minimum of 12 characters is required.</Text>}
 </>}
 </ScrollView>
 </View>
 );
 }

 return (
 <View style={styles.screen}>
 <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
 <View style={styles.header}>
 <Text style={styles.eyebrow}>PERSONAL SECURITY</Text>
 <View style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
 <Text style={styles.title}>Password Vault</Text>
 <View style={{ flexDirection: 'row', gap: 8 }}>
 <TouchableOpacity style={styles.smallButton} onPress={() => { setScreen((current) => current === 'vault' ? 'backup' : 'vault'); setError(''); setBackupProgress(null); }} disabled={busy} accessibilityRole="button"><Text style={styles.smallButtonText}>{screen === 'vault' ? 'Backup & restore' : 'Back to vault'}</Text></TouchableOpacity>
 <TouchableOpacity style={styles.smallButton} onPress={lock} disabled={busy} accessibilityRole="button"><Text style={styles.smallButtonText}>Lock vault</Text></TouchableOpacity>
 </View>
 </View>
 <Text style={styles.subtitle}>{screen === 'vault' ? 'Your saved logins are encrypted on this device.' : 'Manage encrypted backups without leaving your vault protected.'}</Text>
 </View>
 {screen === 'vault' ? <>
 <View style={styles.countCard}><Text style={styles.countLabel}>SAVED ENTRIES</Text><Text style={styles.count}>{entries.length}</Text></View>
 <Text style={styles.sectionTitle}>{editingEntry ? 'Edit password' : 'Add a password'}</Text>
 <AddPasswordForm key={editingEntry?.id || 'new-entry'} onAdd={handleAddOrUpdate} initialEntry={editingEntry || undefined} onCancel={() => setEditingEntry(null)} />
 <Text style={styles.sectionTitle}>Your passwords</Text>
 <SearchBar value={query} onChange={setQuery} />
 {!!error && <Text style={styles.error}>{error}</Text>}
 {filteredEntries.length ? filteredEntries.map((entry) => <PasswordItem key={entry.id} entry={entry} onDelete={handleDelete} onEdit={() => setEditingEntry(entry)} />) : <View style={styles.empty}><Text style={styles.emptyTitle}>{query ? 'No matches found' : 'Your vault is empty'}</Text><Text style={styles.emptyText}>{query ? 'Try another website or username.' : 'Add your first login above to get started.'}</Text></View>}
 </> : <>
 <Text style={styles.sectionTitle}>Encrypted backup & restore</Text>
 <Text style={styles.emptyText}>Export creates an encrypted JSON backup in a folder you choose. Use this vault's current master password to export. To import, enter the source backup's master password; its Argon2id parameters are stored in the backup and detected automatically. Existing entries are preserved when importing.</Text>
 <Text style={styles.fieldLabel}>Backup master password</Text>
 <View style={styles.passwordRow}>
 <TextInput style={[styles.input, styles.passwordInput]} value={backupPassword} onChangeText={setBackupPassword} placeholder="Master password" placeholderTextColor={colors.muted} secureTextEntry={!backupPasswordVisible} autoCapitalize="none" autoCorrect={false} editable={!busy} />
 <TouchableOpacity style={styles.smallButton} onPress={() => setBackupPasswordVisible((visible) => !visible)} disabled={busy} accessibilityRole="button" accessibilityLabel={backupPasswordVisible ? 'Hide backup password' : 'Show backup password'}><Text style={styles.smallButtonText}>{backupPasswordVisible ? '◉̸' : '◉'}</Text></TouchableOpacity>
 </View>
 <Text style={styles.fieldLabel}>Export file name</Text>
 <TextInput style={styles.input} value={backupFileName} onChangeText={setBackupFileName} placeholder="password-vault-backup" placeholderTextColor={colors.muted} autoCapitalize="none" autoCorrect={false} editable={!busy} />
 <TouchableOpacity style={styles.primaryButton} onPress={handleExportBackup} disabled={busy || !backupPassword || !backupFileName.trim()} accessibilityRole="button"><Text style={styles.primaryButtonText}>{busy ? 'Please wait...' : 'Choose folder and export'}</Text></TouchableOpacity>
 <TouchableOpacity style={styles.primaryButton} onPress={handleImportBackup} disabled={busy || !backupPassword} accessibilityRole="button"><Text style={styles.primaryButtonText}>{busy ? 'Please wait...' : 'Choose backup file and import'}</Text></TouchableOpacity>
 <Text style={styles.sectionTitle}>Import from Google Password Manager</Text>
 <Text style={styles.emptyText}>Select a Google Password Manager CSV with the columns name, url, username, password, and notes. Entries are validated and merged into this vault; existing entries are preserved.</Text>
 <TouchableOpacity style={styles.primaryButton} onPress={handleImportGoogleCsv} disabled={busy} accessibilityRole="button"><Text style={styles.primaryButtonText}>{busy ? 'Please wait...' : 'Choose Google CSV and import'}</Text></TouchableOpacity>
 {!!backupProgress && <View style={{ marginTop: 16, marginBottom: 12 }}>
 <Text style={styles.fieldLabel}>{backupProgress.label}</Text>
 {backupProgress.finished ? <Text style={styles.emptyText}>Completed</Text> : <View style={{ flexDirection: 'row', alignItems: 'center', marginTop: 8 }}><ActivityIndicator color={colors.primary} /><Text style={[styles.emptyText, { marginLeft: 10 }]}>Secure native Argon2id operation in progress…</Text></View>}
 </View>}
 {!!error && <Text style={styles.error}>{error}</Text>}
 <Text style={styles.sectionTitle}>Danger zone</Text>
 <Text style={styles.emptyText}>Reset permanently deletes the encrypted vault and any remaining legacy vault data from this device. Export a backup first if you may need these entries.</Text>
 <TouchableOpacity style={[styles.smallButton, { alignSelf: 'flex-start', marginTop: 10 }]} onPress={handleResetVault} disabled={busy} accessibilityRole="button"><Text style={[styles.smallButtonText, { color: colors.danger || '#B42318' }]}>Reset and delete this vault</Text></TouchableOpacity>
 </>}
 </ScrollView>
 </View>
 );
}
