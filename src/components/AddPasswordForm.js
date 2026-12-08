import React, { useEffect, useState } from 'react';
import { Text, TextInput, TouchableOpacity, View } from 'react-native';
import { generatePassword } from '../utils/passwordUtils';
import styles from '../styles/styles';

export default function AddPasswordForm({ onAdd, initialEntry, onCancel }) {
 const [website, setWebsite] = useState(initialEntry?.website || '');
 const [username, setUsername] = useState(initialEntry?.username || '');
 const [password, setPassword] = useState(initialEntry?.password || '');
 const [passwordVisible, setPasswordVisible] = useState(false);
 const [error, setError] = useState('');
 const [generating, setGenerating] = useState(false);
 const [saving, setSaving] = useState(false);

 useEffect(() => {
 setWebsite(initialEntry?.website || '');
 setUsername(initialEntry?.username || '');
 setPassword(initialEntry?.password || '');
 setError('');
 }, [initialEntry?.id]);

 const handleGenerate = async () => {
 setGenerating(true);
 setError('');
 try { setPassword(await generatePassword()); }
 catch (generationError) { setError('Could not generate a secure password. Please try again.'); }
 finally { setGenerating(false); }
 };

 const handleSubmit = async () => {
 if (!website.trim() || !username.trim() || !password) {
 setError('Please complete all three fields.');
 return;
 }
 setError('');
 setSaving(true);
 try {
 const saved = await onAdd({ website: website.trim(), username: username.trim(), password });
 if (saved) {
 if (initialEntry) onCancel?.();
 else { setWebsite(''); setUsername(''); setPassword(''); }
 } else setError('The password could not be saved. Your entries are still in the form.');
 } catch (saveError) { setError('The password could not be saved. Your entries are still in the form.'); }
 finally { setSaving(false); }
 };

 return (
 <View>
 <TextInput style={styles.input} value={website} onChangeText={setWebsite} placeholder="Website (e.g. example.com)" placeholderTextColor="#8993A4" autoCapitalize="none" autoCorrect={false} />
 <TextInput style={styles.input} value={username} onChangeText={setUsername} placeholder="Username or email" placeholderTextColor="#8993A4" autoCapitalize="none" autoCorrect={false} />
 <View style={styles.passwordFieldContainer}>
 <TextInput style={[styles.input, styles.passwordFieldInput]} value={password} onChangeText={setPassword} placeholder="Password" placeholderTextColor="#8993A4" secureTextEntry={!passwordVisible} autoCapitalize="none" autoCorrect={false} />
 <TouchableOpacity style={styles.passwordVisibilityButton} onPress={() => setPasswordVisible((visible) => !visible)} accessibilityRole="button" accessibilityLabel={passwordVisible ? 'Hide password' : 'Show password'} accessibilityState={{ selected: passwordVisible }} hitSlop={6}>
 <Text style={styles.passwordVisibilityIcon}>{passwordVisible ? '◉' : '◎'}</Text>
 </TouchableOpacity>
 </View>
 <View style={styles.passwordGenerateRow}>
 <TouchableOpacity style={styles.generateButton} onPress={handleGenerate} disabled={generating || saving} accessibilityRole="button" accessibilityLabel="Generate a secure password" accessibilityState={{ disabled: generating || saving }}>
 <Text style={styles.smallButtonText}>{generating ? 'Generating…' : 'Generate password'}</Text>
 </TouchableOpacity>
 </View>
 {!!error && <Text style={styles.error}>{error}</Text>}
 <TouchableOpacity style={styles.primaryButton} onPress={handleSubmit} disabled={saving || generating} accessibilityRole="button"><Text style={styles.primaryButtonText}>{saving ? 'Saving...' : initialEntry ? 'Update password' : 'Save password'}</Text></TouchableOpacity>
 {initialEntry && <TouchableOpacity style={styles.smallButton} onPress={onCancel} disabled={saving}><Text style={styles.smallButtonText}>Cancel editing</Text></TouchableOpacity>}
 </View>
 );
}
