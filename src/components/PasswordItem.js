import React, { useState } from 'react';
import { Alert, Text, TouchableOpacity, View } from 'react-native';
import styles from '../styles/styles';

export default function PasswordItem({ entry, onDelete, onEdit }) {
 const [visible, setVisible] = useState(false);
 const confirmDelete = () => Alert.alert('Delete password?', `Remove the saved login for ${entry.website}?`, [
 { text: 'Cancel', style: 'cancel' },
 { text: 'Delete', style: 'destructive', onPress: () => onDelete(entry.id) },
 ]);
 return (
 <View style={styles.item}>
 <View style={styles.itemHeader}><Text style={styles.website} numberOfLines={1}>{entry.website}</Text></View>
 <Text style={styles.username}>{entry.username}</Text>
 <Text style={styles.passwordValue} selectable>{visible ? entry.password : '•'.repeat(Math.min(entry.password.length, 16))}</Text>
 <View style={styles.itemActions}>
 <TouchableOpacity style={styles.actionButton} onPress={() => setVisible((current) => !current)} accessibilityRole="button"><Text style={styles.actionText}>{visible ? 'Hide' : 'Reveal'}</Text></TouchableOpacity>
 <TouchableOpacity style={styles.actionButton} onPress={onEdit} accessibilityRole="button"><Text style={styles.actionText}>Edit</Text></TouchableOpacity>
 <TouchableOpacity style={styles.actionButton} onPress={confirmDelete} accessibilityRole="button"><Text style={[styles.actionText, styles.deleteText]}>Delete</Text></TouchableOpacity>
 </View>
 </View>
 );
}
