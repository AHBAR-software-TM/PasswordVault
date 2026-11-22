import React from 'react';
import { TextInput } from 'react-native';
import styles from '../styles/styles';

export default function SearchBar({ value, onChange }) {
 return (
 <TextInput
 style={styles.searchInput}
 value={value}
 onChangeText={onChange}
 placeholder="Search websites or usernames..."
 placeholderTextColor="#8993A4"
 autoCapitalize="none"
 autoCorrect={false}
 accessibilityLabel="Search saved passwords"
 />
 );
}
