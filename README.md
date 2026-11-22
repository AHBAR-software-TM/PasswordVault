# PasswordVault

A local-only password manager built with React Native, Expo SDK 54, and JavaScript. A master password protects the locally stored vault using native PBKDF2-HMAC-SHA-256 and AES-256-GCM through `react-native-quick-crypto`. Master passwords are normalized with Unicode NFKC and encoded as UTF-8 before key derivation. No cloud sync, account, or navigation system is included.

**Important upgrade warning:** This release uses encrypted envelope version 2 and cannot decrypt previous version 1 vaults or backups. Before upgrading, open the old app and export a backup, then verify that the backup exists and that you know its password. Do not rely on the new app to migrate an old encrypted vault.

## Requirements

- Node.js compatible with the installed Expo SDK 54 toolchain
- npm
- Android or iOS native development environment
- A native development build; Expo Go is not supported because `react-native-quick-crypto` requires native code

## Install and run

From this directory:

```bash
npm install
npx expo start
```

Install the dependencies, generate the native projects, and run a native development build:

```bash
npm install
npx expo prebuild
npx expo run:android
```

For iOS, use `npx expo run:ios` on macOS with the required Xcode toolchain. Alternatively, use the EAS `development` build profile for the target platform, install that development build on the device, and start the Metro server with `npx expo start --dev-client`.

The Quick Crypto module is native and cannot run in Expo Go or a web browser. SecureStore and the vault are intended for native Android and iOS only.

## Features

- Create a master password (minimum 12 characters) and unlock the vault
- Encrypt vault data using AES-256-GCM with PBKDF2-SHA256 (310,000 iterations)
- Generate a random 16-byte salt during vault setup and a fresh 12-byte nonce for every encrypted write
- Authenticate encrypted data with a 128-bit GCM tag
- Store only the encrypted vault envelope in Expo SecureStore after setup
- Migrate valid legacy plaintext entries after verifying the encrypted copy; warn if deletion of the old copy cannot be confirmed
- Reject malformed legacy or decrypted records instead of silently dropping them
- Lock manually or when the app leaves the active foreground state; keep the vault unlocked while the native file picker is active
- Add and edit website, username, and password entries
- Reveal or hide a saved password, including in the add/edit form
- Delete entries after confirmation
- Search entries by website or username
- Display the number of saved entries
- Generate 12–64 character passwords using uppercase letters, lowercase letters, digits, and symbols
- Export a portable JSON backup encrypted with a separately derived key using the vault's PBKDF2 iteration count and AES-256-GCM; enter a file name and choose a destination folder through Expo FileSystem's native directory picker
- Import an encrypted JSON backup through Expo FileSystem's native file picker after supplying its source master password and exact PBKDF2 iteration count; validate all records before offering an explicit merge
- Manage backup and restore from a dedicated Backup & Restore screen, separate from the password list
- Display encryption, decryption, and save progress during backup operations
- Preserve existing entries during backup import and assign new IDs when imported IDs collide
- Reset an unlocked vault after destructive confirmation, deleting both encrypted and legacy storage and verifying deletion

## Encrypted backups and reset

- Export creates a separate encrypted backup file; it does not expose plaintext entries. The device's current master password is checked before export.
- Import requires the source backup's master password and the exact PBKDF2 iteration count recorded at export. The count must be between 100,000 and 2,000,000. A different source password or iteration count will not decrypt the backup.
- The app validates the backup format, decrypts it, and validates every entry before asking permission to merge. Existing entries are retained; conflicting IDs are regenerated. Import cancellation or validation failure does not intentionally modify the current vault.
- Store the backup file and its password securely and separately. Losing the backup password makes that backup unrecoverable. The app writes the encrypted JSON file directly into the folder selected through the native folder picker; it does not upload backups to a cloud service.
- Reset is available only while unlocked and requires destructive confirmation. It removes the encrypted vault and legacy storage, then verifies both are absent before returning to initial setup.

## Project structure

```text
PasswordVault/
├── App.js
├── package.json
├── README.md
└── src/
 ├── components/
 │ ├── AddPasswordForm.js
 │ ├── PasswordItem.js
 │ └── SearchBar.js
 ├── screens/
 │ └── VaultScreen.js
 ├── styles/
 │ └── styles.js
 └── utils/
 ├── passwordUtils.js
 ├── vaultCrypto.js
 └── vaultBackup.js
```

## Security and limitations

- The master password is normalized using Unicode NFKC and encoded as UTF-8 before deriving a 256-bit key with native PBKDF2-HMAC-SHA-256. Vault setup defaults to 310,000 iterations and permits a configured count from 100,000 to 2,000,000. The chosen count is stored in the encrypted envelope and reused for unlock and subsequent saves. A random 16-byte salt is generated when the vault is created.
- Vault contents are encrypted with native AES-256-GCM. Each encrypted write uses a fresh 12-byte nonce and a 128-bit authentication tag. A fixed, versioned additional-authenticated-data string binds the ciphertext to this application format. The envelope is version 2; version 1 encrypted vaults and backups are incompatible with this release.
- The derived key is held in memory while the vault is unlocked. Temporary setup and backup-import key buffers are cleared when their operations finish, and lock/reset clear the active key and salt buffers. JavaScript buffer clearing is best-effort and cannot guarantee physical memory zeroization.
- Legacy plaintext entries are migrated only after validating the records and verifying that the encrypted copy can be read back and decrypted. The app attempts to delete the legacy value and warns if its removal cannot be confirmed.
- Locking clears the active key and salt buffers on a best-effort basis and clears visible entry state. JavaScript does not guarantee secure memory zeroization. The app has no master-password recovery; losing the master password means the encrypted vault cannot be unlocked.
- Password generation uses random bytes from `expo-crypto`, with rejection sampling for unbiased character selection and a shuffle step. Generated passwords contain at least one character from each of the four character groups.
- The current implementation serializes all entries into one SecureStore value. SecureStore has platform-specific value-size limits, so a large vault may exceed the supported size. For a larger vault, use an encrypted database design instead.
- A failed write or read-back check cannot guarantee that the previous stored value is still present. Reopen the vault and verify its contents before retrying a save that reports an error.
- Persistent storage is intended for native Android and iOS, not web. Device security and platform backup behavior still matter; this app has not undergone an independent security audit. Review the `react-native-quick-crypto` license, native build configuration, and cryptographic design before distribution.
- The app has not been installed, launched, or tested in this environment. Runtime compatibility and cryptographic integration still require device testing.
