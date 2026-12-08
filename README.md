# PasswordVault

A local-only password manager built with React Native, Expo SDK 54, and JavaScript. A master password protects saved website credentials in an encrypted vault stored on the device. The current implementation uses native Argon2id key derivation and AES-256-GCM encryption through `react-native-quick-crypto`. Master-password text is normalized with Unicode NFKC before UTF-8 encoding. The app has no account system, backend, or cloud synchronization.

**Important upgrade warning:** The current encrypted vault format is version 3 and uses Argon2id. It is incompatible with the earlier PBKDF2-based version 2 and the preceding version 1 format. The app also does not automatically migrate legacy plaintext entries. After updating to v3, you will have to re-enter your paswords to app, so you have to back them up somewhere before updating. 

## Requirements for Building

- Node.js compatible with the installed Expo SDK 54 toolchain
- npm
- Android or iOS native development environment
- A native development build; Expo Go is not supported because `react-native-quick-crypto` requires native code

## Install and run

From this directory, install dependencies:

```bash
npm install
```

Generate the native projects and run an Android development build:

```bash
npx expo prebuild
npx expo run:android
```

For iOS, use `npx expo run:ios` on macOS with the required Xcode toolchain. Alternatively, use the EAS `development` build profile for the target platform, install that development build on the device, and start Metro with:

```bash
npx expo start --dev-client
```

The Quick Crypto module is native and cannot be verified in Expo Go or a web browser. SecureStore and vault persistence are intended for native Android and iOS only. A Metro-only start does not verify the native crypto integration.

## Features

- Create a master password (minimum 12 characters) and unlock the vault
- Derive a 256-bit encryption key using native Argon2id; the default parameters are 65,536 KiB memory, 3 passes, and parallelism 1
- Encrypt vault records using native AES-256-GCM with a 12-byte nonce and 128-bit authentication tag
- Store the encrypted vault envelope in Expo SecureStore and verify writes by reading the serialized value back
- Detect legacy plaintext storage and block normal setup/unlock rather than automatically migrating it
- Lock manually or when the app leaves the active foreground state; suppress background auto-lock while a native file picker is active
- Add and edit website, username, and password entries
- Reveal or hide saved passwords, including in the add/edit form
- Delete entries after confirmation
- Search entries by website or username and display the saved-entry count
- Generate 12–64 character passwords using cryptographically secure random bytes, rejection sampling, and a shuffle step; generated passwords contain at least one uppercase letter, lowercase letter, digit, and symbol
- Export an encrypted JSON backup after verifying the current vault password
- Import an encrypted JSON backup using its embedded Argon2id parameters, validate all records, and request explicit confirmation before merging
- Preserve existing entries during import and assign new IDs when imported IDs collide
- Reset after destructive confirmation, deleting encrypted and legacy storage and verifying deletion

## Encrypted backups and reset

- The backup JSON format identifier is `password-vault-encrypted-backup`; the current wrapper version is 2.
- Export verifies the supplied current master password by decrypting the current vault, then creates a backup containing an encrypted version 3 vault envelope. The backup file does not contain plaintext credential entries.
- The backup uses the unlocked vault's derived key, salt, and Argon2id parameters, with a fresh AES-GCM nonce. It does not derive a separate backup key or generate a separate backup salt.
- Choose a destination directory and filename through Expo FileSystem's native directory picker. The file is written into the selected directory; it is not uploaded to a cloud service.
- Import uses Expo FileSystem's native file picker. The source master password is required, while the Argon2id parameters are read from the encrypted envelope; no separate iteration count is requested.
- The importer validates the backup wrapper, decrypts the envelope, and validates every entry before asking permission to merge. Existing entries are retained and colliding IDs are regenerated.
- Store the backup file and its password securely and separately. Losing the master password or backup password makes the corresponding encrypted data unrecoverable; there is no password recovery.
- Reset requires destructive confirmation. It deletes both the encrypted vault and any remaining legacy storage, verifies their absence, clears in-memory state, and returns to setup. Reset is also offered from the storage-error screen.

## Project structure

```text
PasswordVault/
├── App.js
├── app.json
├── package.json
├── README.md
└── src/
    ├── components/
    │   ├── AddPasswordForm.js
    │   ├── PasswordItem.js
    │   └── SearchBar.js
    ├── screens/
    │   └── VaultScreen.js
    ├── styles/
    │   └── styles.js
    └── utils/
        ├── passwordUtils.js
        ├── vaultCrypto.js
        └── vaultBackup.js
```

## Security and limitations

- The current encrypted envelope is version 3. It records the cipher, KDF, Argon2id parameters, salt, nonce, ciphertext, and authentication tag. Master-password text is normalized using Unicode NFKC before UTF-8 encoding.
- Argon2id defaults to 65,536 KiB memory (64 MiB), 3 passes, and parallelism 1. The implementation accepts memory values from 19,456 to 262,144 KiB, pass counts from 2 to 10, and parallelism from 1 to 4, with additional parameter validation. The selected parameters are stored in the envelope and reused for unlock and saves. The setup UI currently uses the defaults rather than exposing KDF configuration controls.
- AES-256-GCM additional authenticated data binds the encrypted record to the versioned format and its Argon2id parameters and salt. Each encryption operation uses a fresh nonce.
- The derived key is held in memory while the vault is unlocked. Active key and salt buffers are cleared on lock/reset, and temporary key material is cleared in implemented cleanup paths. JavaScript buffer clearing is best-effort and cannot guarantee physical memory zeroization; exceptional paths should continue to be reviewed.
- If the old plaintext SecureStore key is present without a current encrypted vault, the app displays a storage-error state and does not migrate the plaintext data. Use the previous app version to export an encrypted backup before upgrading, or explicitly reset the device data if you accept permanent deletion.
- The current implementation serializes all entries into one SecureStore value. SecureStore has platform-specific value-size limits, so a large vault may exceed the supported size.
- A save already in progress may complete after a manual or background lock and repopulate in-memory entries. Lock-generation checks or cancellation are needed before treating this as a complete data-clear guarantee.
- Persistent storage is intended for native Android and iOS, not web. Device security and platform backup behavior still matter. The app has not undergone an independent security audit.
- The app has not yet been installed, launched, or fully tested on a native device in this environment. Runtime compatibility, native Argon2id/AES-GCM integration, SecureStore behavior, and backup file-picker flows still require device testing.
- `node-forge`, `expo-document-picker`, and `expo-sharing` remain listed in `package.json`, but the inspected current crypto and backup source does not use them.

Review the cryptographic design, native build configuration, and dependency licensing before distribution.
