<p align="center">
  <h1 align="center">Vaultic Folder Crypter Pro</h1>
  <p align="center">
    <strong>Secure folder encryption made simple. Military-grade protection. Beautiful dark UI.</strong>
  </p>
  <p align="center">
    <a href="https://github.com/kingchenc/vaultic/stargazers"><img src="https://img.shields.io/github/stars/kingchenc/vaultic?style=flat&color=yellow" alt="Stars"></a>
    <a href="https://github.com/kingchenc/vaultic/blob/main/LICENSE"><img src="https://img.shields.io/github/license/kingchenc/vaultic?style=flat&color=blue" alt="License"></a>
    <img src="https://img.shields.io/badge/python-3.8+-blue?style=flat" alt="Python">
  </p>
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> •
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#security">Security</a> •
  <a href="#contributing">Contributing</a>
</p>

---

## About

**Vaultic Folder Crypter Pro** is a powerful yet easy-to-use folder encryption tool with a modern dark-themed GUI. Protect your sensitive files with industry-standard encryption algorithms and optional two-factor authentication.

## Screenshots

<details>
<summary><b>Main UI - No Folder</b></summary>
<p>Clean interface on startup</p>
<img src="screenshots/Main_Ui_No_Folder.png" alt="Main UI without folder">
</details>

<details>
<summary><b>Main UI - Folder Unlocked</b></summary>
<p>Decrypted folder with file listing</p>
<img src="screenshots/Main_Ui_Folder_Unlocked.png" alt="Main UI with unlocked folder">
</details>

<details>
<summary><b>Main UI - Folder Locked</b></summary>
<p>Encrypted folder with lock status and file count</p>
<img src="screenshots/Main_Ui_Folder_Locked.png" alt="Main UI with locked folder">
</details>

<details>
<summary><b>Locked Files</b></summary>
<p>Encrypted files with hidden filenames (UUID-based)</p>
<img src="screenshots/Locked_Files.png" alt="Locked files view">
</details>

<details>
<summary><b>Unlocked Files</b></summary>
<p>Decrypted files with original names restored</p>
<img src="screenshots/Unlocked_Files.png" alt="Unlocked files view">
</details>

<details>
<summary><b>Confirm Lock</b></summary>
<p>Confirmation before encrypting files</p>
<img src="screenshots/Confirm_Lock.png" alt="Lock confirmation dialog">
</details>

<details>
<summary><b>Lock Success</b></summary>
<p>Summary after successful encryption</p>
<img src="screenshots/Success_Locked.png" alt="Lock success message">
</details>

<details>
<summary><b>Unlock Success</b></summary>
<p>Summary after successful decryption</p>
<img src="screenshots/Success_Unlocked.png" alt="Unlock success message">
</details>

<details>
<summary><b>Change Password</b></summary>
<p>Update folder password (requires unlock first)</p>
<img src="screenshots/Change_Password.png" alt="Change password dialog">
</details>

<details>
<summary><b>Change Encryption</b></summary>
<p>Switch between encryption algorithms</p>
<img src="screenshots/Change_Encryption.png" alt="Change encryption dialog">
</details>

<details>
<summary><b>Password Recovery</b></summary>
<p>Recover access using recovery key</p>
<img src="screenshots/Password_Recovery.png" alt="Password recovery dialog">
</details>

<details>
<summary><b>Setup 2FA</b></summary>
<p>QR code setup for authenticator apps</p>
<img src="screenshots/Setup_2fa.png" alt="2FA setup dialog">
</details>

<details>
<summary><b>2FA Backup Codes</b></summary>
<p>Save these codes for emergency access</p>
<img src="screenshots/2fa_Backup_Codes.png" alt="2FA backup codes">
</details>

<details>
<summary><b>2FA Disable</b></summary>
<p>Remove 2FA using code or backup codes</p>
<img src="screenshots/2fa_Disable.png" alt="2FA disable dialog">
</details>

<details>
<summary><b>Exit Warning</b></summary>
<p>Reminder to lock folder before closing</p>
<img src="screenshots/Folder_Still_Unlocked_Exit.png" alt="Folder still unlocked warning">
</details>

## Features

| Feature | Description |
|---------|-------------|
| **Multiple Encryption Algorithms** | AES-256-GCM, AES-256-CBC, ChaCha20-Poly1305, AES-128-GCM, Fernet |
| **Hidden Filenames** | Encrypted files use random UUIDs - original names are encrypted |
| **Two-Factor Authentication** | Optional TOTP 2FA with QR code setup |
| **Recovery Keys** | Generate recovery keys to restore access if password is forgotten |
| **Drag & Drop** | Drop folders anywhere on the window to load them |
| **Cross-Platform** | Works on Windows, Linux, and macOS |
| **Dark Mode UI** | Beautiful modern dark theme interface |
| **Password Strength Meter** | Real-time password strength indicator |

## Encryption Algorithms

| Algorithm | Key Size | Description |
|-----------|----------|-------------|
| **AES-256-GCM** | 256-bit | Gold standard, authenticated encryption (Recommended) |
| **AES-256-CBC** | 256-bit | Classic AES, widely compatible |
| **ChaCha20-Poly1305** | 256-bit | Modern, fast on mobile/ARM, authenticated |
| **AES-128-GCM** | 128-bit | Faster, still very secure |
| **Fernet** | 128-bit | Simple API, good for beginners |

## Installation

### Requirements
- Python 3.8+
- pip

### Install Dependencies

```bash
# Clone the repository
git clone https://github.com/kingchenc/vaultic.git
cd vaultic

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Run Application

```bash
python vaultic.py
```

### Build Executable (Windows)

```bash
build.bat
```

Or manually:
```bash
pyinstaller --onefile --windowed --name "Vaultic" vaultic.py
```

The executable will be in the `dist` folder.

## Usage

### Basic Workflow

1. **Select Folder** - Browse or drag & drop a folder
2. **Set Password** - Enter a strong password on first lock
3. **Lock** - Encrypts all files with hidden filenames
4. **Unlock** - Decrypts files and restores original names

### Two-Factor Authentication

1. Click **Setup 2FA** after setting a password
2. Scan the QR code with your authenticator app (Google Authenticator, Authy, etc.)
3. Enter the 6-digit code to verify
4. Save your backup codes securely

### Recovery Keys

When you set up encryption, a recovery key is generated. **Save this key securely!** It's the only way to recover access if you forget your password (only works when folder is unlocked).

## Security

### What's Protected

- **File Contents** - Encrypted with your chosen algorithm
- **File Names** - Original names stored encrypted inside the file
- **Password** - Never stored, only a PBKDF2 hash (100k iterations)

### What's NOT Protected

- **Password Hint** - Stored in plaintext (be careful what you write)
- **Folder Name** - The protected folder's name is visible
- **File Count** - Number of `.enc` files is visible

### Best Practices

- Use a strong, unique password (12+ characters)
- Enable 2FA for additional security
- Keep your recovery key in a separate, secure location
- Lock folders when not in use

## Platform Support

| Platform | Status |
|----------|--------|
| Windows 10/11 | Fully Supported |
| Linux (Ubuntu, Debian, etc.) | Fully Supported |
| macOS | Fully Supported |

### Drag & Drop Support

- **Python Script** - Full drag & drop support
- **Windows EXE** - Browse button only (tkdnd limitation)

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## Issues & Feedback

Found a bug or have a suggestion? Please open an issue on [GitHub Issues](https://github.com/kingchenc/vaultic/issues).

## License

This project is licensed under the **GPL-3.0 License** - see the [LICENSE](License) file for details.

## Star History

<a href="https://star-history.com/#kingchenc/vaultic&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=kingchenc/vaultic&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=kingchenc/vaultic&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=kingchenc/vaultic&type=Date" />
 </picture>
</a>

---

<p align="center">
  Made with ♥ by <a href="https://github.com/kingchenc">kingchenc</a>
</p>
