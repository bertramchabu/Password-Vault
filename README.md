# Password Vault — Security Study Tool

A command-line encrypted password manager that demonstrates cryptographic concepts: key derivation, HMAC integrity checking, and symmetric encryption.

## Features

- Master password protected vault
- PBKDF2-HMAC key derivation (100,000 iterations — NIST standard)
- XOR encryption with derived key (educational — use AES in production)
- HMAC integrity verification (detects wrong password or tampering)
- Add, list, view, search, and delete password entries
- Cryptographically secure password generation (`secrets` module)
- Change master password (re-encrypts all data)
- Passwords hidden in list view, visible only on explicit view

## Tech Stack

- Python 3
- `hashlib` — PBKDF2, SHA-256
- `hmac` — Message Authentication Code
- `secrets` — cryptographically secure random generation
- `getpass` — secure password input (no echo)
- `base64` — encoding for storage
- Standard library only

## How to Run

```bash
python vault.py
```

## Security Architecture

```
Master Password + Salt
        ↓ PBKDF2-HMAC-SHA256 (100,000 iterations)
    Derived Key (32 bytes)
        ↓
   XOR Encrypt(JSON data)  →  Ciphertext
        ↓
   HMAC-SHA256(Ciphertext) →  MAC (integrity)
        ↓
   Save: salt + mac + ciphertext  →  vault.enc
```

## CCNA/Security Topics Covered

- Symmetric encryption concepts (one key for encrypt/decrypt)
- Key derivation functions (KDF) — PBKDF2
- Salt: prevents dictionary/rainbow table attacks
- HMAC: ensures data integrity and authenticity
- Secure password storage principles
- `secrets` module vs `random` (CSPRNG vs PRNG)
- Why iteration count matters in PBKDF2

## Production Note

For a production password manager, replace XOR with:
```python
from cryptography.fernet import Fernet
# or
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
```

## What I Learned

- Cryptographic primitives: hashing, KDF, MAC
- Why salting passwords prevents precomputation attacks
- HMAC for tamper detection
- Secure random number generation
- Building encrypted storage systems
