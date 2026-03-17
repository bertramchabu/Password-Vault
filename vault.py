"""
Password Vault — Security Study Tool
A simple encrypted password manager using symmetric encryption.
Demonstrates: hashing, key derivation (PBKDF2), XOR-based encryption,
and secure password storage concepts taught in CCNA Security.

Note: Uses standard library only. For production use, use the 'cryptography'
library with AES-256-GCM instead.
"""
import hashlib
import hmac
import json
import os
import base64
import secrets
import getpass
from datetime import datetime

VAULT_FILE = "vault.enc"

def derive_key(password, salt):
    """Derive encryption key from master password using PBKDF2."""
    return hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations=100000,  # NIST recommended minimum
        dklen=32
    )

def xor_encrypt(data_bytes, key_bytes):
    """XOR cipher (simplified — educational only). Use AES in production."""
    result = bytearray()
    for i, byte in enumerate(data_bytes):
        result.append(byte ^ key_bytes[i % len(key_bytes)])
    return bytes(result)

def encrypt_vault(data, master_password):
    """Encrypt vault data."""
    salt = secrets.token_bytes(16)
    key = derive_key(master_password, salt)
    json_data = json.dumps(data).encode('utf-8')
    encrypted = xor_encrypt(json_data, key)
    mac = hmac.new(key, encrypted, hashlib.sha256).digest()
    payload = {
        "salt": base64.b64encode(salt).decode(),
        "mac": base64.b64encode(mac).decode(),
        "data": base64.b64encode(encrypted).decode(),
        "version": "1.0"
    }
    return json.dumps(payload)

def decrypt_vault(payload_str, master_password):
    """Decrypt vault data. Returns (data, success)."""
    try:
        payload = json.loads(payload_str)
        salt = base64.b64decode(payload["salt"])
        mac = base64.b64decode(payload["mac"])
        encrypted = base64.b64decode(payload["data"])
        key = derive_key(master_password, salt)
        # Verify MAC (integrity check)
        expected_mac = hmac.new(key, encrypted, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            return None, False  # Wrong password or tampered data
        decrypted = xor_encrypt(encrypted, key)  # XOR is its own inverse
        data = json.loads(decrypted.decode('utf-8'))
        return data, True
    except Exception:
        return None, False

def load_vault(master_password):
    """Load and decrypt the vault file."""
    if not os.path.exists(VAULT_FILE):
        return {"entries": [], "created": datetime.now().isoformat()}, True
    with open(VAULT_FILE, 'r') as f:
        payload = f.read()
    return decrypt_vault(payload, master_password)

def save_vault(vault_data, master_password):
    """Encrypt and save the vault."""
    encrypted = encrypt_vault(vault_data, master_password)
    with open(VAULT_FILE, 'w') as f:
        f.write(encrypted)

def generate_password(length=16, use_symbols=True):
    """Generate a cryptographically secure random password."""
    chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    if use_symbols:
        chars += '!@#$%^&*()-_=+'
    return ''.join(secrets.choice(chars) for _ in range(length))

def mask_password(pwd, show=False):
    """Show or mask a password."""
    return pwd if show else '*' * len(pwd)

def main():
    print("=" * 55)
    print("  PASSWORD VAULT — Security Study Tool")
    print("  Demonstrates: PBKDF2, HMAC, XOR encryption")
    print("=" * 55)

    # Master password setup / login
    if os.path.exists(VAULT_FILE):
        print("\n  Vault found. Enter master password to unlock.")
    else:
        print("\n  No vault found. Creating new vault.")
        print("  Choose a strong master password (it cannot be recovered).")

    master_password = getpass.getpass("  Master password: ")
    vault_data, success = load_vault(master_password)

    if not success:
        print("  ERROR: Wrong master password or vault corrupted.")
        return

    print(f"\n  Vault unlocked. {len(vault_data.get('entries', []))} entries stored.")

    while True:
        print("\n1. List all entries")
        print("2. Add new entry")
        print("3. View entry (show password)")
        print("4. Search entries")
        print("5. Delete entry")
        print("6. Generate secure password")
        print("7. Change master password")
        print("8. Lock and exit")
        choice = input("\nChoose: ").strip()

        if choice == "1":
            entries = vault_data.get("entries", [])
            if not entries:
                print("  No entries yet.")
            else:
                print(f"\n  {'#':<4} {'Service':<22} {'Username':<22} {'Password':<20} {'Added'}")
                print("  " + "-" * 80)
                for i, e in enumerate(entries, 1):
                    print(f"  {i:<4} {e['service']:<22} {e['username']:<22} {'*' * min(len(e['password']), 12):<20} {e['added'][:10]}")

        elif choice == "2":
            service = input("  Service/website: ").strip()
            username = input("  Username/email: ").strip()
            auto = input("  Auto-generate password? (y/n): ").strip().lower()
            if auto == 'y':
                try:
                    length = int(input("  Length [16]: ").strip() or 16)
                except ValueError:
                    length = 16
                symbols = input("  Include symbols? (y/n) [y]: ").strip().lower() != 'n'
                password = generate_password(length, symbols)
                print(f"  Generated: {password}")
            else:
                password = getpass.getpass("  Password: ")
            notes = input("  Notes (optional): ").strip()
            entry = {
                "service": service,
                "username": username,
                "password": password,
                "notes": notes,
                "added": datetime.now().isoformat(),
            }
            vault_data.setdefault("entries", []).append(entry)
            save_vault(vault_data, master_password)
            print(f"  Entry for '{service}' saved and encrypted.")

        elif choice == "3":
            entries = vault_data.get("entries", [])
            if not entries:
                print("  No entries."); continue
            for i, e in enumerate(entries, 1):
                print(f"  {i}. {e['service']} ({e['username']})")
            try:
                idx = int(input("  Select entry #: ")) - 1
                e = entries[idx]
                print(f"\n  Service  : {e['service']}")
                print(f"  Username : {e['username']}")
                print(f"  Password : {e['password']}")
                if e.get('notes'):
                    print(f"  Notes    : {e['notes']}")
                print(f"  Added    : {e['added'][:19]}")
            except (ValueError, IndexError):
                print("  Invalid selection.")

        elif choice == "4":
            query = input("  Search: ").strip().lower()
            results = [e for e in vault_data.get("entries", [])
                      if query in e['service'].lower() or query in e['username'].lower()]
            if not results:
                print("  No matches found.")
            else:
                for e in results:
                    print(f"  {e['service']:<25} {e['username']}")

        elif choice == "5":
            entries = vault_data.get("entries", [])
            if not entries:
                print("  No entries."); continue
            for i, e in enumerate(entries, 1):
                print(f"  {i}. {e['service']} ({e['username']})")
            try:
                idx = int(input("  Delete entry #: ")) - 1
                removed = entries.pop(idx)
                save_vault(vault_data, master_password)
                print(f"  Deleted '{removed['service']}' entry.")
            except (ValueError, IndexError):
                print("  Invalid selection.")

        elif choice == "6":
            try:
                length = int(input("  Password length [16]: ").strip() or 16)
            except ValueError:
                length = 16
            symbols = input("  Include symbols? (y/n) [y]: ").strip().lower() != 'n'
            for _ in range(5):
                print(f"  {generate_password(length, symbols)}")

        elif choice == "7":
            new_pw = getpass.getpass("  New master password: ")
            confirm = getpass.getpass("  Confirm new password: ")
            if new_pw != confirm:
                print("  Passwords don't match."); continue
            master_password = new_pw
            save_vault(vault_data, master_password)
            print("  Master password changed. Vault re-encrypted.")

        elif choice == "8":
            save_vault(vault_data, master_password)
            print("  Vault saved and locked. Goodbye!")
            break
        else:
            print("  Invalid option.")

if __name__ == "__main__":
    main()
