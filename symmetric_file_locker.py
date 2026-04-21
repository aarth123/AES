"""
╔══════════════════════════════════════════════╗
║       SYMMETRIC FILE LOCKER - AES-256        ║
║   Network Security Project | Python + CLI    ║
╚══════════════════════════════════════════════╝

How it works:
  - Uses AES-256 in CBC mode (industry standard)
  - Your password is converted to a 256-bit key using SHA-256
  - A random IV (Initialization Vector) is generated each encryption
  - The IV is stored alongside the encrypted data (safe to store publicly)
  - Without the correct key → decryption fails / garbled output
"""

import os
import sys
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ─── HELPER FUNCTIONS ──────────────────────────────────────────────────────────

def derive_key(password: str) -> bytes:
    """Convert a plain-text password into a 32-byte AES-256 key using SHA-256."""
    return hashlib.sha256(password.encode()).digest()


def pad(data: bytes) -> bytes:
    """PKCS7 padding — AES requires data length to be a multiple of 16 bytes."""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def unpad(data: bytes) -> bytes:
    """Remove PKCS7 padding after decryption."""
    pad_len = data[-1]
    return data[:-pad_len]


# ─── ENCRYPT ───────────────────────────────────────────────────────────────────

def encrypt_file(input_path: str, output_path: str, password: str):
    """
    Encrypt a .txt file using AES-256 CBC.

    File format after encryption:
    [ 16 bytes IV ] + [ encrypted content ]
    """
    print("\n🔐 Starting encryption...")

    # Step 1: Read the original file
    if not os.path.exists(input_path):
        print(f"  ✗ Error: File not found → '{input_path}'")
        sys.exit(1)

    with open(input_path, "rb") as f:
        plaintext = f.read()
    print(f"  ✓ Read file: {input_path} ({len(plaintext)} bytes)")

    # Step 2: Derive key from password
    key = derive_key(password)
    print(f"  ✓ Key derived from password (SHA-256)")

    # Step 3: Generate a random 16-byte IV
    iv = os.urandom(16)
    print(f"  ✓ Random IV generated: {iv.hex()}")

    # Step 4: Pad plaintext and encrypt
    padded_data = pad(plaintext)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    print(f"  ✓ Encrypted {len(plaintext)} bytes → {len(ciphertext)} bytes ciphertext")

    # Step 5: Write [IV + ciphertext] to output file
    with open(output_path, "wb") as f:
        f.write(iv + ciphertext)

    print(f"  ✓ Encrypted file saved → '{output_path}'")
    print(f"\n✅ Encryption complete! Open '{output_path}' to verify it's unreadable.\n")


# ─── DECRYPT ───────────────────────────────────────────────────────────────────

def decrypt_file(input_path: str, output_path: str, password: str):
    """
    Decrypt an AES-256 CBC encrypted file.

    Expects file format: [ 16 bytes IV ] + [ encrypted content ]
    """
    print("\n🔓 Starting decryption...")

    # Step 1: Read the encrypted file
    if not os.path.exists(input_path):
        print(f"  ✗ Error: File not found → '{input_path}'")
        sys.exit(1)

    with open(input_path, "rb") as f:
        file_data = f.read()

    if len(file_data) < 32:
        print("  ✗ Error: File is too small to be a valid encrypted file.")
        sys.exit(1)

    print(f"  ✓ Read encrypted file: {input_path} ({len(file_data)} bytes)")

    # Step 2: Extract IV (first 16 bytes) and ciphertext (rest)
    iv = file_data[:16]
    ciphertext = file_data[16:]
    print(f"  ✓ IV extracted: {iv.hex()}")

    # Step 3: Derive key from password
    key = derive_key(password)
    print(f"  ✓ Key derived from password (SHA-256)")

    # Step 4: Decrypt
    try:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        plaintext = unpad(padded_plaintext)
    except Exception as e:
        print(f"\n❌ Decryption failed! Wrong key or corrupted file.")
        print(f"   (Technical detail: {e})")
        sys.exit(1)

    # Step 5: Write decrypted output
    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"  ✓ Decrypted {len(plaintext)} bytes of original content")
    print(f"  ✓ Decrypted file saved → '{output_path}'")
    print(f"\n✅ Decryption complete! Open '{output_path}' to read the original text.\n")


# ─── VERIFY (show encrypted file is unreadable) ────────────────────────────────

def preview_file(path: str, label: str, max_bytes: int = 64):
    """Print a hex preview of a file to show encrypted vs plain content."""
    if not os.path.exists(path):
        print(f"  File not found: {path}")
        return
    with open(path, "rb") as f:
        data = f.read(max_bytes)
    print(f"\n👁  Preview of {label} ({path}):")
    print(f"   HEX : {data.hex()}")
    try:
        print(f"   TEXT: {data.decode('utf-8')[:80]}")
    except UnicodeDecodeError:
        print(f"   TEXT: [Binary/unreadable — encryption working correctly ✓]")
    print()


# ─── MENU ──────────────────────────────────────────────────────────────────────

def print_banner():
    print("""
╔══════════════════════════════════════════════╗
║       SYMMETRIC FILE LOCKER v1.0             ║
║       AES-256 CBC Encryption Tool            ║
╚══════════════════════════════════════════════╝
    """)


def get_input(prompt: str) -> str:
    val = input(prompt).strip()
    if not val:
        print("  ✗ Input cannot be empty.")
        sys.exit(1)
    return val


def main():
    print_banner()

    print("Choose an option:")
    print("  [1] Encrypt a .txt file")
    print("  [2] Decrypt an encrypted file")
    print("  [3] Preview files (verify encryption)")
    print("  [4] Run full demo (encrypt → verify → decrypt)")
    print()

    choice = get_input("Enter choice (1/2/3/4): ")

    # ── ENCRYPT ──
    if choice == "1":
        src  = get_input("Enter path to input .txt file : ")
        dest = get_input("Enter path for encrypted output: ")
        pwd  = get_input("Enter encryption key/password  : ")
        encrypt_file(src, dest, pwd)

    # ── DECRYPT ──
    elif choice == "2":
        src  = get_input("Enter path to encrypted file   : ")
        dest = get_input("Enter path for decrypted output: ")
        pwd  = get_input("Enter decryption key/password  : ")
        decrypt_file(src, dest, pwd)

    # ── PREVIEW ──
    elif choice == "3":
        path  = get_input("Enter file path to preview: ")
        label = get_input("Label for this file       : ")
        preview_file(path, label)

    # ── FULL DEMO ──
    elif choice == "4":
        print("\n━━━ FULL DEMO MODE ━━━")
        print("This will: create a sample file → encrypt → show it's unreadable → decrypt\n")

        pwd = get_input("Choose a password for the demo: ")

        # Create a sample file
        sample_path    = "sample_secret.txt"
        encrypted_path = "sample_secret.enc"
        decrypted_path = "sample_secret_decrypted.txt"

        sample_text = (
            "This is my SECRET message!\n"
            "Project: Network Security - Symmetric File Locker\n"
            "If you can read the .enc file, encryption failed.\n"
            "If you can read THIS after decryption, it worked!\n"
        )
        with open(sample_path, "w") as f:
            f.write(sample_text)
        print(f"  ✓ Sample file created: '{sample_path}'")

        # Show original
        preview_file(sample_path, "ORIGINAL file")

        # Encrypt
        encrypt_file(sample_path, encrypted_path, pwd)

        # Show encrypted (should be unreadable)
        preview_file(encrypted_path, "ENCRYPTED file (should be unreadable)")

        # Decrypt with correct key
        decrypt_file(encrypted_path, decrypted_path, pwd)

        # Show decrypted
        preview_file(decrypted_path, "DECRYPTED file (should match original)")

        print("━━━ DEMO COMPLETE ━━━")
        print(f"\nFiles created:")
        print(f"  Original   → {sample_path}")
        print(f"  Encrypted  → {encrypted_path}  (open this to prove it's unreadable!)")
        print(f"  Decrypted  → {decrypted_path}  (should match original)")

    else:
        print("  ✗ Invalid choice. Run the script again.")
        sys.exit(1)


if __name__ == "__main__":
    main()