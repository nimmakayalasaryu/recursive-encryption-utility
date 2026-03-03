import os
import secrets
import struct
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


POLICY = {
    "encrypted_extension": ".enc",
    "header_magic": b"RFENC1",
    "hmac_size": 32
}


# ================= FILE UTIL =================

def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


# ================= PASSWORD -> KEY =================

def derive_key(password, key_size):
    hashed = hashlib.sha256(password.encode()).digest()
    return hashed[:key_size]


def get_password_key(key_bytes):
    password = input("Enter password (any characters allowed): ")
    return derive_key(password, key_bytes)


# ================= NONCE =================

def get_nonce():
    print("Enter 128-bit nonce (32 hex chars) or press Enter to auto-generate:")
    n = input("Nonce: ").strip()
    if not n:
        return secrets.token_bytes(16)
    return bytes.fromhex(n)


# ================= AUTH =================

def compute_hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key, data, tag):
    expected = compute_hmac(key, data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Authentication failed")


# ================= CRYPTO =================

def encrypt_data(data, key, cipher, mode=None, nonce=None):
    backend = default_backend()

    if cipher == "AES":
        iv = secrets.token_bytes(16)
        algo = algorithms.AES(key)

        if mode == "CBC":
            cipher_obj = Cipher(algo, modes.CBC(iv), backend)
            padder = padding.PKCS7(128).padder()
            data = padder.update(data) + padder.finalize()

        elif mode == "CTR":
            cipher_obj = Cipher(algo, modes.CTR(iv), backend)

        elif mode == "OFB":
            cipher_obj = Cipher(algo, modes.OFB(iv), backend)

        elif mode == "CFB":
            cipher_obj = Cipher(algo, modes.CFB(iv), backend)

        else:
            raise ValueError("Invalid AES mode")

        enc = cipher_obj.encryptor()
        ciphertext = enc.update(data) + enc.finalize()
        return iv, ciphertext

    else:  # ChaCha20
        algo = algorithms.ChaCha20(key, nonce)
        cipher_obj = Cipher(algo, mode=None, backend=backend)
        enc = cipher_obj.encryptor()
        return nonce, enc.update(data)


def decrypt_data(ciphertext, key, cipher, mode, iv):
    backend = default_backend()

    if cipher == "AES":
        algo = algorithms.AES(key)

        if mode == "CBC":
            cipher_obj = Cipher(algo, modes.CBC(iv), backend)

        elif mode == "CTR":
            cipher_obj = Cipher(algo, modes.CTR(iv), backend)

        elif mode == "OFB":
            cipher_obj = Cipher(algo, modes.OFB(iv), backend)

        elif mode == "CFB":
            cipher_obj = Cipher(algo, modes.CFB(iv), backend)

        else:
            raise ValueError("Invalid AES mode")

        dec = cipher_obj.decryptor()
        padded = dec.update(ciphertext) + dec.finalize()

        if mode == "CBC":
            unpad = padding.PKCS7(128).unpadder()
            return unpad.update(padded) + unpad.finalize()

        return padded

    else:  # ChaCha20
        algo = algorithms.ChaCha20(key, iv)
        cipher_obj = Cipher(algo, mode=None, backend=backend)
        dec = cipher_obj.decryptor()
        return dec.update(ciphertext)


# ================= PACKAGE =================

def build_package(cipher, mode, iv, ciphertext, mac):
    meta = f"{cipher}|{mode or 'NONE'}".encode()

    return (
        POLICY["header_magic"]
        + struct.pack(">H", len(meta))
        + meta
        + iv
        + ciphertext
        + mac
    )


def parse_package(data):
    if not data.startswith(POLICY["header_magic"]):
        raise ValueError("Invalid file format")

    idx = len(POLICY["header_magic"])

    meta_len = struct.unpack(">H", data[idx:idx + 2])[0]
    idx += 2

    meta = data[idx:idx + meta_len].decode()
    idx += meta_len

    cipher, mode = meta.split("|")

    if mode == "NONE":
        mode = None

    iv = data[idx:idx + 16]
    idx += 16

    mac = data[-POLICY["hmac_size"]:]
    ciphertext = data[idx:-POLICY["hmac_size"]]

    return cipher, mode, iv, ciphertext, mac


# ================= RECURSION =================

def process_path(path, action, key, cipher=None, mode=None, nonce=None):
    if os.path.isfile(path):

        try:
            data = read_file(path)

            if action == "encrypt":
                iv, ciphertext = encrypt_data(data, key, cipher, mode, nonce)
                mac = compute_hmac(key, iv + ciphertext)
                package = build_package(cipher, mode, iv, ciphertext, mac)
                write_file(path + POLICY["encrypted_extension"], package)

            else:
                cipher, mode, iv, ciphertext, mac = parse_package(data)
                verify_hmac(key, iv + ciphertext, mac)
                plain = decrypt_data(ciphertext, key, cipher, mode, iv)

                if path.endswith(POLICY["encrypted_extension"]):
                    original = path[:-len(POLICY["encrypted_extension"])]
                else:
                    original = path

                name, ext = os.path.splitext(original)
                decrypted_path = name + "_DECRYPTED" + ext
                write_file(decrypted_path, plain)

            print(f"{action.title()}: {path}")

        except Exception as e:
            print(f"Error: {path} -> {e}")

    else:
        for item in os.listdir(path):
            process_path(
                os.path.join(path, item),
                action,
                key,
                cipher,
                mode,
                nonce
            )


# ================= MAIN =================

def main():
    print("\n=== Recursive Encryption Utility ===")

    action = input("Encrypt (E) / Decrypt (D): ").strip().upper()
    path = input("Enter file/folder path: ").strip()

    if action == "E":

        cipher_choice = input("AES (A) / ChaCha20 (C): ").strip().upper()

        if cipher_choice == "A":
            cipher = "AES"

            mode_choice = input("Mode 1=CBC 2=CTR 3=OFB 4=CFB: ").strip()

            mode_map = {
                "1": "CBC",
                "2": "CTR",
                "3": "OFB",
                "4": "CFB"
            }

            mode = mode_map.get(mode_choice)

            key_bits = int(input("Key size (128/192/256): "))
            key = get_password_key(key_bits // 8)
            nonce = None

        else:
            cipher = "ChaCha20"
            mode = None
            key = get_password_key(32)
            nonce = get_nonce()

        process_path(path, "encrypt", key, cipher, mode, nonce)

    elif action == "D":

        key_bits = int(input("Key size (128/192/256 or 256 for ChaCha20): "))
        key = get_password_key(key_bits // 8)
        process_path(path, "decrypt", key)

    else:
        print("Invalid option.")


if __name__ == "__main__":
    main()