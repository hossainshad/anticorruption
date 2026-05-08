import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.rsa import (generate_rsa_keypair, rsa_encrypt, rsa_decrypt,
                         serialize_key, deserialize_key)
from crypto.ecc import (generate_ecc_keypair, serialize_ecc_public_key,
                         deserialize_ecc_public_key, serialize_ecc_private_key,
                         deserialize_ecc_private_key, serialize_encrypted,
                         deserialize_encrypted, ecc_encrypt, ecc_decrypt)
from crypto.hashing import sha256, hmac_hex, verify_hmac

# --- Master System Key ---
# This is the system-level RSA keypair used to encrypt all user private keys.
# In a real system this would be stored in an HSM.
# For this project we generate once and store in DB.

def generate_user_keys():
    """
    Generate a full set of keys for a new user.
    Returns everything needed to store in user_keys table.
    """
    # Generate RSA keypair for this user
    rsa_pub, rsa_priv = generate_rsa_keypair(bits=512)

    # Generate ECC keypair for this user
    ecc_priv, ecc_pub = generate_ecc_keypair()

    return {
        'rsa_public_key':  serialize_key(rsa_pub),
        'rsa_private_key': serialize_key(rsa_priv),
        'ecc_public_key':  serialize_ecc_public_key(ecc_pub),
        'ecc_private_key': serialize_ecc_private_key(ecc_priv),
    }

def get_system_master_key():
    """
    Get or create the system master RSA keypair from DB.
    """
    import sqlite3
    import config

    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    pub_row  = cursor.execute(
        "SELECT key_value_enc FROM system_keys WHERE key_name = 'master_rsa_pub'"
    ).fetchone()
    priv_row = cursor.execute(
        "SELECT key_value_enc FROM system_keys WHERE key_name = 'master_rsa_priv'"
    ).fetchone()

    if pub_row is None or priv_row is None:
        # Clean up any partial entries first
        cursor.execute("DELETE FROM system_keys WHERE key_name IN ('master_rsa_pub', 'master_rsa_priv')")

        # Generate fresh master RSA keypair
        master_pub, master_priv = generate_rsa_keypair(bits=512)
        pub_str  = serialize_key(master_pub)
        priv_str = serialize_key(master_priv)

        cursor.execute(
            "INSERT INTO system_keys (key_name, key_value_enc) VALUES (?, ?)",
            ('master_rsa_pub', pub_str)
        )
        cursor.execute(
            "INSERT INTO system_keys (key_name, key_value_enc) VALUES (?, ?)",
            ('master_rsa_priv', priv_str)
        )
        conn.commit()
        conn.close()
        return master_pub, master_priv
    else:
        conn.close()
        master_pub  = deserialize_key(pub_row['key_value_enc'])
        master_priv = deserialize_key(priv_row['key_value_enc'])
        return master_pub, master_priv


# --- Encrypt / Decrypt user data using ECC ---
# ECC is used for encrypting user personal info and post content

def encrypt_with_ecc(plaintext: str, ecc_public_key_str: str) -> str:
    """Encrypt a string using user's ECC public key. Returns storable string."""
    from crypto.ecc import ecc_encrypt, serialize_encrypted, deserialize_ecc_public_key
    pub = deserialize_ecc_public_key(ecc_public_key_str)
    enc = ecc_encrypt(plaintext.encode('utf-8'), pub)
    return serialize_encrypted(enc)

def decrypt_with_ecc(encrypted_str: str, ecc_private_key_str: str) -> str:
    """Decrypt a string using user's ECC private key. Returns plaintext."""
    from crypto.ecc import ecc_decrypt, deserialize_encrypted, deserialize_ecc_private_key
    enc  = deserialize_encrypted(encrypted_str)
    priv = deserialize_ecc_private_key(ecc_private_key_str)
    return ecc_decrypt(enc, priv).decode('utf-8')


# --- Encrypt / Decrypt ECC private key using RSA ---
# RSA is used to protect the user's ECC private key in the DB

def encrypt_ecc_private_key_with_rsa(ecc_priv_str: str, rsa_public_key: tuple) -> str:
    """Encrypt the ECC private key using RSA before storing in DB."""
    data = ecc_priv_str.encode('utf-8')
    # RSA 512-bit can encrypt ~53 bytes max, ECC private key hex is ~66 chars
    # So we split into chunks
    encrypted_chunks = _rsa_encrypt_chunked(data, rsa_public_key)
    return encrypted_chunks

def decrypt_ecc_private_key_with_rsa(encrypted_str: str, rsa_private_key: tuple) -> str:
    """Decrypt the ECC private key using RSA private key."""
    data = _rsa_decrypt_chunked(encrypted_str, rsa_private_key)
    return data.decode('utf-8')


# --- RSA Chunked Encryption (handles data larger than key size) ---

def _rsa_encrypt_chunked(data: bytes, public_key: tuple) -> str:
    """Split data into chunks and RSA encrypt each chunk."""
    from crypto.rsa import rsa_encrypt
    e, n = public_key
    # Safe chunk size for 512-bit RSA = 53 bytes
    chunk_size = 40
    chunks = [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]
    encrypted_chunks = []
    for chunk in chunks:
        enc = rsa_encrypt(chunk, public_key)
        encrypted_chunks.append(enc.hex())
    return '|'.join(encrypted_chunks)

def _rsa_decrypt_chunked(encrypted_str: str, private_key: tuple) -> bytes:
    """Decrypt each RSA chunk and reassemble."""
    from crypto.rsa import rsa_decrypt
    chunks = encrypted_str.split('|')
    result = b''
    for chunk_hex in chunks:
        enc = bytes.fromhex(chunk_hex)
        dec = rsa_decrypt(enc, private_key)
        result += dec
    return result


# --- HMAC Key ---
# A fixed key derived from system master for HMAC computation

def get_hmac_key() -> bytes:
    """Derive a stable HMAC key from system master RSA public key."""
    master_pub, _ = get_system_master_key()
    e, n = master_pub
    raw = f"{hex(e)}{hex(n)}".encode('utf-8')
    return sha256(raw)  # 32-byte HMAC key


# --- Key Rotation ---

def rotate_user_keys(user_id: int, old_ecc_priv_str: str):
    """
    Rotate user's ECC keypair.
    Generates new ECC keys, re-encrypts with RSA, updates DB.
    """
    import sqlite3
    import config

    # Generate new ECC keypair
    new_ecc_priv, new_ecc_pub = generate_ecc_keypair()
    new_ecc_priv_str = serialize_ecc_private_key(new_ecc_priv)
    new_ecc_pub_str  = serialize_ecc_public_key(new_ecc_pub)

    # Get RSA public key for this user to re-encrypt
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    row = cursor.execute(
        "SELECT rsa_public_key, key_version FROM user_keys WHERE user_id = ?",
        (user_id,)
    ).fetchone()

    rsa_pub = deserialize_key(row['rsa_public_key'])
    new_version = row['key_version'] + 1

    # Encrypt new ECC private key with RSA
    new_ecc_priv_enc = encrypt_ecc_private_key_with_rsa(new_ecc_priv_str, rsa_pub)

    # Update DB
    cursor.execute('''
        UPDATE user_keys
        SET ecc_public_key = ?,
            ecc_private_key_enc = ?,
            key_version = ?,
            created_at = CURRENT_TIMESTAMP
        WHERE user_id = ?
    ''', (new_ecc_pub_str, new_ecc_priv_enc, new_version, user_id))

    conn.commit()
    conn.close()

    print(f"[KeyManager] Keys rotated for user {user_id}, version {new_version}")
    return new_ecc_pub_str, new_ecc_priv_str


# --- Quick Test ---
if __name__ == '__main__':
    print("[1] Generating user keys...")
    keys = generate_user_keys()
    print("  RSA public :", keys['rsa_public_key'][:40], "...")
    print("  ECC public :", keys['ecc_public_key'][:40], "...")

    print("\n[2] Testing ECC encrypt/decrypt via key manager...")
    plaintext = "secret report content"
    enc = encrypt_with_ecc(plaintext, keys['ecc_public_key'])
    dec = decrypt_with_ecc(enc, keys['ecc_private_key'])
    print("  Encrypted  :", enc[:40], "...")
    print("  Decrypted  :", dec)
    assert dec == plaintext

    print("\n[3] Testing RSA chunked encrypt/decrypt of ECC private key...")
    rsa_pub = deserialize_key(keys['rsa_public_key'])
    rsa_priv = deserialize_key(keys['rsa_private_key'])
    enc_priv = encrypt_ecc_private_key_with_rsa(keys['ecc_private_key'], rsa_pub)
    dec_priv = decrypt_ecc_private_key_with_rsa(enc_priv, rsa_priv)
    print("  Recovered ECC private key matches:", dec_priv == keys['ecc_private_key'])

    print("\n[4] Testing HMAC key derivation...")
    hmac_key = get_hmac_key()
    print("  HMAC key (hex):", hmac_key.hex()[:32], "...")

    print("\nAll key manager tests passed!")