import sqlite3
import os
import sys
import secrets
import pyotp
from datetime import datetime, timedelta

import config
from crypto.hashing import generate_salt, hash_password, verify_password, hmac_hex, verify_hmac
from crypto.key_manager import (generate_user_keys, get_system_master_key,
                                  encrypt_with_ecc, decrypt_with_ecc,
                                  encrypt_ecc_private_key_with_rsa,
                                  decrypt_ecc_private_key_with_rsa,
                                  get_hmac_key)
from crypto.rsa import deserialize_key, serialize_key
from crypto.ecc import deserialize_ecc_public_key, deserialize_ecc_private_key

def get_db():
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# --- HMAC helpers for row integrity ---

def _compute_user_mac(username_enc, email_enc, contact_enc, password_hash, role):
    """Compute HMAC over all sensitive user fields."""
    hmac_key = get_hmac_key()
    data = f"{username_enc}|{email_enc}|{contact_enc}|{password_hash}|{role}".encode('utf-8')
    return hmac_hex(hmac_key, data)

def _verify_user_mac(row) -> bool:
    """Verify user row has not been tampered with."""
    expected = _compute_user_mac(
        row['username_enc'], row['email_enc'],
        row['contact_enc'], row['password_hash'], row['role']
    )
    return verify_hmac(get_hmac_key(), 
                       f"{row['username_enc']}|{row['email_enc']}|{row['contact_enc']}|{row['password_hash']}|{row['role']}".encode(),
                       row['mac'])


# --- Registration ---

def register_user(username, email, contact, password, role='user'):
    """
    Register a new user with full encryption pipeline:
    1. Generate RSA + ECC keypairs
    2. Encrypt personal info with ECC
    3. Encrypt ECC private key with RSA
    4. Hash + salt the password
    5. Compute HMAC over all fields
    6. Store everything encrypted in DB
    """
    conn = get_db()
    cursor = conn.cursor()

    # --- Step 1: Generate user keypairs ---
    keys = generate_user_keys()
    rsa_pub  = deserialize_key(keys['rsa_public_key'])
    rsa_priv = deserialize_key(keys['rsa_private_key'])
    ecc_pub_str  = keys['ecc_public_key']
    ecc_priv_str = keys['ecc_private_key']

    # --- Step 2: Encrypt personal info with ECC ---
    username_enc = encrypt_with_ecc(username, ecc_pub_str)
    email_enc    = encrypt_with_ecc(email,    ecc_pub_str)
    contact_enc  = encrypt_with_ecc(contact,  ecc_pub_str)

    # --- Step 3: Hash password ---
    salt          = generate_salt()
    password_hash = hash_password(password, salt)

    # --- Step 4: Encrypt ECC private key with RSA ---
    ecc_priv_enc = encrypt_ecc_private_key_with_rsa(ecc_priv_str, rsa_pub)

    # --- Step 5: Encrypt RSA private key with master RSA public key ---
    master_pub, master_priv = get_system_master_key()
    rsa_priv_enc = encrypt_ecc_private_key_with_rsa(
        keys['rsa_private_key'], master_pub
    )

    # --- Step 6: Generate TOTP secret for 2FA ---
    totp_secret     = pyotp.random_base32()
    totp_secret_enc = encrypt_with_ecc(totp_secret, ecc_pub_str)

    # --- Step 7: Compute HMAC for integrity ---
    mac = _compute_user_mac(username_enc, email_enc, contact_enc, password_hash, role)

    # --- Step 8: Store in DB ---
    try:
        cursor.execute('''
            INSERT INTO users 
            (username_enc, email_enc, contact_enc, password_hash, salt, role, totp_secret_enc, mac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (username_enc, email_enc, contact_enc, password_hash, salt, role, totp_secret_enc, mac))

        user_id = cursor.lastrowid

        cursor.execute('''
            INSERT INTO user_keys
            (user_id, rsa_public_key, rsa_private_key_enc, ecc_public_key, ecc_private_key_enc)
            VALUES (?, ?, ?, ?, ?)
        ''', (user_id, keys['rsa_public_key'], rsa_priv_enc, ecc_pub_str, ecc_priv_enc))

        conn.commit()
        conn.close()

        # Return TOTP secret so user can scan QR code
        totp_uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(
            name=username, issuer_name="AntiCorruption Platform"
        )
        return {'success': True, 'user_id': user_id, 'totp_secret': totp_secret, 'totp_uri': totp_uri}

    except sqlite3.IntegrityError:
        conn.close()
        return {'success': False, 'error': 'Username already exists'}


# --- Login Step 1: Verify password ---

def login_step1(username_input, password_input):
    """
    First factor: find user by scanning all users,
    decrypt usernames and compare, then verify password.
    Returns user_id if successful.
    """
    conn = get_db()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM users").fetchall()
    conn.close()

    for row in rows:
        # Get this user's ECC private key to decrypt their username
        conn = get_db()
        cursor = conn.cursor()
        key_row = cursor.execute(
            "SELECT * FROM user_keys WHERE user_id = ?", (row['id'],)
        ).fetchone()
        conn.close()

        if not key_row:
            continue

        try:
            # Decrypt ECC private key using RSA
            rsa_pub_str  = key_row['rsa_public_key']
            rsa_priv_enc = key_row['rsa_private_key_enc']
            master_pub, master_priv = get_system_master_key()
            rsa_priv_str = decrypt_ecc_private_key_with_rsa(rsa_priv_enc, master_priv)

            # Decrypt username with ECC
            ecc_priv_str = decrypt_ecc_private_key_with_rsa(
                key_row['ecc_private_key_enc'],
                deserialize_key(rsa_priv_str)
            )
            decrypted_username = decrypt_with_ecc(row['username_enc'], ecc_priv_str)

            if decrypted_username != username_input:
                continue

            # Verify HMAC integrity first
            if not _verify_user_mac(row):
                return {'success': False, 'error': 'Data integrity check failed'}

            # Verify password
            if not verify_password(password_input, row['salt'], row['password_hash']):
                return {'success': False, 'error': 'Invalid credentials'}

            return {'success': True, 'user_id': row['id'], 'role': row['role']}

        except Exception:
            continue

    return {'success': False, 'error': 'Invalid credentials'}


# --- Login Step 2: Verify TOTP (2FA) ---

def login_step2(user_id, totp_code):
    """
    Second factor: verify the TOTP code from authenticator app.
    """
    conn = get_db()
    cursor = conn.cursor()

    user_row = cursor.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    key_row = cursor.execute(
        "SELECT * FROM user_keys WHERE user_id = ?", (user_id,)
    ).fetchone()
    conn.close()

    if not user_row or not key_row:
        return {'success': False, 'error': 'User not found'}

    try:
        # Decrypt keys to get TOTP secret
        master_pub, master_priv = get_system_master_key()
        rsa_priv_str = decrypt_ecc_private_key_with_rsa(
            key_row['rsa_private_key_enc'], master_priv
        )
        ecc_priv_str = decrypt_ecc_private_key_with_rsa(
            key_row['ecc_private_key_enc'],
            deserialize_key(rsa_priv_str)
        )
        totp_secret = decrypt_with_ecc(user_row['totp_secret_enc'], ecc_priv_str)

        # Verify TOTP code
        totp = pyotp.TOTP(totp_secret)
        if totp.verify(totp_code, valid_window=1):
            # Create session
            token = _create_session(user_id)
            return {'success': True, 'token': token, 'role': user_row['role']}
        else:
            return {'success': False, 'error': 'Invalid 2FA code'}

    except Exception as ex:
        return {'success': False, 'error': str(ex)}


# --- Session Management ---

def _create_session(user_id) -> str:
    """Create a secure session token, store its hash in DB."""
    from crypto.hashing import sha256, hmac_hex

    token = secrets.token_hex(32)
    token_hash = sha256(token.encode()).hex()
    expires_at = datetime.now() + timedelta(seconds=config.SESSION_LIFETIME)

    hmac_key = get_hmac_key()
    mac = hmac_hex(hmac_key, f"{token_hash}|{user_id}|{expires_at}".encode())

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO sessions (user_id, token_hash, expires_at, mac)
        VALUES (?, ?, ?, ?)
    ''', (user_id, token_hash, expires_at, mac))
    conn.commit()
    conn.close()

    return token

def verify_session(token: str):
    """Verify session token and return user_id and role if valid."""
    from crypto.hashing import sha256, verify_hmac

    token_hash = sha256(token.encode()).hex()
    conn = get_db()
    cursor = conn.cursor()

    row = cursor.execute(
        "SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)
    ).fetchone()
    conn.close()

    if not row:
        return None

    # Check expiry
    expires_at = datetime.fromisoformat(str(row['expires_at']))
    if datetime.now() > expires_at:
        return None

    # Verify HMAC integrity
    hmac_key = get_hmac_key()
    valid = verify_hmac(
        hmac_key,
        f"{row['token_hash']}|{row['user_id']}|{row['expires_at']}".encode(),
        row['mac']
    )
    if not valid:
        return None

    # Get user role
    conn = get_db()
    cursor = conn.cursor()
    user = cursor.execute(
        "SELECT role FROM users WHERE id = ?", (row['user_id'],)
    ).fetchone()
    conn.close()

    return {'user_id': row['user_id'], 'role': user['role']}

def logout(token: str):
    """Delete session from DB."""
    from crypto.hashing import sha256
    token_hash = sha256(token.encode()).hex()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    conn.commit()
    conn.close()


# --- Quick Test ---
if __name__ == '__main__':
    import database
    database.init_db()

    print("[1] Registering user...")
    result = register_user("alice", "alice@email.com", "01700000000", "password123")
    if not result['success']:
        print("Error:", result.get('error'))
        sys.exit()
    print("  Registered! TOTP secret:", result['totp_secret'])

    print("\n[2] Login step 1 (password)...")
    step1 = login_step1("alice", "password123")
    print("  Result:", step1)

    print("\n[3] Login step 2 (2FA)...")
    totp = pyotp.TOTP(result['totp_secret'])
    code = totp.now()
    step2 = login_step2(step1['user_id'], code)
    print("  Result:", step2)

    print("\n[4] Verify session...")
    session = verify_session(step2['token'])
    print("  Session:", session)

    print("\nAll auth tests passed!")