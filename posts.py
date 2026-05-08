import sqlite3
import config
from crypto.key_manager import (encrypt_with_ecc, decrypt_with_ecc,
                                  decrypt_ecc_private_key_with_rsa,
                                  get_system_master_key, get_hmac_key)
from crypto.rsa import deserialize_key
from crypto.hashing import hmac_hex, verify_hmac

def get_db():
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

# --- Get user's ECC private key (needed to decrypt their data) ---

def _get_user_ecc_private_key(user_id) -> str:
    """Decrypt and return user's ECC private key string."""
    conn = get_db()
    cursor = conn.cursor()
    key_row = cursor.execute(
        "SELECT * FROM user_keys WHERE user_id = ?", (user_id,)
    ).fetchone()
    conn.close()

    master_pub, master_priv = get_system_master_key()

    # Decrypt RSA private key using master
    rsa_priv_str = decrypt_ecc_private_key_with_rsa(
        key_row['rsa_private_key_enc'], master_priv
    )
    # Decrypt ECC private key using RSA private key
    ecc_priv_str = decrypt_ecc_private_key_with_rsa(
        key_row['ecc_private_key_enc'],
        deserialize_key(rsa_priv_str)
    )
    return ecc_priv_str

def _get_user_ecc_public_key(user_id) -> str:
    """Return user's ECC public key string."""
    conn = get_db()
    cursor = conn.cursor()
    key_row = cursor.execute(
        "SELECT ecc_public_key FROM user_keys WHERE user_id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return key_row['ecc_public_key']

# --- MAC helpers for posts ---

def _compute_post_mac(title_enc, content_enc, user_id):
    hmac_key = get_hmac_key()
    data = f"{title_enc}|{content_enc}|{user_id}".encode('utf-8')
    return hmac_hex(hmac_key, data)

def _verify_post_mac(row) -> bool:
    hmac_key = get_hmac_key()
    data = f"{row['title_enc']}|{row['content_enc']}|{row['user_id']}".encode('utf-8')
    return verify_hmac(hmac_key, data, row['mac'])


# --- Create Post ---

def create_post(user_id, title, content):
    """Encrypt post title and content with user's ECC key, then store."""
    ecc_pub_str = _get_user_ecc_public_key(user_id)

    title_enc   = encrypt_with_ecc(title,   ecc_pub_str)
    content_enc = encrypt_with_ecc(content, ecc_pub_str)
    mac         = _compute_post_mac(title_enc, content_enc, user_id)

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO posts (user_id, title_enc, content_enc, mac)
        VALUES (?, ?, ?, ?)
    ''', (user_id, title_enc, content_enc, mac))
    conn.commit()
    conn.close()
    return {'success': True}


# --- Get All Posts (for dashboard listing) ---

def get_all_posts(requesting_user_id, requesting_user_role):
    """
    Admins see all posts decrypted.
    Regular users see only their own posts decrypted.
    """
    conn = get_db()
    cursor = conn.cursor()

    if requesting_user_role == 'admin':
        rows = cursor.execute("SELECT * FROM posts ORDER BY created_at DESC").fetchall()
    else:
        rows = cursor.execute(
            "SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC",
            (requesting_user_id,)
        ).fetchall()
    conn.close()

    posts = []
    for row in rows:
        # Verify integrity first
        if not _verify_post_mac(row):
            posts.append({
                'id': row['id'],
                'title': '[INTEGRITY CHECK FAILED]',
                'content': '[This post may have been tampered with]',
                'user_id': row['user_id'],
                'created_at': row['created_at'],
                'tampered': True
            })
            continue

        try:
            ecc_priv_str = _get_user_ecc_private_key(row['user_id'])
            title   = decrypt_with_ecc(row['title_enc'],   ecc_priv_str)
            content = decrypt_with_ecc(row['content_enc'], ecc_priv_str)
            posts.append({
                'id': row['id'],
                'title': title,
                'content': content,
                'user_id': row['user_id'],
                'created_at': row['created_at'],
                'tampered': False
            })
        except Exception:
            posts.append({
                'id': row['id'],
                'title': '[Decryption Error]',
                'content': '[Could not decrypt this post]',
                'user_id': row['user_id'],
                'created_at': row['created_at'],
                'tampered': False
            })

    return posts


# --- Get Single Post ---

def get_post(post_id, requesting_user_id, requesting_user_role):
    """Get and decrypt a single post. Users can only view their own."""
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT * FROM posts WHERE id = ?", (post_id,)
    ).fetchone()
    conn.close()

    if not row:
        return None

    # RBAC: regular users can only see their own posts
    if requesting_user_role != 'admin' and row['user_id'] != requesting_user_id:
        return {'error': 'Access denied'}

    if not _verify_post_mac(row):
        return {'error': 'Integrity check failed — post may be tampered'}

    ecc_priv_str = _get_user_ecc_private_key(row['user_id'])
    title   = decrypt_with_ecc(row['title_enc'],   ecc_priv_str)
    content = decrypt_with_ecc(row['content_enc'], ecc_priv_str)

    return {
        'id': row['id'],
        'title': title,
        'content': content,
        'user_id': row['user_id'],
        'created_at': row['created_at']
    }


# --- Edit Post ---

def edit_post(post_id, user_id, new_title, new_content, role):
    """Edit a post — only owner or admin can edit."""
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT * FROM posts WHERE id = ?", (post_id,)
    ).fetchone()
    conn.close()

    if not row:
        return {'success': False, 'error': 'Post not found'}

    if role != 'admin' and row['user_id'] != user_id:
        return {'success': False, 'error': 'Access denied'}

    ecc_pub_str = _get_user_ecc_public_key(row['user_id'])
    title_enc   = encrypt_with_ecc(new_title,   ecc_pub_str)
    content_enc = encrypt_with_ecc(new_content, ecc_pub_str)
    mac         = _compute_post_mac(title_enc, content_enc, row['user_id'])

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        UPDATE posts
        SET title_enc = ?, content_enc = ?, mac = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    ''', (title_enc, content_enc, mac, post_id))
    conn.commit()
    conn.close()
    return {'success': True}


# --- Profile ---

def get_profile(user_id):
    """Decrypt and return user profile info."""
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()

    if not row:
        return None

    ecc_priv_str = _get_user_ecc_private_key(user_id)

    return {
        'id': row['id'],
        'username': decrypt_with_ecc(row['username_enc'], ecc_priv_str),
        'email':    decrypt_with_ecc(row['email_enc'],    ecc_priv_str),
        'contact':  decrypt_with_ecc(row['contact_enc'],  ecc_priv_str),
        'role':     row['role'],
        'created_at': row['created_at']
    }

def update_profile(user_id, new_email, new_contact):
    """Update and re-encrypt user profile fields."""
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()

    ecc_pub_str = _get_user_ecc_public_key(user_id)
    email_enc   = encrypt_with_ecc(new_email,   ecc_pub_str)
    contact_enc = encrypt_with_ecc(new_contact, ecc_pub_str)

    # Recompute MAC with updated fields
    from crypto.hashing import hmac_hex
    hmac_key = get_hmac_key()
    mac = hmac_hex(
        hmac_key,
        f"{row['username_enc']}|{email_enc}|{contact_enc}|{row['password_hash']}|{row['role']}".encode()
    )

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        UPDATE users SET email_enc = ?, contact_enc = ?, mac = ?
        WHERE id = ?
    ''', (email_enc, contact_enc, mac, user_id))
    conn.commit()
    conn.close()
    return {'success': True}