# 🛡️ Secure Anti-Corruption Reporting Platform
### Secure Anti-Corruption Reporting Platform

A secure web application where users can anonymously submit corruption reports.
The focus of this project is **security**.All cryptographic algorithms are
implemented from scratch without any built-in crypto libraries.

---

## 🔐 Security Features

| Feature | Implementation |
|---|---|
| Asymmetric Encryption (ECC) | secp256k1 curve, ECIES scheme — encrypts all user data and posts |
| Asymmetric Encryption (RSA) | 512-bit, chunked — encrypts cryptographic keys |
| Password Hashing | SHA-256 with random salt, 100 iterations — all from scratch |
| Two-Factor Authentication | TOTP via Google Authenticator |
| Data Integrity | HMAC-SHA256 on every DB row — detects tampering |
| Key Management | Per-user RSA + ECC keypairs, key rotation support |
| Role-Based Access Control | Admin and User roles with route-level enforcement |
| Secure Sessions | Hashed tokens, HMAC-verified, 30-minute expiry |

---

## 📁 Project Structure

```
anticorruption/
├── app.py                  # Flask app — all routes and page rendering
├── auth.py                 # Registration, login, 2FA, session management
├── posts.py                # Post CRUD and profile operations
├── database.py             # SQLite schema and DB connection
├── config.py               # App settings (secret key, DB name, roles)
├── crypto/
│   ├── __init__.py
│   ├── rsa.py              # RSA from scratch (Miller-Rabin, mod inverse, chunked encrypt)
│   ├── ecc.py              # ECC from scratch (secp256k1, point arithmetic, ECIES)
│   ├── hashing.py          # SHA-256 and HMAC-SHA256 from scratch
│   └── key_manager.py      # Key generation, storage, rotation
└── static/
    └── style.css           # Basic CSS styling
```

---

## ⚙️ Requirements

- Python 3.8+
- pip3

---

## 🚀 Setup and Installation

### 1. Clone the repository
```bash
git clone https://github.com/your-username/anticorruption.git
cd anticorruption
```

### 2. Install dependencies
```bash
pip3 install flask pyotp --break-system-packages
```
> These are the **only** external libraries used.
> All cryptographic algorithms (RSA, ECC, SHA-256, HMAC) are implemented from scratch.

### 3. Run the application
```bash
python3 app.py
```

### 4. Open in browser
```
http://127.0.0.1:5000
```

---

## 📖 How to Use

### Register
1. Go to `/register`
2. Fill in username, email, contact, password
3. After registration, a **QR code** is shown
4. Scan it with **Google Authenticator** (or any TOTP app)

### Login
1. Go to `/login`
2. Enter username and password
3. Enter the **6-digit code** from your authenticator app
4. You are now logged in

### Create a Report (Post)
1. Go to **Dashboard → Create Post**
2. Enter title and content
3. The post is automatically **ECC-encrypted** before storage

### Admin Panel
1. Register a user with role **Admin**
2. Login and visit `/admin`
3. View all users, posts, and active sessions
4. Promote, demote, or delete users

---

## 🗄️ Database

SQLite is used. The database file `anticorruption.db` is auto-created on first run.

To inspect encrypted storage:
```bash
python3 -c "
import sqlite3
conn = sqlite3.connect('anticorruption.db')
conn.row_factory = sqlite3.Row
rows = conn.execute('SELECT username_enc, email_enc, password_hash FROM users').fetchall()
for r in rows:
    print('username_enc :', r['username_enc'][:80])
    print('email_enc    :', r['email_enc'][:80])
    print('password_hash:', r['password_hash'][:80])
"
```

All fields will show unreadable ciphertext — no plaintext is ever stored.

To reset the database:
```bash
rm anticorruption.db
python3 app.py
```

---

## 🔑 How Encryption Works

```
User data (username, email, post content)
    └──► ECC encrypt (secp256k1 + ECIES)
              └──► stored as hex ciphertext in DB

User's ECC private key
    └──► RSA encrypt (512-bit, chunked)
              └──► stored as hex ciphertext in DB

User's RSA private key
    └──► RSA encrypt (master system keypair)
              └──► stored as hex ciphertext in DB

Every DB row
    └──► HMAC-SHA256
              └──► stored as MAC — detects any tampering
```

---

## ⚠️ Notes

- Registration is slow (~5–10 seconds) due to pure-Python RSA key generation
- Login requires decrypting all users to match username — acceptable for demo scale
- All crypto is intentionally implemented from scratch per course requirements
- Do **not** use this in production — 512-bit RSA is not production-strength

---

