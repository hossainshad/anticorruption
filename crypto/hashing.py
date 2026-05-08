import random

# --- SHA-256 from scratch ---

# Initial hash values (first 32 bits of fractional parts of square roots of first 8 primes)
H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]

# Round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def _rotr(x, n):
    """Rotate right"""
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def _sha256_compress(chunk, h):
    """Process one 512-bit chunk"""
    w = []
    for i in range(16):
        w.append(int.from_bytes(chunk[i*4:i*4+4], 'big'))
    for i in range(16, 64):
        s0 = _rotr(w[i-15], 7)  ^ _rotr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = _rotr(w[i-2],  17) ^ _rotr(w[i-2],  19) ^ (w[i-2]  >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF)

    a, b, c, d, e, f, g, hh = h

    for i in range(64):
        S1   = _rotr(e, 6)  ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch   = (e & f)      ^ (~e & g)
        temp1= (hh + S1 + ch + K[i] + w[i]) & 0xFFFFFFFF
        S0   = _rotr(a, 2)  ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj  = (a & b)      ^ (a & c)       ^ (b & c)
        temp2= (S0 + maj)   & 0xFFFFFFFF

        hh, g, f, e = g, f, e, (d + temp1) & 0xFFFFFFFF
        d,  c, b, a = c, b, a, (temp1 + temp2) & 0xFFFFFFFF

    return [
        (h[0] + a) & 0xFFFFFFFF,
        (h[1] + b) & 0xFFFFFFFF,
        (h[2] + c) & 0xFFFFFFFF,
        (h[3] + d) & 0xFFFFFFFF,
        (h[4] + e) & 0xFFFFFFFF,
        (h[5] + f) & 0xFFFFFFFF,
        (h[6] + g) & 0xFFFFFFFF,
        (h[7] + hh)& 0xFFFFFFFF,
    ]

def sha256(message: bytes) -> bytes:
    """Full SHA-256 implementation from scratch"""
    # Pre-processing: padding
    msg = bytearray(message)
    orig_len_bits = len(message) * 8

    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)

    msg += orig_len_bits.to_bytes(8, 'big')

    # Process each 512-bit chunk
    h = H0[:]
    for i in range(0, len(msg), 64):
        h = _sha256_compress(msg[i:i+64], h)

    return b''.join(x.to_bytes(4, 'big') for x in h)

def sha256_hex(message: bytes) -> str:
    return sha256(message).hex()


# --- Password Hashing with Salt ---

def generate_salt(length=32) -> str:
    """Generate a random hex salt"""
    return ''.join(random.choices('0123456789abcdef', k=length*2))

def hash_password(password: str, salt: str) -> str:
    """Hash password with salt using SHA-256"""
    salted = (salt + password + salt).encode('utf-8')
    h = sha256(salted)
    for _ in range(100):
        h = sha256(h + salted)
    return h.hex()

def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    """Verify a password against stored hash"""
    return hash_password(password, salt) == stored_hash


# --- HMAC from Scratch ---

BLOCK_SIZE = 64  # SHA-256 block size in bytes

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    HMAC-SHA256 from scratch.
    Used to verify data integrity — detects tampering.
    """
    # If key longer than block size, hash it
    if len(key) > BLOCK_SIZE:
        key = sha256(key)

    # Pad key to block size
    key = key + b'\x00' * (BLOCK_SIZE - len(key))

    # Inner and outer padding
    ipad = bytes(k ^ 0x36 for k in key)
    opad = bytes(k ^ 0x5c for k in key)

    inner = sha256(ipad + message)
    outer = sha256(opad + inner)
    return outer

def hmac_hex(key: bytes, message: bytes) -> str:
    return hmac_sha256(key, message).hex()

def verify_hmac(key: bytes, message: bytes, stored_mac: str) -> bool:
    """Verify HMAC — returns False if data was tampered"""
    expected = hmac_hex(key, message)
    # Constant time comparison to prevent timing attacks
    if len(expected) != len(stored_mac):
        return False
    result = 0
    for a, b in zip(expected, stored_mac):
        result |= ord(a) ^ ord(b)
    return result == 0


# --- Quick Test ---
if __name__ == '__main__':
    # SHA256 test
    h = sha256_hex(b"hello")
    print("SHA256:", h)
    assert h == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    print("SHA256 matches expected value!")

    # Password hashing test
    salt = generate_salt()
    hashed = hash_password("mypassword", salt)
    print("Password hash:", hashed[:32], "...")
    print("Verify correct:", verify_password("mypassword", salt, hashed))
    print("Verify wrong:  ", verify_password("wrongpass",  salt, hashed))

    # HMAC test
    key = b"secret_key"
    msg = b"important data"
    mac = hmac_hex(key, msg)
    print("HMAC:", mac)
    print("Verify valid:  ", verify_hmac(key, msg, mac))
    print("Verify tampered:", verify_hmac(key, b"tampered data", mac))