import random
import math

# --- Prime Utilities ---

def is_prime(n, k=10):
    """Miller-Rabin primality test"""
    if n < 2: return False
    if n == 2 or n == 3: return True
    if n % 2 == 0: return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits=512):
    """Generate a random prime number of given bit size"""
    while True:
        n = random.getrandbits(bits)
        n |= (1 << bits - 1) | 1  # ensure it's odd and has correct bit length
        if is_prime(n):
            return n

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def mod_inverse(e, phi):
    """Extended Euclidean Algorithm to find modular inverse"""
    old_r, r = e, phi
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % phi

# --- Key Generation ---

def generate_rsa_keypair(bits=512):
    """Generate RSA public and private key pair"""
    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
    while q == p:
        q = generate_prime(bits // 2)

    n = p * q
    phi = (p - 1) * (q - 1)

    # Common public exponent
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    public_key  = (e, n)
    private_key = (d, n)
    return public_key, private_key

# --- Encrypt / Decrypt ---

def int_to_bytes(x):
    length = (x.bit_length() + 7) // 8
    return x.to_bytes(length, 'big')

def bytes_to_int(b):
    return int.from_bytes(b, 'big')

def rsa_encrypt(message: bytes, public_key: tuple) -> bytes:
    """Encrypt raw bytes using RSA public key"""
    e, n = public_key
    m = bytes_to_int(message)
    if m >= n:
        raise ValueError("Message too large for RSA key size")
    c = pow(m, e, n)
    return int_to_bytes(c)

def rsa_decrypt(ciphertext: bytes, private_key: tuple) -> bytes:
    """Decrypt raw bytes using RSA private key"""
    d, n = private_key
    c = bytes_to_int(ciphertext)
    m = pow(c, d, n)
    return int_to_bytes(m)

# --- Serialization (store keys as strings in DB) ---

def serialize_key(key: tuple) -> str:
    """Convert (e/d, n) tuple to storable hex string"""
    exp, mod = key
    return f"{hex(exp)}:{hex(mod)}"

def deserialize_key(key_str: str) -> tuple:
    """Convert hex string back to (e/d, n) tuple"""
    parts = key_str.split(":")
    return (int(parts[0], 16), int(parts[1], 16))


# --- Quick Test ---
if __name__ == '__main__':
    pub, priv = generate_rsa_keypair()
    msg = b"hello rsa"
    enc = rsa_encrypt(msg, pub)
    dec = rsa_decrypt(enc, priv)
    print("RSA Test:", dec)  # should print b'hello rsa'