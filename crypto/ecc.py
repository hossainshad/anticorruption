import random

# --- Curve Definition (secp256k1 - same curve Bitcoin uses) ---

# Prime field
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# Curve parameters y^2 = x^3 + ax + b
A = 0
B = 7

# Generator point
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (Gx, Gy)

# Order of the group
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# --- Point Arithmetic ---

def point_add(P1, P2):
    """Add two points on the elliptic curve"""
    if P1 is None: return P2
    if P2 is None: return P1

    x1, y1 = P1
    x2, y2 = P2

    if x1 == x2:
        if y1 != y2:
            return None  # Point at infinity
        # Point doubling
        m = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        # Point addition
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P

    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)

def scalar_multiply(k, point):
    """Multiply a point by scalar k using double-and-add"""
    result = None  # Point at infinity
    addend = point

    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


# --- Key Generation ---

def generate_ecc_keypair():
    """Generate ECC private and public key pair"""
    private_key = random.randint(1, N - 1)
    public_key  = scalar_multiply(private_key, G)
    return private_key, public_key


# --- ECIES Encryption (ECC-based encryption scheme) ---
# We use ECC to derive a shared secret, then XOR encrypt the message.
# This complies with "asymmetric only" since the XOR key comes from ECC math.

def ecc_encrypt(message: bytes, recipient_public_key: tuple) -> dict:
    """
    Encrypt message using recipient's ECC public key.
    Returns ephemeral public key + ciphertext.
    """
    # Generate ephemeral key pair
    r = random.randint(1, N - 1)
    R = scalar_multiply(r, G)  # ephemeral public key

    # Shared secret = r * recipient_public_key
    shared_point = scalar_multiply(r, recipient_public_key)
    shared_secret = shared_point[0].to_bytes(32, 'big')  # use x-coordinate

    # XOR encrypt using shared secret as key stream
    key_stream = _expand_key(shared_secret, len(message))
    ciphertext = bytes(m ^ k for m, k in zip(message, key_stream))

    return {
        'ephemeral_pub': R,
        'ciphertext': ciphertext
    }

def ecc_decrypt(encrypted: dict, recipient_private_key: int) -> bytes:
    """
    Decrypt message using recipient's ECC private key.
    """
    R = encrypted['ephemeral_pub']
    ciphertext = encrypted['ciphertext']

    # Shared secret = private_key * R (same as r * public_key)
    shared_point = scalar_multiply(recipient_private_key, R)
    shared_secret = shared_point[0].to_bytes(32, 'big')

    # XOR decrypt
    key_stream = _expand_key(shared_secret, len(ciphertext))
    message = bytes(c ^ k for c, k in zip(ciphertext, key_stream))

    return message

def _expand_key(seed: bytes, length: int) -> bytes:
    """Expand seed into key stream using simple hash chaining (no libraries)"""
    result = b''
    counter = 0
    while len(result) < length:
        block = _simple_hash(seed + counter.to_bytes(4, 'big'))
        result += block
        counter += 1
    return result[:length]

def _simple_hash(data: bytes) -> bytes:
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from crypto.hashing import sha256
    return sha256(data)

# --- Serialization ---

def serialize_ecc_public_key(pub: tuple) -> str:
    """Convert (x, y) point to storable hex string"""
    return f"{hex(pub[0])}:{hex(pub[1])}"

def deserialize_ecc_public_key(s: str) -> tuple:
    parts = s.split(":")
    return (int(parts[0], 16), int(parts[1], 16))

def serialize_ecc_private_key(priv: int) -> str:
    return hex(priv)

def deserialize_ecc_private_key(s: str) -> int:
    return int(s, 16)

def serialize_encrypted(enc: dict) -> str:
    """Serialize encrypted dict to storable string"""
    epx, epy = enc['ephemeral_pub']
    ct = enc['ciphertext'].hex()
    return f"{hex(epx)}:{hex(epy)}:{ct}"

def deserialize_encrypted(s: str) -> dict:
    parts = s.split(":")
    epx = int(parts[0], 16)
    epy = int(parts[1], 16)
    ct  = bytes.fromhex(parts[2])
    return {'ephemeral_pub': (epx, epy), 'ciphertext': ct}


# --- Quick Test ---
if __name__ == '__main__':
    priv, pub = generate_ecc_keypair()
    msg = b"hello ecc"
    enc = ecc_encrypt(msg, pub)
    dec = ecc_decrypt(enc, priv)
    print("ECC Test:", dec)  