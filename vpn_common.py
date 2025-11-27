# ------------------- HKDF (Key Derivation) -------------------
# ------------------- Stream Cipher (SHA256-CTR) --------------
# ------------------- Diffie-Hellman (RFC3526 Group 14) -------
# ------------------- Message Framing --------------------------

from __future__ import annotations
import hashlib, hmac, secrets, json, struct, time
from typing import Tuple

# ===== HKDF (HMAC-SHA256) =====
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00"*32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]

# ===== Simple stream cipher (SHA256-CTR-like). Replace with AES-CTR in prod. =====
class StreamCipher:
    def __init__(self, key: bytes, nonce: bytes):
        self.key = key
        self.nonce = nonce

    def _keystream(self, n: int) -> bytes:
        out = b""
        ctr = 0
        while len(out) < n:
            block = hashlib.sha256(self.key + self.nonce + ctr.to_bytes(8, 'big')).digest()
            out += block
            ctr += 1
        return out[:n]
    
    def encrypt(self, data: bytes) -> bytes:
        ks = self._keystream(len(data))
        return bytes(a ^ b for a,b in zip(data, ks))
    
    def decrypt(self, data: bytes) -> bytes:
        return self.encrypt(data)

# ===== Classic DH (RFC3526 group 14) =====
RFC3526_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
RFC3526_G = 2

def dh_keypair() -> Tuple[int, int]:
    priv = secrets.randbits(256)
    pub  = pow(RFC3526_G, priv, RFC3526_P)
    return priv, pub

def dh_shared(priv: int, peer_pub: int) -> bytes:
    s = pow(peer_pub, priv, RFC3526_P)
    return s.to_bytes((s.bit_length()+7)//8, "big")

# ===== Framing =====
# JSON header + binary payload: [4B len][json][payload]
def pack_msg(header: dict, payload: bytes=b"") -> bytes:
    j = json.dumps(header, separators=(",",":")).encode()
    return struct.pack("!I", len(j)) + j + payload

def unpack_msg(buf: bytes) -> Tuple[dict, bytes]:
    if len(buf) < 4:
        raise ValueError("frame too short")
    n = struct.unpack("!I", buf[:4])[0]
    j = buf[4:4+n]
    payload = buf[4+n:]
    hdr = json.loads(j.decode())
    return hdr, payload

def now_ms() -> int:
    return int(time.time()*1000)
