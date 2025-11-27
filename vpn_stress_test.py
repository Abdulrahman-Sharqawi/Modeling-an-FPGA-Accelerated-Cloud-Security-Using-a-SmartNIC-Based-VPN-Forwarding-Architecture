"""
===========================================================
Cloud VPN Stress Test (Verbose Mode)
===========================================================
Simulates 1000 virtual VPN nodes communicating randomly
for ~10 seconds using in-memory crypto operations:
- Diffie–Hellman key exchange
- HKDF key derivation
- SHA256-based stream cipher (for encryption/decryption)

This version prints each key establishment, occasional
message send logs, and a performance summary at the end.
===========================================================
"""

import random, time, secrets
from vpn_common import dh_keypair, dh_shared, hkdf_sha256, StreamCipher


# ---------- Basic CAM + KeyStore ----------
class CAM:
    def __init__(self):
        self.map = {}
    def lookup(self, vlan, peer):
        return self.map.get((vlan, peer))
    def program(self, vlan, peer, fid):
        self.map[(vlan, peer)] = fid


class KeyStore:
    def __init__(self):
        self.store = {}
    def get(self, fid):
        return self.store.get(fid)
    def put(self, fid, key):
        self.store[fid] = key


# ---------- Virtual VPN Node ----------
class VirtualNode:
    """Simulated VPN node with DH keypair, CAM, and KeyStore."""
    def __init__(self, name):
        self.name = name
        self.dh_priv, self.dh_pub = dh_keypair()
        self.cam = CAM()
        self.ks = KeyStore()
        self.vlan = 100

    def flow_id(self, peer_name):
        return f"{min(self.name, peer_name)}<->{max(self.name, peer_name)}:VLAN{self.vlan}"

    def ensure_key(self, peer):
        """Simulate DH+HKDF key establishment if needed."""
        fid = self.flow_id(peer.name)
        key = self.ks.get(fid)
        if key:  # CAM HIT
            print(f"[CAM HIT] {self.name} ↔ {peer.name} using {fid}")
            return key

        # CAM MISS → establish key
        print(f"[CAM MISS] {self.name} ↔ {peer.name} → Establishing new key...")
        s1 = dh_shared(self.dh_priv, peer.dh_pub)
        s2 = dh_shared(peer.dh_priv, self.dh_pub)
        assert s1 == s2
        key = hkdf_sha256(s1, b"VPN", fid.encode(), 32)
        self.ks.put(fid, key)
        self.cam.program(self.vlan, peer.name, fid)
        peer.ks.put(fid, key)
        peer.cam.program(peer.vlan, self.name, fid)
        print(f"[KEY ESTABLISHED] {self.name} ↔ {peer.name} | FlowID: {fid}")
        return key

    def send(self, peer, msg: bytes, count: int):
        """Simulate sending an encrypted packet to a peer."""
        key = self.ensure_key(peer)
        nonce = secrets.token_bytes(12)
        ct = StreamCipher(key, nonce).encrypt(msg)
        pt = StreamCipher(key, nonce).decrypt(ct)
        assert pt == msg
        if count % 100 == 0:
            print(f"[SEND] {self.name} → {peer.name} | Msg: {msg.decode()} | Nonce: {nonce.hex()[:8]}...")


# ---------- Stress Test ----------
def run_stress_test(n_nodes=10, duration=10):
    print(f"Initializing {n_nodes} virtual nodes...")
    nodes = [VirtualNode(f"Node-{i}") for i in range(n_nodes)]
    print("All nodes initialized with DH keypairs.\n")

    t0 = time.time()
    total_msgs = 0
    total_keys = 0

    while time.time() - t0 < duration:
        a, b = random.sample(nodes, 2)
        msg = f"Hello from {a.name} to {b.name}".encode()
        pre_keys = len(a.ks.store)
        a.send(b, msg, total_msgs)
        post_keys = len(a.ks.store)
        if post_keys > pre_keys:
            total_keys += 1
        total_msgs += 1

        if total_msgs % 10000 == 0:
            print(f"{total_msgs} messages processed...")

    total_time = time.time() - t0
    print("\n==================== Summary ====================")
    print(f"Total Time: {total_time:.6f} seconds")
    print(f"Total Messages Sent: {total_msgs}")
    print(f"New Keys Established: {total_keys}")
    print(f"Average Rate: {total_msgs/total_time:.1f} msg/sec")
    print(f"Average Key Rate: {total_keys/total_time:.1f} keys/sec")
    print("=================================================")


if __name__ == "__main__":
    run_stress_test()
