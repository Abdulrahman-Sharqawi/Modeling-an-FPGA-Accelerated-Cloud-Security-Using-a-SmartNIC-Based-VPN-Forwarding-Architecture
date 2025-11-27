"""
===========================================================
Cloud VPN Forwarding System Simulation
===========================================================
This module simulates a secure VPN forwarding layer between
distributed virtual machines (VMs). It follows the steps:

1. Receive packet
2. CAM lookup
3. If miss → Key Establishment (Diffie–Hellman + HKDF)
4. AES Encrypt/Decrypt (simulated using SHA256-CTR)
5. Forward to next hop (peer VM)

vpn_common.py — Crypto and framing utilities
vpn_node.py   — Node logic: CAM, KeyStore, DH, UDP I/O

Run Example:
Terminal 1: python3 vpn_node.py --name A --listen 127.0.0.1:5001 --peer 127.0.0.1:5002 --vlan 100
Terminal 2: python3 vpn_node.py --name B --listen 127.0.0.1:5002 --peer 127.0.0.1:5001 --vlan 100
===========================================================
"""

from __future__ import annotations
import argparse, socket, threading, os, sys, queue, time
from typing import Dict, Tuple, Optional
from vpn_common import dh_keypair, dh_shared, hkdf_sha256, StreamCipher, pack_msg, unpack_msg, now_ms
import uuid, random

def generate_mac():
    return "02:00:%02x:%02x:%02x:%02x" % tuple(random.randint(0, 255) for _ in range(4))


# Tunnel identified by (vlan, peer_addr)
class CAM:
    def __init__(self): self.map: Dict[Tuple[int,str], str] = {}
    def lookup(self, vlan:int, peer:str) -> Optional[str]: return self.map.get((vlan, peer))
    def program(self, vlan:int, peer:str, flow_id:str): self.map[(vlan, peer)] = flow_id

class KeyStore:
    def __init__(self): self.store: Dict[str, bytes] = {}
    def get(self, flow_id:str) -> Optional[bytes]: return self.store.get(flow_id)
    def put(self, flow_id:str, key:bytes): self.store[flow_id] = key
    
class VPNNode:
    def __init__(self, name: str, listen_host: str, listen_port: int, peer_host: str, peer_port: int, vlan: int):
        self.name = name

        # --- VM Identity Attributes ---
        self.id = str(uuid.uuid4())[:8]         # Unique VM ID (short form)
        self.mac = generate_mac()               # Locally administered MAC
        self.ip = listen_host                   # Virtual IP (listen host)

        # --- Network Configuration ---
        self.listen = (listen_host, listen_port)
        self.peer = f"{peer_host}:{peer_port}"
        self.peer_tuple = (peer_host, peer_port)
        self.vlan = vlan

        # --- UDP Socket Setup ---
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(self.listen)
        self.sock.settimeout(0.5)

        # --- VPN State ---
        self.cam = CAM()
        self.ks = KeyStore()
        self.dh_priv, self.dh_pub = dh_keypair()
        self.peer_pub: Optional[int] = None

        a = f"{self.listen[0]}:{self.listen[1]}"
        b = self.peer
        self.flow_id = f"{min(a, b)}<->{max(a, b)}:VLAN{self.vlan}"

        self.established = threading.Event()
        self.outbox: "queue.Queue[bytes]" = queue.Queue()
        self.stop = False

        # --- Node Information ---
        print(f"[{self.name}] VM ID: {self.id}, MAC: {self.mac}, IP: {self.ip}")
        print(f"[{self.name}] Listening on {self.listen}, peer {self.peer}, VLAN {self.vlan}")
        print(f"[{self.name}] FlowID = {self.flow_id}\n")

    # ===== Key establishment =====
    def _maybe_establish(self):
        if self.ks.get(self.flow_id) is not None:
            return  # already have key
        # Send our DH pub
        hdr = {"type":"CTRL_DH", "vlan":self.vlan, "flow":self.flow_id, "pub":str(self.dh_pub), "ts":now_ms()}
        self.sock.sendto(pack_msg(hdr), self.peer_tuple)
        print(f"[{self.name}] → Sent CTRL_DH (pub)")

    def _derive_key_if_ready(self):
        if self.peer_pub is None: return
        if self.ks.get(self.flow_id) is not None: return
        s = dh_shared(self.dh_priv, self.peer_pub)
        key = hkdf_sha256(s, b"VPN", self.flow_id.encode(), 32)
        self.ks.put(self.flow_id, key)
        self.cam.program(self.vlan, self.peer, self.flow_id)
        self.established.set()
        print(f"[{self.name}] ✅ Session key established, CAM programmed.")

    # ===== IO threads =====
    def rx_loop(self):
        while not self.stop:
            try:
                buf, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            
            # STEP 1: Receive packet (from peer or control)
            try:
                hdr, payload = unpack_msg(buf)
            except Exception as e:
                print(f"[{self.name}] RX parse error: {e}")
                continue

            mtype = hdr.get("type")
            if mtype == "CTRL_DH":
                # ---- Key establishment control ----
                pub = int(hdr["pub"])
                first_time = self.peer_pub is None
                self.peer_pub = pub
                print(f"[{self.name}] ← Got CTRL_DH (peer pub).")

                # STEP 4: Key Establishment (if first time, reply with our pub)
                if first_time:
                    reply = {"type":"CTRL_DH","vlan":self.vlan,"flow":self.flow_id,
                             "pub":str(self.dh_pub),"ts":now_ms()}
                    self.sock.sendto(pack_msg(reply), self.peer_tuple)
                    print(f"[{self.name}] → Echoed CTRL_DH (pub).")
                self._derive_key_if_ready()

            elif mtype == "DATA":
                # STEP 2: CAM lookup (fetch key using flow_id)
                nonce = bytes.fromhex(hdr["nonce"])
                key = self.ks.get(self.flow_id)

                if key is None:
                    # STEP 3: If miss → trigger key establishment
                    print(f"[{self.name}] DATA before key; triggering DH.")
                    self._maybe_establish()
                    continue

                # STEP 5: AES Encrypt/Decrypt (here decrypt)
                pt = StreamCipher(key, nonce).decrypt(payload)
                print(f"[{self.name}] ← DATA: {pt.decode(errors='ignore')}")

                # STEP 6: Forward to next hop (in this demo, the next hop is the VM itself)
                # In a multi-hop version, this would send to the next VPN gateway.
            else:
                print(f"[{self.name}] ← Unknown msg type: {mtype}")

    def tx_loop(self):
        while not self.stop:
            try:
                data = self.outbox.get(timeout=0.5)
            except queue.Empty:
                continue

            # STEP 2: CAM lookup before sending
            if self.ks.get(self.flow_id) is None:
                # STEP 3: If miss → start key establishment
                self._maybe_establish()
                self.established.wait(timeout=5.0)

            key = self.ks.get(self.flow_id)
            if key is None:
                print(f"[{self.name}] ❌ Key not established; dropping message.")
                continue

            # STEP 5: AES Encrypt/Decrypt (here encrypt)
            nonce = os.urandom(12)
            ct = StreamCipher(key, nonce).encrypt(data)

            hdr = {"type":"DATA","vlan":self.vlan,"flow":self.flow_id,
                   "nonce":nonce.hex(),"ts":now_ms()}

            # STEP 6: Forward to next hop (send encrypted packet over UDP to peer)
            self.sock.sendto(pack_msg(hdr, ct), self.peer_tuple)
            print(f"[{self.name}] → DATA sent.")

    def stdin_loop(self):
        print(f"[{self.name}] Type to send over VPN. Ctrl+C to exit.")
        while not self.stop:
            try:
                line = sys.stdin.readline()
                if not line:
                    time.sleep(0.2); continue
                msg = line.rstrip("\n").encode()
                self.outbox.put(msg)
            except KeyboardInterrupt:
                break

    def run(self):
        rx = threading.Thread(target=self.rx_loop, daemon=True)
        tx = threading.Thread(target=self.tx_loop, daemon=True)
        rx.start(); tx.start()
      
        try:
            self.stdin_loop()
        finally:
            self.stop = True
            self.sock.close()
            rx.join(timeout=1.0)
            tx.join(timeout=1.0)

def parse_hostport(s: str):
    host, port = s.split(":")
    return host, int(port)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Distributed VPN Forwarder (UDP) with auto-DH + CAM")
    ap.add_argument("--name", required=True, help="node name (e.g., A or B)")
    ap.add_argument("--listen", required=True, help="host:port to bind")
    ap.add_argument("--peer", required=True, help="host:port of peer")
    ap.add_argument("--vlan", type=int, default=100, help="VLAN tag / tunnel ID")
    args = ap.parse_args()

    lh, lp = parse_hostport(args.listen)
    ph, pp = parse_hostport(args.peer)

    node = VPNNode(args.name, lh, lp, ph, pp, args.vlan)
    node.run()
    
