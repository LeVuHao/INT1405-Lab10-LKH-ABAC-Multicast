"""
Group Client Node with LKH Key Holding & AES-256-GCM Decryption
Course: Distributed Systems - Lab 10: Security Mechanisms

Features:
- Connects to Key Server via TCP socket or in-memory channel
- Stores local key array (Leaf Key + Path KEKs + Root Group Key)
- Receives dynamic LKH Rekey messages and updates keys in O(log N)
- Decrypts and authenticates AES-256-GCM multicast messages
- Supports sending multicast under ABAC policy evaluation
"""

import socket
import threading
import sys
import argparse
from datetime import datetime
from cryptography.exceptions import InvalidTag

import config
import crypto_utils
from net_protocol import BaseConnection, SocketConnection, ChannelHub

class GroupClient:
    def __init__(self,
                 client_id: str,
                 role: str = "Subscriber",
                 clearance: str = "Public",
                 department: str = "General",
                 host: str = config.SERVER_HOST,
                 port: int = config.SERVER_PORT,
                 transport: str = "auto"):
        self.client_id = client_id
        self.role = role
        self.clearance = clearance
        self.department = department
        self.host = host
        self.port = port
        self.transport = transport

        self.conn = None
        self.leaf_id = None
        # local_keys: {node_id (int): key_bytes}
        self.local_keys = {}
        self.running = False
        self.listener_thread = None

        # Received messages log for verification
        self.received_messages = []
        self.rekey_history = []
        self.last_error = None
        self.response_events = {}
        self.pending_responses = {}

    def log(self, message: str):
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] [{self.client_id}] {message}", flush=True)

    def connect(self):
        """Connect to Key Server via TCP socket or in-memory channel."""
        if self.transport in ["socket", "auto"]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect((self.host, self.port))
                self.conn = SocketConnection(s)
            except (PermissionError, ConnectionRefusedError, OSError):
                if self.transport == "auto":
                    self.conn = ChannelHub.get_instance().connect_simulated_client(self.client_id)
                else:
                    raise
        elif self.transport in ["sim", "queue"]:
            self.conn = ChannelHub.get_instance().connect_simulated_client(self.client_id)

        self.running = True
        self.listener_thread = threading.Thread(target=self._listener_loop, daemon=True)
        self.listener_thread.start()

    def join(self) -> bool:
        """Send JOIN request to Key Server and receive initial path keys."""
        if not self.conn:
            self.connect()

        req = {
            "action": "JOIN",
            "client_id": self.client_id,
            "role": self.role,
            "clearance": self.clearance,
            "department": self.department
        }
        
        event = threading.Event()
        self.response_events["JOIN_RESPONSE"] = event
        self.conn.send(req)
        
        if event.wait(timeout=5.0):
            res = self.pending_responses.pop("JOIN_RESPONSE", {})
            if res.get("status") == "SUCCESS":
                self.leaf_id = res.get("leaf_id")
                path_keys = res.get("path_keys", {})
                self.local_keys = {int(nid): bytes.fromhex(khex) for nid, khex in path_keys.items()}
                root_fp = self.get_root_key_fingerprint()
                self.log(f"Successfully joined group at leaf {self.leaf_id}. Holding {len(self.local_keys)} keys. Root K_0: {root_fp}")
                return True
            else:
                self.last_error = res.get("message")
                self.log(f"Join failed: {self.last_error}")
                return False
        else:
            self.log("Join timed out waiting for server response.")
            return False

    def send_multicast(self, topic: str, payload: str, simulated_time: str = None, classification: str = "Public") -> tuple[bool, str]:
        """Send request to publish a multicast payload."""
        req = {
            "action": "MULTICAST",
            "client_id": self.client_id,
            "role": self.role,
            "topic": topic,
            "payload": payload,
            "time": simulated_time,
            "classification": classification
        }

        event = threading.Event()
        self.response_events["MULTICAST_RESPONSE"] = event
        self.conn.send(req)

        if event.wait(timeout=5.0):
            res = self.pending_responses.pop("MULTICAST_RESPONSE", {})
            status = res.get("status")
            if status == "SUCCESS":
                return True, res.get("message", "Dispatched")
            else:
                reason = res.get("reason", "Multicast rejected by policy")
                return False, reason
        else:
            return False, "Multicast request timed out"

    def leave(self) -> bool:
        """Send LEAVE request to Key Server."""
        if not self.conn:
            return False

        req = {
            "action": "LEAVE",
            "client_id": self.client_id
        }

        event = threading.Event()
        self.response_events["LEAVE_RESPONSE"] = event
        self.conn.send(req)

        if event.wait(timeout=5.0):
            res = self.pending_responses.pop("LEAVE_RESPONSE", {})
            if res.get("status") == "SUCCESS":
                self.local_keys.clear()
                self.leaf_id = None
                self.log("Successfully left the group. Local keys revoked.")
                return True
            else:
                self.log(f"Leave error: {res.get('message')}")
                return False
        return False

    def disconnect(self):
        """Close client connection."""
        self.running = False
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass
        self.conn = None

    def get_root_key(self) -> bytes:
        """Return the current held Root Group Key (Node 0)."""
        return self.local_keys.get(0)

    def get_root_key_fingerprint(self) -> str:
        root_k = self.get_root_key()
        return crypto_utils.key_to_fingerprint(root_k) if root_k else "NO_ROOT_KEY"

    def _listener_loop(self):
        while self.running:
            try:
                msg = self.conn.recv()
                if not msg:
                    break

                action = msg.get("action")

                if action in ["JOIN_RESPONSE", "MULTICAST_RESPONSE", "LEAVE_RESPONSE"]:
                    self.pending_responses[action] = msg
                    if action in self.response_events:
                        self.response_events[action].set()

                elif action == "LKH_REKEY":
                    self._handle_rekey(msg)

                elif action == "MULTICAST_DATA":
                    self._handle_multicast_data(msg)

            except Exception:
                if not self.running:
                    break

    def _handle_rekey(self, msg: dict):
        event_type = msg.get("event")
        rekey_blocks = msg.get("rekey_blocks", [])
        old_root_fp = self.get_root_key_fingerprint()

        # Iteratively decrypt new keys using locally held keys
        updated_any = True
        decrypted_count = 0
        while updated_any:
            updated_any = False
            for block in rekey_blocks:
                enc_by = block["enc_by_node_id"]
                target = block["target_node_id"]

                # Check if we hold the key that encrypted this block
                if enc_by in self.local_keys:
                    try:
                        kek = self.local_keys[enc_by]
                        decrypted_key = crypto_utils.decrypt_key_block(kek, block)
                        if target not in self.local_keys or self.local_keys[target] != decrypted_key:
                            self.local_keys[target] = decrypted_key
                            updated_any = True
                            decrypted_count += 1
                    except Exception:
                        pass

        new_root_fp = self.get_root_key_fingerprint()
        self.rekey_history.append({
            "event": event_type,
            "blocks_received": len(rekey_blocks),
            "keys_updated": decrypted_count,
            "new_root_fingerprint": new_root_fp
        })

        if new_root_fp != old_root_fp and 0 in self.local_keys:
            self.log(f"Received Rekey Msg -> Updated Path Keys to Root Key K_0_New ({new_root_fp}).")

    def _handle_multicast_data(self, msg: dict):
        topic = msg.get("topic")
        sender_id = msg.get("sender_id")
        nonce = msg.get("nonce")
        ciphertext = msg.get("ciphertext")

        root_key = self.get_root_key()
        if not root_key:
            self.log("Decryption FAILED! No active root key held.")
            return

        try:
            plaintext_bytes = crypto_utils.decrypt_aes_gcm(
                root_key,
                nonce,
                ciphertext,
                associated_data=topic.encode('utf-8')
            )
            plaintext = plaintext_bytes.decode('utf-8')
            self.log(f"Successfully decrypted multicast [{topic}] from {sender_id}: '{plaintext}' (Authenticated via AES-256-GCM tag)")
            self.received_messages.append({
                "sender_id": sender_id,
                "topic": topic,
                "payload": plaintext,
                "timestamp": msg.get("timestamp")
            })
        except InvalidTag:
            self.log(f"Decryption FAILED! Authentication tag invalid or key revoked (Backward Secrecy enforced).")
        except Exception as e:
            self.log(f"Decryption error: {e}")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="LKH Group Client Node")
    parser.add_argument("--id", required=True, help="Client ID (e.g. CLIENT_1)")
    parser.add_argument("--role", default="Subscriber", choices=["Publisher", "Subscriber", "Admin"])
    parser.add_argument("--clearance", default="Public", choices=["Public", "Confidential", "Secret", "TopSecret"])
    parser.add_argument("--transport", default="socket", choices=["socket", "sim", "auto"])
    args = parser.parse_args()

    client = GroupClient(client_id=args.id, role=args.role, clearance=args.clearance, transport=args.transport)
    print(f"Starting {client.client_id} with role '{client.role}'...")
    if client.join():
        print(f"{client.client_id} ready. Type 'send <topic> <message>' or 'leave'. Press Ctrl+C to exit.")
        try:
            while True:
                line = sys.stdin.readline()
                if not line:
                    break
                line = line.strip()
                if line.startswith("send "):
                    parts = line.split(" ", 2)
                    topic = parts[1] if len(parts) > 1 else "ANNOUNCEMENT"
                    payload = parts[2] if len(parts) > 2 else "Hello from " + client.client_id
                    ok, reason = client.send_multicast(topic, payload)
                    print(f"Send status: {ok} ({reason})")
                elif line == "leave":
                    client.leave()
                    break
        except KeyboardInterrupt:
            client.leave()
        finally:
            client.disconnect()
