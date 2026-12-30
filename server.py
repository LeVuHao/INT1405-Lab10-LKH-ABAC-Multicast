"""
Key Server & Group Controller with LKH Tree & ABAC Policy Engine
Course: Distributed Systems - Lab 10: Security Mechanisms

Features:
- In-memory LKH Binary Tree management (h=3, N=8)
- Dynamic Member Join & Leave Rekeying
- ABAC Policy Evaluation for Multicast Requests
- AES-256-GCM Root Group Key Payload Encryption
- Dual Transport: TCP Socket API + In-Memory Queue Transport
"""

import socket
import threading
import sys
import os
from datetime import datetime

import config
import crypto_utils
from lkh_tree import LKHTree
from abac_engine import ABACPolicyEngine
import net_protocol
from net_protocol import SocketConnection, BaseConnection, ChannelHub

class KeyServer:
    def __init__(self,
                 host: str = config.SERVER_HOST,
                 port: int = config.SERVER_PORT,
                 enable_socket: bool = True):
        self.host = host
        self.port = port
        self.enable_socket = enable_socket
        self.lkh_tree = LKHTree(height=config.TREE_HEIGHT, arity=config.TREE_ARITY)
        self.abac_engine = ABACPolicyEngine()
        
        # client_id -> {'conn': BaseConnection, 'leaf_id': int, 'role': str, 'clearance': str, 'department': str}
        self.clients = {}
        self.lock = threading.RLock()
        self.server_sock = None
        self.running = False

    def log(self, prefix: str, message: str):
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] [{prefix}] {message}", flush=True)

    def start(self, blocking: bool = False):
        self.running = True
        ChannelHub.get_instance().register_server(self)

        self.log("KEY_SERVER", f"LKH Binary Tree Initialized (N={self.lkh_tree.num_leaves} Members, Height h={self.lkh_tree.height}).")
        self.log("KEY_SERVER", f"Initial Root Group Key K_0 Fingerprint: {self.lkh_tree.nodes[0].fingerprint}")

        if self.enable_socket:
            try:
                self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.server_sock.bind((self.host, self.port))
                self.server_sock.listen(10)
                self.log("KEY_SERVER", f"Listening on TCP {self.host}:{self.port}...")

                if blocking:
                    self._accept_loop()
                else:
                    accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
                    accept_thread.start()
            except Exception as e:
                self.log("KEY_SERVER", f"Socket bind skipped ({e}). In-memory simulation channel active.")
        else:
            self.log("KEY_SERVER", "Running in pure In-Memory Queue Transport mode.")
            if blocking:
                try:
                    while self.running:
                        threading.Event().wait(1.0)
                except KeyboardInterrupt:
                    self.stop()

    def accept_queue_connection(self, conn: BaseConnection):
        """Accept an in-memory queue connection."""
        t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
        t.start()

    def _accept_loop(self):
        while self.running:
            try:
                client_sock, client_addr = self.server_sock.accept()
                conn = SocketConnection(client_sock)
                t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
                t.start()
            except Exception:
                if not self.running:
                    break

    def stop(self):
        self.running = False
        ChannelHub.get_instance().unregister_server()
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
        with self.lock:
            for cid, cinfo in list(self.clients.items()):
                try:
                    cinfo['conn'].close()
                except Exception:
                    pass
            self.clients.clear()
        self.log("KEY_SERVER", "Server stopped.")

    def _broadcast_to_clients(self, message: dict, exclude_client_id: str = None):
        """Broadcast JSON message to active connected clients."""
        with self.lock:
            for cid, cinfo in list(self.clients.items()):
                if cid == exclude_client_id:
                    continue
                try:
                    cinfo['conn'].send(message)
                except Exception as e:
                    self.log("KEY_SERVER", f"Failed to send broadcast to {cid}: {e}")

    def _handle_client(self, conn: BaseConnection):
        current_client_id = None
        try:
            while self.running:
                req = conn.recv()
                if not req:
                    break

                action = req.get("action", "").upper()

                if action == "JOIN":
                    current_client_id = self._handle_join(conn, req)
                elif action == "MULTICAST":
                    self._handle_multicast(conn, req)
                elif action == "LEAVE":
                    self._handle_leave(conn, req)
                    current_client_id = None
                elif action == "STATUS":
                    self._handle_status(conn)
                else:
                    conn.send({"status": "ERROR", "message": f"Unknown action: {action}"})

        except Exception as e:
            self.log("KEY_SERVER", f"Connection error with client {current_client_id}: {e}")
        finally:
            if current_client_id and self.running:
                with self.lock:
                    if current_client_id in self.clients:
                        self.log("KEY_SERVER", f"Client {current_client_id} disconnected abruptly. Triggering backward secrecy rekey...")
                        try:
                            _, leave_rekey_blocks = self.lkh_tree.leave_member(current_client_id)
                            del self.clients[current_client_id]
                            if self.clients and leave_rekey_blocks:
                                rekey_msg = {
                                    "action": "LKH_REKEY",
                                    "event": "LEAVE",
                                    "leaving_client": current_client_id,
                                    "rekey_blocks": leave_rekey_blocks,
                                    "new_root_fingerprint": self.lkh_tree.nodes[0].fingerprint,
                                }
                                self._broadcast_to_clients(rekey_msg)
                        except Exception:
                            self.clients.pop(current_client_id, None)
            try:
                conn.close()
            except Exception:
                pass

    def _handle_join(self, conn: BaseConnection, req: dict) -> str:
        client_id = req.get("client_id")
        role = req.get("role", "Subscriber")
        clearance = req.get("clearance", "Public")
        department = req.get("department", "General")

        with self.lock:
            if client_id in self.clients:
                conn.send({
                    "status": "ERROR",
                    "message": f"Client ID '{client_id}' is already connected."
                })
                return None

            try:
                leaf_id, path_keys, join_rekey_blocks = self.lkh_tree.join_member(client_id)
            except ValueError as e:
                conn.send({"status": "ERROR", "message": str(e)})
                return None

            # Register client
            self.clients[client_id] = {
                'conn': conn,
                'leaf_id': leaf_id,
                'role': role,
                'clearance': clearance,
                'department': department
            }

            self.log(client_id, f"Joining Group... LKH Rekey Sent: {len(join_rekey_blocks)} Encrypted Blocks.")
            self.log("KEY_SERVER", f"Assigned {client_id} to Leaf Node {leaf_id}. Updated Root Key K_0: {self.lkh_tree.nodes[0].fingerprint}")

            # Send unicast response to the new member with its path keys
            hex_path_keys = {str(nid): key.hex() for nid, key in path_keys.items()}
            conn.send({
                "status": "SUCCESS",
                "action": "JOIN_RESPONSE",
                "client_id": client_id,
                "leaf_id": leaf_id,
                "path_keys": hex_path_keys,
                "root_fingerprint": self.lkh_tree.nodes[0].fingerprint
            })

            # Broadcast join rekey message to existing group members
            if len(self.clients) > 1 and join_rekey_blocks:
                rekey_msg = {
                    "action": "LKH_REKEY",
                    "event": "JOIN",
                    "joining_client": client_id,
                    "rekey_blocks": join_rekey_blocks,
                    "new_root_fingerprint": self.lkh_tree.nodes[0].fingerprint
                }
                self._broadcast_to_clients(rekey_msg, exclude_client_id=client_id)

            return client_id

    def _handle_multicast(self, conn: BaseConnection, req: dict):
        client_id = req.get("client_id")
        topic = req.get("topic", "GENERAL")
        payload = req.get("payload", "")
        time_override = req.get("time")
        classification = req.get("classification", "Public")

        client_info = self.clients.get(client_id, {})
        subject = {
            "id": client_id,
            "role": client_info.get("role", req.get("role", "Guest")),
            "clearance": client_info.get("clearance", req.get("clearance", "Public")),
            "department": client_info.get("department", "General")
        }
        resource = {
            "topic": topic,
            "classification": classification
        }
        environment = {
            "time": time_override or datetime.now().strftime("%H:%M"),
            "ip": conn.get_peer_name()
        }

        # ABAC Policy Evaluation
        passed, reason = self.abac_engine.evaluate(subject, "multicast", resource, environment)

        if not passed:
            self.log("ABAC_ENGINE", f"Policy Evaluation DENIED for {client_id}: {reason}")
            conn.send({
                "status": "DENIED",
                "action": "MULTICAST_RESPONSE",
                "reason": reason
            })
            return

        self.log("ABAC_ENGINE", f"Policy Evaluation PASSED -> Multicast Delivered.")

        # Encrypt Multicast Payload with current Root Key K_0 using AES-256-GCM
        root_key = self.lkh_tree.get_root_key()
        root_fp = self.lkh_tree.nodes[0].fingerprint
        self.log("KEY_SERVER", f"Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 ({root_fp}).")

        enc_result = crypto_utils.encrypt_aes_gcm(
            root_key,
            payload.encode('utf-8'),
            associated_data=topic.encode('utf-8')
        )

        # Broadcast encrypted payload to all active members
        multicast_msg = {
            "action": "MULTICAST_DATA",
            "sender_id": client_id,
            "topic": topic,
            "classification": classification,
            "nonce": enc_result["nonce"],
            "ciphertext": enc_result["ciphertext"],
            "key_fingerprint": root_fp,
            "timestamp": datetime.now().isoformat()
        }
        self._broadcast_to_clients(multicast_msg)

        # Confirm to sender
        conn.send({
            "status": "SUCCESS",
            "action": "MULTICAST_RESPONSE",
            "message": "Multicast delivered successfully."
        })

    def _handle_leave(self, conn: BaseConnection, req: dict):
        client_id = req.get("client_id")
        self.log(client_id, "Leaving Group... Executing Backward Secrecy Rekey.")

        with self.lock:
            if client_id not in self.clients:
                conn.send({"status": "ERROR", "message": "Client is not in the group."})
                return

            revoked_leaf, leave_rekey_blocks = self.lkh_tree.leave_member(client_id)
            del self.clients[client_id]

            self.log("KEY_SERVER", f"Generated {len(leave_rekey_blocks)} Rekey Blocks (d*h = {self.lkh_tree.arity}*{self.lkh_tree.height}). Revoked {client_id}.")
            self.log("KEY_SERVER", f"New Root Group Key K_0 Fingerprint: {self.lkh_tree.nodes[0].fingerprint}")

            # Send leave confirmation to departing member
            conn.send({
                "status": "SUCCESS",
                "action": "LEAVE_RESPONSE",
                "client_id": client_id,
                "message": f"Successfully revoked {client_id}."
            })

            # Broadcast backward secrecy rekey to remaining members
            if self.clients and leave_rekey_blocks:
                rekey_msg = {
                    "action": "LKH_REKEY",
                    "event": "LEAVE",
                    "leaving_client": client_id,
                    "rekey_blocks": leave_rekey_blocks,
                    "new_root_fingerprint": self.lkh_tree.nodes[0].fingerprint
                }
                self._broadcast_to_clients(rekey_msg)

    def _handle_status(self, conn: BaseConnection):
        with self.lock:
            members = {cid: cinfo['leaf_id'] for cid, cinfo in self.clients.items()}
            status_data = {
                "status": "SUCCESS",
                "active_members": members,
                "root_key_fingerprint": self.lkh_tree.nodes[0].fingerprint,
                "tree_height": self.lkh_tree.height,
                "total_nodes": self.lkh_tree.total_nodes
            }
            conn.send(status_data)

if __name__ == '__main__':
    print("=" * 65)
    print(" LKH SECURE GROUP MULTICAST & ABAC KEY SERVER")
    print("=" * 65)
    server = KeyServer()
    try:
        server.start(blocking=True)
    except KeyboardInterrupt:
        print("\nStopping server...")
        server.stop()
