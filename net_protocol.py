"""
Network & Transport Protocol Helper
Course: Distributed Systems - Lab 10: Security Mechanisms

Supports:
1. SocketConnection: Real TCP sockets with length-prefixed JSON framing.
2. QueueConnection: In-memory bidirectional queue channel with JSON serialization.
   Enables 100% reliable simulation without network firewall/port binding restrictions.
"""

import struct
import json
import socket
import queue
from abc import ABC, abstractmethod

class BaseConnection(ABC):
    @abstractmethod
    def send(self, data: dict):
        pass

    @abstractmethod
    def recv(self, timeout: float = None) -> dict:
        pass

    @abstractmethod
    def close(self):
        pass

    @abstractmethod
    def get_peer_name(self) -> str:
        pass

class SocketConnection(BaseConnection):
    """Real TCP socket connection with 4-byte big-endian length prefix."""
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.closed = False

    def send(self, data: dict):
        if self.closed or not self.sock:
            return
        payload = json.dumps(data).encode('utf-8')
        header = struct.pack('!I', len(payload))
        self.sock.sendall(header + payload)

    def recv(self, timeout: float = None) -> dict:
        if self.closed or not self.sock:
            return None
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            header = self.sock.recv(4)
            if not header or len(header) < 4:
                return None
            length = struct.unpack('!I', header)[0]
            chunks = []
            bytes_recd = 0
            while bytes_recd < length:
                chunk = self.sock.recv(min(length - bytes_recd, 4096))
                if not chunk:
                    return None
                chunks.append(chunk)
                bytes_recd += len(chunk)
            payload = b''.join(chunks)
            return json.loads(payload.decode('utf-8'))
        except socket.timeout:
            return None
        except Exception:
            return None

    def close(self):
        self.closed = True
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def get_peer_name(self) -> str:
        try:
            if self.sock:
                return f"{self.sock.getpeername()[0]}:{self.sock.getpeername()[1]}"
        except Exception:
            pass
        return "127.0.0.1:TCP"

class QueueConnection(BaseConnection):
    """In-memory full duplex connection simulating socket framing."""
    def __init__(self, in_queue: queue.Queue, out_queue: queue.Queue, peer_name: str = "127.0.0.1:MEM"):
        self.in_queue = in_queue
        self.out_queue = out_queue
        self.peer_name = peer_name
        self.closed = False

    def send(self, data: dict):
        if self.closed:
            return
        # Force JSON serialization/deserialization roundtrip to ensure parity with TCP
        serialized = json.loads(json.dumps(data))
        self.out_queue.put(serialized)

    def recv(self, timeout: float = None) -> dict:
        if self.closed:
            return None
        try:
            item = self.in_queue.get(timeout=timeout)
            if item is None:  # Sentinel for connection close
                self.closed = True
                return None
            return item
        except queue.Empty:
            return None

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.out_queue.put(None)
            except Exception:
                pass

    def get_peer_name(self) -> str:
        return self.peer_name

def create_queue_connection_pair(client_name: str = "Client") -> tuple[QueueConnection, QueueConnection]:
    """Returns (server_side_connection, client_side_connection)."""
    q_to_client = queue.Queue()
    q_to_server = queue.Queue()
    server_conn = QueueConnection(in_queue=q_to_server, out_queue=q_to_client, peer_name=f"sim://{client_name}")
    client_conn = QueueConnection(in_queue=q_to_client, out_queue=q_to_server, peer_name="sim://KeyServer")
    return server_conn, client_conn

# Global Channel Hub for in-memory simulated connection registration
class ChannelHub:
    _instance = None
    def __init__(self):
        self.server = None

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = ChannelHub()
        return cls._instance

    def register_server(self, server):
        self.server = server

    def unregister_server(self):
        self.server = None

    def connect_simulated_client(self, client_id: str):
        if not self.server:
            raise ConnectionRefusedError("No KeyServer registered in ChannelHub!")
        server_conn, client_conn = create_queue_connection_pair(client_id)
        # Notify server of new client connection
        self.server.accept_queue_connection(server_conn)
        return client_conn
