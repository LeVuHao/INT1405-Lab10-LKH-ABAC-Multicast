"""
Cryptographic Utilities for AES-256-GCM and Key Management
Course: Distributed Systems - Lab 10: Security Mechanisms
"""

import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import config

def generate_aes_key(bit_length: int = 256) -> bytes:
    """Generate a cryptographically secure random AES key (default 256-bit = 32 bytes)."""
    return AESGCM.generate_key(bit_length=bit_length)

def key_to_fingerprint(key: bytes) -> str:
    """Return a short readable fingerprint (first 8 hex chars of SHA-256) for logging."""
    if not key:
        return "EMPTY_KEY"
    return hashlib.sha256(key).hexdigest()[:8].upper()

def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: bytes = None) -> dict:
    """
    Encrypt plaintext using AES-256-GCM.
    Returns dictionary with hex-encoded nonce and combined (ciphertext + tag).
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(config.GCM_NONCE_SIZE)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data)
    return {
        'nonce': nonce.hex(),
        'ciphertext': ciphertext_with_tag.hex()
    }

def decrypt_aes_gcm(key: bytes, nonce_hex: str, ciphertext_hex: str, associated_data: bytes = None) -> bytes:
    """
    Decrypt and authenticate AES-256-GCM payload.
    Raises InvalidTag if ciphertext or tag was tampered with or if key is invalid.
    """
    aesgcm = AESGCM(key)
    nonce = bytes.fromhex(nonce_hex)
    ciphertext_with_tag = bytes.fromhex(ciphertext_hex)
    return aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data)

def encrypt_key_block(kek: bytes, key_to_encrypt: bytes, target_node_id: int, enc_by_node_id: int) -> dict:
    """
    Package an encrypted key update (KEK rekey block) for LKH distribution.
    - target_node_id: ID of the node whose key is being updated (e.g., ancestor node or root).
    - enc_by_node_id: ID of the child/existing node whose key was used to encrypt this block.
    """
    encrypted_pkg = encrypt_aes_gcm(kek, key_to_encrypt, associated_data=str(target_node_id).encode())
    return {
        'target_node_id': target_node_id,
        'enc_by_node_id': enc_by_node_id,
        'nonce': encrypted_pkg['nonce'],
        'ciphertext': encrypted_pkg['ciphertext'],
        'key_fingerprint': key_to_fingerprint(key_to_encrypt)
    }

def decrypt_key_block(held_key: bytes, block: dict) -> bytes:
    """
    Decrypt a rekey block using a held key.
    Returns decrypted key bytes or raises InvalidTag if decryption fails.
    """
    return decrypt_aes_gcm(
        held_key,
        block['nonce'],
        block['ciphertext'],
        associated_data=str(block['target_node_id']).encode()
    )

