"""
Configuration settings for Secure Group Multicast & ABAC Policy Simulator
Course: Distributed Systems - Lab 10: Security Mechanisms
"""

# Server Network Configuration
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9999

# LKH Binary Tree Parameters
# Height h = 3 -> Maximum leaf capacity N = 2^h = 8 members
TREE_HEIGHT = 3
TREE_ARITY = 2  # Binary tree (d = 2)
MAX_MEMBERS = 2 ** TREE_HEIGHT  # 8 members

# Cryptography Settings
AES_KEY_SIZE = 32  # 256 bits for AES-256-GCM
GCM_NONCE_SIZE = 12  # 96 bits recommended for AES-GCM

# ABAC Policy Settings
# Permitted roles for multicast dispatch
ALLOWED_ROLES_FOR_MULTICAST = ['Publisher', 'Admin']

# Permitted operational business hours (HH:MM in 24-hour format)
OPERATIONAL_HOURS_START = '08:00'
OPERATIONAL_HOURS_END = '18:00'

# Security Clearance Levels (hierarchical)
CLEARANCE_LEVELS = {
    'Public': 1,
    'Confidential': 2,
    'Secret': 3,
    'TopSecret': 4
}

