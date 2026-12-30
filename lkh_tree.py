"""
Logical Key Hierarchy (LKH) Binary Tree Implementation
Course: Distributed Systems - Lab 10: Security Mechanisms

Implements:
- Complete Binary Key Tree of height h (Capacity N = 2^h)
- O(log N) Rekeying for Member Join (h blocks, Forward Secrecy)
- O(log N) Rekeying for Member Leave (d * h blocks, Backward Secrecy)
- Path key management & ASCII tree visualization
"""

import config
import crypto_utils

class LKHNode:
    """Represents a node in the LKH Key Tree."""
    def __init__(self, node_id: int, is_leaf: bool = False):
        self.node_id = node_id
        self.is_leaf = is_leaf
        self.member_id = None       # None if vacant or internal node
        self.key = crypto_utils.generate_aes_key()  # 256-bit AES key

    @property
    def fingerprint(self) -> str:
        return crypto_utils.key_to_fingerprint(self.key)

class LKHTree:
    """
    Logical Key Hierarchy (LKH) Binary Tree Controller.
    Height h = 3, Arity d = 2 -> 8 leaves (members 0..7), 15 nodes total.
    """
    def __init__(self, height: int = config.TREE_HEIGHT, arity: int = config.TREE_ARITY):
        self.height = height
        self.arity = arity
        self.num_leaves = arity ** height
        self.total_nodes = (arity ** (height + 1) - 1) // (arity - 1)
        self.first_leaf_id = self.total_nodes - self.num_leaves

        # Initialize all tree nodes
        self.nodes = {}
        for nid in range(self.total_nodes):
            is_leaf = nid >= self.first_leaf_id
            self.nodes[nid] = LKHNode(node_id=nid, is_leaf=is_leaf)

    def parent(self, node_id: int) -> int:
        if node_id == 0:
            return None
        return (node_id - 1) // self.arity

    def left_child(self, node_id: int) -> int:
        cid = self.arity * node_id + 1
        return cid if cid < self.total_nodes else None

    def right_child(self, node_id: int) -> int:
        cid = self.arity * node_id + 2
        return cid if cid < self.total_nodes else None

    def sibling(self, node_id: int) -> int:
        if node_id == 0:
            return None
        if node_id % 2 == 1:
            sib = node_id + 1
        else:
            sib = node_id - 1
        return sib if sib < self.total_nodes else None

    def get_path_to_root(self, node_id: int) -> list[int]:
        """Return list of ancestor node IDs from node's parent up to root (0)."""
        path = []
        curr = node_id
        while curr > 0:
            p = self.parent(curr)
            path.append(p)
            curr = p
        return path

    def get_root_key(self) -> bytes:
        """Return the active operational Root Group Key (K_0)."""
        return self.nodes[0].key

    def find_free_leaf(self) -> int:
        """Find the lowest index vacant leaf node."""
        for lid in range(self.first_leaf_id, self.total_nodes):
            if self.nodes[lid].member_id is None:
                return lid
        return None

    def find_member_leaf(self, member_id: str) -> int:
        """Find leaf node ID assigned to member_id."""
        for lid in range(self.first_leaf_id, self.total_nodes):
            if self.nodes[lid].member_id == member_id:
                return lid
        return None

    def get_active_members(self) -> dict[str, int]:
        """Return dict of {member_id: leaf_id} for all active members."""
        res = {}
        for lid in range(self.first_leaf_id, self.total_nodes):
            if self.nodes[lid].member_id is not None:
                res[self.nodes[lid].member_id] = lid
        return res

    def get_member_path_keys(self, member_id: str) -> dict[int, bytes]:
        """Return dictionary of all keys held by a member (leaf key + path KEKs + root key)."""
        leaf_id = self.find_member_leaf(member_id)
        if leaf_id is None:
            return {}
        keys = {leaf_id: self.nodes[leaf_id].key}
        for anc in self.get_path_to_root(leaf_id):
            keys[anc] = self.nodes[anc].key
        return keys

    def join_member(self, member_id: str) -> tuple[int, dict[int, bytes], list[dict]]:
        """
        Handle dynamic member join:
        1. Assign vacant leaf node.
        2. Generate fresh leaf key K_leaf.
        3. Refresh all ancestor keys along the path to root to guarantee Forward Secrecy.
        4. Generate h rekey blocks encrypted under old ancestor keys for existing members.
        5. Return (assigned_leaf_id, new_member_path_keys, join_rekey_blocks).
        """
        leaf_id = self.find_free_leaf()
        if leaf_id is None:
            raise ValueError(f"LKH Tree capacity exceeded! Maximum {self.num_leaves} members allowed.")

        # Assign leaf to member and generate fresh leaf key
        self.nodes[leaf_id].member_id = member_id
        self.nodes[leaf_id].key = crypto_utils.generate_aes_key()

        ancestors = self.get_path_to_root(leaf_id)  # from parent up to root
        rekey_blocks = []
        new_path_keys = {leaf_id: self.nodes[leaf_id].key}

        # For each ancestor on path: generate fresh key and encrypt under old key
        for anc_id in ancestors:
            old_key = self.nodes[anc_id].key
            new_key = crypto_utils.generate_aes_key()
            self.nodes[anc_id].key = new_key
            new_path_keys[anc_id] = new_key

            # Existing members with old_key decrypt new_key
            block = crypto_utils.encrypt_key_block(
                kek=old_key,
                key_to_encrypt=new_key,
                target_node_id=anc_id,
                enc_by_node_id=anc_id
            )
            rekey_blocks.append(block)

        return leaf_id, new_path_keys, rekey_blocks

    def leave_member(self, member_id: str) -> tuple[int, list[dict]]:
        """
        Handle dynamic member leave:
        1. Revoke member leaf node.
        2. Refresh all ancestor keys along the path to root to guarantee Backward Secrecy.
        3. Generate d * h rekey blocks encrypted under child keys.
        4. Return (revoked_leaf_id, leave_rekey_blocks).
        """
        leaf_id = self.find_member_leaf(member_id)
        if leaf_id is None:
            raise ValueError(f"Member '{member_id}' is not in the group!")

        # Revoke leaf
        self.nodes[leaf_id].member_id = None
        # Invalidate old leaf key with random key unknown to departed member
        self.nodes[leaf_id].key = crypto_utils.generate_aes_key()

        ancestors = self.get_path_to_root(leaf_id)  # [parent, grandparent, ..., root]
        rekey_blocks = []

        # Update each ancestor from leaf's parent up to root
        for anc_id in ancestors:
            new_anc_key = crypto_utils.generate_aes_key()
            self.nodes[anc_id].key = new_anc_key

            left_c = self.left_child(anc_id)
            right_c = self.right_child(anc_id)

            # Generate d = 2 encrypted blocks per ancestor level
            for child_id in [left_c, right_c]:
                child_key = self.nodes[child_id].key
                block = crypto_utils.encrypt_key_block(
                    kek=child_key,
                    key_to_encrypt=new_anc_key,
                    target_node_id=anc_id,
                    enc_by_node_id=child_id
                )
                rekey_blocks.append(block)

        return leaf_id, rekey_blocks

    def render_ascii_tree(self) -> str:
        """Render a clean text diagram of the LKH tree."""
        lines = []
        lines.append("=" * 68)
        lines.append(f" LKH BINARY TREE (Height h={self.height}, N={self.num_leaves} Leaves, Total Nodes={self.total_nodes})")
        lines.append("=" * 68)
        lines.append(f"Level 0 (Root):       [Node 0: K_0 ({self.nodes[0].fingerprint})]")
        lines.append("                             /                 \\")
        lines.append(f"Level 1:           [Node 1: {self.nodes[1].fingerprint}]          [Node 2: {self.nodes[2].fingerprint}]")
        lines.append("                     /         \\              /         \\")
        lines.append(f"Level 2:         [N3:{self.nodes[3].fingerprint}]    [N4:{self.nodes[4].fingerprint}]    [N5:{self.nodes[5].fingerprint}]    [N6:{self.nodes[6].fingerprint}]")
        lines.append("                 /   \\        /   \\        /   \\        /   \\")

        leaf_strs = []
        for i in range(self.num_leaves):
            nid = self.first_leaf_id + i
            m_id = self.nodes[nid].member_id
            m_label = m_id if m_id else "VACANT"
            leaf_strs.append(f"N{nid}:{m_label}")

        lines.append(f"Level 3:      " + " ".join(leaf_strs[:4]))
        lines.append(f"              " + " ".join(leaf_strs[4:]))
        lines.append("=" * 68)
        return "\n".join(lines)

