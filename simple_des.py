"""Pure Python DES implementation (ECB mode with PKCS#5/7 padding).

WARNING: DES is obsolete and insecure for real-world use. This module is
provided purely for educational purposes to demonstrate how DES works
internally without relying on external cryptography libraries.

Interface helpers:
    des_encrypt_base64(key: bytes, message: str) -> str
    des_decrypt_base64(key: bytes, b64_cipher: str) -> str
Both helpers mirror the behaviour previously provided by pycryptodome usage
in `des_peer.py`.

Test vector (NIST):
    Key       = 0x133457799BBCDFF1
    Plaintext = 0x0123456789ABCDEF
    Cipher    = 0x85E813540F0AB405
"""
from __future__ import annotations
import base64
from typing import List

# Initial Permutation table
IP = [
    58,50,42,34,26,18,10,2,
    60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,
    64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,
    59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,
    63,55,47,39,31,23,15,7,
]

# Final Permutation table (inverse of IP)
FP = [
    40,8,48,16,56,24,64,32,
    39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,
    37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,
    35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,
    33,1,41,9,49,17,57,25,
]

# Expansion table (32 -> 48 bits)
E = [
    32,1,2,3,4,5,4,5,6,7,8,9,
    8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,
    24,25,26,27,28,29,28,29,30,31,32,1,
]

# Permutation P (32 bits)
P = [
    16,7,20,21,29,12,28,17,
    1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,
    19,13,30,6,22,11,4,25,
]

# PC-1 (key permutation, drop parity bits) 64 -> 56 bits
PC1 = [
    57,49,41,33,25,17,9,
    1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,
    19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,
    7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,
    21,13,5,28,20,12,4,
]

# PC-2 (56 -> 48 bits subkey)
PC2 = [
    14,17,11,24,1,5,3,28,15,6,21,10,
    23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,
    44,49,39,56,34,53,46,42,50,36,29,32,
]

# Number of left shifts per round
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

# S-boxes (8 boxes of 4x16 entries)
SBOXES = [
    [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
        [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
        [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
        [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    ],
    [
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
        [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
        [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
        [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    ],
    [
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
        [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
        [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
        [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    ],
    [
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
        [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
        [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
        [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    ],
    [
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
        [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
        [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
        [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    ],
    [
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
        [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
        [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
        [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    ],
    [
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
        [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
        [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
        [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    ],
    [
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
        [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
        [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
        [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
    ],
]


def _permute(block_bits: List[int], table: List[int]) -> List[int]:
    return [block_bits[i - 1] for i in table]


def _bytes_to_bits(data: bytes) -> List[int]:
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def _bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


def _left_rotate(bits: List[int], n: int) -> List[int]:
    return bits[n:] + bits[:n]


class SimpleDES:
    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes")
        self.key = key
        self.round_keys = self._key_schedule(key)

    def _key_schedule(self, key: bytes) -> List[List[int]]:
        key_bits = _bytes_to_bits(key)
        # Apply PC1 (drop parity bits)
        permuted = _permute(key_bits, PC1)  # 56 bits
        C = permuted[:28]
        D = permuted[28:]
        round_keys = []
        for shift in SHIFTS:
            C = _left_rotate(C, shift)
            D = _left_rotate(D, shift)
            merged = C + D
            subkey_bits = _permute(merged, PC2)  # 48 bits
            round_keys.append(subkey_bits)
        return round_keys

    def _feistel(self, R: List[int], K: List[int]) -> List[int]:
        # Expansion
        expanded = _permute(R, E)  # 48 bits
        # XOR with subkey
        xored = [a ^ b for a, b in zip(expanded, K)]
        # S-box substitution
        sbox_out = []
        for box_index in range(8):
            chunk = xored[box_index * 6:(box_index + 1) * 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = SBOXES[box_index][row][col]
            # 4 bits to binary
            for i in range(3, -1, -1):
                sbox_out.append((val >> i) & 1)
        # Permutation P
        return _permute(sbox_out, P)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Block must be 8 bytes")
        bits = _bytes_to_bits(block)
        bits = _permute(bits, IP)
        L = bits[:32]
        R = bits[32:]
        for rk in self.round_keys:
            new_R = [l ^ f for l, f in zip(L, self._feistel(R, rk))]
            L, R = R, new_R
        # Final swap then permutation
        preoutput = R + L
        final_bits = _permute(preoutput, FP)
        return _bits_to_bytes(final_bits)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Block must be 8 bytes")
        bits = _bytes_to_bits(block)
        bits = _permute(bits, IP)
        L = bits[:32]
        R = bits[32:]
        for rk in reversed(self.round_keys):
            new_R = [l ^ f for l, f in zip(L, self._feistel(R, rk))]
            L, R = R, new_R
        preoutput = R + L
        final_bits = _permute(preoutput, FP)
        return _bits_to_bytes(final_bits)

    # ECB mode helpers
    def encrypt(self, data: bytes) -> bytes:
        data = pkcs5_pad(data)
        out = bytearray()
        for i in range(0, len(data), 8):
            out.extend(self.encrypt_block(data[i:i+8]))
        return bytes(out)

    def decrypt(self, data: bytes) -> bytes:
        if len(data) % 8 != 0:
            raise ValueError("Ciphertext length must be multiple of 8")
        out = bytearray()
        for i in range(0, len(data), 8):
            out.extend(self.decrypt_block(data[i:i+8]))
        return pkcs5_unpad(bytes(out))


def pkcs5_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs5_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("Invalid padding: empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        raise ValueError("Invalid padding length")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#5 padding bytes")
    return data[:-pad_len]


# Convenience wrappers mirroring previous interface

def des_encrypt_base64(key: bytes, message: str) -> str:
    cipher = SimpleDES(key)
    ct = cipher.encrypt(message.encode('utf-8'))
    return base64.b64encode(ct).decode('utf-8')


def des_decrypt_base64(key: bytes, b64_cipher: str) -> str:
    cipher = SimpleDES(key)
    raw = base64.b64decode(b64_cipher)
    pt = cipher.decrypt(raw)
    return pt.decode('utf-8')


# Self-test when run directly
# if __name__ == "__main__":
#     print("[SELF-TEST] NIST known answer test")
#     key = bytes.fromhex("133457799BBCDFF1")
#     plaintext = bytes.fromhex("0123456789ABCDEF")
#     des = SimpleDES(key)
#     ct = des.encrypt_block(plaintext)
#     print("Key       :", key.hex().upper())
#     print("Plaintext :", plaintext.hex().upper())
#     print("Cipher    :", ct.hex().upper())
#     expected = "85E813540F0AB405"
#     print("Matches   :", ct.hex().upper() == expected)

#     # Roundtrip string test
#     user_key = b"MySecKey"  # 8 bytes
#     msg = "Hello DES Pure Python!"
#     enc = des_encrypt_base64(user_key, msg)
#     dec = des_decrypt_base64(user_key, enc)
#     print("\nRoundtrip test:")
#     print("Message   :", msg)
#     print("Encrypted :", enc)
#     print("Decrypted :", dec)
#     print("Success   :", dec == msg)
