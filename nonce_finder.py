"""
Bitcoin-style nonce finder using SHA-256 reverse engineering.

Demonstrates two approaches:
  1. Brute force: iterate all 2^32 nonces (practical, fast)
  2. Inverse-guided: use reverse compression to analyze the search space

Bitcoin block header (80 bytes):
  [0..3]   version          (4 bytes, word 0 of block 1)
  [4..35]  prev_block_hash  (32 bytes, words 1-8 of block 1)
  [36..67] merkle_root      (32 bytes, words 9-15 of block1 + word0 of block2)
  [68..71] timestamp        (4 bytes, word 1 of block 2)
  [72..75] bits             (4 bytes, word 2 of block 2)
  [76..79] nonce            (4 bytes, word 3 of block 2)

Mining: find nonce such that SHA256(SHA256(header)) < target
"""

import struct
import time
from sha256_forward import (
    MASK, add32, H0, K,
    Ch, Maj, Sigma0, Sigma1, sigma0, sigma1,
    build_message_schedule, compress, pad,
)
from reverse_round import reverse_round
from reverse_primitives import sub32


# ================================================================
# Double SHA-256 (Bitcoin standard)
# ================================================================

def sha256_raw(message: bytes) -> bytes:
    """SHA-256 returning raw 32 bytes."""
    h = list(H0)
    blocks = pad(message)
    for block in blocks:
        h = compress(h, block)
    return b"".join(x.to_bytes(4, "big") for x in h)


def double_sha256(message: bytes) -> bytes:
    """SHA256(SHA256(message)) -- Bitcoin standard."""
    return sha256_raw(sha256_raw(message))


def hash_to_uint256(h: bytes) -> int:
    """Convert 32-byte hash to integer (big-endian, Bitcoin convention)."""
    return int.from_bytes(h, "big")


def uint256_to_hex(n: int) -> str:
    """Convert uint256 to hex string (Bitcoin display order = little-endian bytes)."""
    return n.to_bytes(32, "big").hex()


# ================================================================
# Block header parser
# ================================================================

def parse_block_header(header_hex: str) -> dict:
    """
    Parse a hex-encoded block header into components.
    The nonce field is set to 0 for analysis.
    """
    raw = bytes.fromhex(header_hex)
    assert len(raw) == 80, f"Header must be 80 bytes, got {len(raw)}"

    version = struct.unpack("<I", raw[0:4])[0]
    prev_hash = raw[4:36].hex()
    merkle_root = raw[36:68].hex()
    timestamp = struct.unpack("<I", raw[68:72])[0]
    bits = struct.unpack("<I", raw[72:76])[0]
    nonce = struct.unpack("<I", raw[76:80])[0]

    return {
        "version": version,
        "prev_hash": prev_hash,
        "merkle_root": merkle_root,
        "timestamp": timestamp,
        "bits": bits,
        "nonce": nonce,
        "raw": raw,
    }


def build_header(version, prev_hash, merkle_root, timestamp, bits, nonce):
    """Build 80-byte header from components."""
    raw = bytearray(80)
    raw[0:4] = struct.pack("<I", version)
    raw[4:36] = bytes.fromhex(prev_hash)
    raw[36:68] = bytes.fromhex(merkle_root)
    raw[68:72] = struct.pack("<I", timestamp)
    raw[72:76] = struct.pack("<I", bits)
    raw[76:80] = struct.pack("<I", nonce)
    return bytes(raw)


# ================================================================
# Target decoding (Bitcoin "bits" format)
# ================================================================

def decode_bits(bits: int) -> int:
    """
    Decode Bitcoin compact target (bits) to 256-bit target.
    bits = exponent << 24 | mantissa
    target = mantissa * 2^(8*(exponent-3))
    """
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    return target


def hash_below_target(hash_uint: int, target: int) -> bool:
    """Check if hash is below target (valid proof of work)."""
    return hash_uint < target


# ================================================================
# Approach 1: Brute-force nonce finder
# ================================================================

def find_nonce_bruteforce(
    version, prev_hash, merkle_root, timestamp, bits,
    target=None, verbose=True,
):
    """
    Brute-force all 2^32 nonce values.
    Returns (nonce, hash_hex, attempts, elapsed).
    """
    if target is None:
        target = decode_bits(bits)

    if verbose:
        target_hex = uint256_to_hex(target)
        print(f"  Target:    {target_hex}")
        print(f"  Searching 2^32 nonces...")

    header_template = build_header(version, prev_hash, merkle_root, timestamp, bits, 0)

    start = time.time()
    for nonce in range(0x100000000):
        header = bytearray(header_template)
        struct.pack_into("<I", header, 76, nonce)
        h = double_sha256(bytes(header))
        h_int = hash_to_uint256(h)

        if h_int < target:
            elapsed = time.time() - start
            if verbose:
                print(f"  FOUND! nonce=0x{nonce:08x} ({nonce})")
                print(f"  Hash:      {uint256_to_hex(h_int)}")
                print(f"  Attempts:  {nonce + 1}")
                print(f"  Time:      {elapsed:.3f}s")
                print(f"  Rate:      {(nonce+1)/elapsed:.0f} H/s")
            return nonce, uint256_to_hex(h_int), nonce + 1, elapsed

    elapsed = time.time() - start
    print(f"  Exhausted all 2^32 nonces ({elapsed:.1f}s)")
    return None, None, 0x100000000, elapsed


# ================================================================
# Approach 2: Inverse-guided nonce analysis
# ================================================================

def analyze_nonce_influence(version, prev_hash, merkle_root, timestamp, bits):
    """
    Show how the nonce propagates through SHA-256 compression.

    The nonce is word W[3] of the second block (bytes 76-79 of header).
    We trace its influence through the message schedule and rounds.
    """
    print("=" * 60)
    print("INVERSE-GUIDED NONCE ANALYSIS")
    print("=" * 60)

    header0 = build_header(version, prev_hash, merkle_root, timestamp, bits, 0)
    header1 = build_header(version, prev_hash, merkle_root, timestamp, bits, 1)

    # Block 1 (same for all nonces -- doesn't contain nonce)
    block1 = header0[0:64]
    b1_words = [int.from_bytes(block1[i:i+4], "big") for i in range(0, 64, 4)]
    h1 = compress(list(H0), b1_words)

    print(f"\n  Block 1 (no nonce):")
    print(f"    h1 = {[f'0x{v:08x}' for v in h1]}")

    # Block 2 changes with nonce
    # Words 0-3 of block2 = bytes 64-79 of header
    b2_words_0 = [int.from_bytes(header0[64+i:68+i], "big") for i in range(0, 64, 4)]

    print(f"\n  Block 2 word layout:")
    print(f"    W[0]  = 0x{b2_words_0[0]:08x}  (merkle_root last 4 bytes)")
    print(f"    W[1]  = 0x{b2_words_0[1]:08x}  (timestamp)")
    print(f"    W[2]  = 0x{b2_words_0[2]:08x}  (bits)")
    print(f"    W[3]  = 0x{b2_words_0[3]:08x}  (NONCE)")
    print(f"    W[4]  = 0x{b2_words_0[4]:08x}  (0x80 padding)")
    print(f"    W[5..14] = 0x00000000")
    print(f"    W[15] = 0x00000140  (length = 80 bytes = 640 bits)")

    # Show how nonce affects message schedule
    W0 = build_message_schedule(b2_words_0)

    nonce = 1
    b2_words_1 = list(b2_words_0)
    b2_words_1[3] = nonce
    W1 = build_message_schedule(b2_words_1)

    print(f"\n  Message schedule difference (nonce 0 vs 1):")
    diffs = []
    for i in range(64):
        if W0[i] != W1[i]:
            diffs.append(i)
    print(f"    Words that differ: {diffs}")
    print(f"    (Nonce affects W[3] directly, then propagates to W[16..63])")
    print(f"    W[19] = sigma1(W[17]) + W[12] + sigma0(W[4]) + W[3]")
    print(f"         -> nonce enters the schedule at W[19] via the W[i-16] term")
    print(f"         -> then cascades to all W[i] for i >= 19")

    # Show two hashes with adjacent nonces
    print(f"\n  Hash comparison (nonce=0 vs nonce=1):")
    h0 = double_sha256(header0)
    h1_full = double_sha256(header1)
    print(f"    nonce=0: {h0.hex()}")
    print(f"    nonce=1: {h1_full.hex()}")
    # Count differing bits
    diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(h0, h1_full))
    print(f"    Differing bits: ~{diff_bits}/256 (avalanche effect)")

    # Show the inversion challenge
    print(f"\n  THE INVERSION CHALLENGE:")
    print(f"    Given target hash H, find nonce N such that:")
    print(f"      SHA256(SHA256(header_with_N)) < target")
    print(f"")
    print(f"    Our reverse functions CAN invert the compression:")
    print(f"      Given h_out and full message block -> recover h_in")
    print(f"")
    print(f"    But the problem is:")
    print(f"      1. We don't know the internal state after block 1")
    print(f"         (we know h1, but the compression's final working")
    print(f"          state is hidden in the addition h_in + state)")
    print(f"      2. Even if we could invert, we need H < target,")
    print(f"         not H == specific_value")
    print(f"      3. The nonce is only 32 bits, so brute force is")
    print(f"         actually the fastest approach (~2^32 work)")
    print(f"")
    print(f"    VERDICT: For a 32-bit nonce, brute force wins.")
    print(f"    The inverse functions would help if the nonce were")
    print(f"    larger (e.g., 128-bit) and we needed algebraic shortcuts.")
    print()


# ================================================================
# Demo
# ================================================================

def demo():
    print("=" * 60)
    print("BITCOIN NONCE FINDER -- SHA-256 REVERSE ENGINEERING")
    print("=" * 60)
    print()

    # Real-ish test block (simplified for demo -- low difficulty)
    version = 0x20000000
    prev_hash = "00000000000000000001b9e4f1f25c3e3c3a3b9f1c3e5f7a8b9c0d1e2f3a4b5c"
    merkle_root = "3ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e5068cbe62f9366"
    timestamp = 1640000000
    bits = 0x1e00ffff  # very easy difficulty for demo

    target = decode_bits(bits)
    print(f"  Block header components:")
    print(f"    version:   0x{version:08x}")
    print(f"    prev_hash: {prev_hash[:16]}...")
    print(f"    merkle:    {merkle_root[:16]}...")
    print(f"    timestamp: {timestamp}")
    print(f"    bits:      0x{bits:08x}")
    print(f"    target:    {uint256_to_hex(target)[:32]}...")
    print()

    # Analyze nonce influence
    analyze_nonce_influence(version, prev_hash, merkle_root, timestamp, bits)

    # Brute force search
    print("=" * 60)
    print("BRUTE FORCE SEARCH")
    print("=" * 60)
    nonce, h, attempts, elapsed = find_nonce_bruteforce(
        version, prev_hash, merkle_root, timestamp, bits
    )

    if nonce is not None:
        print()
        print("  Verification:")
        header = build_header(version, prev_hash, merkle_root, timestamp, bits, nonce)
        h_verify = double_sha256(header)
        print(f"    Header (hex): {header.hex()}")
        print(f"    Hash:         {h_verify.hex()}")
        print(f"    Below target: {hash_below_target(hash_to_uint256(h_verify), target)}")


if __name__ == "__main__":
    demo()
