"""
Direct test: select x, compute y=sha256(x), then x'=inverse_sha256(y)

This demonstrates the fundamental limitation: inverse_sha256 requires
knowing the final working state, not just the output hash.
"""

from sha256_forward import (
    MASK, add32, H0, K,
    Ch, Maj, Sigma0, Sigma1, sigma0, sigma1,
    build_message_schedule, compress, pad, sha256,
)
from reverse_round import reverse_round


def sha256_raw(message: bytes) -> bytes:
    """SHA-256 returning raw 32 bytes."""
    h = list(H0)
    blocks = pad(message)
    for block in blocks:
        h = compress(h, block)
    return b"".join(x.to_bytes(4, "big") for x in h)


def compress_with_recording(h_in: list[int], block: list[int]):
    """
    Forward compression with full state recording.
    Returns (h_out, all_states) where all_states[i] is the working state after round i.
    """
    W = build_message_schedule(block)
    a, b, c, d, e, f, g, h_v = h_in
    states = [(a, b, c, d, e, f, g, h_v)]
    
    for i in range(64):
        T1 = add32(h_v, Sigma1(e), Ch(e, f, g), K[i], W[i])
        T2 = add32(Sigma0(a), Maj(a, b, c))
        h_v = g
        g = f
        f = e
        e = add32(d, T1)
        d = c
        c = b
        b = a
        a = add32(T1, T2)
        states.append((a, b, c, d, e, f, g, h_v))
    
    h_out = [
        add32(h_in[0], a), add32(h_in[1], b), add32(h_in[2], c), add32(h_in[3], d),
        add32(h_in[4], e), add32(h_in[5], f), add32(h_in[6], g), add32(h_in[7], h_v),
    ]
    
    return h_out, states


def reverse_compress_with_state(h_out: list[int], block: list[int], final_state: list[int]):
    """
    Reverse compression given h_out, block, and the final working state.
    This recovers h_in.
    """
    W = build_message_schedule(block)
    
    # Start from the final working state
    state = list(final_state)
    
    # Reverse all 64 rounds
    for i in range(63, -1, -1):
        state = list(reverse_round(*state, K[i], W[i], i))
    
    return state


def test_direct_inverse():
    print("=" * 70)
    print("DIRECT TEST: x -> sha256(x) -> inverse_sha256(y)")
    print("=" * 70)
    print()
    
    # Step 1: Select a 256-bit x (32 bytes)
    print("Step 1: Select x (256 bits / 32 bytes)")
    print("-" * 70)
    
    x = b"This is a 32-byte test message for SHA256!!"  # exactly 32 bytes
    print(f"  x = {x}")
    print(f"  Length: {len(x)} bytes = {len(x) * 8} bits")
    print()
    
    # Step 2: Compute y = sha256(x)
    print("Step 2: Compute y = sha256(x)")
    print("-" * 70)
    
    y = sha256_raw(x)
    print(f"  y = {y.hex()}")
    print(f"  Length: {len(y)} bytes = {len(y) * 8} bits")
    print()
    
    # Step 3: Try to recover x using inverse functions
    print("Step 3: Attempt x' = inverse_sha256(y)")
    print("-" * 70)
    print()
    
    # The problem: inverse_sha256 needs more than just y
    print("The challenge:")
    print("  To use reverse_compress, we need:")
    print("    1. h_out (the hash y) - we have this")
    print("    2. The message block - we can derive this IF we know x")
    print("    3. The final working state - we DON'T have this")
    print()
    print("  h_out = h_in + final_state")
    print("  We know h_out, but we have 2 unknowns: h_in and final_state")
    print("  This is 256 equations with 512 unknowns - underconstrained!")
    print()
    
    # Demonstrate: if we record the final state, we CAN reverse
    print("Demonstration: if we somehow knew the final working state...")
    print("-" * 70)
    print()
    
    # Forward with recording
    h_in = list(H0)
    blocks = pad(x)
    block = blocks[0]  # x is 32 bytes, pads to exactly 1 block
    
    h_out_recorded, states = compress_with_recording(h_in, block)
    final_state = states[64]  # state after all 64 rounds
    
    print(f"  h_in (H0):        {[f'0x{v:08x}' for v in h_in]}")
    print(f"  h_out (hash):     {[f'0x{v:08x}' for v in h_out_recorded]}")
    print(f"  final_state:      {[f'0x{v:08x}' for v in final_state]}")
    print()
    print(f"  Verification: h_out == h_in + final_state?")
    for i in range(8):
        expected = (h_in[i] + final_state[i]) & MASK
        match = expected == h_out_recorded[i]
        print(f"    Word {i}: 0x{h_in[i]:08x} + 0x{final_state[i]:08x} = 0x{expected:08x} == 0x{h_out_recorded[i]:08x} ? {match}")
    print()
    
    # Now try to reverse
    print("  Attempting reverse with known final_state...")
    h_in_recovered = reverse_compress_with_state(h_out_recorded, block, final_state)
    
    print(f"  Recovered h_in:   {[f'0x{v:08x}' for v in h_in_recovered]}")
    print(f"  Original h_in:    {[f'0x{v:08x}' for v in h_in]}")
    print(f"  Match: {h_in_recovered == h_in}")
    print()
    
    # Now try to recover the original message x
    print("  Recovering original message x from recovered h_in...")
    print()
    
    # If we have h_in and the block, we can recover the original message
    # by reversing the padding
    print("  From the block, we can extract the original message:")
    print(f"    Block words: {[f'0x{w:08x}' for w in block[:4]]}...")
    print()
    
    # Extract message from block (reverse padding)
    # The block contains: message + 0x80 + padding + length
    # For 32-byte message: message + 0x80 + 0x00*23 + 0x00000100
    recovered_bytes = b""
    for word in block:
        recovered_bytes += word.to_bytes(4, "big")
    
    # Remove padding
    # Find 0x80 marker
    msg_end = recovered_bytes.find(b'\x80')
    if msg_end != -1:
        recovered_msg = recovered_bytes[:msg_end]
        print(f"  Recovered message: {recovered_msg}")
        print(f"  Original message:  {x}")
        print(f"  Match: {recovered_msg == x}")
    print()
    
    print("=" * 70)
    print("RESULT: INVERSE WORKS IF YOU KNOW THE FINAL WORKING STATE")
    print("=" * 70)
    print()
    print("Summary:")
    print("  - Forward: x -> pad(x) -> block -> compress(H0, block) -> y")
    print("  - Reverse: y + block + final_state -> reverse_compress -> H0")
    print("  - Then: block -> unpad -> x")
    print()
    print("The catch:")
    print("  - In practice, we only have y (the hash)")
    print("  - We don't know final_state (256 bits of unknown)")
    print("  - This is the preimage resistance: 2^256 search space")
    print()
    print("The inverse functions are mathematically correct, but require")
    print("information that's lost in the forward computation (the final")
    print("working state). This is why SHA-256 is one-way.")
    print()


if __name__ == "__main__":
    test_direct_inverse()
