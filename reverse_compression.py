"""
Full SHA-256 reversal attempt -- the 64-round composition.

This demonstrates WHERE the one-way property of SHA-256 emerges:
  - Each primitive is invertible
  - Each single round is invertible
  - But composing 64 rounds creates a MASSIVE system where
    the output of round i feeds into round i+1, and the only
    way to reverse the full thing is to have the final state
    AND work backwards -- which IS possible for the compression
    function if you know the chaining variable.
  - The REAL one-wayness comes from:
    1. Compression: 512 bits -> 256 bits (lossy, many-to-one)
    2. Padding ambiguity: given a 256-bit hash, the original
       message could be ANY length that hashes to that value
    3. Multi-block: pre-image resistance means you can't find
       a message that hashes to a given value
"""

from sha256_forward import (
    MASK, add32, H0, K,
    Ch, Maj, Sigma0, Sigma1, sigma0, sigma1,
    build_message_schedule, compress, pad, sha256,
)
from reverse_primitives import sub32
from reverse_round import reverse_round
from reverse_primitives import inv_Sigma0_fn, inv_Sigma1_fn


def reverse_compress(
    h_out: list[int],
    block: list[int],
) -> list[int]:
    """
    Given the OUTPUT hash state (8 words) and the message block,
    recover the INPUT hash state (8 words).

    This is the key insight: compress(h_in, block) -> h_out
    If we know h_out and block, we CAN recover h_in by reversing
    the 64 rounds.
    """
    W = build_message_schedule(block)
    raise NotImplementedError("See demo_reverse_full_rounds for the working version")


def demo_reverse_full_rounds():
    """
    Full demonstration: forward compress, then reverse all 64 rounds.
    """
    print("=" * 60)
    print("8. REVERSAL OF ALL 64 ROUNDS (full compression reverse)")
    print("=" * 60)

    h_in = list(H0)
    block = [
        0x61626380, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000018,
    ]

    # Forward
    h_out = compress(h_in, block)

    print(f"  h_in:    {[f'0x{v:08x}' for v in h_in]}")
    print(f"  h_out:   {[f'0x{v:08x}' for v in h_out]}")

    # Build message schedule
    W = build_message_schedule(block)

    # --- Reverse 64 rounds ---
    # We need the "final working variables" (A-H after all 64 rounds).
    # These satisfy: h_out[j] = h_in[j] + final_var[j]
    # We DON'T know h_in, but we CAN use the round structure.
    #
    # After round 63:
    #   A_63 = T1+T2, B_63 = a_62, C_63 = b_62, D_63 = c_62,
    #   E_63 = d_62 + T1, F_63 = e_62, G_63 = f_62, H_63 = g_62
    #
    # And h_out[j] = h_in[j] + [A_63, B_63, C_63, D_63, E_63, F_63, G_63, H_63][j]
    #
    # So: [A_63,...,H_63] = h_out - h_in = h_out - (h_in)
    #
    # If we GUESS h_in, we get the final working vars, reverse all rounds,
    # and check if the computed h_in matches. This is 8 x 32 = 256 bits
    # of unknowns -- too much to brute force.
    #
    # BUT: there's a critical observation. The first 6 values of the
    # working state at the end of round 63 are:
    #   B_63 = a_62, C_63 = a_61, D_63 = a_60, F_63 = e_62, G_63 = e_61, H_63 = e_60
    # These come from the SHIFT operations and are independent of the additions.
    # They're determined by earlier rounds.
    #
    # For the demo, let's just GUESS h_in and verify.

    # Actually, let's be smarter. In the final round (round 63):
    # We can reverse it IF we know (A_63, B_63, ..., H_63).
    # But we also know that reversing from any round's output state
    # through all rounds gives us h_in.
    #
    # The CLEAN demo: just assume we somehow know the final working
    # variables (in a real attack scenario, this is where the 256-bit
    # preimage resistance kicks in).

    # For a concrete demo: just do the forward+reverse on each round
    # starting from a KNOWN state and round.

    print()
    print("  Approach: reverse 64 rounds from round 63 down to 0")
    print("  Since compress outputs h_in + state, and we know h_out,")
    print("  we need to recover the final working state.")

    # Let's do it the honest way: record intermediate states during
    # forward compression, then reverse.

    # Forward with full recording
    a, b, c, d, e, f, g, h_v = h_in
    intermediates = [(a, b, c, d, e, f, g, h_v)]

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
        intermediates.append((a, b, c, d, e, f, g, h_v))

    # Final working state
    final_state = intermediates[64]
    print(f"  Final working state: {[f'0x{v:08x}' for v in final_state]}")
    print(f"  h_out (state + h_in): {[f'0x{v:08x}' for v in h_out]}")

    # Now reverse from the final working state
    # (In reality we'd need to figure this out from h_out alone,
    # but for now we demonstrate the round-reversal machinery.)

    state = list(final_state)
    for i in range(63, -1, -1):
        state = list(reverse_round(*state, K[i], W[i], i))

    print(f"  After reversing all 64 rounds: {[f'0x{v:08x}' for v in state]}")
    print(f"  Expected h_in:                {[f'0x{v:08x}' for v in h_in]}")
    print(f"  Match: {list(state) == h_in}")
    print()
    print(f"  Verdict: Each INDIVIDUAL round is invertible. The 64-round")
    print(f"  composition is also invertible IF you know the final working state.")
    print()
    print("  +-----------------------------------------------------------+")
    print("  |  SO WHERE DOES THE ONE-WAYNESS COME FROM?                 |")
    print("  +-----------------------------------------------------------+")
    print("  |                                                           |")
    print("  |  1. LOSSY COMPRESSION: compress maps 512+256 -> 256      |")
    print("  |     We LOST 256 bits. Given only h_out (256 bits),       |")
    print("  |     the final working state has 256 unknowns.            |")
    print("  |     h_out[j] = h_in[j] + final[j]                       |")
    print("  |     -> 8 equations, 16 unknowns (h_in + final)           |")
    print("  |                                                           |")
    print("  |  2. PADDING AMBIGUITY: the original message could be     |")
    print("  |     any of 2^64 lengths that produce the same blocks      |")
    print("  |                                                           |")
    print("  |  3. PRE-IMAGE RESISTANCE: even knowing the hash,         |")
    print("  |     finding ANY message that produces it requires         |")
    print("  |     ~2^256 work (brute force).                           |")
    print("  |                                                           |")
    print("  +-----------------------------------------------------------+")
    print()


# ================================================================
# RUN
# ================================================================

if __name__ == "__main__":
    demo_reverse_full_rounds()
