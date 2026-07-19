"""
Reverse the SHA-256 message schedule and single-round compression.

Message Schedule:
  Forward:  W[i] = sigma1(W[i-2]) + W[i-7] + sigma0(W[i-15]) + W[i-16]
  Reverse:  W[i-16] = W[i] - sigma1(W[i-2]) - W[i-7] - sigma0(W[i-15])

Single-Round Compression:
  Forward:  T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
            T2 = Sigma0(a) + Maj(a,b,c)
            new_a = T1 + T2, new_e = d + T1
            (b,c,d,e,f,g,h shift down)

  Reverse:  Given (a,b,c,d,e,f,g,h)_output and K[i], W[i]:
            recover (a,b,c,d,e,f,g,h)_input
"""

from sha256_forward import (
    MASK, add32,
    Ch, Maj, Sigma0, Sigma1, sigma0, sigma1,
    K, build_message_schedule,
)
from reverse_primitives import inv_Sigma0_fn, inv_Sigma1_fn, sub32


# ====================================================================
# 6. REVERSE MESSAGE SCHEDULE
# ====================================================================

def reverse_message_schedule(W_full: list[int]) -> list[int]:
    """
    Given all 64 words of the message schedule W[0..63],
    recover the original 16-word block W[0..15].

    Since W[i] for i >= 16 depends on W[i-2], W[i-7], W[i-15], W[i-16],
    and each sigma function is invertible, we can solve backwards:

      W[i-16] = W[i] - sigma1(W[i-2]) - W[i-7] - sigma0(W[i-15])

    Going from i=63 down to i=16, we recover W[0..15].

    BUT WAIT: we need W[0..15] to already be known to compute W[16..63]
    forward. Reversing, if we have W[16..63], we can recover W[0..15]
    because the equation is triangular:
      W[i] = f(W[i-2], W[i-7], W[i-15], W[i-16])
    -> W[i-16] = inverse(W[i], W[i-2], W[i-7], W[i-15])

    Going i=63,62,...,16:
      i=63: recover W[47] = W[63] - sigma1(W[61]) - W[56] - sigma0(W[48])
      i=62: recover W[46] = W[62] - sigma1(W[60]) - W[55] - sigma0(W[47])
      ...
      i=16: recover W[0]  = W[16] - sigma1(W[14]) - W[9]  - sigma0(W[1])
    """
    W = list(W_full)
    for i in range(63, 15, -1):
        # W[i] = sigma1(W[i-2]) + W[i-7] + sigma0(W[i-15]) + W[i-16]
        # So:  W[i-16] = W[i] - sigma1(W[i-2]) - W[i-7] - sigma0(W[i-15])
        target = i - 16
        val = W[i]
        val = (val - sigma1(W[i - 2])) & MASK
        val = (val - W[i - 7]) & MASK
        val = (val - sigma0(W[i - 15])) & MASK
        W[target] = val

    return W[:16]


def test_message_schedule_reversal():
    print("=" * 60)
    print("6. REVERSAL OF MESSAGE SCHEDULE (64 words -> 16 words)")
    print("=" * 60)

    # Original 16-word block (from "abc" padded)
    original_block = [
        0x61626380, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000018,
    ]

    # Forward: build full 64-word schedule
    W_full = build_message_schedule(original_block)

    # Reverse: recover 16-word block from full schedule
    recovered_block = reverse_message_schedule(W_full)

    print(f"  Original block[0..3]:   {[f'0x{w:08x}' for w in original_block[:4]]}")
    print(f"  Recovered block[0..3]:  {[f'0x{w:08x}' for w in recovered_block[:4]]}")
    print(f"  Match: {original_block == recovered_block}")
    print(f"  Verdict: PERFECTLY INVERTIBLE (triangular dependency structure)")
    print()


# ====================================================================
# 7. REVERSE SINGLE-ROUND COMPRESSION
# ====================================================================

def reverse_round(
    a_out: int, b_out: int, c_out: int, d_out: int,
    e_out: int, f_out: int, g_out: int, h_out: int,
    k_i: int, w_i: int, round_idx: int,
) -> tuple:
    """
    Reverse a single SHA-256 compression round.

    Forward round:
        T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
        T2 = Sigma0(a) + Maj(a,b,c)
        a' = T1 + T2
        b' = a
        c' = b
        d' = c
        e' = d + T1
        f' = e
        g' = f
        h' = g

    So given output (a',b',c',d',e',f',g',h'):
        a = b'  (b' was old a)
        b = c'  (c' was old b)
        c = d'  (d' was old c)
        e = f'  (f' was old e)
        f = g'  (g' was old f)
        g = h'  (h' was old g)

    We need to recover d and h (old values).
    From e' = d + T1:  d = e' - T1
    From a' = T1 + T2: we know T1 = a' - T2

    But T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
    and T2 = Sigma0(a) + Maj(a,b,c)

    We know a = b', so we know Sigma0(a) and Maj(a,b,c) -- we have b=c', c=d'.
    So T2 = Sigma0(b') + Maj(b', c', d')

    Then T1 = a' - T2 (mod 2^32)
    Then h = T1 - Sigma1(e) - Ch(e,f,g) - K[i] - W[i]
    And d = e' - T1
    """
    a_in = b_out  # b' = old a
    b_in = c_out  # c' = old b
    c_in = d_out  # d' = old c
    e_in = f_out  # f' = old e
    f_in = g_out  # g' was old f
    g_in = h_out  # h' was old g

    # T2 = a' - T1, and T2 = Sigma0(a_in) + Maj(a_in, b_in, c_in)
    T2 = add32(Sigma0(a_in), Maj(a_in, b_in, c_in))

    # T1 = a_out - T2
    T1 = sub32(a_out, T2)

    # d_in = e_out - T1
    d_in = sub32(e_out, T1)

    # h_in = T1 - Sigma1(e_in) - Ch(e_in, f_in, g_in) - K[i] - W[i]
    h_in = sub32(T1, add32(Sigma1(e_in), Ch(e_in, f_in, g_in), k_i, w_i))

    return (a_in, b_in, c_in, d_in, e_in, f_in, g_in, h_in)


def test_single_round_reversal():
    print("=" * 60)
    print("7. REVERSAL OF SINGLE COMPRESSION ROUND")
    print("=" * 60)

    from sha256_forward import rotr

    # Starting state
    state_in = (
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    )

    a, b, c, d, e, f, g, h = state_in
    k_i = K[0]
    w_i = 0x428a2f98  # dummy schedule word

    # Forward round
    T1 = add32(h, Sigma1(e), Ch(e, f, g), k_i, w_i)
    T2 = add32(Sigma0(a), Maj(a, b, c))

    a_out = add32(T1, T2)
    b_out = a
    c_out = b
    d_out = c
    e_out = add32(d, T1)
    f_out = e
    g_out = f
    h_out = g

    print(f"  Round input:  {[f'0x{v:08x}' for v in state_in]}")
    print(f"  Round output: {[f'0x{v:08x}' for v in (a_out,b_out,c_out,d_out,e_out,f_out,g_out,h_out)]}")

    # Reverse
    recovered = reverse_round(a_out, b_out, c_out, d_out, e_out, f_out, g_out, h_out, k_i, w_i, 0)
    print(f"  Recovered:    {[f'0x{v:08x}' for v in recovered]}")
    print(f"  Match: {state_in == recovered}")
    print(f"  Verdict: PERFECTLY INVERTIBLE (single round, given K[i] and W[i])")
    print()


# ====================================================================
# RUN ALL
# ====================================================================

if __name__ == "__main__":
    test_message_schedule_reversal()
    test_single_round_reversal()
