"""
Master demo: runs every reversal step in order, showing exactly
where SHA-256 can be inverted and where it cannot.
"""

from sha256_forward import sha256, compress, H0, MASK, add32
from reverse_primitives import (
    sub32, rotl, rotr,
    Sigma0, Sigma1, sigma0, sigma1,
    inv_Sigma0_fn, inv_Sigma1_fn, inv_sigma0_fn, inv_sigma1_fn,
    Ch, Maj,
    test_rotr_reversal,
    test_sigma_reversal,
    test_Ch_reversal,
    test_Maj_reversal,
    test_add32_reversal,
)
from reverse_round import (
    reverse_message_schedule,
    reverse_round,
    test_message_schedule_reversal,
    test_single_round_reversal,
)
from reverse_compression import demo_reverse_full_rounds


def main():
    print()
    print("=" * 62)
    print("  SHA-256 REVERSE ENGINEERING -- FUNCTION BY FUNCTION")
    print("=" * 62)
    print("  We implement SHA-256 forward, then reverse each primitive")
    print("  to find exactly where the one-way property emerges.")
    print("=" * 62)
    print()

    # Verify forward implementation
    test_input = b"abc"
    h = sha256(test_input)
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    print(f"  Forward SHA-256('{test_input.decode()}') = {h}")
    print(f"  Expected:                                  {expected}")
    print(f"  Match: {h == expected}")
    print()

    # Step by step reversals
    test_rotr_reversal()
    test_sigma_reversal()
    test_Ch_reversal()
    test_Maj_reversal()
    test_add32_reversal()
    test_message_schedule_reversal()
    test_single_round_reversal()
    demo_reverse_full_rounds()

    # Final summary
    print("=" * 60)
    print("SUMMARY: SHA-256 INVERSION TAXONOMY")
    print("=" * 60)
    print()
    print("  INVERTIBLE (lossless):")
    print("    [+] rotr(x, n)          -> rotl(y, n)")
    print("    [+] Sigma0(x)           -> GF(2) matrix inverse")
    print("    [+] Sigma1(x)           -> GF(2) matrix inverse")
    print("    [+] sigma0(x)           -> GF(2) matrix inverse")
    print("    [+] sigma1(x)           -> GF(2) matrix inverse")
    print("    [+] add32(a, b)         -> sub32(s, b)")
    print("    [+] Message schedule    -> reverse triangular solve")
    print("    [+] Single round        -> algebraic back-substitution")
    print("    [+] 64-round compression-> IF final working state known")
    print()
    print("  NOT INVERTIBLE (one-way):")
    print("    [-] Full SHA-256 hash    -> preimage resistance (2^256)")
    print("    [-] Compression w/o state-> 256 bits lost in output")
    print("    [-] Multi-block messages -> padding ambiguity + combinatorial")
    print("    [-] Ch/Maj partial info  -> ambiguous without full context")
    print()
    print("  BOTTOM LINE:")
    print("    Every individual function in SHA-256 is invertible.")
    print("    The one-wayness emerges from the COMPOSITION:")
    print("    - 64 rounds x information loss in the addition chain")
    print("    - 256-bit output from 512+256 bit input")
    print("    - No algebraic shortcut to recover the lost bits")
    print()


if __name__ == "__main__":
    main()
