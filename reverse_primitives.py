"""
Step-by-step REVERSAL of each SHA-256 primitive function.

Each section demonstrates:
  1. Forward: output = f(input)
  2. Inverse: recover input(s) from output
  3. Whether inversion is exact or ambiguous
"""

from sha256_forward import (
    MASK, rotr, add32,
    Ch, Maj, Sigma0, Sigma1, sigma0, sigma1,
)


# ================================================================
# 1. REVERSE rotr / rotl -- perfectly invertible
# ================================================================

def rotl(x: int, n: int) -> int:
    """32-bit left rotation -- the inverse of rotr."""
    return ((x << n) | (x >> (32 - n))) & MASK


def test_rotr_reversal():
    print("=" * 60)
    print("1. REVERSAL OF rotr (right rotation)")
    print("=" * 60)
    x = 0xDEADBEEF
    n = 11
    y = rotr(x, n)
    x_inv = rotl(y, n)
    print(f"  x       = 0x{x:08x}")
    print(f"  rotr(x, {n})  = 0x{y:08x}")
    print(f"  rotl(y, {n})  = 0x{x_inv:08x}")
    print(f"  Inverted? {x == x_inv}")
    print(f"  Verdict: PERFECTLY INVERTIBLE (lossless bijection)")
    print()


# ================================================================
# 2. REVERSE Sigma0, Sigma1, sigma0, sigma1
# ================================================================

def gf2_matrix_invert_32(func):
    """
    Build the 32x32 binary matrix representation of a linear function
    f: GF(2)^32 -> GF(2)^32, then invert it via Gaussian elimination.

    Returns rows of the inverse matrix, or None if singular.
    """
    # Build matrix: column j = f(e_j) where e_j has bit j set
    cols = []
    for j in range(32):
        col = func(1 << j)
        cols.append(col)

    # Build rows of M: mat[i] has bit j set if M[i][j] = 1
    mat = []
    for i in range(32):
        row = 0
        for j in range(32):
            if cols[j] & (1 << i):
                row |= (1 << j)
        mat.append(row)

    # Augment [M | I]
    aug = mat[:]
    inv = [1 << i for i in range(32)]

    # Gaussian-Jordan elimination over GF(2)
    for col in range(32):
        pivot = None
        for row in range(col, 32):
            if aug[row] & (1 << col):
                pivot = row
                break
        if pivot is None:
            return None  # singular
        aug[col], aug[pivot] = aug[pivot], aug[col]
        inv[col], inv[pivot] = inv[pivot], inv[col]

        for row in range(32):
            if row != col and (aug[row] & (1 << col)):
                aug[row] ^= aug[col]
                inv[row] ^= inv[col]

    return inv  # inv[i] = i-th row of M^{-1}


def build_inv(func):
    """Build inverse function: inv_func(y) = x where func(x) = y."""
    inv_rows = gf2_matrix_invert_32(func)
    if inv_rows is None:
        return None

    def inv_func(y: int) -> int:
        # result[i] = dot(inv_rows[i], y) over GF(2)
        result = 0
        for i in range(32):
            if bin(inv_rows[i] & y).count("1") & 1:
                result |= (1 << i)
        return result

    return inv_func


inv_Sigma0_fn = build_inv(Sigma0)
inv_Sigma1_fn = build_inv(Sigma1)
inv_sigma0_fn = build_inv(sigma0)
inv_sigma1_fn = build_inv(sigma1)


def test_sigma_reversal():
    print("=" * 60)
    print("2. REVERSAL OF Sigma0, Sigma1, sigma0, sigma1")
    print("=" * 60)

    x = 0xCAFEBABE

    for name, fwd, inv_fn in [
        ("Sigma0", Sigma0, inv_Sigma0_fn),
        ("Sigma1", Sigma1, inv_Sigma1_fn),
        ("sigma0", sigma0, inv_sigma0_fn),
        ("sigma1", sigma1, inv_sigma1_fn),
    ]:
        y = fwd(x)
        if inv_fn is None:
            print(f"  {name}(0x{x:08x}) = 0x{y:08x}")
            print(f"  inv_{name}: NOT INVERTIBLE (matrix is singular, contains SHR)")
        else:
            x_inv = inv_fn(y)
            ok = x == x_inv
            print(f"  {name}(0x{x:08x}) = 0x{y:08x}")
            print(f"  inv_{name}(y) = 0x{x_inv:08x}  {'OK' if ok else 'FAIL'}")

    print()
    if inv_Sigma0_fn and inv_Sigma1_fn:
        print("  Sigma0/Sigma1: INVERTIBLE (XOR of rotations only, no SHR)")
    print("  sigma0/sigma1: sigma0/sigma1 contain SHR(3)/SHR(10) which")
    print("  LOSES bits (top bits become 0). The matrix is SINGULAR.")
    print("  These are NOT bijections -- multiple inputs map to same output.")
    print()


# ================================================================
# 3. REVERSE Ch(x,y,z) -- partial info needed
# ================================================================

def reverse_Ch(output: int, y: int, z: int) -> tuple:
    """
    Given output = Ch(x,y,z), y, and z, recover x bit-by-bit.

    Ch(x,y,z) = (x & y) ^ (~x & z)
    Bit by bit:
      if x_i = 1: output_i = y_i
      if x_i = 0: output_i = z_i

    So if y_i == z_i:  x_i is AMBIGUOUS
    If y_i != z_i:    x_i is determined exactly
    """
    x_known = 0
    x_mask = 0

    for i in range(32):
        yi = (y >> i) & 1
        zi = (z >> i) & 1
        oi = (output >> i) & 1

        if yi != zi:
            x_mask |= (1 << i)
            if oi == yi:
                x_known |= (1 << i)

    ambiguous_bits = bin((~x_mask) & MASK).count("1")
    num_possibilities = 1 << ambiguous_bits

    print(f"    Ambiguous bits: {ambiguous_bits} -> {num_possibilities} possible x values")
    print(f"    x_mask  = 0x{x_mask:08x}  (bits we CAN determine)")
    print(f"    x_known = 0x{x_known:08x}  (value at known bits)")

    results = []
    show_limit = 8
    for combo in range(min(num_possibilities, show_limit)):
        x = x_known
        bits = combo
        for i in range(32):
            if not (x_mask & (1 << i)):
                if bits & 1:
                    x |= (1 << i)
                bits >>= 1
        results.append(x)

    if num_possibilities > show_limit:
        combo = num_possibilities - 1
        x = x_known
        bits = combo
        for i in range(32):
            if not (x_mask & (1 << i)):
                if bits & 1:
                    x |= (1 << i)
                bits >>= 1
        results.append(x)

    return results, x_mask, x_known


def test_Ch_reversal():
    print("=" * 60)
    print("3. REVERSAL OF Ch(x, y, z)")
    print("=" * 60)
    x, y, z = 0xAABBCCDD, 0x12345678, 0xFEDCBA98
    output = Ch(x, y, z)
    print(f"  Ch(0x{x:08x}, 0x{y:08x}, 0x{z:08x}) = 0x{output:08x}")
    print(f"  Given output, y, z -- recover x:")
    results, mask, known = reverse_Ch(output, y, z)
    print(f"  First few candidates: {[f'0x{v:08x}' for v in results[:4]]}")
    print(f"  True x = 0x{x:08x}, in candidates? {x in results}")
    print(f"  Verdict: INVERTIBLE IF (y AND z) bits align; otherwise AMBIGUOUS")
    print(f"           In SHA-256 rounds, y,z are live variables so we CAN'T")
    print(f"           isolate x without solving the full system.")
    print()


# ================================================================
# 4. REVERSE Maj(x,y,z) -- same story, ambiguous
# ================================================================

def reverse_Maj(output: int, y: int, z: int) -> tuple:
    """
    Given Maj(x,y,z), y, z -- find possible x values.

    Maj(x,y,z) = (x&y) ^ (x&z) ^ (y&z)
    Bit by bit:
      If y_i = z_i:  Maj_i is independent of x_i -> ambiguous
      If y_i != z_i: Maj_i = x_i -> x_i is determined exactly
    """
    x_mask = 0
    x_known = 0

    for i in range(32):
        yi = (y >> i) & 1
        zi = (z >> i) & 1
        oi = (output >> i) & 1

        if yi != zi:
            x_mask |= (1 << i)
            x_known |= (oi << i)

    ambiguous = bin((~x_mask) & MASK).count("1")
    num_poss = 1 << ambiguous

    print(f"    Ambiguous bits: {ambiguous} -> {num_poss} possible x values")

    return num_poss, x_mask, x_known


def test_Maj_reversal():
    print("=" * 60)
    print("4. REVERSAL OF Maj(x, y, z)")
    print("=" * 60)
    x, y, z = 0xDEADBEEF, 0xCAFEBABE, 0x12345678
    output = Maj(x, y, z)
    print(f"  Maj(0x{x:08x}, 0x{y:08x}, 0x{z:08x}) = 0x{output:08x}")
    print(f"  Given output, y, z -- recover x:")
    num, mask, known = reverse_Maj(output, y, z)
    print(f"  x bits where y!=z (fully determined): mask=0x{mask:08x}, value=0x{known:08x}")
    print(f"  True x = 0x{x:08x}")
    print(f"  (x & mask) == known? {(x & mask) == known}")
    print(f"  Verdict: PARTIALLY INVERTIBLE -- need all 3 vars or full system solve")
    print()


# ================================================================
# 5. REVERSE add32 -- perfectly invertible
# ================================================================

def sub32(a: int, b: int) -> int:
    """Inverse of add32: subtraction mod 2^32."""
    return (a - b) & MASK


def test_add32_reversal():
    print("=" * 60)
    print("5. REVERSAL OF add32 (modular addition)")
    print("=" * 60)
    a, b, c = 0xDEADBEEF, 0xCAFEBABE, 0x12345678
    s = add32(a, b, c)
    print(f"  add32(0x{a:08x}, 0x{b:08x}, 0x{c:08x}) = 0x{s:08x}")
    print(f"  sub32(s, b) = 0x{sub32(s, b):08x}")
    print(f"  sub32(sub32(s, b), c) = 0x{sub32(sub32(s, b), c):08x}")
    recovered = sub32(sub32(s, b), c)
    print(f"  Recovered a? {recovered == a}")
    print(f"  Verdict: PERFECTLY INVERTIBLE (subtraction mod 2^32)")
    print()


# ================================================================
# RUN ALL TESTS
# ================================================================

if __name__ == "__main__":
    test_rotr_reversal()
    test_sigma_reversal()
    test_Ch_reversal()
    test_Maj_reversal()
    test_add32_reversal()
