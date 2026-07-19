# SHA-256 Reverse Engineering

A complete implementation of SHA-256 and its inverse functions, demonstrating exactly where the one-way property emerges.

## Features

- Full SHA-256 forward implementation with isolated primitives
- Inverse functions for each primitive (rotr, Sigma, Ch, Maj, add32)
- Message schedule reversal (64 words → 16 words)
- Single-round compression reversal
- Full 64-round compression reversal (with known final state)
- Bitcoin nonce finder attempts using inverse functions

## Key Finding

Every individual SHA-256 function is invertible, but the composition of 64 rounds creates information loss (512+256 bits → 256 bits). The inverse functions require the final working state, which is lost in forward computation—this is the source of SHA-256's preimage resistance.

## Files

- `sha256_forward.py` - Forward SHA-256 implementation
- `reverse_primitives.py` - Inverse functions for primitives
- `reverse_round.py` - Message schedule and round reversal
- `reverse_compression.py` - Full compression reversal
- `nonce_finder.py` - Bitcoin mining attempts
- `inverse_nonce_finder.py` - Three approaches to find nonce using inverse functions
- `direct_inverse_test.py` - Direct x → sha256(x) → inverse test
- `main.py` - Master demo running all reversal steps

## Usage

Run the master demo:
```bash
python main.py
```

Run the direct inverse test:
```bash
python direct_inverse_test.py
```

Run the nonce finder approaches:
```bash
python inverse_nonce_finder.py
```

## License

MIT License - see LICENSE file for details.
