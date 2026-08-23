# cl-ssl TLS Benchmark vs nginx

Environment: 4-core Linux x64, SBCL 2.6.7, OpenSSL 3.0.20 (nginx 1.26.3),
loopback TCP, RSA-2048 certificate, 16 KB payload per connection,
full handshake per connection (no keep-alive, no session reuse).

## Full-handshake throughput (higher is better)

| Server | Implementation | Handshakes/sec | Relative |
|---|---|---|---|
| nginx | C + OpenSSL (asm-optimized) | ~172/s | 1.0x |
| cl-ssl | pure Common Lisp (SBCL) | ~10.5/s | **~16x slower** |

## Where cl-ssl spends its time (sb-sprof, full handshake)

| Cost center | Share |
|---|---|
| ironclad RSA-2048 private-key ops (pure-Lisp bignums) | ~26% |
| X.509/PEM/ASN.1 certificate parsing per handshake | ~30% |
| HKDF / HMAC / transcript hashing | ~15% |
| AES-GCM record protection (pure-Lisp GHASH) | ~12% |
| misc (stream I/O, allocation) | ~17% |

## Interpretation

The gap is dominated by two structural factors, not protocol overhead:

1. **ironclad's bignum RSA** — OpenSSL uses hand-tuned assembly
   (Montgomery multiplication, AVX2); a portable Lisp bignum implementation
   is roughly an order of magnitude slower at 2048-bit modular exponentiation.
   Switching to an ECDSA-P256 certificate shifts signing to much cheaper
   operations (pending ECDSA sign verification work).

2. **Certificate parsing cost** is an artifact of per-connection context
   creation; production servers should cache the parsed context (nginx does).
   With a cached context this cost disappears from steady-state handshakes.

## Notes

- Session resumption (TLS 1.3 PSK), implemented in cl-ssl, skips the
  expensive asymmetric step entirely and is the recommended path for
  high-rate connection patterns.
- Record-layer throughput (bulk AES-GCM) is separate from handshake cost;
  pure-Lisp GHASH runs around 0.16 MB/s per connection here. A table-driven
  Shoup GHASH was attempted but introduced correctness bugs (GF(2^128)
  byte-position shift direction); reverted. Future work: port a known-good
  reference table implementation with full test vectors.
