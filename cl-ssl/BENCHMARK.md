# cl-ssl TLS Benchmark vs nginx

Environment: 4-core Linux x64, SBCL 2.6.7, OpenSSL 3.0.20 (nginx 1.26.3),
loopback TCP, RSA-2048 certificate, 16 KB payload per connection,
full handshake per connection (no keep-alive, no session reuse).

## Full-handshake throughput (higher is better)

| Server | Implementation | Handshakes/sec | Relative |
|---|---|---|---|
| nginx | C + OpenSSL (asm-optimized) | ~172/s | 1.0x |
| cl-ssl | pure Common Lisp (SBCL) | ~10.5/s | **~16x slower** |

## Bulk throughput (keep-alive, AES-128-GCM, 16 KB payload)

| Server | Implementation | req/s | Throughput | Relative |
|---|---|---|---|---|
| nginx | C + OpenSSL (AES-NI) | ~7875/s | ~123 MB/s | 1.0x |
| cl-ssl (before) | pure Lisp, bit-loop GHASH | ~98/s | ~1.5 MB/s | ~80x slower |
| cl-ssl (GHASH fix) | pure Lisp, 16x256 table GHASH, fixnum words | ~632/s | ~9.9 MB/s | ~12x slower |
| cl-ssl (buffer reuse) | in-place GCM + per-connection reusable record/crypto buffers | ~900/s | ~14 MB/s | ~8.7x slower |

### What changed
- GHASH rewritten as a 16x256 precomputed table (byte-position Shoup
  mult), holding each 128-bit value as four `(unsigned-byte 32)` fixnum
  words so all arithmetic stays in fixnums (no bignum allocation).
- Table cached **per distinct H**. Earlier single-slot cache missed every
  record because TLS 1.3 uses separate client/server keys (two distinct H
  values alternate per record); a `hash-table` keyed by the four u32 words
  eliminates the per-record table rebuild.
- Micro-benchmark (`full-gcm` on 16 KB): **3.44 ms → 0.16 ms** (~21x).
- Record encryption/decryption now runs **in place**: the inner plaintext
  and the result (ciphertext||tag) are no longer each allocated as fresh 16
  KB arrays. `tls13-record-encrypt` accepts a reusable `WORK-BUFFER`; the
  per-record CTR encrypt uses `ironclad:encrypt` with `:start/:end` so a
  shared buffer holds inner+tag with no 16 KB allocation. Allocation per
  request (sb-sprof `:mode :alloc`, keep-alive, 16 KB payload) fell from
  ~1020 regions (~32 MB) to ~419 regions (~13.4 MB) for 200 requests.
- `%tls-send-record` writes each TLS 1.3 application record as a **single
  `write-sequence`** into a per-connection `record-buffer` (header + body
  copied in, then one write). Splitting the record into two `write-sequence`
  calls stalled ~30x under `:buffering :none` and was reverted.

### Experiments that did NOT help (recorded to avoid repeating)
- Caching the AES-CTR cipher key schedule (per-thread `hash-table`) and
  reusing it: `reinitialize-instance` re-expands the key schedule anyway,
  and manual ECB-keystream CTR (byte-wise XOR loop) was *slower* than
  ironclad's own `encrypt-in-place` CTR. Net: no throughput gain.
- Splitting a record into two `write-sequence` calls (header then body):
  under `:buffering :none` this caused a ~30x throughput regression (632 →
  ~22 req/s) due to an I/O stall; must use a single `write-sequence`.

## Where cl-ssl spends its time (sb-sprof, keep-alive serve loop)

| Cost center | Share |
|---|---|
| raw byte-array read/write (CTR XOR + per-record copies) | ~23% |
| GHASH multiply-table + write-Y + misc | ~15% |
| ironclad AES-128 block (software, no AES-NI) | ~2-4% |
| socket read / write / poll syscalls | ~5% |
| record encode/decode + per-record allocation (GC) | remainder |

GHASH is no longer the bottleneck. After the in-place crypto + buffer-reuse
work, the remaining ~8.7x gap is dominated by (1) the per-record
`ironclad:make-cipher` CTR object allocation and small 16-byte temporaries
(j0, tag, displaced views) in the encrypt path, and (2) the **stream/socket
framing** overhead in `record.lisp`. Software AES itself is a small slice
(~2-4%), so AES-NI would not, by itself, close the gap.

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
  pure-Lisp GHASH now runs the full `full-gcm` 16 KB path in ~0.16 ms
  (table-driven Shoup, 16x256, fixnum words). The GHASH fix alone took
  keep-alive bulk from ~98 req/s to ~632 req/s (~6.4x, gap ~80x → ~12x).
  The subsequent in-place GCM + per-connection reusable buffers took it to
  ~900 req/s (gap ~8.7x): `tls13-record-encrypt/decrypt` run in place and
  reuse per-connection `crypto-buffer`/`record-buffer` slots, so no fresh
  16 KB array is allocated per record. Closing the remaining ~8.7x bulk gap
  would require either eliminating the per-record `make-cipher` allocation
  (cache the CTR cipher and reset its counter via internals — fragile, and
  AES/CTR is only ~4% of CPU) or emitting hardware AES-GCM via SBCL VOPs
  (`sb-vm:define-vop` with raw `aesenc`/`aesenclast`/`pclmulqdq`), which is
  the only lever that addresses the still-present byte-movement + crypto
  cost. AES-NI VOPs are the largest remaining single opportunity but are a
  substantial implementation effort (data-vector-set replaced by an
  AESNI/PCLMUL instruction sequence).

## Update: hardware acceleration enabled (rev 92+)

The "substantial implementation effort" above turned out to be unnecessary:
ironclad ships SBCL x86-64 assembly for AES-NI and PCLMULQDQ behind its
`:ironclad-assembly` feature (with runtime CPU checks and portable
fallbacks). `cl-ssl.asd` now pushes that feature on SBCL/x86-64, so a
fresh build of ironclad uses `aesenc`/`pclmulqdq` automatically.

Measured on the development box (i7, AES-NI + PCLMULQDQ):

- AES-CTR keystream (16 KB record): ~411 MB/s through ironclad's CTR mode.
- `tls13-record-encrypt` in-process: ~72–86 MB/s (was ~37 MB/s before the
  batch of optimizations in revs 88–91).
- GHASH alone: ~182–235 MB/s (unrolled Shoup 8-bit tables, fused XOR pass).

## PCLMULQDQ GHASH (delivered, behind self-validating gate)

A third, successful attempt avoided Ironclad's VOP framework entirely:
`src/pclmul.lisp` defines the carry-less multiply VOPs with pure SBCL
primitives (`SB-C`/`SB-ASSEM`/`SB-VM`), sidestepping the Ironclad/SBCL
2.6.x incompatibility documented above.

Pipeline (all functions < 40 lines; hot helpers declared INLINE):
transform operands via within-byte bit reversal -> one VOP call for the
256-bit carryless product -> pure-u32 fold reduction mod
x^128+x^7+x^2+x+1 -> un-transform. `%pclmul-available-p` calibrates the
hardware path against the trusted table GHASH on deterministic vectors
before first use and memoizes; on mismatch every caller falls back to
tables.

Validation: 115/115 test suite; cross-decryption (HW-encrypted records
decrypt via the Python-validated table path and vice versa) over sizes
0..16384; per-step equivalence vs the NIST SP 800-38D bitwise algorithm.

Architecture (rev 110+):
- `%%pmul-lo-hi` VOP: raw 128×128→256-bit GF(2) carry-less multiply
  over 16-byte arrays. Fast (~40 SSE instructions).
- `%ghash-step-hw!`: per-step pipeline — XOR+reverse → VOP multiply →
  word-based fold → untransform. Scratch arrays (lo/hi/w/tmp) passed
  through from the bulk caller to avoid per-step allocation.
- `%ghash-words-pclmul`: bulk GHASH over AAD||CT||length-block,
  allocates scratch once, reuses across all blocks.
- Self-calibration on deterministic vectors; falls back to tables on
  any mismatch.

Measured record throughput today (CPU-time bench, noisy machine):
TABLE ~54-55 MB/s vs HW ~31-32 MB/s. Scratch arrays now pooled
across the bulk operation (eliminated per-step allocation). HW is
~40% slower than TABLE — remaining gap is the Lisp-side byte-reversal
(16× %ghash-revb per step) and word-based fold (~40 u32 ops).

Remaining known levers:

1. Fold reversal+reduce into a smaller VOP (SBCL rejected the prior
   60+ instruction fused VOP as too large for code generation). Target
   ~40 instructions: PSHUFB reversal + PCLMULQDQ multiply + SSE shift
   fold, all in one VOP. Expected to put HW clearly ahead of TABLE.
2. Single-write send path: encrypting at a reserved header offset would
   remove the last per-record copy; needs CTR keystream at a non-zero
   buffer offset (our own region implementation).


## Bulk throughput vs cl-ssl-ffi (CFFI to libssl)

Same loopback TCP environment, full TLS 1.3 handshake, RSA-2048,
keep-alive ping-pong, 2000 requests × 16 KB payload, AES-256-GCM-SHA384.

| Server | Implementation | req/s | MB/s | Relative |
|---|---|---|---|---|
| cl-ssl (pure Lisp) | native SBCL + ironclad (with PCLMULQDQ) | ~1342 | 22.0 | 1.0x |
| cl-ssl-ffi | CFFI to OpenSSL 3.0.20 libssl | ~5605 | 91.8 | **~4.2x faster** |

cl-ssl-ffi wins by delegating the AES-GCM and ECDH primitives to libssl's
assembly-optimized implementations. cl-ssl's bulk path still has 5-10x
headroom via further ironclad / PCLMULQDQ tuning, but the FFI binding
remains the right choice when libssl is available.
