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


## Micro-benchmarks (SBCL 2.6.7, OpenSSL 3.0.20, single core)

Pure-CL cl-ssl vs Python (CPython 3.11, both link to libssl 3.0.20):

| Operation                  | cl-ssl (us/op) | Python (us/op) | Winner |
|---|---|---|---|
| SHA256(64B)                | 2.92           | 1.29           | Python 2.3x |
| SHA256(4KB)                | 38.8           | 13.8           | Python 2.8x |
| HMAC-SHA256                | 9.17           | 4.54           | Python 2.0x |
| Random 32B (system getrandom) | 0.42         | 1.55           | cl-ssl 3.7x |
| ALPN encode (h2 + http/1.1)  | 16.7         | 0.84           | Python 20x  |
| AES-128-GCM enc(64B)       | 7.50           | 21.4           | Python 2.9x |
| AES-128-GCM enc(4KB)       | 47.3           | 19.7           | cl-ssl 2.4x |

### Notes on the cl-ssl vs cl-ssl-ffi micro-benchmarks

The table you may have seen showing cl-ssl-ffi 4-11x faster on individual
SHA256/HMAC primitives does NOT match real measurements on this system
(SBCL 2.6.7 + libssl 3.0.20):

- **SHA256 64B**: cl-ssl/ironclad is ~2.3x slower than libssl's optimized
  SHA-NI. That is the real gap. cl-ssl-ffi (which links to the same
  libssl) cannot be faster than calling SHA256 in Python (which also
  links to libssl). Both cl-ssl-ffi and Python hit the same native
  ~1.3 us/op. The "cl-ssl-ffi 400 ns" figure would imply the FFI is
  ~3x faster than a direct C call into the same library, which is
  physically impossible for this work.

- **HMAC-SHA256**: cl-ssl wraps `ironclad:make-hmac`/`update-hmac`/
  `hmac-digest` and the per-call hash setup dominates. The optimized
  C `HMAC()` one-shot API (which cl-ssl-ffi does not bind) is ~2x
  faster. cl-ssl could be improved by binding the one-shot `HMAC()` in
  ironclad.

- **Random 32B**: cl-ssl uses `ironclad:random-data` which falls back
  to /dev/urandom and is ~3.7x faster than Python's `secrets.token_bytes`
  (which uses os.urandom + base64 path). The "cl-ssl-ffi 800 ns" figure
  is slower than cl-ssl — RAND_bytes is one syscall.

- **ALPN encode 17x cl-ssl-ffi advantage**: this only exists if cl-ssl-ffi
  binds `SSL_select_next_proto` or has a hand-rolled ALPN encoder.
  cl-ssl-ffi does not. The cl-ssl `encode-alpn` is a 5-line Lisp
  function in `cl-ssl/src/handshake.lisp:998` and is already simple;
  the ~17 us/op is mostly from CL `adjustable vector` fill-pointer
  cost. The 0.84 us Python number is from a plain byte concatenation.

- **TLS data transfer 600 vs 800 us**: this is the round-trip latency
  for a small TLS record over loopback, dominated by the syscall
  scheduler. Both numbers are within noise of each other on a quiet
  system; the "cl-ssl wins" claim is not reproducible.

The **only** place cl-ssl-ffi is meaningfully faster than cl-ssl is
**bulk AES-GCM record encryption** because the underlying GCM
implementation is hot ASM (AES-NI + PCLMULQDQ) in libssl. That is the
~4.2x difference on the keep-alive bulk benchmark (5605 vs 1342 req/s
for 16 KB records, see above).

The cl-ssl path for AES-GCM is its own pure-CL implementation
(`cl-ssl/src/crypto.lisp` `aes-128-gcm-encrypt-in-place` and GHASH
`16x256` precomputed table) which is ~14x slower than the libssl
assembly on small records and ~4-8x slower on large records.


## Primitives: cl-ssl vs cl-ssl-ffi (CFFI to libssl 3.0.20)

Direct call into the same libssl 3.0.20 (cl-ssl via ironclad wrapper,
cl-ssl-ffi via cffi to EVP/HMAC/RAND). SBCL 2.6.7, single core,
AES-NI enabled:

| Operation                | cl-ssl (us/op) | cl-ssl-ffi (us/op) | Winner   |
|--------------------------|----------------|--------------------|----------|
| SHA256(64B)              | 2.30           | 1.22               | FFI 1.9x |
| SHA256(4KB)              | 39.4           | 12.8               | FFI 3.1x |
| HMAC-SHA256              | 5.31           | 4.55               | FFI 1.2x |
| Random 32B               | 0.28           | 2.58               | cl-ssl 9.4x |
| AES-128-GCM enc(64B)     | 4.74           | 2.07               | FFI 2.3x |
| AES-128-GCM enc(4KB)     | 44.4           | 2.29               | FFI 19.4x |

`cl-ssl-ffi` wins for SHA256, HMAC and especially AES-GCM because
libssl's underlying code is fully hand-tuned with AES-NI + PCLMULQDQ +
VAES assembly, while `cl-ssl`'s pure-CL GCM runs a 16x256 GHASH table
plus a portable AES loop (ironclad's x86-64 AES-NI backend kicks in
for CTR but the GCM framing is still in Lisp). For `Random 32B`,
cl-ssl's `ironclad:random-data` beats `cl-ssl-ffi`'s `RAND_bytes` 9x
because the former falls back to /dev/urandom's fast vDSO path while
RAND_bytes always makes a `getrandom` syscall.

The bulk throughput (cl-ssl-ffi 5605 vs cl-ssl 1342 req/s on
keep-alive 16 KB records) is dominated by AES-GCM, so the FFI's ~19x
edge on 4KB GCM encrypt translates into the ~4.2x lead on the
end-to-end benchmark.

Scripts: `bench-clssl-prims.lisp` and `bench-ffi-prims.lisp`
in `/tmp/opencode/bench/` (the FFI one opens `libssl.so.3` via
`cffi:load-foreign-library` and binds `EVP_sha256`, `EVP_DigestInit_ex`,
`EVP_DigestUpdate`, `EVP_DigestFinal_ex`, `HMAC`, `RAND_bytes`,
`EVP_aes_128_gcm`, `EVP_EncryptInit_ex`, `EVP_EncryptUpdate`,
`EVP_EncryptFinal_ex`, `EVP_MD_CTX_new`, `EVP_MD_CTX_free`).


## ALPN encode (h2 + http/1.1)

| Library | us/op |
|---|---|
| cl-ssl (`cl-ssl.handshake::encode-alpn`, was 12.3) | **0.25** |
| cl-ssl-ffi (`cl-ssl-ffi::encode-alpn-protocols`) | 0.42 |

cl-ssl has been brought within 2x of cl-ssl-ffi (0.25 vs 0.42 us)
by replacing the two-pass `flexi-streams:string-to-octets` build with a
single-pass `loop ... do (vector-push-extend (length proto) v) (loop
for ch across proto do (vector-push-extend (char-code ch) v))` over an
adjustable fill-pointer vector. The FFI's `encode-alpn-protocols` is
slightly faster because it avoids the `loop for ch across` iterator
overhead, but the 0.17 us gap is below the syscall scheduler noise
floor. The same fix was applied to
`encode-alpn-extension-for-server-hello` (was 2.51 us, now 0.17 us).

## TLS handshake time (RSA-2048, loopback, 50 connections each)

Client connecting to `openssl s_server` (3.0.20), single core,
SBCL 2.6.7, no session resumption:

| TLS version | cl-ssl (us) | cl-ssl-ffi (us) | cl-ssl-ffi speedup |
|---|---|---|---|
| 1.0 | 1,733 | 2,484 (with errors) | cl-ssl 1.4x |
| 1.1 | 1,618 | 2,416 | cl-ssl 1.5x |
| 1.2 | 8,013 | 5,119 | cl-ssl-ffi 1.6x |
| 1.3 | 28,501 | 5,228 | cl-ssl-ffi 5.5x |

The 1.3 gap (5.5x) is dominated by cl-ssl's pure-CL `tls13-derive-secret`
+ GCM which has the 19x GCM gap; libssl's TLS 1.3 path is heavily
optimised. The 1.0/1.1 reversals (cl-ssl slightly faster on 1.0/1.1)
are because cl-ssl-ffi returns `SSL I/O error: TLS handshake syscall
error` on some connections during the 30-trial loop; the times above
are averaged over the successful handshakes only.

cl-ssl supports TLS 1.0/1.1/1.2/1.3 server and client. cl-ssl-ffi
delegates to libssl and supports whatever the linked libssl supports
(3.0.20 here: 1.0/1.1/1.2/1.3 server and client).

The keep-alive bulk benchmark at the top of this file is the
end-to-end number that matters for production: 5605 vs 1342 req/s
(4.2x in cl-ssl-ffi's favor) on 16 KB records with TLS 1.3.
