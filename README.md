# cl-ssl

Common Lisp TLS 1.0–1.3, with two interchangeable backends and one unified
dispatcher.

This repository is the standalone home of the TLS stack. System names and
package names are stable, so consumers can depend on it directly.

## Layout

| Directory | Systems | What it is |
|---|---|---|
| `cl-ssl` | `cl-ssl`, `cl-ssl-tests` | Unified dispatcher; selects one backend at compile time |
| `cl-ssl-conditions` | `cl-ssl-conditions` | Shared TLS error conditions, loaded before either backend |
| `cl-ssl-lisp` | `cl-ssl-lisp-core`, `cl-ssl-lisp`, `cl-ssl-lisp-tests` | Pure Common Lisp TLS, crypto, X.509 and record layer |
| `cl-ssl-ffi` | `cl-ssl-ffi`, `cl-ssl-ffi/test` | CFFI bindings to libssl/libcrypto |

Dependency shape:

```text
cl-ssl-conditions
   ├── cl-ssl-lisp-core ── cl-ssl-lisp
   └── cl-ssl-ffi
cl-ssl (dispatcher) → conditions + lisp-core + cl-cht
                       + cl-ssl-lisp or cl-ssl-ffi
```

## Backend selection

The backend is a **compile-time** choice:

```common-lisp
;; Default: pure Common Lisp
(ql:quickload "cl-ssl")          ; *ssl-backend* = :lisp

;; OpenSSL
(pushnew :ssl-backend-ffi *features*)
(ql:quickload "cl-ssl")          ; *ssl-backend* = :ffi
```

The selected backend must be fixed before the first load. A FASL set compiled
for one backend is not interchangeable with the other, so keep separate ASDF
output caches when switching (the `Makefile` below does this).

The pure-Lisp backend needs no C library. The FFI backend loads `libssl` and
`libcrypto` at runtime, preferring OpenSSL 4 and falling back to 3. The
current test environment uses OpenSSL 3.x.

## Post-quantum

The pure-Lisp backend offers the hybrid **X25519MLKEM768** group (RFC 10024)
in every TLS 1.3 ClientHello. The server prefers it when the client offers it,
and falls back to X25519, P-256 or P-384 when it does not. The hybrid shared
secret is `ML-KEM-768 shared secret || X25519 shared secret`; the ML-KEM
implementation comes from `ironclad-unsafe`.

For post-quantum authentication, the pure-Lisp backend supports the
**ML-DSA-44/65/87** parameter sets for certificates and `CertificateVerify`
signatures. TLS 1.3 advertises and negotiates all three. PKCS#8 private keys
carrying the 32-byte FIPS 204 seed are expanded on load, and the certificate
generator can create self-signed ML-DSA certificates from a key pair.

The OpenSSL FFI backend accepts explicit `:groups` and `:sigalgs` lists, so a
deployment can require X25519MLKEM768, ML-DSA-65 or a classical fallback. The
names and their availability depend on the loaded OpenSSL build; OpenSSL 3.5/4
provides the PQ names, and a misspelled or unsupported name is a hard error.

Interop was verified against Cloudflare and Google for X25519MLKEM768, and
against an OpenSSL 4.0.0 server for X25519MLKEM768 with an ML-DSA-65
certificate and `CertificateVerify` under peer verification.

## Encrypted Client Hello

The pure-Lisp backend implements ECH (RFC 9849) on both client and server.
The caller supplies an `ECHConfigList` from the server's DNS HTTPS record; the
library does no DNS of its own:

```common-lisp
(let ((ctx (cl-ssl:make-tls-context :hostname "crypto.cloudflare.com"
                                    :verify-mode :peer)))
  (setf (cl-ssl:tls-context-ech-configs ctx) ech-config-list-bytes)
  (cl-ssl:tls-handshake ctx stream :client)
  (cl-ssl:tls-ech-accepted-p ctx))
```

On the server, generate a key and configuration, publish the serialized
configuration in DNS, and install the pair:

```common-lisp
(multiple-value-bind (config private-key)
    (cl-ssl.ech:generate-ech-config "public.example"
                                    :maximum-name-length 32)
  ;; Publish (cl-ssl.ech:serialize-ech-config-list (list config)) in DNS,
  ;; then:
  (setf (cl-ssl:tls-context-ech-server-configs ctx)
        (list (list :config config :private-key private-key))))
```

The server tries each configured key, reconstructs `ClientHelloInner`
including `ech_outer_extensions`, and confirms acceptance in
`ServerHello.random` or in the `HelloRetryRequest` extension. If it cannot
decrypt an offered ECH extension, it proceeds with `ClientHelloOuter` and
advertises its configured retry list in `EncryptedExtensions`.

With no configuration, `:ech-grease t` sends a GREASE ECH extension so the
ClientHello has the same shape as one that offers real ECH.

The client builds a `ClientHelloInner` with the real SNI, encrypts it with
HPKE (X25519, HKDF-SHA256/SHA-384, AES-128/256-GCM or ChaCha20-Poly1305) and
sends a `ClientHelloOuter` whose SNI is the configuration's `public_name`.
The padding follows RFC 9849 Section 6.1.3, and acceptance is checked against
`ServerHello.random` or the `HelloRetryRequest` confirmation extension. The
transcript uses the inner hello, and a retry after HRR reuses the HPKE context.

If the server rejects ECH, the client does not silently accept the outer
hello. It completes the outer handshake, authenticates the certificate
against the configuration's `public_name`, sends the `ech_required` alert and
signals `tls-ech-rejected`. When the server supplied retry configurations in
`EncryptedExtensions`, the condition's `retry-configs` slot carries them as
parsed configs; serialize them with `cl-ssl.ech:serialize-ech-config-list`
for the next connection. With no usable retry config, retry with
`:ech-enabled nil`. The same applies when rejection is detected in a
`HelloRetryRequest`: the client continues as `ClientHelloOuter` and still
reports the server's retry configs.

ECH configurations are caller-supplied, so a stale configuration can also be
replaced by fetching a fresh HTTPS record. On OpenSSL 4 the FFI backend also
implements ECH: `:ech-configs` takes the same raw `ECHConfigList`, server
keys are loaded from OpenSSL ECH PEM files with `:ech-key-files`, and
`tls-ech-status` / `tls-ech-retry-config` report the OpenSSL result. On an
OpenSSL build without the ECH API, asking for ECH is a hard error.

Interop was verified against `crypto.cloudflare.com`: TLS 1.3 completed with
peer verification and the server accepted ECH.

## Early data

TLS 1.3 0-RTT is implemented in both backends. Enable it per context and
queue data before the handshake:

```common-lisp
(setf (cl-ssl:tls-context-max-early-data ctx) 16384)
(cl-ssl:tls13-write-early-data ctx payload)
;; resume with a ticket that advertised max_early_data
(cl-ssl:tls-handshake ctx stream :client)
(cl-ssl:tls13-early-data-status ctx)   ; 2 accepted, 1 rejected, 0 not sent
```

The OpenSSL backend queues those bytes until the connection exists, then
calls `SSL_write_early_data` before `SSL_connect`, which is the order libssl
requires. A server reads accepted data with `tls13-read-early-data`; the
OpenSSL backend consumes `SSL_read_early_data` before `SSL_accept`, in both
the blocking and stepped handshake paths.

The ticket's own limit and a per-ticket replay flag decide acceptance, and a
rejected offer still completes the full handshake; the application must resend
its payload as 1-RTT data when the status is `1`. Client and server 0-RTT were
checked against OpenSSL 4 in both directions.

## Trust stores

Certificate verification follows libssl's default paths. `SSL_CERT_FILE` and
`SSL_CERT_DIR` override them in both backends, exactly as they do for
`X509_STORE_set_default_paths`. Platform-native stores such as the macOS
Keychain or the Windows certificate APIs are not part of libssl and are not
implemented here; an application that needs one should supply its own CA
bundle or store.

## Revocation

The pure-Lisp backend supports OCSP stapling and CRL checking. Parse one or
more CRLs with `cl-ssl.x509:parse-crl`, then pass them to
`verify-certificate-chain` with `:crls` and `:check-revocation t` (or
`:require` to reject a certificate with no matching CRL). CRLs are parsed,
signature-checked and checked against their validity window locally.

CRL Distribution Points are parsed too. Install
`cl-ssl.x509:*crl-fetcher*` to a function of one URI returning CRL bytes, and
chain verification will fetch from those URIs. CL-SSL does no network I/O
itself; the hook lets the application plug in its own HTTP client.

## Quick start

```common-lisp
;; Client
(defparameter *ctx* (cl-ssl:make-tls-context))
(setf (cl-ssl:tls-context-hostname *ctx*) "example.com")
(cl-ssl:tls-handshake *ctx* stream :client)
(cl-ssl:tls-send-application-data *ctx* octets)
(let ((reply (cl-ssl:tls-receive-application-data *ctx*)))
  ...)
(cl-ssl:tls-close *ctx*)

;; Server
(defparameter *sctx*
  (cl-ssl:make-tls-context :certificate "cert.pem"
                           :private-key "key.pem"))
(cl-ssl:tls-handshake *sctx* client-stream :server)
```

See `cl-ssl/README.md` for the unified API and backend notes, and
`cl-ssl-lisp/README.md` for the pure-Lisp feature set.

## Tests

The suites need no external network or fixed ports; they use in-memory stream
pairs and one loopback TCP check on an ephemeral port.

The backend is selected before the test systems load, by `SSL_BACKEND`:

```sh
make test                  # SSL_BACKEND=lisp (default)
SSL_BACKEND=ffi make test  # OpenSSL backend
```

`make test` loads `cl-ssl/tests/backend.lisp`, which reads `SSL_BACKEND`,
sets or removes `:ssl-backend-ffi`, and rejects unknown values instead of
silently falling back. It then runs the unified `cl-ssl-tests` suite: the
cross-backend checks plus the selected backend's own suite (`cl-ssl-lisp-tests`
for `lisp`, `cl-ssl-ffi/test` for `ffi`).

CI runs `make test` with SBCL, Clozure CL and ECL across Linux and FreeBSD for
both backends; Windows runs the pure-Lisp backend only. Each backend uses its
own FASL cache under `_build/fasl/<backend>`; `make clean` removes the whole
build directory.

## Dependencies

- `ironclad-unsafe` systems for the cryptographic primitives
- `flexi-streams`, `bordeaux-threads`, `cl-base64`, `trivial-gray-streams`
- `cffi` for the OpenSSL backend
- `cl-cht` for the dispatcher and OpenSSL backend caches
- `usocket` and `fiveam` for the tests

## License

GPL-3.0-or-later. See `LICENSE`.
