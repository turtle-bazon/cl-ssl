# cl-ssl-lisp

The pure Common Lisp backend of the `cl-ssl` dispatcher: TLS 1.0–1.3 over
binary streams, with no FFI or external TLS library.

## Features

- **TLS 1.0, 1.1, 1.2, and 1.3** client and server handshakes
- **TLS 1.3**: full RFC 8446 key schedule, PSK session resumption,
  HelloRetryRequest, KeyUpdate post-handshake key rotation
- **Cipher suites**: AES-128/256-GCM, AES-128/256-CBC (with HMAC),
  ChaCha20-Poly1305
- **Key exchange**: ECDHE with X25519, secp256r1 (P-256), secp384r1 (P-384)
- **Mutual TLS**: client certificate authentication
- **ALPN** protocol negotiation
- **Post-quantum hybrid key exchange**: X25519MLKEM768 (RFC 10024) offered by
  default in TLS 1.3, with X25519/P-256/P-384 fallback
- **Post-quantum authentication**: ML-DSA-44/65/87 certificates and
  `CertificateVerify`, including PKCS#8 seed loading
- **Encrypted Client Hello (ECH)**: RFC 9849 client and server with HPKE,
  `ClientHelloInner`/`ClientHelloOuter`, padding, HRR confirmation,
  acceptance detection, `ech_outer_extensions` reconstruction and retry
  configurations
- **CRL checking**: parse and verify CRLs during chain validation, including
  distribution-point fetching through a caller-installed fetcher
- **Session resumption** for both TLS 1.2 (session ID) and TLS 1.3 (tickets)
- **TLS 1.3 0-RTT**: early-data keys, `EndOfEarlyData`, ticket limits and
  per-ticket replay rejection
- Pure Common Lisp — no FFI or external TLS library required
- Operates over any binary input/output stream pair

## Dependencies

- `ironclad-unsafe` systems for the cryptographic primitives, including
  ML-KEM-768 for X25519MLKEM768
- [flexi-streams](https://github.com/edicl/flexi-streams)
- [bordeaux-threads](https://github.com/sionescu/bordeaux-threads)
- [cl-base64](https://github.com/gwkkwg/cl-base64)
- [trivial-gray-streams](https://github.com/trivial-gray-streams/trivial-gray-streams)

## Quick start

```common-lisp
(asdf:load-system :cl-ssl-lisp)

;; --- Client ---
(defparameter *ctx* (cl-ssl:make-tls-context))
(setf (cl-ssl:tls-context-hostname *ctx*) "example.com")
(cl-ssl:tls-handshake *ctx* my-binary-stream :client)

;; Send data
(cl-ssl:tls-send-application-data *ctx*
                                  (flexi-streams:string-to-octets "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))

;; Receive data
(let ((response (cl-ssl:tls-receive-application-data *ctx*)))
  (flexi-streams:octets-to-string response))

;; Close
(cl-ssl:tls-close *ctx*)
```

```common-lisp
;; --- Server ---
(defparameter *sctx*
  (cl-ssl:make-tls-context :certificate "server-cert.pem"
                           :private-key "server-key.pem"))
(cl-ssl:tls-handshake *sctx* client-stream :server)

;; Read request, write response...
```

## Context configuration

```common-lisp
(cl-ssl:make-tls-context
  :certificate "/path/to/cert.pem"     ; server certificate chain (PEM)
  :private-key "/path/to/key.pem"      ; private key (PEM)
  :protocols '(:tls-1.2 :tls-1.3)      ; allowed versions
  :cipher-suites ...                    ; restrict cipher suites
  :alpn-protocols '("h2" "http/1.1")   ; ALPN offer
  :hostname "example.com"              ; SNI + hostname verification
  )
```

## Encrypted Client Hello

ECH is enabled by giving the context an `ECHConfigList` from the target's
DNS HTTPS record. The library never performs DNS itself:

```common-lisp
(let ((ctx (cl-ssl:make-tls-context :hostname "crypto.cloudflare.com"
                                    :verify-mode :peer)))
  (setf (cl-ssl:tls-context-ech-configs ctx) ech-config-list-bytes)
  (cl-ssl:tls-handshake ctx stream :client)
  (cl-ssl:tls-ech-accepted-p ctx))       ; T when the server accepted ECH
```

The outer hello carries the configuration's `public_name`; the inner hello
carries the real SNI and is HPKE-encrypted. `cl-ssl.ech:parse-ech-config-list`
is available if you want to inspect the configuration first. With no
configuration, `:ech-grease t` sends a GREASE ECH extension.

For a server, generate a configuration and private key and install them:

```common-lisp
(multiple-value-bind (config private-key)
    (cl-ssl.ech:generate-ech-config "public.example"
                                    :maximum-name-length 32)
  ;; Publish (cl-ssl.ech:serialize-ech-config-list (list config)) in DNS.
  (setf (cl-ssl:tls-context-ech-server-configs ctx)
        (list (list :config config :private-key private-key))))
```

The same server configuration can come from an OpenSSL ECH PEM file, so the
keyword is backend-neutral:

```common-lisp
(cl-ssl:make-tls-context :ech-key-files '("/etc/ssl/ech.pem"))
```

`cl-ssl.ech:write-ech-key-pem` writes that format, and
`cl-ssl.ech:parse-ech-key-file` reads it.

The server decrypts `ClientHelloOuter`, reconstructs `ClientHelloInner`
(including `ech_outer_extensions`), confirms acceptance, and sends its
configured retry list when it cannot decrypt the extension. Both backends
report the same `tls-ech-status` values, and `tls-ech-retry-config` returns
the raw retry `ECHConfigList`.

A rejected ECH completes the outer handshake, authenticates the certificate
against `public_name`, sends `ech_required`, and signals
`cl-ssl:tls-ech-rejected`. Read `tls-ech-rejected-retry-configs` for the
server's parsed retry configs, or retry with `:ech-enabled nil` when there are
none. A `HelloRetryRequest` rejection is handled the same way: the client
resends `ClientHelloOuter` and still collects retry configs.

## Early data

TLS 1.3 0-RTT is off until a context sets `:max-early-data` (or
`tls-context-max-early-data`). A client queues bytes before the handshake:

```common-lisp
(setf (cl-ssl:tls-context-max-early-data ctx) 16384)
(cl-ssl:tls13-write-early-data ctx payload)
(cl-ssl:tls-handshake ctx stream :client)
(cl-ssl:tls13-early-data-status ctx)   ; 2 accepted, 1 rejected
```

The server reads accepted data with `tls13-read-early-data` after its
handshake. Acceptance is bounded by the ticket's `max_early_data` and a
per-ticket replay flag; a rejected offer completes as a full handshake and
the application resends the payload as 1-RTT data. A ticket that accepted
0-RTT stays usable for 1-RTT resumption but cannot carry a second 0-RTT
payload. (OpenSSL's replay protection additionally makes every session
single-use while `max_early_data` is nonzero; the pure-Lisp server keeps the
more precise per-payload rule.)

The binder and resumption master secret use the RFC 8446 derivations
(`"res binder"` and the transcript through the client Finished), so resumption
and 0-RTT interoperate with OpenSSL. `openssl s_client` resumed this server's
tickets with accepted early data, and this client resumed `openssl s_server`
tickets with accepted early data.

The default CA store follows libssl's paths. `SSL_CERT_FILE` and
`SSL_CERT_DIR` override the built-in bundle list; `SSL_CERT_DIR` is a
colon-separated list of certificate directories.

## API overview

| Function | Description |
|----------|-------------|
| `make-tls-context` | Create a TLS context |
| `tls-handshake` | Perform handshake (client or server role) |
| `tls-send-application-data` | Encrypt and send application data |
| `tls-receive-application-data` | Read and decrypt one record |
| `tls-close` | Send close_notify and shut down |
| `tls-negotiated-version` | Post-handshake version (`:tls-1.3`, etc.) |
| `tls-negotiated-cipher-suite` | Post-handshake cipher suite value |
| `tls-get-alpn` | Get negotiated ALPN protocol |
| `tls13-set-resumption-ticket` | Store a ticket for session resumption |
| `tls13-send-key-update` | Initiate post-handshake key rotation |

See `src/packages.lisp` for the complete exported symbol list.

## Testing

The test suite runs entirely in-process using paired in-memory streams. From
the repository root:

```bash
SSL_BACKEND=lisp make test
```

This selects the pure-Lisp backend and runs the unified `cl-ssl-tests` suite
(the cross-backend checks plus `cl-ssl-lisp-tests`). The lisp suite can also be
loaded directly and run with `cl-ssl-lisp-tests::run-tests`.

Interop against real OpenSSL has been verified for both client and server
roles across all supported versions.

## OCSP stapling

Set `tls-context-ocsp-response` (DER bytes) on a server context and the
response is stapled automatically whenever the client sends
`status_request`. On the client side, read
`tls-context-peer-ocsp-response` after the handshake to inspect the
server's stapled response (TLS 1.3).

## Known limitations

- No DHE (finite-field) key exchange; ECDHE only

## License

GPL-3.0-or-later. See `LICENSE`.
