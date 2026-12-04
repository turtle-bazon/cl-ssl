# cl-ssl -- Unified TLS dispatcher

Selects `cl-ssl-lisp` (pure CL, ironclad-unsafe) or `cl-ssl-ffi` (OpenSSL) at **compile time** via feature `:ssl-backend-ffi`.

```
;; default: pure CL
(ql:quickload "cl-ssl")          ; -> cl-ssl-lisp backend, *ssl-backend* = :lisp

;; OpenSSL
(pushnew :ssl-backend-ffi *features*)
(ql:quickload "cl-ssl")          ; -> cl-ssl-ffi backend, *ssl-backend* = :ffi
```

## Unified API

Package `CL-SSL` exposes the same high-level API regardless of backend:

* Context: `make-tls-context`, `make-default-context`, `tls-context-p`,
  `tls-context-load-certificate`, `tls-context-load-private-key`,
  `tls-context-load-ca-certificates`, `tls-context-set-verify-mode`,
  `tls-context-set-hostname`, `tls-context-set-alpn`,
  accessors `tls-context-certificate`, `tls-context-private-key`,
  `tls-context-protocols`, `tls-context-cipher-suites`,
  `tls-context-alpn-protocols`, `tls-context-negotiated-alpn`, etc.
* Handshake / I/O: `tls-handshake`, `tls-close`, `tls-get-alpn`,
  `tls-negotiated-version`, `tls-negotiated-cipher-suite`,
  `tls-send-application-data`, `tls-receive-application-data`
  (`tls-encrypt`/`tls-decrypt` are aliases).
* Streams: `tls-stream`, `make-tls-stream`, `with-tls-stream`.
* Backend introspection: `*ssl-backend*`, `with-ssl-backend`, `ssl-backend`.

Low-level packages remain accessible:

* `CL-SSL.CRYPTO`, `CL-SSL.X509`, `CL-SSL.HANDSHAKE` (pure CL backend)
* `CL-SSL-FFI` (OpenSSL backend) when `:ssl-backend-ffi` is set.

## Migration

Existing code using `cl-ssl-lisp` directly should change its ASDF dependency from `cl-ssl-lisp` to `cl-ssl`. Internal slot access via `cl-ssl::tls-context-*` should be migrated to the exported accessors (`cl-ssl:tls-context-*`).

This repository is the standalone home of the stack. `cl-ssl` is consumed as
an ordinary ASDF dependency; at build time the desired backend is chosen via
the feature.

## Backend notes

* **:lisp** (default): `cl-ssl:tls-context` is the `cl-ssl-lisp` defstruct; handshake operates over any Gray stream, including in-memory duplex streams used in tests. TLS 1.3 offers the hybrid X25519MLKEM768 post-quantum group by default, and supports ML-DSA-44/65/87 certificates and CertificateVerify.
* **:ffi**: `cl-ssl:tls-context` is a new defstruct holding a `cl-ssl-ffi:ssl-context`/`ssl-connection`; handshake uses `SSL_set_fd` for `fd-stream` or a custom BIO (`lisp-bio-read`/`lisp-bio-write`) for generic Gray streams. ALPN, SNI, and cipher-suite selection are forwarded to OpenSSL. `:groups` and `:sigalgs` select the OpenSSL group and signature-algorithm lists; the names and their availability depend on the loaded OpenSSL build.

## License

GPL-3.0-or-later. See `LICENSE`.
