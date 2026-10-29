# cl-ssl -- Unified TLS dispatcher

Selects `cl-ssl-lisp` (pure CL, ironclad) or `cl-ssl-ffi` (OpenSSL) at **compile time** via feature `:ssl-backend-ffi`, mirroring `cl-pnet`'s `pnet-backend-libuv` selection.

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

`pesekey` now depends on `cl-ssl` instead of `cl-ssl-lisp`; at build time the desired backend is chosen via the feature.

## Backend notes

* **:lisp** (default): `cl-ssl:tls-context` is the `cl-ssl-lisp` defstruct; handshake operates over any Gray stream (including `cl-pnet:fd-stream` and in-memory duplex streams used in tests).
* **:ffi**: `cl-ssl:tls-context` is a new defstruct holding a `cl-ssl-ffi:ssl-context`/`ssl-connection`; handshake uses `SSL_set_fd` for `fd-stream` or a custom BIO (`lisp-bio-read`/`lisp-bio-write`) for generic Gray streams. ALPN, SNI, and cipher-suite selection are forwarded to OpenSSL.

## TODO (API unification)

* [done] Normalize `protocols` <-> `min-version`/`max-version` and `cipher-suites` <-> OpenSSL cipher strings.
* [done] Expose `ca-file`/`ca-path` via unified `ca-certificates` (pathname, list, or `ca-store`).
* [done] Unify error conditions (`tls-error` vs `ssl-error`): FFI `ssl-error` and its I/O/certificate/connection subtypes are now subtypes of the unified `tls-error` / `tls-io-error` / `tls-certificate-error` / `tls-handshake-error`.
* [done] Complete `tls-stream` Gray methods for the FFI backend (currently minimal).
* [done] X.509 certificate creation (finding 2): RSA, ECDSA (P-256/P-384/P-521), Ed25519 self-signed cert generator implemented.
* [done] Signing asymmetry (finding 3): Ed25519 OID + verify added; ECDSA sign available (secp256r1/384/521).
* [done] Add `cl-ssl/tests` cross-backend suite: context creation, TLS 1.2/1.3 handshake + data exchange, hostname verification, and version negotiation helpers run under both backends via `with-ssl-backend`.
