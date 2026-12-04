# cl-ssl-ffi

CFFI bindings to OpenSSL's `libssl`/`libcrypto`, used as the OpenSSL backend
of the `cl-ssl` dispatcher.

## Requirements

OpenSSL 4 or 3. The libraries are loaded at runtime, preferring version 4 and
then falling back to version 3:

- Unix: `libssl.so.4` / `libcrypto.so.4`, then `.so.3`, then the unversioned
  `libssl.so` / `libcrypto.so`
- macOS: `libssl.4.dylib` / `libcrypto.4.dylib`, then `.3.dylib`, then
  `libssl.dylib` / `libcrypto.dylib`
- Windows: the OpenSSL 4 DLL names, then the OpenSSL 3 names, then the older
  1.1 and unversioned fallbacks

## Systems

- `cl-ssl-ffi` — the bindings and the OpenSSL-backed context, connection, BIO
  and stream code
- `cl-ssl-ffi/test` — the FiveAM suite

## Usage

Load the dispatcher with the FFI feature; it selects this backend and exposes
the unified `CL-SSL` API:

```common-lisp
(pushnew :ssl-backend-ffi *features*)
(ql:quickload "cl-ssl")
```

The native `CL-SSL-FFI` package remains available for lower-level work.

## Early data

`make-tls-context :max-early-data N` calls `SSL_CTX_set_max_early_data` for
that context; the old `cl-ssl:*max-early-data*` remains as a default when the
keyword is absent. The unified `tls13-write-early-data`,
`tls13-read-early-data`, `tls13-early-data-status` and
`tls13-early-data-available-p` map directly to the OpenSSL calls.

## Groups and signature algorithms

`make-ssl-context` and the unified `cl-ssl:make-tls-context` accept `:groups`
and `:sigalgs`. Values are OpenSSL colon-separated lists or Lisp lists:

```common-lisp
(cl-ssl:make-tls-context
  :groups "X25519MLKEM768:X25519:P-256"
  :sigalgs "mldsa65:ECDSA+SHA256:rsa_pss_rsae_sha256")
```

The names are OpenSSL's, so availability depends on the loaded build:
OpenSSL 3.5/4 knows the ML-KEM and ML-DSA names; older builds reject them.
A misspelled or unsupported name is a hard error, not a silent fallback.

The FFI suite has been run against OpenSSL 3.0.22 and OpenSSL 4.0.0. On 4.0.0,
`X25519MLKEM768` is accepted as a group and `mldsa65` as a signature
algorithm; on 3.0.22 those names are rejected as expected.

## Encrypted Client Hello

ECH needs OpenSSL 4 or a build with the ECH API. The unified
`cl-ssl:make-tls-context` accepts:

- `:ech-configs` — client `ECHConfigList` bytes;
- `:ech-key-files` — server ECH PEM files, the same files `openssl s_server
  -ech_key` reads;
- `:ech-grease` — set `SSL_OP_ECH_GREASE`.

`tls-ech-status` returns OpenSSL's `SSL_ech_get1_status` value,
`tls-ech-retry-config` returns the raw retry `ECHConfigList`, and
`tls-ech-accepted-p` maps success/backend/bad-name to T. Asking for ECH on a
build without the API is a hard error. `:ech-server-configs` is the
pure-Lisp-native form; use `:ech-key-files` with this backend.

## Tests

From the repository root, with no network access required:

```bash
make test-ffi
```

## License

GPL-3.0-or-later. See `LICENSE`.
