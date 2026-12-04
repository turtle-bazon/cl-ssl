# cl-ssl-ffi

CFFI bindings to OpenSSL's `libssl`/`libcrypto`, used as the OpenSSL backend
of the `cl-ssl` dispatcher.

## Requirements

OpenSSL 3.x. The libraries are loaded at runtime as `libssl.so.3` /
`libcrypto.so.3` on Unix, `libssl.dylib` / `libcrypto.dylib` on macOS, and the
OpenSSL 3/4 DLL names on Windows.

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

## Tests

From the repository root, with no network access required:

```bash
make test-ffi
```

## License

GPL-3.0-or-later. See `../LICENSE`.
