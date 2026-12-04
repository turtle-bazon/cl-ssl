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

## Tests

From the repository root, with no network access required:

```bash
make test-ffi
```

## License

GPL-3.0-or-later. See `LICENSE`.
