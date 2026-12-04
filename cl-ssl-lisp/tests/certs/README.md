# Test certificates

The PEM files in this directory are generated fixtures for the test suite.
They exist only to exercise certificate parsing, chain building, hostname
verification and the TLS handshakes.

The private keys are test-only. They are not secrets, they are not used
anywhere else, and they must never be used for a real service.

These files are covered by the same license as the rest of the project:
GPL-3.0-or-later. See `../../LICENSE`.
