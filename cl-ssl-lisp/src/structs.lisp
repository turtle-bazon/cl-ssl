;;; Structure definitions shared across the TLS sources.
;;;
;;; These live in their own file, loaded right after PACKAGES, because a
;;; DEFSTRUCT that comes after code using its accessors makes SBCL report
;;; every earlier call as one it could not inline: the layout was not seen
;;; when that file was compiled.  Defining both here keeps every reference in
;;; crypto, record, handshake and main after the structure it names.

(in-package #:cl-ssl.handshake)

(defstruct cipher-state
  key
  iv
  mac-key
  encryption-key
  sequence-number
  pending-p
  hash-key)

(in-package #:cl-ssl)

;;; TLS context management for the pure-Lisp backend.
;;;
;;; The FFI dispatcher (cl-ssl/src/backend-ffi.lisp) defines its own
;;; TLS-CONTEXT carrying the OpenSSL handles.  Defining both in one image
;;; makes SBCL treat the second DEFSTRUCT as an incompatible redefinition and
;;; abort the build, so this layout exists only when :SSL-BACKEND-FFI is off.
;;; CIPHER-STATE above stays unconditional: the record and handshake code in
;;; cl-ssl-lisp-core uses it under either backend.
#-ssl-backend-ffi
(defstruct (tls-context (:constructor %make-tls-context))
  certificate       ; X.509 leaf certificate (DER bytes)
  ;; Leaf first, then every intermediate from the PEM file.  A TLS server
  ;; must send them with the leaf: a client that receives only the leaf
  ;; cannot build a path to a root it trusts, even when the root is in its
  ;; store, because it does not have the intermediate that signs the leaf.
  certificate-chain
  private-key       ; ironclad RSA/ECC private key object
  private-key-plist ; parsed key plist (:type :n :e :d :p :q ...)
  protocols         ; list of supported protocols
  cipher-suites     ; list of supported cipher suites
  alpn-protocols    ; ALPN protocols to negotiate
  negotiated-alpn   ; negotiated ALPN protocol
  verify-mode       ; :none, :peer, :fail-if-no-peer-cert
  ca-certificates   ; trusted CA certificates (hash table)
  ca-cert-paths     ; list of PEM file paths to load
  ;; A function of the client's SNI name returning (VALUES cert key), or NIL.
  ;; The server handshake calls it before it sends the certificate.
  servername-provider
  hostname          ; server hostname for verification
  ;; Encrypted Client Hello: an ECHConfigList (raw octets) or a list of parsed
  ;; cl-ssl.ech:ech-config objects supplied by the caller, and whether to use
  ;; it.  The library never performs DNS itself.
  ech-configs
  ;; Server side: ((:config <ech-config> :private-key <32-byte X25519 scalar>) ...)
  ech-server-configs
  (ech-enabled t)
  ech-grease        ; T to send a GREASE ECH extension when no config is used
  ech-accepted      ; T when the handshake confirmed ECH acceptance
  ech-status        ; OpenSSL-style ECH status for the last handshake
  ech-retry-config-list ; raw ECHConfigList bytes from a rejecting server
  max-early-data    ; TLS 1.3 0-RTT limit in bytes; NIL/0 disables
  early-data        ; client: bytes queued for 0-RTT before the handshake
  early-data-status ; OpenSSL-style SSL_EARLY_DATA_* status
  early-data-received ; server: 0-RTT chunks read from the peer
  session-cache     ; session cache for resumption
  (session-cache-lock (bordeaux-threads:make-lock "session-cache"))
  ;; When true, a session ticket may be resumed only once: the server burns the
  ;; entry when it accepts an offer with it, and a replay of that same offer
  ;; is declined like an expired ticket. Off by default, because RFC 8446
  ;; leaves multi-use tickets legal and clients do resume more than once.
  single-use-tickets
  pending-psk       ; plist for next client handshake resumption offer
  ocsp-response     ; DER-encoded OCSP response for stapling (or NIL)
  peer-ocsp-response ; OCSP response stapled by the peer (client side, or NIL)
  preferred-group   ; force this key exchange group (triggers HRR)
  handshake-state   ; current handshake state
  read-state        ; current read cipher state
  write-state       ; current write cipher state
  stream            ; underlying stream
  ;; Where a resumable server handshake has got to, a tls-server-progress, or
  ;; NIL before one has been started. It cannot be made here: the struct is
  ;; defined in main.lisp, which this file loads before, so a default value
  ;; naming its constructor would be a function that does not exist yet.
  (server-progress nil)
  ;; The client handshake's place in its own sequence, a tls-client-progress, or
  ;; NIL before one has been started. The mirror of SERVER-PROGRESS: a client on
  ;; an event loop needs the same thing a server does - to stop between messages
  ;; and come back when the peer has sent the next one - and without it the only
  ;; client this library could build blocked until the handshake finished, which
  ;; in the same process as the event loop holds the GVL and stops the very loop
  ;; that owes it a reply.
  (client-progress nil)
  ;; The record reader for this connection, a tls-record-reader, or NIL before
  ;; one has been needed. It belongs to the connection rather than to a
  ;; handshake phase, because a record that is only half sent when a step
  ;; returns has to be finished by whoever reads next.
  (record-reader nil)
  (record-buffer nil)   ; reusable output buffer for TLS records (per-connection)
  (crypto-buffer nil))  ; reusable AEAD working buffer for record encryption (per-connection)
