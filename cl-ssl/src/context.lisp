(in-package #:cl-ssl)

;;; TLS context management

(defstruct tls-context
  certificate       ; X.509 certificate (DER bytes)
  private-key       ; RSA/ECC private key
  protocols         ; list of supported protocols
  cipher-suites     ; list of supported cipher suites
  alpn-protocols    ; ALPN protocols to negotiate
  negotiated-alpn   ; negotiated ALPN protocol
  verify-mode       ; :none, :peer, :fail-if-no-peer-cert
  ca-certificates   ; trusted CA certificates
  session-cache     ; session cache for resumption
  handshake-state   ; current handshake state
  read-state        ; current read cipher state
  write-state       ; current write cipher state
  stream)           ; underlying stream

(defun make-default-context ()
  "Create TLS context with default settings."
  (make-tls-context
   :protocols '(:tls-1.2)
   :cipher-suites (list +tls-ecdhe-rsa-with-aes-128-gcm-sha256+
                        +tls-ecdhe-rsa-with-aes-256-gcm-sha384+
                        +tls-rsa-with-aes-128-gcm-sha256+
                        +tls-rsa-with-aes-256-gcm-sha384+)
   :verify-mode :none
   :session-cache (make-hash-table :test 'equal)))

(defun tls-context-add-protocol (ctx protocol)
  "Add protocol to context."
  (pushnew protocol (tls-context-protocols ctx))
  ctx)

(defun tls-context-add-cipher-suite (ctx suite)
  "Add cipher suite to context."
  (pushnew suite (tls-context-cipher-suites ctx))
  ctx)

(defun tls-context-set-alpn (ctx protocols)
  "Set ALPN protocols."
  (setf (tls-context-alpn-protocols ctx) protocols)
  ctx)

(defun tls-context-load-certificate (ctx cert-path)
  "Load X.509 certificate from file."
  (with-open-file (stream cert-path :element-type '(unsigned-byte 8))
    (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
      (read-sequence bytes stream)
      (setf (tls-context-certificate ctx) bytes)))
  ctx)

(defun tls-context-load-private-key (ctx key-path)
  "Load private key from file (PEM or DER)."
  ;; For now, assume DER format
  (with-open-file (stream key-path :element-type '(unsigned-byte 8))
    (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
      (read-sequence bytes stream)
      (setf (tls-context-private-key ctx) bytes)))
  ctx)
