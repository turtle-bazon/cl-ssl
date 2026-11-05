(in-package #:cl-ssl)

;;; TLS context management

(defstruct (tls-context (:constructor %make-tls-context))
  certificate       ; X.509 certificate (DER bytes)
  private-key       ; ironclad RSA/ECC private key object
  private-key-plist ; parsed key plist (:type :n :e :d :p :q ...)
  protocols         ; list of supported protocols
  cipher-suites     ; list of supported cipher suites
  alpn-protocols    ; ALPN protocols to negotiate
  negotiated-alpn   ; negotiated ALPN protocol
  verify-mode       ; :none, :peer, :fail-if-no-peer-cert
  ca-certificates   ; trusted CA certificates (hash table)
  ca-cert-paths     ; list of PEM file paths to load
  hostname          ; server hostname for verification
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

(defun make-default-context ()
  "Create TLS context with default settings."
  (%make-tls-context
   :protocols '(:tls-1.0 :tls-1.1 :tls-1.2 :tls-1.3)
   :cipher-suites (list +tls13-aes-128-gcm-sha256+
                        +tls13-aes-256-gcm-sha384+
                        +tls13-chacha20-poly1305-sha256+
                        +tls-ecdhe-rsa-with-aes-128-gcm-sha256+
                        +tls-ecdhe-rsa-with-aes-256-gcm-sha384+
                        +tls-ecdhe-rsa-with-aes-128-cbc-sha256+
                        +tls-ecdhe-rsa-with-aes-256-cbc-sha384+
                        +tls-rsa-with-aes-128-gcm-sha256+
                        +tls-rsa-with-aes-256-gcm-sha384+
                        +tls-ecdhe-rsa-with-aes-128-cbc-sha+
                        +tls-ecdhe-rsa-with-aes-256-cbc-sha+
                        +tls-rsa-with-aes-128-cbc-sha+
                        +tls-rsa-with-aes-256-cbc-sha+)
   :verify-mode :none
   :ca-certificates (cl-ssl.x509:make-default-ca-store)
   :session-cache (make-hash-table :test 'equal)))

(defun make-tls-context (&key certificate private-key
                              (protocols '(:tls-1.2 :tls-1.3))
                              cipher-suites alpn-protocols hostname
                              verify-mode ca-certificates session-cache
                              single-use-tickets)
  "Create a TLS context with optional PEM certificate/key paths,
allowed protocol versions, cipher suites, ALPN protocols, and hostname.
SINGLE-USE-TICKETS makes a session ticket resumable once only."
  (let ((ctx (make-default-context)))
    (setf (tls-context-certificate ctx) nil)
    (setf (tls-context-private-key ctx) nil)
    (when protocols
      (setf (tls-context-protocols ctx) (copy-list protocols)))
    (when cipher-suites
      (setf (tls-context-cipher-suites ctx) (copy-list cipher-suites)))
    (when alpn-protocols
      (tls-context-set-alpn ctx alpn-protocols))
    (when hostname
      (tls-context-set-hostname ctx hostname))
    (when certificate
      (tls-context-load-certificate ctx certificate))
    (when private-key
      (tls-context-load-private-key ctx private-key))
    (when ca-certificates
      (cond
        ((listp ca-certificates)
         (dolist (p ca-certificates)
           (tls-context-load-ca-certificates ctx p)))
        ((or (pathnamep ca-certificates) (stringp ca-certificates))
         (tls-context-load-ca-certificates ctx ca-certificates))
        (t
         ;; Assume it is a CA store object: use it directly.
         (setf (tls-context-ca-certificates ctx) ca-certificates))))
    (when verify-mode
      (tls-context-set-verify-mode ctx verify-mode))
    (when session-cache
      (setf (tls-context-session-cache ctx) session-cache))
    (when single-use-tickets
      (setf (tls-context-single-use-tickets ctx) single-use-tickets))
    ctx))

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

(defun tls-context-set-hostname (ctx hostname)
  "Set hostname for server name verification."
  (setf (tls-context-hostname ctx) hostname)
  ctx)

;; Memoize parsed certificates/keys by file path. TLS servers reload the
;; same PEM files per connection; parsing them is expensive.
#+sbcl
(defparameter *cert-parse-cache* (make-hash-table :test #'equal :synchronized t))
#-sbcl
(defparameter *cert-parse-cache* (make-hash-table :test #'equal))

(defun tls-context-load-certificate (ctx cert-path)
  "Load X.509 certificate from file. Handles PEM and DER formats."
  (let* ((cache-key (list :cert cert-path))
         (der (gethash cache-key *cert-parse-cache*)))
    (unless der
      (with-open-file (stream cert-path :element-type '(unsigned-byte 8))
        (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
          (read-sequence bytes stream)
          ;; Decode PEM to DER for storage (TLS handshake sends DER)
          (setf der (cl-ssl.x509:pem-decode bytes))))
      (setf (gethash cache-key *cert-parse-cache*) der))
    (setf (tls-context-certificate ctx) der))
  ctx)

(defun tls-context-load-private-key (ctx key-path)
  "Load private key from file (PEM or DER). Parses PKCS#1/PKCS#8 and creates ironclad key.
Parsed plist is memoized by path."
  ;; fast path: the key object itself is immutable and safe to share, so a
  ;; worker builds it once instead of once per accepted connection.
  (let ((obj (gethash (list :key-object key-path) *cert-parse-cache*)))
    (when obj
      (setf (tls-context-private-key ctx) obj
            (tls-context-private-key-plist ctx)
            (gethash (list :key key-path) *cert-parse-cache*))
      (return-from tls-context-load-private-key ctx)))
  (when (gethash (list :key key-path) *cert-parse-cache*)
    (let ((parsed (gethash (list :key key-path) *cert-parse-cache*)))
      (setf (tls-context-private-key-plist ctx) parsed)
      (let ((type (getf parsed :type)))
        (if (eq type :rsa)
            (let ((obj (cl-ssl.crypto:make-rsa-private-key
                        (getf parsed :n) (getf parsed :e) (getf parsed :d)
                        (getf parsed :p) (getf parsed :q)
                        (getf parsed :d-p) (getf parsed :d-q)
                        (getf parsed :q-inv))))
              (setf (tls-context-private-key ctx) obj
                    (gethash (list :key-object key-path) *cert-parse-cache*) obj))
            (setf (tls-context-private-key ctx) parsed
                  (gethash (list :key-object key-path) *cert-parse-cache*) parsed)))
      (return-from tls-context-load-private-key ctx)))
  (with-open-file (stream key-path :element-type '(unsigned-byte 8))
    (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
      (read-sequence bytes stream)
      (let ((parsed (cl-ssl.x509:parse-private-key bytes)))
        (when parsed
          (setf (gethash (list :key key-path) *cert-parse-cache*) parsed)
          (setf (tls-context-private-key-plist ctx) parsed)
          (let ((type (getf parsed :type)))
            (case type
              (:rsa
               (let ((obj (cl-ssl.crypto:make-rsa-private-key
                           (getf parsed :n)
                           (getf parsed :e)
                           (getf parsed :d)
                           (getf parsed :p)
                           (getf parsed :q)
                           (getf parsed :d-p)
                           (getf parsed :d-q)
                           (getf parsed :q-inv))))
                 (setf (tls-context-private-key ctx) obj
                       (gethash (list :key-object key-path) *cert-parse-cache*) obj)))
              (otherwise
               (setf (tls-context-private-key ctx) parsed
                     (gethash (list :key-object key-path) *cert-parse-cache*) parsed))))))))
  ctx)

;;; CA certificate management

(defun tls-context-load-ca-certificates (ctx path)
  "Load CA certificates from PEM file, directory, or list into context.
If PATH is already a CA store object, use it directly."
  (cond
    ((or (pathnamep path) (stringp path))
     (let ((store (or (tls-context-ca-certificates ctx)
                      (cl-ssl.x509:make-ca-store))))
       (if (or (pathname-name path) (pathname-type path))
           (cl-ssl.x509:ca-store-load-pem store path)
           (dolist (file (directory (merge-pathnames "*.pem" path)))
             (cl-ssl.x509:ca-store-load-pem store file)))
       (setf (tls-context-ca-certificates ctx) store)))
    ((listp path)
     (dolist (p path)
       (tls-context-load-ca-certificates ctx p)))
    (t
     ;; Assume it is a CA store object.
     (setf (tls-context-ca-certificates ctx) path)))
  ctx)

(defun tls-context-set-verify-mode (ctx mode)
  "Set certificate verification mode. MODE is :none, :peer, or :fail-if-no-peer-cert."
  (setf (tls-context-verify-mode ctx) mode)
  ctx)
