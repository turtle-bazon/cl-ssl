;;;; context.lisp -- SSL_CTX management
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; SSL Context class
;;; ---------------------------------------------------------------------------

(defclass ssl-context ()
  ((pointer
    :initarg :pointer
    :accessor ssl-context-pointer
    :documentation "Pointer to the SSL_CTX structure.")
   (method
    :initarg :method
    :initform :client
    :accessor ssl-context-method
    :documentation "The SSL method (:client, :server, or :generic).")
   (ech-config-list
    :initarg :ech-config-list
    :initform nil
    :accessor ssl-context-ech-config-list
    :documentation "Raw ECHConfigList applied to each client connection.")
   (freed-p
    :initform nil
    :accessor ssl-context-freed-p
    :documentation "Whether the context has been freed."))
  (:documentation "Wrapper around an OpenSSL SSL_CTX."))

(defmethod print-object ((ctx ssl-context) stream)
  (print-unreadable-object (ctx stream :type t)
    (if (ssl-context-freed-p ctx)
        (format stream "FREED")
        (format stream "~A ~A"
                (ssl-context-method ctx)
                (pointer-address (ssl-context-pointer ctx))))))

;;; ---------------------------------------------------------------------------
;;; Context creation and destruction
;;; ---------------------------------------------------------------------------

(defun make-ssl-context (&key (method :client)
                               min-version
                               max-version
                               verify-mode
                               certificate-file
                               private-key-file
                               ca-file
                               ca-path
                               alpn-protocols
                               groups
                               sigalgs
                               ech-config-list
                               ech-key-files
                               ech-grease)
  "Create and return a new SSL context.
METHOD is one of :CLIENT, :SERVER, or :GENERIC.
MIN-VERSION and MAX-VERSION are protocol version constants (e.g., +TLS1-2-VERSION+).
VERIFY-NAME is the verification mode (e.g., +VERIFY-PEER+).
CERTIFICATE-FILE and PRIVATE-KEY-FILE are paths to the certificate and key files.
CA-FILE and CA-PATH specify CA certificate locations.
ALPN-PROTOCOLS is a list of protocol strings (e.g., (\"h2\" \"http/1.1\")).
GROUPS and SIGALGS are OpenSSL colon-separated lists (or Lisp lists); an
unsupported name is an error."
  (ensure-initialized)
  (let* ((ssl-method (case method
                       (:client (tls-client-method))
                       (:server (tls-server-method))
                       (:generic (tls-method))
                       (t (error "Invalid SSL method: ~A" method))))
         (ctx (ssl-ctx-new ssl-method)))
    (when (null-pointer-p ctx)
      (error 'ssl-context-error
             :error-message "Failed to create SSL context"))
    (let ((result (make-instance 'ssl-context
                                :pointer ctx
                                :method method
                                :ech-config-list ech-config-list)))
      (handler-bind ((error (lambda (c)
                              (declare (ignore c))
                              (unless (ssl-context-freed-p result)
                                (free-ssl-context result)))))
        (progn
          ;; Set protocol version bounds
          (when min-version
            (context-set-min-version result min-version))
          (when max-version
            (context-set-max-version result max-version))

          ;; Set verification mode
          (when verify-mode
            (context-set-verify-mode result verify-mode))

          ;; Load certificate and key
          (when certificate-file
            (context-set-certificate-file result certificate-file))
          (when private-key-file
            (context-set-private-key-file result private-key-file))

          ;; Load CA certificates
          (when (or ca-file ca-path)
            (context-load-verify-locations result ca-file ca-path))

          ;; Set ALPN protocols
          (when alpn-protocols
            (context-set-alpn-protocols result alpn-protocols))

          ;; Set the TLS group and signature-algorithm lists. A name the
          ;; loaded OpenSSL does not know is a hard error, not a silent
          ;; fallback: a deployment that asked for PQ must not end up with
          ;; X25519 because of a typo.
          (when groups
            (unless (context-set-groups result groups)
              (error 'ssl-context-error
                     :error-message
                     (format nil "Failed to set TLS groups: ~A" groups))))
          (when sigalgs
            (unless (context-set-sigalgs result sigalgs)
              (error 'ssl-context-error
                     :error-message
                     (format nil "Failed to set TLS signature algorithms: ~A"
                             sigalgs))))

          ;; ECH.  A caller that asked for it on a build without the API gets
          ;; a hard error, just as an unsupported PQ group name does.  Client
          ;; ECHConfigList is applied per connection; server ECH keys live in
          ;; an ECHSTORE on the shared SSL_CTX.
          (when (and (or ech-config-list ech-grease)
                     (not (ech-supported-p)))
            (error 'ssl-context-error
                   :error-message
                   "This OpenSSL build does not provide the ECH API (OpenSSL 4 or later is required)"))
          (when ech-key-files
            (context-set-ech-key-files (ssl-context-pointer result)
                                       ech-key-files))
          (when ech-grease
            (context-set-ech-grease (ssl-context-pointer result)))

          result)))))

(defun free-ssl-context (ctx)
  "Free an SSL context."
  (unless (ssl-context-freed-p ctx)
    (ssl-ctx-free (ssl-context-pointer ctx))
    (setf (ssl-context-freed-p ctx) t))
  (values))

(defmacro with-ssl-context ((var &rest args) &body body)
  "Create an SSL context, bind it to VAR, execute BODY, then free the context."
  `(let ((,var (make-ssl-context ,@args)))
     (unwind-protect
          (progn ,@body)
       (free-ssl-context ,var))))

;;; ---------------------------------------------------------------------------
;;; Context configuration
;;; ---------------------------------------------------------------------------

(defun context-set-min-version (ctx version)
  "Set the minimum protocol version for CTX."
  (ssl-ctx-ctrl (ssl-context-pointer ctx)
                +ssl-ctrl-set-min-proto-version+
                version
                (null-pointer)))

(defun context-set-max-version (ctx version)
  "Set the maximum protocol version for CTX."
  (ssl-ctx-ctrl (ssl-context-pointer ctx)
                +ssl-ctrl-set-max-proto-version+
                version
                (null-pointer)))

(defun context-set-options (ctx options)
  "Set options on the SSL context."
  (ssl-ctx-ctrl (ssl-context-pointer ctx)
                +ssl-ctrl-set-options+
                options
                (null-pointer)))

(defun context-set-verify-mode (ctx mode)
  "Set the verification mode for CTX.
MODE is a combination of +VERIFY-NONE+, +VERIFY-PEER+, etc."
  (ssl-ctx-set-verify (ssl-context-pointer ctx) mode (null-pointer)))

(defun context-set-certificate-file (ctx file)
  "Load a certificate from FILE into CTX.
FILE_TYPE is 1 for PEM format. OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-ctx-use-certificate-file
                 (ssl-context-pointer ctx) file 1)))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message (format nil "Failed to load certificate from ~A" file)))))

(defun context-set-certificate-chain-file (ctx file)
  "Load a certificate and its intermediates from FILE into CTX.
Unlike CONTEXT-SET-CERTIFICATE-FILE, which reads one certificate, this uses
OpenSSL's chain loader, so the handshake carries the intermediate that signs
the leaf.  FILE_TYPE is 1 for PEM format."
  (let ((result (ssl-ctx-use-certificate-chain-file
                 (ssl-context-pointer ctx) file)))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message (format nil "Failed to load certificate chain from ~A"
                                    file)))))

(defun context-set-private-key-file (ctx file)
  "Load a private key from FILE into CTX.
FILE_TYPE is 1 for PEM format. OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-ctx-use-private-key-file
                 (ssl-context-pointer ctx) file 1)))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message (format nil "Failed to load private key from ~A" file)))))

(defun context-check-private-key (ctx)
  "Verify that the private key matches the certificate.
OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-ctx-check-private-key (ssl-context-pointer ctx))))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message "Private key does not match certificate"))))

(defun context-set-default-verify-paths (ctx)
  "Set the default CA certificate verification paths.
OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-ctx-set-default-verify-paths (ssl-context-pointer ctx))))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message "Failed to set default verify paths"))))

(defun context-load-verify-locations (ctx ca-file ca-path)
  "Load CA certificates from CA-FILE and/or CA-PATH.
OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-ctx-load-verify-locations
                 (ssl-context-pointer ctx)
                 (or ca-file (null-pointer))
                 (or ca-path (null-pointer)))))
    (when (zerop result)
      (error 'ssl-context-error
             :error-message (format nil "Failed to load verify locations: ~A ~A"
                                    ca-file ca-path)))))

(defconstant +ssl-ctrl-set-groups-list+ 92
  "SSL_CTRL_SET_GROUPS_LIST in OpenSSL's ssl.h.")
(defconstant +ssl-ctrl-set-sigalgs-list+ 98
  "SSL_CTRL_SET_SIGALGS_LIST in OpenSSL's ssl.h.")

(defun %colon-list (value)
  "VALUE as an OpenSSL colon-separated list string.
VALUE may already be a string, or a list of strings/keywords."
  (cond ((stringp value) value)
        ((listp value) (format nil "~{~A~^:~}" value))
        (t (princ-to-string value))))

(defun %context-set-string-list (ctx command value)
  "Apply VALUE as a NUL-terminated list to CTX with SSL_CTX_ctrl COMMAND."
  (cffi:with-foreign-string (string (%colon-list value))
    (= 1 (ssl-ctx-ctrl (ssl-context-pointer ctx) command 0 string))))

(defun context-set-groups (ctx groups)
  "Set the TLS group list for CTX.
GROUPS is a colon-separated string or a list of names, for example
\"X25519MLKEM768:X25519:P-256\" or '(\"X25519MLKEM768\" \"X25519\" \"P-256\").
Returns T on success, NIL when the loaded OpenSSL rejects a name."
  (%context-set-string-list ctx +ssl-ctrl-set-groups-list+ groups))

(defun context-set-sigalgs (ctx sigalgs)
  "Set the TLS signature-algorithm list for CTX.
SIGALGS is a colon-separated string or a list of OpenSSL names, for example
\"mldsa65:ECDSA+SHA256:rsa_pss_rsae_sha256\".
Returns T on success, NIL when the loaded OpenSSL rejects a name."
  (%context-set-string-list ctx +ssl-ctrl-set-sigalgs-list+ sigalgs))

(defun context-set-alpn-protocols (ctx protocols)
  "Set ALPN protocols for CTX.
PROTOCOLS is a list of strings, e.g., (\"h2\" \"http/1.1\")."
  (let* ((proto-data (encode-alpn-protocols protocols))
         (proto-len (length proto-data)))
    (with-foreign-pointer (buf proto-len)
      (loop for i below proto-len
            do (setf (mem-ref buf :unsigned-char i) (aref proto-data i)))
      (let ((result (ssl-ctx-set-alpn-protos (ssl-context-pointer ctx)
                                             buf
                                             proto-len)))
        (unless (zerop result)
          (error 'ssl-context-error
                 :error-message "Failed to set ALPN protocols"))))))

;;; ---------------------------------------------------------------------------
;;; ALPN encoding
;;; ---------------------------------------------------------------------------

(defun encode-alpn-protocols (protocols)
  "Encode a list of ALPN protocol strings into the wire format.
Each protocol is prefixed with its length byte. This is not a C string: there
is no zero terminator, and a trailing zero is a zero-length protocol to
OpenSSL."
  (let ((encoded (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                                    :fill-pointer 0)))
    (dolist (proto protocols)
      (let ((len (length proto)))
        (vector-push-extend len encoded)
        (loop for ch across proto
              do (vector-push-extend (char-code ch) encoded))))
    encoded))
