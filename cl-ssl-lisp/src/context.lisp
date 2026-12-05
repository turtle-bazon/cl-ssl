(in-package #:cl-ssl)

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
                              single-use-tickets servername-provider
                              ech-configs ech-server-configs ech-grease
                              ech-key-files max-early-data
                              (ech-enabled t))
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
    (when servername-provider
      (setf (tls-context-servername-provider ctx) servername-provider))
    (when ech-configs
      (setf (tls-context-ech-configs ctx) ech-configs))
    (let ((server-configs (copy-list ech-server-configs)))
      (dolist (file (cond ((null ech-key-files) nil)
                          ((or (stringp ech-key-files)
                               (pathnamep ech-key-files))
                           (list ech-key-files))
                          (t ech-key-files)))
        (multiple-value-bind (config private-key)
            (cl-ssl.ech:parse-ech-key-file file)
          (unless config
            (error "No ECHConfig in ECH key file ~A" file))
          (push (list :config config :private-key private-key)
                server-configs)))
      (when server-configs
        (setf (tls-context-ech-server-configs ctx)
              (nreverse server-configs))))
    (when max-early-data
      (setf (tls-context-max-early-data ctx) max-early-data))
    (setf (tls-context-ech-enabled ctx) ech-enabled
          (tls-context-ech-grease ctx) ech-grease)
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

(defun file-cache-stamp (path)
  "The cache component that changes when PATH is rewritten.
A certificate store renews by replacing the same path, so a cache keyed by
path alone would keep serving the previous certificate and key."
  (ignore-errors (file-write-date path)))

(defun tls-context-load-certificate (ctx cert-path)
  "Load an X.509 certificate chain from file. Handles PEM and DER formats.
The first certificate is the leaf; every following PEM block is an
intermediate that has to travel with it.  A client that receives only the
leaf cannot build a path to a root it trusts, even when that root is in its
store, because the intermediate that signs the leaf is missing."
  (let* ((cache-key (list :cert cert-path (file-cache-stamp cert-path)))
         (chain (gethash cache-key *cert-parse-cache*)))
    (unless chain
      (with-open-file (stream cert-path :element-type '(unsigned-byte 8))
        (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
          (read-sequence bytes stream)
          ;; Decode PEM to DER for storage (TLS handshake sends DER).
          (setf chain (cl-ssl.x509:pem-decode-all bytes))))
      (setf (gethash cache-key *cert-parse-cache*) chain))
    (setf (tls-context-certificate ctx) (first chain)
          (tls-context-certificate-chain ctx) chain))
  ctx)

(defun tls-context-load-private-key (ctx key-path)
  "Load private key from file (PEM or DER). Parses PKCS#1/PKCS#8 and creates ironclad key.
Parsed plist is memoized by path and file write date."
  (let* ((stamp (file-cache-stamp key-path))
         (key-cache-key (list :key key-path stamp))
         (object-cache-key (list :key-object key-path stamp)))
    ;; fast path: the key object itself is immutable and safe to share, so a
    ;; worker builds it once instead of once per accepted connection.
    (let ((obj (gethash object-cache-key *cert-parse-cache*)))
      (when obj
        (setf (tls-context-private-key ctx) obj
              (tls-context-private-key-plist ctx)
              (gethash key-cache-key *cert-parse-cache*))
        (return-from tls-context-load-private-key ctx)))
    (when (gethash key-cache-key *cert-parse-cache*)
      (let ((parsed (gethash key-cache-key *cert-parse-cache*)))
        (setf (tls-context-private-key-plist ctx) parsed)
        (let ((type (getf parsed :type)))
          (if (eq type :rsa)
              (let ((obj (cl-ssl.crypto:make-rsa-private-key
                          (getf parsed :n) (getf parsed :e) (getf parsed :d)
                          (getf parsed :p) (getf parsed :q))))
                (setf (tls-context-private-key ctx) obj
                      (gethash object-cache-key *cert-parse-cache*) obj))
              (setf (tls-context-private-key ctx) parsed
                    (gethash object-cache-key *cert-parse-cache*) parsed)))
        (return-from tls-context-load-private-key ctx)))
    (with-open-file (stream key-path :element-type '(unsigned-byte 8))
      (let ((bytes (make-array (file-length stream)
                               :element-type '(unsigned-byte 8))))
        (read-sequence bytes stream)
        (let ((parsed (cl-ssl.x509:parse-private-key bytes)))
          (when parsed
            (setf (gethash key-cache-key *cert-parse-cache*) parsed)
            (setf (tls-context-private-key-plist ctx) parsed)
            (let ((type (getf parsed :type)))
              (case type
                (:rsa
                 (let ((obj (cl-ssl.crypto:make-rsa-private-key
                             (getf parsed :n)
                             (getf parsed :e)
                             (getf parsed :d)
                             (getf parsed :p)
                             (getf parsed :q))))
                   (setf (tls-context-private-key ctx) obj
                         (gethash object-cache-key *cert-parse-cache*) obj)))
                (otherwise
                 (setf (tls-context-private-key ctx) parsed
                       (gethash object-cache-key *cert-parse-cache*) parsed)))))))))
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

(defun tls13-early-data-status (ctx)
  "OpenSSL-compatible early-data status for CTX: 0 not sent, 1 rejected,
2 accepted."
  (or (tls-context-early-data-status ctx) 0))

(defun tls13-early-data-available-p (ctx)
  "T when the server has buffered 0-RTT data to read."
  (not (null (tls-context-early-data-received ctx))))

(defun tls13-read-early-data (ctx buffer)
  "Copy buffered server 0-RTT data into BUFFER. Returns (VALUES N STATUS)."
  (let ((chunks (tls-context-early-data-received ctx)))
    (if (null chunks)
        (values 0 :want-read)
        (let* ((chunk (first chunks))
               (n (min (length buffer) (length chunk))))
          (replace buffer chunk :end2 n)
          (if (= n (length chunk))
              (setf (tls-context-early-data-received ctx) (rest chunks))
              (setf (first chunks) (subseq chunk n)))
          (values n :success)))))

(defun tls13-write-early-data (ctx buffer)
  "Queue BUFFER for 0-RTT. The ClientHello must not have been sent yet.
Repeated calls append, as repeated SSL_write_early_data calls do."
  (let ((queued (tls-context-early-data ctx)))
    (setf (tls-context-early-data ctx)
          (if queued
              (concatenate '(vector (unsigned-byte 8)) queued buffer)
              (copy-seq buffer)))
    (values (length (tls-context-early-data ctx)) :success)))

(defun tls-ech-status (ctx)
  "The OpenSSL-style ECH status of CTX's last handshake."
  (tls-context-ech-status ctx))

(defun tls-ech-retry-config (ctx)
  "Raw ECHConfigList bytes from a rejecting server, or NIL."
  (tls-context-ech-retry-config-list ctx))

(defun tls-ech-accepted-p (ctx)
  "T when the last client handshake on CTX used ECH and the server accepted
it.  NIL when ECH was not offered, was rejected, or this is a server."
  (not (null (tls-context-ech-accepted ctx))))
