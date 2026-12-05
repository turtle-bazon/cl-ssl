(in-package #:cl-ssl)

;;; backend-ffi.lisp -- OpenSSL backend (cl-ssl-ffi) for unified cl-ssl

(defstruct (tls-context (:constructor %make-tls-context-ffi)
                        (:conc-name tls-context-))
  certificate
  ;; The pure-Lisp handshake code in cl-ssl-lisp-core reads this slot even
  ;; when OpenSSL does the handshake, so the FFI layout carries it too.
  ;; OpenSSL loads the whole PEM bundle itself; this slot keeps the shared
  ;; code compiling and tells QUIC consumers what the file held.
  certificate-chain
  private-key
  private-key-plist
  protocols
  cipher-suites
  groups
  sigalgs
  ech-config-list
  ech-key-files
  ech-grease
  (ech-enabled t)
  ech-status
  ech-accepted
  ech-retry-config
  max-early-data
  early-data
  early-data-received
  early-data-read-done
  alpn-protocols
  negotiated-alpn
  verify-mode
  ca-certificates
  ca-file
  ca-path
  ;; A function of the client's SNI name returning (VALUES cert key), or NIL.
  ;; OpenSSL calls it during the handshake so one listener can serve several
  ;; names from separate certificate stores.
  servername-provider
  hostname
  session-cache
  ffi-ctx
  ffi-conn
  ffi-rbio
  ffi-wbio
  stream
  negotiated-version
  negotiated-cipher
  resumption-session)

(defun make-default-context ()
  (%make-tls-context-ffi
   :protocols (quote (:tls-1.0 :tls-1.1 :tls-1.2 :tls-1.3))
   :cipher-suites (list #x1301 #x1302 #x1303)
   :verify-mode :none
   :session-cache (make-hash-table :test (quote equal))))

(defun %ffi-ech-config-bytes (configs)
  "Normalize an ECHConfigList or a list of parsed configs to raw bytes."
  (cond ((null configs) nil)
        ((typep configs '(vector (unsigned-byte 8))) configs)
        ((listp configs) (cl-ssl.ech:serialize-ech-config-list configs))
        (t configs)))

(defun make-tls-context (&key certificate private-key
                              protocols
                              min-version max-version
                              cipher-suites groups sigalgs
                              alpn-protocols hostname
                              verify-mode ca-certificates ca-file ca-path
                              servername-provider
                              session-cache method
                              ech-configs ech-server-configs ech-grease
                              ech-key-files max-early-data (ech-enabled t))
  (declare (ignore method))
  (when (and ech-server-configs (not ech-key-files))
    (error 'tls-error
           :message
           "The OpenSSL backend loads ECH server keys from PEM files; use :ECH-KEY-FILES"))
  (when (and ech-enabled
             (or ech-configs ech-key-files ech-grease)
             (not (cl-ssl-ffi:ech-supported-p)))
    (error 'tls-error
           :message
           "This OpenSSL build does not provide the ECH API; OpenSSL 4 or later is required"))
  (let* ((ech-key-files
           (cond ((null ech-key-files) nil)
                 ((or (stringp ech-key-files) (pathnamep ech-key-files))
                  (list ech-key-files))
                 (t ech-key-files)))
         (protocols (or (when (or min-version max-version)
                          (let ((mn (cond ((keywordp min-version)
                                           (case min-version (:tls-1.0 #x0301) (:tls-1.1 #x0302)
                                                             (:tls-1.2 #x0303) (:tls-1.3 #x0304) (t #x0303)))
                                         ((integerp min-version) min-version)
                                         (t #x0303)))
                                (mx (cond ((keywordp max-version)
                                           (case max-version (:tls-1.0 #x0301) (:tls-1.1 #x0302)
                                                             (:tls-1.2 #x0303) (:tls-1.3 #x0304) (t #x0304)))
                                         ((integerp max-version) max-version)
                                         (t #x0304))))
                            (cl-ssl:versions->protocols mn mx)))
                      protocols
                      '(:tls-1.2 :tls-1.3)))
         (ctx (%make-tls-context-ffi
              :protocols (copy-list protocols)
              :cipher-suites (when cipher-suites (copy-list cipher-suites))
              :groups groups
              :sigalgs sigalgs
              :ech-config-list (when ech-enabled
                                 (%ffi-ech-config-bytes ech-configs))
              :ech-key-files (when ech-enabled ech-key-files)
              :ech-grease (and ech-enabled ech-grease)
              :ech-enabled ech-enabled
              :max-early-data max-early-data
              :alpn-protocols (when alpn-protocols (copy-list alpn-protocols))
              :hostname hostname
              :verify-mode (or verify-mode :none)
              :ca-certificates ca-certificates
              :ca-file ca-file
              :ca-path ca-path
              :servername-provider servername-provider
              :session-cache (or session-cache (make-hash-table :test (quote equal))))))
    (when certificate (tls-context-load-certificate ctx certificate))
    (when private-key (tls-context-load-private-key ctx private-key))
    (when ca-certificates
      (cond
        ((listp ca-certificates)
         (dolist (p ca-certificates)
           (tls-context-load-ca-certificates ctx p)))
        ((or (pathnamep ca-certificates) (stringp ca-certificates))
         (tls-context-load-ca-certificates ctx ca-certificates))
        (t
         (setf (tls-context-ca-certificates ctx) ca-certificates))))
    ctx))

(defun tls-context-share (template)
  "A new per-connection context that reuses TEMPLATE's OpenSSL SSL_CTX.

OpenSSL's SSL_CTX holds the certificate, key, protocol and ALPN
configuration and is designed to be shared by every connection; only the
SSL object, its BIOs and its handshake state are per-connection. Building a
fresh SSL_CTX and re-reading the certificate and key for every accepted
socket put file I/O and PEM parsing on the event-loop thread and serialised
TLS handshakes. The clone below keeps the per-connection slots separate and
points at the shared SSL_CTX."
  (let ((ctx (%make-tls-context-ffi
              :protocols (copy-list (tls-context-protocols template))
              :cipher-suites (copy-list (tls-context-cipher-suites template))
              :groups (tls-context-groups template)
              :sigalgs (tls-context-sigalgs template)
              :ech-config-list (tls-context-ech-config-list template)
              :ech-key-files (tls-context-ech-key-files template)
              :ech-grease (tls-context-ech-grease template)
              :ech-enabled (tls-context-ech-enabled template)
              :ech-status (tls-context-ech-status template)
              :ech-accepted (tls-context-ech-accepted template)
              :ech-retry-config (tls-context-ech-retry-config template)
              :max-early-data (tls-context-max-early-data template)
              :alpn-protocols (copy-list (tls-context-alpn-protocols template))
              :verify-mode (tls-context-verify-mode template)
              :ca-certificates (tls-context-ca-certificates template)
              :ca-file (tls-context-ca-file template)
              :ca-path (tls-context-ca-path template)
              :servername-provider (tls-context-servername-provider template)
              :hostname (tls-context-hostname template)
              :session-cache (tls-context-session-cache template)
              :certificate (tls-context-certificate template)
              :private-key (tls-context-private-key template))))
    ;; Initialise the shared SSL_CTX once, then let every clone use it.
    (%ensure-ffi-ctx template :method :server)
    (setf (tls-context-ffi-ctx ctx) (tls-context-ffi-ctx template))
    ctx))

(defun %ffi-verify-mode (mode)
  (case mode
    (:none cl-ssl-ffi:+verify-none+)
    (:peer cl-ssl-ffi:+verify-peer+)
    (:fail-if-no-peer-cert (logior cl-ssl-ffi:+verify-peer+ cl-ssl-ffi:+verify-fail-if-no-peer-cert+))
    (otherwise cl-ssl-ffi:+verify-none+)))

(defvar *max-early-data* 0
  "Maximum TLS 1.3 early data (0-RTT) bytes allowed.  0 disables 0-RTT.")

(defun %ensure-ffi-ctx (ctx &key (method :client))
  (unless (tls-context-ffi-ctx ctx)
    (let* ((verify (%ffi-verify-mode (tls-context-verify-mode ctx)))
           (ca-file (or (tls-context-ca-file ctx)
                        (when (and (tls-context-ca-certificates ctx)
                                   (stringp (tls-context-ca-certificates ctx)))
                          (namestring (tls-context-ca-certificates ctx)))))
           (ca-path (tls-context-ca-path ctx))
           (ffi-ctx (cl-ssl-ffi:make-ssl-context
                     :method method
                     :verify-mode verify
                     :alpn-protocols (tls-context-alpn-protocols ctx)
                     :groups (tls-context-groups ctx)
                     :sigalgs (tls-context-sigalgs ctx)
                     :ech-config-list (tls-context-ech-config-list ctx)
                     :ech-key-files (tls-context-ech-key-files ctx)
                     :ech-grease (tls-context-ech-grease ctx)
                     :ca-file ca-file
                     :ca-path ca-path)))
      (setf (tls-context-ffi-ctx ctx) ffi-ctx)
      ;; SNI is installed on the shared SSL_CTX: the callback runs for every
      ;; connection that uses it and replaces the certificate on the SSL
      ;; object, so the per-connection context clone stays untouched.
      (when (tls-context-servername-provider ctx)
        (ignore-errors
          (cl-ssl-ffi:context-set-servername-provider
           ffi-ctx (tls-context-servername-provider ctx))))
      ;; A peer-verifying context with no explicit CA material trusts the
      ;; system store, exactly as the pure-Lisp client does through
      ;; CL-SSL.X509:MAKE-DEFAULT-CA-STORE. OpenSSL does not load its default
      ;; verify paths on its own, so without this every :PEER handshake would
      ;; fail unless the caller named a bundle.
      (when (and (member (tls-context-verify-mode ctx)
                         '(:peer :fail-if-no-peer-cert))
                 (null ca-file)
                 (null ca-path))
        (ignore-errors (cl-ssl-ffi:context-set-default-verify-paths ffi-ctx)))
      ;; Apply stored cert/key if they were set before ffi-ctx creation.
      ;; The chain loader is deliberate: a PEM file from ACME carries the
      ;; leaf and its intermediates, and the handshake must send all of them.
      (when (tls-context-certificate ctx)
        (ignore-errors
          (cl-ssl-ffi:context-set-certificate-chain-file
           ffi-ctx (namestring (tls-context-certificate ctx)))))
      (when (tls-context-private-key ctx)
        (ignore-errors
          (cl-ssl-ffi:context-set-private-key-file ffi-ctx (namestring (tls-context-private-key ctx)))))
      ;; Apply protocol bounds
      (when (tls-context-protocols ctx)
        (multiple-value-bind (min max) (protocols->min-max-version (tls-context-protocols ctx))
          (ignore-errors (cl-ssl-ffi:context-set-min-version ffi-ctx min))
          (ignore-errors (cl-ssl-ffi:context-set-max-version ffi-ctx max))))
      ;; Per-context early-data limit, with the old global as a default for
      ;; callers that have not moved to the keyword yet.
      (let ((max-early-data (or (tls-context-max-early-data ctx)
                                *max-early-data*)))
        (when (and max-early-data (plusp max-early-data))
          (ignore-errors
            (cl-ssl-ffi:ssl-ctx-set-max-early-data ffi-ctx max-early-data))))
      ;; Apply cipher suites (best effort; ffi may not expose setter for TLS1.3 ciphersuites)
      (when (tls-context-cipher-suites ctx)
        (let ((str (cipher-suites->openssl-string (tls-context-cipher-suites ctx))))
          (when str
            ;; Try generic cipher list setter if available; ignore errors
            (ignore-errors
              (let ((fn (find-symbol "SSL_CTX_SET_CIPHER_LIST" :cl-ssl-ffi)))
                (when fn (funcall fn (cl-ssl-ffi:ssl-context-pointer ffi-ctx) str)))))))
      ffi-ctx))
  (tls-context-ffi-ctx ctx))

(defparameter *ffi-cert-der-cache* (cl-cht:make-cht :test 'equal :size 128 :mode :auto)
  "DER bytes per certificate path. Every worker may build its first TLS
context at the same time; the entries are immutable vectors and the keys
are paths, so a concurrent table covers the sharing without a global lock.")

(defun tls-context-load-certificate (ctx cert-path)
  (let ((path (namestring cert-path)))
    (setf (tls-context-certificate ctx) path)
    (when (tls-context-ffi-ctx ctx)
      (cl-ssl-ffi:context-set-certificate-chain-file (tls-context-ffi-ctx ctx) path))
    ;; Cache the DER bytes for consumers (e.g. QUIC) that need the certificate
    ;; in memory, mirroring the pure-CL backend, without clobbering the path
    ;; used by %ensure-ffi-ctx to load the certificate into OpenSSL.  Every
    ;; CERTIFICATE block is kept, leaf first: OpenSSL sends the whole bundle
    ;; itself, but a QUIC server frames its own Certificate message and has to
    ;; know the intermediates too.
    (ignore-errors
      (let* ((pkg (find-package :cl-ssl.x509))
             (pem-decode-all (and pkg (find-symbol "PEM-DECODE-ALL" pkg))))
        (when pem-decode-all
          (with-open-file (stream cert-path :element-type '(unsigned-byte 8))
            (let* ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8)))
                   (_ (read-sequence bytes stream))
                   (chain (funcall (symbol-function pem-decode-all) bytes)))
              (declare (ignore _))
              (when chain
                (setf (tls-context-certificate-chain ctx) chain)
                (setf (cl-cht:cht-gethash path *ffi-cert-der-cache*) (first chain))))))))
    ctx))

(defun tls-context-load-private-key (ctx key-path)
  (let ((path (namestring key-path)))
    (setf (tls-context-private-key ctx) path)
    (when (tls-context-ffi-ctx ctx)
      (cl-ssl-ffi:context-set-private-key-file (tls-context-ffi-ctx ctx) path))
    ;; Populate the parsed key plist used by QUIC RSA-PSS / TLS 1.3
    ;; certificate-verify helpers, mirroring the pure-CL backend.
    (ignore-errors
      (let* ((pkg (find-package :cl-ssl.x509))
             (parse (and pkg (find-symbol "PARSE-PRIVATE-KEY" pkg)))
             (crypto (find-package :cl-ssl.crypto))
             (make-rsa (and crypto (find-symbol "MAKE-RSA-PRIVATE-KEY" crypto))))
        (declare (ignore make-rsa))
        (when (and parse make-rsa)
          (with-open-file (stream key-path :element-type '(unsigned-byte 8))
            (let* ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8)))
                   (_ (read-sequence bytes stream))
                   (parsed (funcall (symbol-function parse) bytes)))
              (declare (ignore _))
              (when parsed
                (setf (tls-context-private-key-plist ctx) parsed)))))))
    ctx))

(defun tls-context-load-ca-certificates (ctx path)
  (cond
    ((listp path)
     (dolist (p path) (tls-context-load-ca-certificates ctx p)))
    ((or (pathnamep path) (stringp path))
     (let ((namestr (namestring path)))
       (setf (tls-context-ca-certificates ctx) namestr)
       (setf (tls-context-ca-file ctx) namestr)
       (when (tls-context-ffi-ctx ctx)
         (cl-ssl-ffi:context-load-verify-locations (tls-context-ffi-ctx ctx) namestr nil))))
    (t
     ;; Assume it is a CA store or already loaded; store as-is.
     (setf (tls-context-ca-certificates ctx) path)))
  ctx)

(defun tls-context-set-verify-mode (ctx mode)
  (setf (tls-context-verify-mode ctx) mode)
  (when (tls-context-ffi-ctx ctx)
    (cl-ssl-ffi:context-set-verify-mode (tls-context-ffi-ctx ctx) (%ffi-verify-mode mode)))
  ctx)

(defun tls-context-set-hostname (ctx hostname)
  (setf (tls-context-hostname ctx) hostname)
  ctx)

(defun tls-context-set-alpn (ctx protocols)
  (setf (tls-context-alpn-protocols ctx) protocols)
  (when (tls-context-ffi-ctx ctx)
    (cl-ssl-ffi:context-set-alpn-protocols (tls-context-ffi-ctx ctx) protocols))
  ctx)

(defun %fd-from-stream (stream)
  (ignore-errors
    (let ((pkg (find-package :cl-pnet)))
      (when pkg
        (let* ((sym (find-symbol "FD-STREAM" pkg))
               (cls (and sym (find-class sym nil)))
               (slot (find-symbol "FD" pkg))
               (acc (find-symbol "FD-STREAM-FD" pkg)))
          (cond
            ((and cls (typep stream cls) slot) (slot-value stream slot))
            ((and acc (fboundp acc) cls (typep stream cls)) (funcall acc stream))
            (t nil)))))))

(defun %note-ech (ctx)
  "Record OpenSSL's ECH result on CTX."
  (when (cl-ssl-ffi:ech-supported-p)
    (let ((conn (tls-context-ffi-conn ctx)))
      (when conn
        (let ((status (cl-ssl-ffi:ssl-ech-status conn)))
          (setf (tls-context-ech-status ctx) status
                (tls-context-ech-accepted ctx)
                (not (null (cl-ssl-ffi:ssl-ech-accepted-p conn)))
                (tls-context-ech-retry-config ctx)
                (cl-ssl-ffi:ssl-ech-retry-config conn)))))))

(defun %maybe-signal-ech-rejected (ctx role)
  "Signal TLS-ECH-REJECTED after a client handshake OpenSSL marks rejected."
  (when (and (eq role :client)
             (tls-context-ech-config-list ctx)
             (member (tls-context-ech-status ctx)
                     (list cl-ssl:+tls-ech-status-failed+
                           cl-ssl:+tls-ech-status-not-tried+
                           cl-ssl:+tls-ech-status-failed-ech+
                           cl-ssl:+tls-ech-status-failed-ech-bad-name+)))
    (let ((raw (tls-context-ech-retry-config ctx)))
      (error 'tls-ech-rejected
             :public-name nil
             :retry-configs
             (when raw
               (ignore-errors
                 (cl-ssl.ech:parse-ech-config-list raw)))))))

(defun %ffi-max-early-data (ctx)
  "The early-data limit this context accepts or sends."
  (or (tls-context-max-early-data ctx) *max-early-data* 0))

(defun %read-server-early-data-once (conn ctx)
  "One SSL_read_early_data call, buffering any bytes it returns.
Returns :DATA when bytes were read, :DONE at FINISH, or :STARVED when the
memory BIO has no more input.  libssl requires these calls to happen before
SSL_accept, so the callers use this as the first IO on a server connection."
  (cffi:with-foreign-objects ((buf :unsigned-char 16384)
                              (nread :int))
    (let ((rc (cl-ssl-ffi::ssl-read-early-data-raw
               (cl-ssl-ffi:ssl-connection-pointer conn)
               buf 16384 nread)))
      (cond
        ((= rc 1)
         (let* ((n (max 0 (min (cffi:mem-ref nread :int) 16384)))
                (chunk (make-array n :element-type '(unsigned-byte 8))))
           (dotimes (i n)
             (setf (aref chunk i) (cffi:mem-ref buf :unsigned-char i)))
           (setf (tls-context-early-data-received ctx)
                 (nconc (tls-context-early-data-received ctx) (list chunk)))
           :data))
        ((= rc 2) :done)
        (t
         (let ((code (cl-ssl-ffi::ssl-get-error-raw
                      (cl-ssl-ffi:ssl-connection-pointer conn) rc)))
           (if (member code (list cl-ssl-ffi::+ssl-error-want-read+
                                  cl-ssl-ffi::+ssl-error-want-write+))
               :starved
               (error 'tls-handshake-error
                      :message
                      (format nil "SSL_read_early_data failed: ~A" code)))))))))

(defun tls-handshake (ctx stream &optional (role :server))
  (setf (tls-context-stream ctx) stream)
  ;; A context may run more than one handshake; the previous connection's
  ;; early-data bookkeeping must not leak into this one.
  (setf (tls-context-early-data-read-done ctx) nil
        (tls-context-early-data-received ctx) nil)
  (let* ((method (if (eq role :server) :server :client))
         (ffi-ctx (%ensure-ffi-ctx ctx :method method))
         (conn (cl-ssl-ffi:make-ssl-connection ffi-ctx)))
    (setf (tls-context-ffi-conn ctx) conn)
    ;; A client that names its target lets a server with several certificate
    ;; stores present the right one.  It has to be set before the handshake
    ;; starts, because the name is an extension of the ClientHello.
    (when (and (eq role :client) (tls-context-hostname ctx))
      (cl-ssl-ffi:ssl-set-hostname conn (tls-context-hostname ctx)))
    (when (tls-context-resumption-session ctx)
      (cl-ssl-ffi:ssl-set-session conn (tls-context-resumption-session ctx)))
    (let ((fd (%fd-from-stream stream)))
      (if (and fd (integerp fd) (>= fd 0))
          (cl-ssl-ffi:ssl-set-fd conn fd)
          (let ((rbio (cl-ssl-ffi:bio-new stream (function cl-ssl-ffi::lisp-bio-read) (function cl-ssl-ffi::lisp-bio-write)))
                (wbio (cl-ssl-ffi:bio-new stream (function cl-ssl-ffi::lisp-bio-read) (function cl-ssl-ffi::lisp-bio-write))))
            (cl-ssl-ffi::ssl-set-bio conn rbio wbio))))
    ;; libssl requires 0-RTT bytes to be written before the handshake starts.
    ;; TLS13-WRITE-EARLY-DATA queues them until the transport and the resumption
    ;; session are attached; write them here, then run the handshake.
    (when (and (eq role :client)
               (tls-context-early-data ctx)
               (plusp (length (tls-context-early-data ctx))))
      (let* ((data (tls-context-early-data ctx))
             (len (length data))
             (pos 0))
        (cffi:with-foreign-object (buf :unsigned-char len)
          (dotimes (i len)
            (setf (cffi:mem-aref buf :unsigned-char i) (aref data i)))
          (loop while (< pos len)
                do (multiple-value-bind (rc written)
                       (cl-ssl-ffi:ssl-write-early-data
                        conn (cffi:inc-pointer buf pos) (- len pos))
                     (unless (= rc 1)
                       (error 'tls-handshake-error
                              :message
                              (format nil "SSL_write_early_data failed: ~A"
                                      (cl-ssl-ffi:ssl-get-error conn rc))))
                     (when (<= written 0)
                       (error 'tls-handshake-error
                              :message "SSL_write_early_data made no progress"))
                     (incf pos written)))))
      (setf (tls-context-early-data ctx) nil))
    (handler-case
        (ecase role
          (:client (cl-ssl-ffi:ssl-connect conn))
          (:server
           ;; libssl requires SSL_read_early_data to be the first IO on a
           ;; server that accepts 0-RTT, before SSL_accept.
           (when (plusp (%ffi-max-early-data ctx))
             (loop
               (let ((state (%read-server-early-data-once conn ctx)))
                 (cond ((eq state :done)
                        (setf (tls-context-early-data-read-done ctx) t)
                        (return))
                       ((eq state :starved)
                        ;; A stream that is not a socket cannot be advanced
                        ;; here; accept will reject early data rather than spin.
                        (return))))))
           (cl-ssl-ffi:ssl-accept conn)))
      (cl-ssl-ffi:ssl-error (e)
        (error 'tls-handshake-error :message (format nil "~A" e)))
      (error (e)
        (error 'tls-handshake-error :message (format nil "~A" e))))
    (setf (tls-context-negotiated-alpn ctx) (cl-ssl-ffi:ssl-get-alpn-selected conn))
    (setf (tls-context-negotiated-version ctx)
          (let ((v (cl-ssl-ffi:ssl-get-version conn)))
            (cond ((search "1.3" v) :tls-1.3)
                  ((search "1.2" v) :tls-1.2)
                  ((search "1.1" v) :tls-1.1)
                  ((search "1.0" v) :tls-1.0)
                  (t v))))
    (let ((cipher-str (cl-ssl-ffi:ssl-get-cipher conn)))
      (setf (tls-context-negotiated-cipher ctx)
            (or (cipher-suite-id cipher-str) cipher-str)))
    (%note-ech ctx)
    (%maybe-signal-ech-rejected ctx role)
    ctx))

(defun tls-close (ctx)
  (when (and ctx (tls-context-ffi-conn ctx))
    (ignore-errors (cl-ssl-ffi:ssl-shutdown (tls-context-ffi-conn ctx)))
    ;; Shutdown writes the close_notify to the memory BIO, and the caller's
    ;; flush can only send what the buffered stream has. Drain it before the
    ;; SSL object takes the BIOs with it.
    (when (and (tls-context-ffi-wbio ctx)
               (typep (tls-context-stream ctx) 'tls-buffered-stream))
      (ignore-errors (%drain-step-output ctx (tls-context-stream ctx))))
    (ignore-errors
      (cl-ssl-ffi:ssl-clear-server-alpn-protocols (tls-context-ffi-conn ctx)))
    (ignore-errors (cl-ssl-ffi:free-ssl-connection (tls-context-ffi-conn ctx)))
    (setf (tls-context-ffi-conn ctx) nil))
  (when (and ctx (tls-context-stream ctx))
    (ignore-errors (close (tls-context-stream ctx))))
  nil)

(defun tls-get-alpn (ctx)
  (or (tls-context-negotiated-alpn ctx)
      (when (tls-context-ffi-conn ctx)
        (cl-ssl-ffi:ssl-get-alpn-selected (tls-context-ffi-conn ctx)))))

(defun tls-context-handshake-state (ctx)
  "OpenSSL owns the handshake state, unlike the pure-Lisp backend's cursor, so
there is no Lisp handshake state to report here."
  (declare (ignore ctx))
  nil)

(defun tls-context-read-state (ctx)
  "OpenSSL owns the record reader, so the unified API reports the same absence
it reports for the handshake state."
  (declare (ignore ctx))
  nil)

(defun tls-negotiated-version (ctx)
  (or (tls-context-negotiated-version ctx) :tls-1.2))

(defun tls-negotiated-cipher-suite (ctx)
  (let ((v (tls-context-negotiated-cipher ctx)))
    (cond ((integerp v) v)
          ((stringp v) (or (cipher-suite-id v) 0))
          (t 0))))

(defun tls-send-application-data (ctx data &key (start 0) (end (length data)))
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (error 'tls-io-error :message "TLS not handshaked"))
    (let* ((len (- end start))
           (written 0))
      (cffi:with-foreign-object (buf :unsigned-char len)
        (dotimes (i len)
          (setf (cffi:mem-aref buf :unsigned-char i) (aref data (+ start i))))
        (loop while (< written len) do
          (let ((n (handler-case
                       (cl-ssl-ffi:ssl-write conn (cffi:inc-pointer buf written)
                                             (- len written))
                     (cl-ssl-ffi:ssl-error (e)
                       (error 'tls-io-error :message (format nil "~A" e)))
                     (error (e)
                       (error 'tls-io-error :message (format nil "~A" e))))))
            (when (<= n 0)
              (error 'tls-io-error :message "SSL_write made no progress"))
            (incf written n)
            ;; The write goes to a memory BIO in the stepped path; the records
            ;; are only useful once they leave it, and the caller's flush takes
            ;; them from the stream. A blocking handshake over a plain stream
            ;; has no memory BIO here: its custom BIO already wrote to the stream.
            (when (and (tls-context-ffi-wbio ctx)
                       (typep (tls-context-stream ctx) 'tls-buffered-stream))
              (%drain-step-output ctx (tls-context-stream ctx)))))))))

(defun tls-receive-application-data (ctx &optional (max-size 16384))
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (return-from tls-receive-application-data nil))
    (cffi:with-foreign-object (buf :unsigned-char max-size)
      (handler-case
          (let ((n (cl-ssl-ffi:ssl-read conn buf max-size)))
            (cond
              ((and n (plusp n))
               (let ((out (make-array n :element-type (quote (unsigned-byte 8)))))
                 (dotimes (i n) (setf (aref out i) (cffi:mem-aref buf :unsigned-char i)))
                 out))
              (t nil)))
        (cl-ssl-ffi:ssl-error (e)
          (error 'tls-io-error
                 :message (format nil "~A: ~A" e
                                  (ignore-errors (cl-ssl-ffi::collect-error-info)))))
        (error (e) nil)))))

(defun tls-encrypt (ctx data &key (start 0) (end (length data)))
  (tls-send-application-data ctx data :start start :end end))

(defun tls-decrypt (ctx record)
  (declare (ignore record))
  (tls-receive-application-data ctx))

(defparameter *tls-stream-max-record* 16384)

(defclass tls-stream (trivial-gray-streams:fundamental-binary-input-stream
                      trivial-gray-streams:fundamental-binary-output-stream)
  ((context :initarg :context :reader tls-stream-context)
   (in-buffer :initform nil)
   (in-pos :initform 0)
   (eof-p :initform nil)
   (out-buffer :initform (make-array 16 :element-type (quote (unsigned-byte 8))
                                     :adjustable t :fill-pointer 0))
   (closed-p :initform nil)))

(defun make-tls-stream (ctx)
  (make-instance (quote tls-stream) :context ctx))

(defmacro with-tls-stream ((var ctx) &body body)
  (let ((v var))
    (list (quote let) (list (list v (list (quote make-tls-stream) ctx)))
          (list* (quote unwind-protect) (cons (quote progn) body)
                 (list (list (quote when) (list (quote open-stream-p) v) (list (quote close) v)))))))

(defun %ffi-tls-stream-flush-out (stream)
  (with-slots (context out-buffer) stream
    (when (plusp (length out-buffer))
      (tls-send-application-data context out-buffer)
      (setf (fill-pointer out-buffer) 0))))

(defmethod trivial-gray-streams:stream-write-byte ((stream tls-stream) byte)
  (with-slots (out-buffer closed-p) stream
    (when closed-p (error (quote stream-error) :stream stream))
    (vector-push-extend byte out-buffer)
    (when (>= (length out-buffer) *tls-stream-max-record*)
      (%ffi-tls-stream-flush-out stream)))
  byte)

(defmethod trivial-gray-streams:stream-write-sequence ((stream tls-stream) seq start end &key)
  (%ffi-tls-stream-flush-out stream)
  (let ((end (or end (length seq))))
    (if (and (vectorp seq) (typep seq (quote (vector (unsigned-byte 8)))))
        (when (> end start)
          (tls-send-application-data (tls-stream-context stream) seq
                                     :start start :end end))
        (loop for i from start below end
              do (trivial-gray-streams:stream-write-byte stream (elt seq i)))))
  seq)

(defmethod trivial-gray-streams:stream-force-output ((stream tls-stream))
  (%ffi-tls-stream-flush-out stream)
  nil)

(defmethod trivial-gray-streams:stream-finish-output ((stream tls-stream))
  (%ffi-tls-stream-flush-out stream)
  nil)

(defun %ffi-tls-stream-refill (stream)
  (with-slots (context in-buffer in-pos eof-p) stream
    (loop
      (let ((plain (tls-receive-application-data context)))
        (cond
          ((null plain)
           (setf eof-p t)
           (return nil))
          ((plusp (length plain))
           (setf in-buffer plain in-pos 0)
           (return t)))))))

(defmethod trivial-gray-streams:stream-read-byte ((stream tls-stream))
  (with-slots (in-buffer in-pos eof-p) stream
    (loop
      (cond (eof-p (return :eof))
            ((null in-buffer)
             (unless (%ffi-tls-stream-refill stream) (return :eof)))
            ((< in-pos (length in-buffer))
             (return (prog1 (aref in-buffer in-pos) (incf in-pos))))
            (t (setf in-buffer nil))))))

(defmethod trivial-gray-streams:stream-read-sequence ((stream tls-stream) seq start end &key)
  (loop with index = start
        do (cond
             ((>= index end) (return index))
             ((slot-value stream (quote eof-p)) (return index))
             ((slot-value stream (quote in-buffer))
              (with-slots (in-buffer in-pos) stream
                (let* ((avail (- (length in-buffer) in-pos))
                       (want (- end index))
                       (n (min avail want)))
                  (replace seq in-buffer :start1 index :start2 in-pos
                                         :end2 (+ in-pos n))
                  (incf index n)
                  (incf in-pos n)
                  (when (>= in-pos (length in-buffer))
                    (setf (slot-value stream (quote in-buffer)) nil)))))
             (t
              (unless (%ffi-tls-stream-refill stream) (return index))))))

(defmethod trivial-gray-streams:stream-listen ((stream tls-stream))
  (not (null (slot-value stream (quote in-buffer)))))

(defmethod close ((stream tls-stream) &key abort)
  (declare (ignore abort))
  (unless (slot-value stream (quote closed-p))
    (setf (slot-value stream (quote closed-p)) t)
    (%ffi-tls-stream-flush-out stream)
    (tls-close (tls-stream-context stream)))
  t)

;;; ---------------------------------------------------------------------------
;;; OpenSSL incremental backend
;;;
;;; The lisp backend has a buffered TLS stream and a stepped handshake, and
;;; Stream-oriented TLS consumers build on that API. The FFI backend is not behind here:
;;; the same stepped shape is what OpenSSL wants from a nonblocking loop.
;;; ---------------------------------------------------------------------------

(define-condition tls-need-more-input (tls-error)
  ((stream :initarg :stream :initform nil :reader tls-need-more-input-stream))
  (:report (lambda (c s)
             (format s "TLS stream needs more input"))))

(define-condition tls-peer-closed (tls-error)
  ((what :initarg :what :initform nil :reader tls-peer-closed-what))
  (:report (lambda (c s)
             (format s "TLS peer closed: ~S" (tls-peer-closed-what c)))))

(defclass tls-buffered-stream (trivial-gray-streams:fundamental-binary-input-stream
                                trivial-gray-streams:fundamental-binary-output-stream)
  ((buffer :initarg :buffer :initform #())
   (position :initform 0 :accessor tls-buffered-stream-position)
   (output :initform nil :initarg :output :accessor tls-buffered-stream-output)
   (closed-p :initform nil :accessor tls-buffered-stream-closed-p))
  (:documentation "Bytes from the peer plus bytes the TLS layer has written."))

(defmethod print-object ((stream tls-buffered-stream) s)
  (print-unreadable-object (s s :type t)
    (format s "~A/~A"
            (tls-buffered-stream-position stream)
            (slot-value stream (quote buffer)))))

(defmethod close ((stream tls-buffered-stream) &key &allow-other-keys)
  (setf (tls-buffered-stream-closed-p stream) t)
  t)

(defmethod trivial-gray-streams:stream-read-byte ((stream tls-buffered-stream))
  (with-slots (buffer position) stream
    (if (< position (length buffer))
        (prog1 (aref buffer position)
          (incf position))
        nil)))

(defmethod trivial-gray-streams:stream-read-sequence ((stream tls-buffered-stream)
                                                       sequence
                                                       start
                                                       end
                                                       &key)
  (with-slots (buffer position) stream
    (let ((count (min (- end start) (- (length buffer) position))))
      (cond
        ((zerop count) 0)
        (t
         (replace sequence buffer :start1 start :end1 (+ start count)
                                :start2 position :end2 (+ position count))
         (incf position count)
         count)))))

(defmethod trivial-gray-streams:stream-write-byte ((stream tls-buffered-stream) byte)
  (push (make-array 1 :element-type '(unsigned-byte 8)
                     :initial-contents (list byte))
        (tls-buffered-stream-output stream))
  1)

(defmethod trivial-gray-streams:stream-write-sequence ((stream tls-buffered-stream)
                                                        sequence
                                                        start
                                                        end
                                                        &key)
  (let ((copy (make-array (- end start) :element-type '(unsigned-byte 8))))
    (replace copy sequence :start2 start :end2 end)
    (push copy (tls-buffered-stream-output stream))
    end))

(defmethod trivial-gray-streams:stream-force-output ((stream tls-buffered-stream))
  (declare (ignore stream))
  nil)

(defmethod trivial-gray-streams:stream-finish-output ((stream tls-buffered-stream))
  (declare (ignore stream))
  nil)

(defmethod trivial-gray-streams:stream-listen ((stream tls-buffered-stream))
  (with-slots (buffer position) stream
    (< position (length buffer))))

(defun make-tls-buffered-stream (data &optional output)
  "A stream over DATA, bytes the caller has already received, and OUTPUT for
bytes OpenSSL has written. The compat optional OUTPUT is ignored."
  (declare (ignore output))
  (let ((buffer (make-array (length data)
                            :element-type '(unsigned-byte 8))))
    (when (plusp (length data))
      (replace buffer data))
    (make-instance (quote tls-buffered-stream)
                   :buffer buffer
                   :output nil)))

(defun tls-buffered-feed (stream data)
  "Append DATA to the bytes STREAM has not yet given OpenSSL."
  (with-slots (buffer position) stream
    (let* ((data (coerce data '(vector (unsigned-byte 8))))
           (unread (- (length buffer) position))
           (total (+ unread (length data)))
           (merged (make-array total :element-type '(unsigned-byte 8))))
      (replace merged buffer :start2 position)
      (replace merged data :start1 unread)
      (setf buffer merged
            position 0)
      stream)))

(defun tls-buffered-drain-buffer (stream)
  "Drop the prefix of STREAM's buffer that OpenSSL has already read."
  (with-slots (buffer position) stream
    (when (plusp position)
      (let ((remaining (make-array (- (length buffer) position)
                                   :element-type '(unsigned-byte 8))))
        (replace remaining buffer :start2 position)
        (setf buffer remaining
              position 0)))
    stream))

(defun tls-buffered-pending-p (stream)
  "True when STREAM still holds bytes OpenSSL has not read."
  (with-slots (buffer position) stream
    (< position (length buffer))))

(defun tls-buffered-starved-p (stream)
  "True when STREAM is waiting for more bytes rather than closed."
  (and (not (tls-buffered-pending-p stream))
       (not (tls-buffered-stream-closed-p stream))))

(defun tls-buffered-output (stream)
  "Return what OpenSSL has written since the last drain, in order, and clear."
  (let ((chunks (reverse (tls-buffered-stream-output stream))))
    (setf (tls-buffered-stream-output stream) nil)
    (when chunks
      (let* ((total (reduce (function +) chunks
                            :key (function length)
                            :initial-value 0))
             (out (make-array total :element-type '(unsigned-byte 8)))
             (at 0))
        (dolist (chunk chunks out)
          (replace out chunk :start1 at)
          (incf at (length chunk)))))))

(defun tls-buffered-take-pending (stream)
  "Return the bytes STREAM has not handed to OpenSSL, and mark them handed
over. The memory BIO owns them from here, so the stream's read methods are not
part of the step any more."
  (with-slots (buffer position) stream
    (let ((start position)
          (end (length buffer)))
      (setf position end)
      (if (<= start end)
          (let ((pending (make-array (- end start)
                                     :element-type '(unsigned-byte 8))))
            (replace pending buffer :start2 start)
            pending)
          #()))))

(defun %make-memory-bio ()
  "A plain OpenSSL memory BIO. Memory BIOs implement the non-blocking contract
the SSL state machine wants: a short read is WANT_READ, not a clean EOF, and a
write to a full BIO is WANT_WRITE. The caller moves bytes between those BIOs and
the buffered stream around each step, which keeps the SSL cursor in OpenSSL."
  (cl-ssl-ffi::bio-new-raw (cl-ssl-ffi::bio-s-mem)))

(defun %bio-write-bytes (bio bytes)
  "Hand BYTES to OpenSSL's memory BIO. Returns the number copied."
  (let ((len (length bytes)))
    (if (zerop len)
        0
        (cffi:with-foreign-object (buf :unsigned-char len)
          (dotimes (i len)
            (setf (cffi:mem-aref buf :unsigned-char i) (aref bytes i)))
          (cl-ssl-ffi::bio-write-raw bio buf len)))))

(defun %bio-take-bytes (bio)
  "Take everything OpenSSL has written to BIO, preserving order, and clear it."
  (let ((chunks nil)
        (done nil))
    (loop while (not done)
          do (cffi:with-foreign-object (buf :unsigned-char 4096)
               (let ((n (cl-ssl-ffi::bio-read-raw bio buf 4096)))
                 (cond
                   ((and n (plusp n))
                    (let ((chunk (make-array n :element-type '(unsigned-byte 8))))
                      (dotimes (i n)
                        (setf (aref chunk i) (cffi:mem-aref buf :unsigned-char i)))
                      (push chunk chunks)))
                   (t (setf done t))))))
    (setf chunks (nreverse chunks))
    (cond
      ((null chunks) nil)
      (t
       (let* ((total (reduce #'+ chunks :key #'length :initial-value 0))
              (out (make-array total :element-type '(unsigned-byte 8)))
              (at 0))
         (dolist (chunk chunks out)
           (replace out chunk :start1 at)
           (incf at (length chunk))))))))

(defun %feed-step-input (ctx stream)
  "Move the bytes this step has not seen from STREAM into the read BIO."
  (let ((rbio (tls-context-ffi-rbio ctx))
        (pending (tls-buffered-take-pending stream)))
    (when (and pending (plusp (length pending)))
      (let ((written (%bio-write-bytes rbio pending)))
        (unless (= written (length pending))
          (error 'tls-io-error
                 :message (format nil "OpenSSL memory BIO accepted ~A of ~A bytes"
                                  written (length pending))))
        written))))

(defun %drain-step-output (ctx stream)
  "Move bytes OpenSSL wrote out of the write BIO into STREAM's output side."
  (let ((wbio (tls-context-ffi-wbio ctx)))
    (let ((out (%bio-take-bytes wbio)))
      (when out
        (push out (tls-buffered-stream-output stream)))
      out)))

(defun %ensure-stepped-ffi-conn (ctx stream role)
  "Create the SSL connection behind CTX once, with memory BIOs on STREAM."
  (unless (tls-context-ffi-conn ctx)
    (let ((ffi-ctx (%ensure-ffi-ctx ctx :method role)))
      (let ((conn (cl-ssl-ffi:make-ssl-connection ffi-ctx)))
        (setf (tls-context-ffi-conn ctx) conn
              (tls-context-stream ctx) stream
              (tls-context-early-data-read-done ctx) nil
              (tls-context-early-data-received ctx) nil)
        (let ((rbio (%make-memory-bio))
              (wbio (%make-memory-bio)))
          (setf (tls-context-ffi-rbio ctx) rbio
                (tls-context-ffi-wbio ctx) wbio)
          (cl-ssl-ffi::ssl-set-bio conn rbio wbio))
        (when (tls-context-alpn-protocols ctx)
          ;; Client and server do not have the same API here: the client sets
          ;; a list, the server installs a selection callback.
          (if (eq role :client)
              (cl-ssl-ffi:ssl-set-alpn-protocols
               conn (tls-context-alpn-protocols ctx))
              (cl-ssl-ffi:ssl-set-alpn-select-cb
               conn (tls-context-alpn-protocols ctx))))
        (ecase role
          (:client
           (when (tls-context-hostname ctx)
             (cl-ssl-ffi:ssl-set-hostname conn (tls-context-hostname ctx)))
           (cl-ssl-ffi::ssl-set-connect-state
            (cl-ssl-ffi:ssl-connection-pointer conn)))
          (:server (cl-ssl-ffi::ssl-set-accept-state
                    (cl-ssl-ffi:ssl-connection-pointer conn)))))))
  (tls-context-ffi-conn ctx))

(defun %note-negotiated (ctx)
  (let ((conn (tls-context-ffi-conn ctx)))
    (setf (tls-context-negotiated-alpn ctx)
          (cl-ssl-ffi:ssl-get-alpn-selected conn))
    (setf (tls-context-negotiated-version ctx)
          (let ((v (cl-ssl-ffi:ssl-get-version conn)))
            (cond ((search "1.3" v) :tls-1.3)
                  ((search "1.2" v) :tls-1.2)
                  ((search "1.1" v) :tls-1.1)
                  ((search "1.0" v) :tls-1.0)
                  (t v))))
    (let ((cipher (cl-ssl-ffi:ssl-get-cipher conn)))
      (setf (tls-context-negotiated-cipher ctx)
            (or (cipher-suite-id cipher) cipher))))
  ctx)

(defun %ssl-error-code (conn result)
  (cl-ssl-ffi::ssl-get-error-raw (cl-ssl-ffi:ssl-connection-pointer conn) result))

(defun %handshake-step (ctx stream role raw-fn)
  (let ((conn (%ensure-stepped-ffi-conn ctx stream role)))
    (%feed-step-input ctx stream)
    ;; libssl requires SSL_read_early_data to run before SSL_accept.  In the
    ;; stepped path the server flight may be produced before all of the
    ;; client's early data has arrived, so starve back to the event loop and
    ;; resume here on the next step.
    (when (and (eq role :server)
               (plusp (%ffi-max-early-data ctx))
               (not (tls-context-early-data-read-done ctx)))
      (loop
        (let ((state (%read-server-early-data-once conn ctx)))
          (cond ((eq state :done)
                 (setf (tls-context-early-data-read-done ctx) t)
                 (return))
                ((eq state :starved)
                 (%drain-step-output ctx stream)
                 (return-from %handshake-step :starved))))))
    (let ((result (funcall raw-fn conn)))
      (%drain-step-output ctx stream)
      (flet ((finish (status)
               ;; The client's stepped API answers with the context as well,
               ;; because its cursor lives in the context. The server's does
               ;; not, and both callers ecase on those respective values.
               (if (eq role :client)
                   (values ctx status)
                   status)))
        (cond
          ((= result 1)
           (%note-negotiated ctx)
           (%note-ech ctx)
           (%maybe-signal-ech-rejected ctx role)
           (finish :done))
          ((zerop result)
           (error 'tls-handshake-error :message "TLS handshake failed"))
          (t
           (let ((code (%ssl-error-code conn result)))
             (cond
               ((member code (list cl-ssl-ffi::+ssl-error-want-read+
                                   cl-ssl-ffi::+ssl-error-want-write+))
                (finish :starved))
               ((member code (list cl-ssl-ffi::+ssl-error-zero-return+
                                   cl-ssl-ffi::+ssl-error-syscall+))
                (finish :peer-gone))
               (t
                (error 'tls-handshake-error
                       :message (format nil "TLS handshake error ~A: ~A" code
                                        (ignore-errors
                                         (cl-ssl-ffi::collect-error-info)))))))))))))

(defun tls-server-handshake-step (ctx stream)
  "One resumable server handshake step; see cl-ssl-lisp's stepped API."
  (%handshake-step
   ctx stream :server
   (lambda (conn)
     (cl-ssl-ffi::ssl-accept-raw (cl-ssl-ffi:ssl-connection-pointer conn)))))

(defun tls-client-handshake-step (ctx stream)
  "One resumable client handshake step; see cl-ssl-lisp's stepped API."
  (%handshake-step
   ctx stream :client
   (lambda (conn)
     (cl-ssl-ffi::ssl-connect-raw (cl-ssl-ffi:ssl-connection-pointer conn)))))

(defun tls-receive-application-data-step (ctx)
  "Read one application record, or say starved/eof; see cl-ssl-lisp's API."
  (let* ((conn (tls-context-ffi-conn ctx))
         (stream (tls-context-stream ctx)))
    (unless conn
      (return-from tls-receive-application-data-step (values nil :eof)))
    ;; A blocking handshake over a plain stream has no memory BIOs: OpenSSL's
    ;; SSL_read is already talking to that stream, so this is a direct read.
    ;; Only the stepped path moves bytes between the stream and the BIOs.
    (unless (typep stream 'tls-buffered-stream)
      (return-from tls-receive-application-data-step
        (let ((data (tls-receive-application-data ctx)))
          (if data
              (values data :ok)
              ;; The blocking path has already waited in SSL_read for more
              ;; data, so nil is the peer being gone rather than a short read.
              (values nil :eof)))))
    (%feed-step-input ctx stream)
    (cffi:with-foreign-object (buf :unsigned-char 16384)
      (let ((result (cl-ssl-ffi::ssl-read-raw
                     (cl-ssl-ffi:ssl-connection-pointer conn)
                     buf
                     16384)))
        (%drain-step-output ctx stream)
        (cond
          ((plusp result)
           (let ((out (make-array result :element-type '(unsigned-byte 8))))
             (dotimes (i result)
               (setf (aref out i) (cffi:mem-aref buf :unsigned-char i)))
             (values out :ok)))
          (t
           (let ((code (%ssl-error-code conn result)))
             (cond
               ((member code (list cl-ssl-ffi::+ssl-error-want-read+
                                   cl-ssl-ffi::+ssl-error-want-write+))
                 (values nil :starved))
               ((member code (list cl-ssl-ffi::+ssl-error-zero-return+
                                   cl-ssl-ffi::+ssl-error-syscall+))
                 (values nil :eof))
               (t
                (error 'tls-io-error
                       :message (format nil "TLS read error ~A: ~A" code
                                        (ignore-errors
                                         (cl-ssl-ffi::collect-error-info)))))))))))))


(defun tls-context-certificate-bytes (ctx)
  "Return the certificate as DER bytes, reading/parsing the PEM file if needed."
  (or (cl-cht:cht-gethash (tls-context-certificate ctx) *ffi-cert-der-cache*)
      (ignore-errors
        (let* ((path (tls-context-certificate ctx))
               (pkg (find-package :cl-ssl.x509))
               (pem-decode (and pkg (find-symbol "PEM-DECODE" pkg))))
          (when (and path pem-decode)
            (with-open-file (stream path :element-type '(unsigned-byte 8))
              (let* ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8)))
                     (_ (read-sequence bytes stream))
                     (der (funcall (symbol-function pem-decode) bytes)))
                (declare (ignore _))
                (when der
                  (setf (cl-cht:cht-gethash path *ffi-cert-der-cache*) der)
                  der))))))))

(defun tls-context-certificate-chain-bytes (ctx)
  "The certificate chain as DER byte vectors, leaf first.

OpenSSL sends the whole bundle for an ordinary TLS handshake, but a QUIC
server frames its own Certificate message and needs the intermediates as
well as the leaf."
  (or (tls-context-certificate-chain ctx)
      (let ((leaf (tls-context-certificate-bytes ctx)))
        (when leaf (list leaf)))))

(defun %bytes->hex-string (bytes)
  (format nil "~{~2,'0X~}" (coerce bytes 'list)))

(defun tls13-send-new-session-ticket (ctx &key (lifetime 7200))
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (error 'tls-io-error :message "TLS not handshaked"))
    (unless (cl-ssl-ffi:ssl-new-session-ticket conn)
      (error 'tls-io-error :message "Failed to queue session ticket"))
    ;; Drive the already-complete handshake so OpenSSL emits the queued
    ;; post-handshake NewSessionTicket, without an application-data write or a
    ;; connection shutdown.
    (ignore-errors (cl-ssl-ffi:ssl-do-handshake conn))
    (let* ((session (cl-ssl-ffi:ssl-get-session conn))
           (ticket (cl-ssl-ffi:ssl-session-ticket session)))
      (when session (cl-ssl-ffi:ssl-session-up-ref-raw session))
      (let ((cache (tls-context-session-cache ctx)))
        (when (and cache ticket)
          (setf (gethash (%bytes->hex-string ticket) cache)
                (list :ticket ticket
                      :ssl-session session
                      :issue-time (get-universal-time)
                      :lifetime lifetime
                      :cipher-suite (tls-context-negotiated-cipher ctx)))))
      ticket)))

(defun tls13-recv-new-session-ticket (ctx)
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (return-from tls13-recv-new-session-ticket nil))
    ;; Process any queued post-handshake messages and the flush byte.
    (ignore-errors (cl-ssl:tls-receive-application-data ctx))
    (let* ((session (cl-ssl-ffi:ssl-get-session conn))
           (ticket (cl-ssl-ffi:ssl-session-ticket session)))
      (when (and session ticket)
        (when (cl-ssl-ffi:ssl-session-up-ref-raw session)
          (let ((cache (tls-context-session-cache ctx)))
            (when cache
              (setf (gethash (%bytes->hex-string ticket) cache)
                    (list :ticket ticket
                          :ssl-session session
                          :issue-time (get-universal-time)
                          :lifetime 0
                          :cipher-suite (tls-context-negotiated-cipher ctx)))))
          ticket)))))

(defun tls13-set-resumption-ticket (ctx ticket-hex)
  (let* ((cache (tls-context-session-cache ctx))
         (entry (and cache (gethash ticket-hex cache)))
         (session (and entry (getf entry :ssl-session))))
    (if session
        (progn
          (setf (tls-context-resumption-session ctx) session)
          ctx)
        (error "No valid cached session for ticket ~A" ticket-hex))))

(defun tls-context-session-cache-lock (ctx)
  (declare (ignore ctx))
  (bordeaux-threads:make-lock "ffi-session-cache"))


(defun tls13-early-data-available-p (ctx)
  "T when 0-RTT data has been buffered or OpenSSL is in the early-data state."
  (or (not (null (tls-context-early-data-received ctx)))
      (let ((conn (tls-context-ffi-conn ctx)))
        (and conn (not (zerop (cl-ssl-ffi:ssl-in-early-data-p conn)))))))

(defun tls13-early-data-status (ctx)
  "OpenSSL early data status for CTX."
  (let ((conn (tls-context-ffi-conn ctx)))
    (when conn (cl-ssl-ffi:ssl-get-early-data-status conn))))

(defun tls13-read-early-data (ctx buffer)
  "Copy buffered server 0-RTT data into BUFFER.  Returns
(values bytes-read status) where STATUS is :SUCCESS, or :FINISH once every
buffered chunk has been consumed, matching SSL_read_early_data."
  (let ((chunks (tls-context-early-data-received ctx)))
    (if (null chunks)
        (values 0 :finish)
        (let* ((chunk (first chunks))
               (n (min (length buffer) (length chunk))))
          (replace buffer chunk :end2 n)
          (if (= n (length chunk))
              (setf (tls-context-early-data-received ctx) (rest chunks))
              (setf (first chunks) (subseq chunk n)))
          (values n :success)))))

(defun %early-data-write-status (conn rc)
  "Map SSL_write_early_data's return and SSL_get_error to a status keyword."
  (if (= rc 1)
      :success
      (let ((code (cl-ssl-ffi:ssl-get-error conn rc)))
        (cond ((= code cl-ssl-ffi::+ssl-error-want-read+) :want-read)
              ((= code cl-ssl-ffi::+ssl-error-want-write+) :want-write)
              (t :error)))))

(defun tls13-write-early-data (ctx buffer)
  "Write BUFFER as TLS 1.3 early data.  Returns (values bytes-written status).

Before the handshake starts there is no SSL object yet, so the bytes are
queued exactly as the pure-Lisp backend does; TLS-HANDSHAKE writes them with
SSL_write_early_data before SSL_connect, which is the order libssl requires."
  (let ((conn (tls-context-ffi-conn ctx)))
    (if (null conn)
        (progn
          (let ((queued (tls-context-early-data ctx)))
            (setf (tls-context-early-data ctx)
                  (if queued
                      (concatenate '(vector (unsigned-byte 8)) queued buffer)
                      (copy-seq buffer))))
          (values (length (tls-context-early-data ctx)) :success))
        (cffi:with-foreign-object (buf :unsigned-char (length buffer))
          (dotimes (i (length buffer))
            (setf (cffi:mem-ref buf :unsigned-char i) (aref buffer i)))
          (multiple-value-bind (rc nwritten)
              (cl-ssl-ffi:ssl-write-early-data conn buf (length buffer))
            (values (if (= rc 1) (max 0 (min nwritten (length buffer))) 0)
                    (%early-data-write-status conn rc)))))))

;;; ECH API parity.  The OpenSSL backend stores the client ECHConfigList or
;;; the server ECH PEM key files and reports OpenSSL's ECH status.
(defun tls-context-ech-configs (ctx)
  (tls-context-ech-config-list ctx))

(defun tls-context-ech-server-configs (ctx)
  (declare (ignore ctx))
  nil)

(defun tls-ech-status (ctx)
  (tls-context-ech-status ctx))

(defun tls-ech-retry-config (ctx)
  (tls-context-ech-retry-config ctx))

(defun tls-ech-accepted-p (ctx)
  (not (null (tls-context-ech-accepted ctx))))
