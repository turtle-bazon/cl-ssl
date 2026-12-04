(in-package #:cl-ssl)

;;; backend-lisp.lisp -- Pure-CL backend (cl-ssl-lisp) for unified cl-ssl
;;; Only compiled when :ssl-backend-ffi is absent. Wraps cl-ssl-lisp's
;;; make-tls-context to accept the unified superset of keys (ca-file,
;;; ca-path, method, etc.) and translates them.

;; Ensure handshake constants are external in CL-SSL (original package
;; imports them as internal; re-export for unified API)
(eval-when (:compile-toplevel :load-toplevel :execute)
  (dolist (name '("+TLS-VERSION-1-0+" "+TLS-VERSION-1-1+" "+TLS-VERSION-1-2+" "+TLS-VERSION-1-3+"
                  "+TLS-RSA-WITH-AES-128-CBC-SHA+" "+TLS-RSA-WITH-AES-256-CBC-SHA+"
                  "+TLS-RSA-WITH-AES-128-CBC-SHA256+" "+TLS-RSA-WITH-AES-128-GCM-SHA256+" "+TLS-RSA-WITH-AES-256-GCM-SHA384+"
                  "+TLS-ECDHE-RSA-WITH-AES-128-CBC-SHA+" "+TLS-ECDHE-RSA-WITH-AES-256-CBC-SHA+"
                  "+TLS-ECDHE-RSA-WITH-AES-128-CBC-SHA256+" "+TLS-ECDHE-RSA-WITH-AES-256-CBC-SHA384+"
                  "+TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256+" "+TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384+"
                  "+TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256+" "+TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384+"
                  "+TLS-ECDHE-ECDSA-WITH-AES-128-CBC-SHA+" "+TLS-ECDHE-ECDSA-WITH-AES-256-CBC-SHA+"
                  "+TLS13-AES-128-GCM-SHA256+" "+TLS13-AES-256-GCM-SHA384+" "+TLS13-CHACHA20-POLY1305-SHA256+"
                  "+TLS13-AES-128-CCM-SHA256+" "+TLS13-AES-128-CCM-8-SHA256+"))
    (let ((sym (find-symbol name :cl-ssl)))
      (when sym (export sym :cl-ssl)))))

;; Save original lisp make-tls-context before wrapping
(eval-when (:compile-toplevel :load-toplevel :execute)
  (unless (fboundp 'cl-ssl::%orig-make-tls-context)
    (setf (symbol-function 'cl-ssl::%orig-make-tls-context)
          (symbol-function 'cl-ssl:make-tls-context))))

(defun %unified-make-tls-context (&key certificate private-key
                              protocols
                              min-version max-version
                              cipher-suites groups sigalgs
                              alpn-protocols hostname
                              verify-mode ca-certificates ca-file ca-path
                              servername-provider
                              session-cache method
                              ech-configs ech-server-configs ech-grease
                              ech-key-files max-early-data
                              (ech-enabled t))
  "Unified make-tls-context for lisp backend. Accepts superset of keys
from both backends; extra keys (ca-file, ca-path, groups, sigalgs, method)
are accepted for API parity. The pure-Lisp backend always offers
X25519MLKEM768 plus the classical groups; GROUPS/SIGALGS are FFI-only
controls.

PROTOCOLS is a list of keywords (:tls-1.2 :tls-1.3). Alternatively,
MIN-VERSION and MAX-VERSION (keywords or version integers) select the
range; when given, they override PROTOCOLS."
  (declare (ignore method groups sigalgs))
  (let* ((protocols (or (when (or min-version max-version)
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
         (ctx (cl-ssl::%orig-make-tls-context
              :certificate certificate :private-key private-key
              :protocols protocols :cipher-suites cipher-suites
              :alpn-protocols alpn-protocols :hostname hostname
              :verify-mode verify-mode :ca-certificates ca-certificates
              :servername-provider servername-provider
              :session-cache session-cache
              :ech-configs ech-configs
              :ech-server-configs ech-server-configs
              :ech-grease ech-grease
              :ech-key-files ech-key-files
              :max-early-data max-early-data
              :ech-enabled ech-enabled)))
    ;; FFI compat: ca-file / ca-path as additional CA locations
    (when ca-file
      (when (probe-file ca-file)
        (cl-ssl:tls-context-load-ca-certificates ctx ca-file)))
    (when ca-path
      (when (probe-file ca-path)
        (cl-ssl:tls-context-load-ca-certificates ctx ca-path)))
    ctx))

;; Install the wrapper under the public name. The replacement goes through
;; FDEFINITION instead of a second DEFUN: context.lisp defines
;; CL-SSL:MAKE-TLS-CONTEXT first, and redefining it with DEFUN is exactly
;; what SBCL's redefinition warning reports — this wrap is intentional.
;; The function object keeps the wrapper's docstring and lambda list.
(eval-when (:load-toplevel :execute)
  (setf (fdefinition 'cl-ssl:make-tls-context)
        (fdefinition '%unified-make-tls-context)))

;; ca-certificates loader already exists; ensure ca-file/ca-path aliases exist
(defun tls-context-load-ca-certificates-ffi-compat (ctx path)
  (cl-ssl:tls-context-load-ca-certificates ctx path))

;; For lisp backend, tls-context is the original defstruct; no extra fields needed.
;; Provide wrappers for unified handshake error translation (pass through)
;; All other functions (tls-handshake, tls-send/receive, etc.) are already
;; defined by cl-ssl-lisp and satisfy the unified API.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (export '*ssl-backend* :cl-ssl)
  (export 'with-ssl-backend :cl-ssl)
  (export 'tls-error :cl-ssl)
  (export 'tls-handshake-error :cl-ssl))


(defun tls-context-certificate-bytes (ctx)
  "Return the certificate as DER bytes (pure-CL backend stores DER)."
  (tls-context-certificate ctx))

(defun tls-context-certificate-chain-bytes (ctx)
  "The certificate chain as DER byte vectors, leaf first.

A TLS server has to send the whole chain, not just the leaf: a client that
trusts the root still cannot build a path to it without the intermediate
that signed the leaf, and refuses the handshake."
  (or (tls-context-certificate-chain ctx)
      (let ((leaf (tls-context-certificate ctx)))
        (when leaf (list leaf)))))

(export 'tls-context-certificate-bytes :cl-ssl)
(export 'tls-context-certificate-chain-bytes :cl-ssl)
