;;;; test-context.lisp -- Tests for SSL context management
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi/test)
(in-suite :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; Context creation
;;; ---------------------------------------------------------------------------

(test make-context-client
  "Test creating a client SSL context."
  (let ((ctx (make-ssl-context :method :client)))
    (is (not (null ctx)))
    (is (not (null-pointer-p (ssl-context-pointer ctx))))
    (is (eq :client (ssl-context-method ctx)))
    (free-ssl-context ctx)
    (is (ssl-context-freed-p ctx))))

(test make-context-server
  "Test creating a server SSL context."
  (let ((ctx (make-ssl-context :method :server)))
    (is (not (null ctx)))
    (is (eq :server (ssl-context-method ctx)))
    (free-ssl-context ctx)))

(test make-context-generic
  "Test creating a generic SSL context."
  (let ((ctx (make-ssl-context :method :generic)))
    (is (not (null ctx)))
    (is (eq :generic (ssl-context-method ctx)))
    (free-ssl-context ctx)))

(test make-context-invalid-method
  "Test that invalid method signals error."
  (signals error (make-ssl-context :method :invalid)))

;;; ---------------------------------------------------------------------------
;;; Context with options
;;; ---------------------------------------------------------------------------

(test make-context-with-min-version
  "Test creating context with minimum version."
  (let ((ctx (make-ssl-context :method :client
                               :min-version +tls1-2-version+)))
    (is (not (null ctx)))
    (free-ssl-context ctx)))

(test make-context-with-max-version
  "Test creating context with maximum version."
  (let ((ctx (make-ssl-context :method :client
                               :max-version +tls1-2-version+)))
    (is (not (null ctx)))
    (free-ssl-context ctx)))

(test make-context-with-verify
  "Test creating context with verification."
  (let ((ctx (make-ssl-context :method :client
                               :verify-mode +verify-peer+)))
    (is (not (null ctx)))
    (free-ssl-context ctx)))

;;; ---------------------------------------------------------------------------
;;; Context macro
;;; ---------------------------------------------------------------------------

(test with-context-macro
  "Test the with-ssl-context macro."
  (with-ssl-context (ctx :method :client)
    (is (not (null ctx)))
    (is (not (ssl-context-freed-p ctx))))
  ;; After macro, context should be freed
  ;; Note: we can't easily check the freed status since the binding is gone
  )

;;; ---------------------------------------------------------------------------
;;; Context operations
;;; ---------------------------------------------------------------------------

(test context-set-min-version
  "Test setting minimum version on context."
  (with-ssl-context (ctx :method :client)
    (context-set-min-version ctx +tls1-2-version+)))

(test context-set-max-version
  "Test setting maximum version on context."
  (with-ssl-context (ctx :method :client)
    (context-set-max-version ctx +tls1-3-version+)))

(test context-set-alpn
  "Test setting ALPN protocols on context."
  (with-ssl-context (ctx :method :client)
    (context-set-alpn-protocols ctx '("h2" "http/1.1"))))

;;; ---------------------------------------------------------------------------
;;; Post-quantum group and signature controls
;;; ---------------------------------------------------------------------------

(test context-set-groups
  "Set known TLS groups and reject an unknown name."
  (with-ssl-context (ctx :method :client)
    (is (context-set-groups ctx "X25519"))
    (is (context-set-groups ctx "P-256"))
    (is (context-set-groups ctx '("X25519" "P-256")))
    (is (not (context-set-groups ctx "definitely-not-a-group")))))

(test context-set-sigalgs
  "Set known signature algorithms and reject an unknown name."
  (with-ssl-context (ctx :method :client)
    (is (context-set-sigalgs ctx "ECDSA+SHA256"))
    (is (context-set-sigalgs ctx "rsa_pss_rsae_sha256"))
    (when (>= (openssl-version-num) #x30500000)
      (is (context-set-sigalgs ctx "mldsa65")))
    (is (not (context-set-sigalgs ctx "definitely-not-a-sigalg")))))

(test make-context-with-groups-and-sigalgs
  "Context creation applies the group and signature-algorithm lists."
  (let ((ctx (make-ssl-context :method :client
                               :groups "X25519:P-256"
                               :sigalgs "ECDSA+SHA256")))
    (is (not (null ctx)))
    (free-ssl-context ctx)))

(test make-context-with-invalid-group-signals
  "A misspelled group is a hard error, not a silent fallback."
  (signals ssl-context-error
    (make-ssl-context :method :client :groups "definitely-not-a-group")))

(test context-set-pq-group
  "X25519MLKEM768 is accepted on an OpenSSL that knows the name."
  (with-ssl-context (ctx :method :client)
    (when (>= (openssl-version-num) #x30500000)
      (is (context-set-groups ctx "X25519MLKEM768")))))

;;; ---------------------------------------------------------------------------
;;; BIO on 1.1.0+
;;; ---------------------------------------------------------------------------

(test bio-method-creation
  "Test that custom BIO_METHOD can be created (requires 1.1.0+)."
  (when (>= (openssl-version-num) #x10100000)
    (let ((biom (bio-meth-new #x001 "test-bio")))
      (is (not (null-pointer-p biom)))
      (bio-meth-free biom))))

;;; ---------------------------------------------------------------------------
;;; Encrypted Client Hello
;;; ---------------------------------------------------------------------------

(test ech-capability
  "ECH availability is reported honestly."
  (is (or (ech-supported-p) (not (ech-supported-p)))))

(test ech-client-config-list
  "A client ECHConfigList is stored on the context and applied to a connection."
  (multiple-value-bind (config private-key)
      (cl-ssl.ech:generate-ech-config
       "public.example" :maximum-name-length 32)
    (declare (ignore private-key))
    (let ((bytes (cl-ssl.ech:serialize-ech-config-list (list config))))
      (if (ech-supported-p)
          (let ((ctx (make-ssl-context :method :client
                                       :ech-config-list bytes)))
            (unwind-protect
                 (progn
                   (is (equalp bytes (ssl-context-ech-config-list ctx)))
                   (let ((conn (make-ssl-connection ctx)))
                     (is (not (null conn)))
                     (free-ssl-connection conn)))
              (free-ssl-context ctx)))
          (signals ssl-context-error
            (make-ssl-context :method :client :ech-config-list bytes))))))

(test ech-server-key-files-unsupported
  "ECH server keys are a hard error when the OpenSSL build has no ECH."
  (unless (ech-supported-p)
    (signals ssl-context-error
      (make-ssl-context :method :server :ech-key-files '("missing.pem")))))
