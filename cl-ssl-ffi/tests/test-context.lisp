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
;;; BIO on 1.1.0+
;;; ---------------------------------------------------------------------------

(test bio-method-creation
  "Test that custom BIO_METHOD can be created (requires 1.1.0+)."
  (when (>= (openssl-version-num) #x10100000)
    (let ((biom (bio-meth-new #x001 "test-bio")))
      (is (not (null-pointer-p biom)))
      (bio-meth-free biom))))
