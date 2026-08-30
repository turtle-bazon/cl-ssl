;;; packages.lisp -- package definition for unified cl-ssl dispatcher
;;; Select backend at compile time via feature :ssl-backend-ffi
;;;  - without feature: reuses cl-ssl-lisp's package CL-SSL (pure CL)
;;;  - with feature: defines new package CL-SSL wrapping cl-ssl-ffi

#+ssl-backend-ffi
(defpackage #:cl-ssl
  (:use #:cl)
  (:export #:*ssl-backend*
           #:with-ssl-backend
           #:ssl-backend
           ;; conditions
           #:tls-error
           #:tls-error-message
           #:tls-handshake-error
           #:tls-io-error
           #:tls-certificate-error
           ;; context
           #:make-tls-context
           #:make-default-context
           #:tls-context
           #:tls-context-p
           #:tls-context-certificate
           #:tls-context-private-key
           #:tls-context-private-key-plist
           #:tls-context-protocols
           #:tls-context-cipher-suites
           #:tls-context-alpn-protocols
           #:tls-context-negotiated-alpn
           #:tls-context-verify-mode
           #:tls-context-ca-certificates
           #:tls-context-ca-file
           #:tls-context-ca-path
           #:tls-context-hostname
           #:tls-context-session-cache
           #:tls-context-load-certificate
           #:tls-context-load-private-key
           #:tls-context-load-ca-certificates
           #:tls-context-set-verify-mode
           #:tls-context-set-hostname
           #:tls-context-set-alpn
           ;; handshake / io
           #:tls-handshake
           #:tls-close
           #:tls-get-alpn
           #:tls-negotiated-version
           #:tls-negotiated-cipher-suite
           #:tls-send-application-data
           #:tls-receive-application-data
           #:tls-encrypt
           #:tls-decrypt
           ;; streams
           #:tls-stream
           #:make-tls-stream
           #:with-tls-stream
           ;; constants (re-exported)
           #:+tls-version-1-0+
           #:+tls-version-1-1+
           #:+tls-version-1-2+
           #:+tls-version-1-3+
           #:+tls-rsa-with-aes-128-cbc-sha+
           #:+tls-rsa-with-aes-256-cbc-sha+
           #:+tls-rsa-with-aes-128-cbc-sha256+
           #:+tls-rsa-with-aes-128-gcm-sha256+
           #:+tls-rsa-with-aes-256-gcm-sha384+
           #:+tls-ecdhe-rsa-with-aes-128-cbc-sha+
           #:+tls-ecdhe-rsa-with-aes-256-cbc-sha+
           #:+tls-ecdhe-rsa-with-aes-128-cbc-sha256+
           #:+tls-ecdhe-rsa-with-aes-256-cbc-sha384+
           #:+tls-ecdhe-rsa-with-aes-128-gcm-sha256+
           #:+tls-ecdhe-rsa-with-aes-256-gcm-sha384+
           #:+tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
           #:+tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+
           #:+tls-ecdhe-ecdsa-with-aes-128-cbc-sha+
           #:+tls-ecdhe-ecdsa-with-aes-256-cbc-sha+
           #:+tls13-aes-128-gcm-sha256+
           #:+tls13-aes-256-gcm-sha384+
           #:+tls13-chacha20-poly1305-sha256+
           #:+tls13-aes-128-ccm-sha256+
           #:+tls13-aes-128-ccm-8-sha256+
           ;; x509 helpers (re-exported for convenience)
           #:ca-store
           #:make-ca-store
           ;; cipher/protocol helpers
           #:cipher-suite-name
           #:cipher-suite-id
           #:protocols->versions))

#-ssl-backend-ffi
(progn
  ;; Pure-CL backend: package CL-SSL already defined by cl-ssl-lisp.
  ;; Ensure dispatcher symbols are interned so later files can (in-package #:cl-ssl).
  (unless (find-package :cl-ssl)
    (error "cl-ssl-lisp must be loaded before cl-ssl dispatcher when :ssl-backend-ffi not set")))
