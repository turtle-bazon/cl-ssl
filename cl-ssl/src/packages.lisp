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
           ;; conditions (exported by cl-ssl-conditions)
           #:tls-error
           #:tls-error-message
           #:tls-handshake-error
           #:tls-io-error
           #:tls-certificate-error
           #:tls-need-more-input
           #:tls-need-more-input-stream
           #:tls-peer-closed
           #:tls-peer-closed-what
           ;; Shared ECH status values, exported by CL-SSL-CONDITIONS.
           #:+tls-ech-status-success+
           #:+tls-ech-status-grease+
           #:+tls-ech-status-grease-ech+
           #:+tls-ech-status-backend+
           #:+tls-ech-status-failed+
           #:+tls-ech-status-not-tried+
           #:+tls-ech-status-bad-name+
           #:+tls-ech-status-not-configured+
           #:+tls-ech-status-failed-ech+
           #:+tls-ech-status-failed-ech-bad-name+
           ;; context
           #:make-tls-context
           #:make-default-context
           #:tls-context-share
           #:tls-context
           #:tls-context-p
           #:tls-context-certificate
           #:tls-context-certificate-chain
           #:tls-context-certificate-bytes
           #:tls-context-certificate-chain-bytes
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
           #:tls-context-stream
           #:tls-context-handshake-state
           #:tls-context-ocsp-response
           #:tls-context-peer-ocsp-response
           #:tls-context-private-key-plist
           #:tls-context-read-state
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
           #:tls-server-handshake-step
           #:tls-client-handshake-step
           #:tls-receive-application-data-step
           ;; streams
           #:tls-stream
           #:make-tls-stream
           #:with-tls-stream
           #:tls-buffered-stream
           #:make-tls-buffered-stream
           #:tls-buffered-feed
           #:tls-buffered-output
           #:tls-buffered-drain-buffer
           #:tls-buffered-pending-p
           #:tls-buffered-starved-p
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
           ;; certificate creation (from cl-ssl-lisp)
           #:make-self-signed-certificate
           #:der-to-pem
           ;; cipher/protocol helpers
           #:cipher-suite-name
           #:cipher-suite-id
           #:protocols->versions
           ;; additional FFI backend symbols
           #:tls-stream-context
           #:tls13-send-key-update
           #:tls13-server-handshake-step
           #:tls12-store-session
           #:tls-context-write-state
           #:tls13-send-new-session-ticket
           #:*max-early-data*
           #:tls13-read-early-data
           #:tls13-write-early-data
           #:tls13-early-data-available-p
           #:tls13-early-data-status
           ;; ECH status/retry queries
           #:tls-ech-accepted-p
           #:tls-ech-status
           #:tls-ech-retry-config
           #:tls-context-ech-configs
           #:tls-context-ech-server-configs
           #:tls-context-ech-enabled
           #:tls-context-ech-grease
           #:tls-context-ech-accepted
           #:tls-context-max-early-data
           #:tls-context-preferred-group
           #:tls12-lookup-session
           #:tls-client-progress-of
           #:tls13-recv-new-session-ticket
           #:tls13-session-entry-valid-p
           #:tls13-set-resumption-ticket
           #:tls13-resumption-accepted-p
           #:tls13-resumption-offered-p))


#-ssl-backend-ffi
(progn
  ;; Pure-CL backend: package CL-SSL already defined by cl-ssl-lisp.
  ;; Ensure dispatcher symbols are interned so later files can (in-package #:cl-ssl).
  (unless (find-package :cl-ssl)
    (error "cl-ssl-lisp must be loaded before cl-ssl dispatcher when :ssl-backend-ffi not set")))

;;; ------------------------------------------------------------------
;;; Export contract for the dispatcher's consumers.
;;;
;;; CL-PNET-TLS (and through it balkort) compiles against CL-SSL with single-
;;; colon references. Both backend branches above define these, but a partial
;;; or stale package - the classic case is a cache built under one backend and
;;; reused under the other - can leave a symbol internal or absent, which shows
;;; up much later as "MAKE-TLS-CONTEXT is not external" while compiling
;;; CL-PNET-TLS. Enforce the contract here, where the backend is chosen.
(in-package #:cl-ssl)

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter *consumer-exports*
    '("MAKE-TLS-CONTEXT"
      "MAKE-TLS-BUFFERED-STREAM"
      "TLS-BUFFERED-FEED"
      "TLS-BUFFERED-OUTPUT"
      "TLS-BUFFERED-PENDING-P"
      "TLS-BUFFERED-DRAIN-BUFFER"
      "TLS-SEND-APPLICATION-DATA"
      "TLS-RECEIVE-APPLICATION-DATA-STEP"
      "TLS-CLIENT-HANDSHAKE-STEP"
      "TLS-SERVER-HANDSHAKE-STEP"
      "TLS-CLOSE"
      "TLS-GET-ALPN"
      "TLS-CONTEXT-STREAM"
      "TLS-CONTEXT-ALPN-PROTOCOLS"
      "TLS-CONTEXT-LOAD-CERTIFICATE"
      "TLS-CONTEXT-LOAD-PRIVATE-KEY"
      "TLS-CONTEXT-LOAD-CA-CERTIFICATES"
      "TLS-CONTEXT-OCSP-RESPONSE"
      "TLS-NEED-MORE-INPUT"
      "TLS-CONTEXT-MAX-EARLY-DATA"
      "TLS13-READ-EARLY-DATA"
      "TLS13-WRITE-EARLY-DATA"
      "TLS13-EARLY-DATA-AVAILABLE-P"
      "TLS13-EARLY-DATA-STATUS")
    "Symbols CL-PNET-TLS references through the unified CL-SSL package.")

  (defun ensure-consumer-exports ()
    "Make every symbol in *CONSUMER-EXPORTS* external in CL-SSL.

Export an internal symbol; signal a clear error for an absent one. Returns
true. Called when the backend package is built and again after the system
loads, so a cache built under the other :SSL-BACKEND-FFI setting cannot
leave CL-PNET-TLS compiling against a package that lacks them."
    (dolist (name *consumer-exports* t)
      (multiple-value-bind (symbol status) (find-symbol name :cl-ssl)
        (cond ((eq status :external) nil)
              (symbol (export symbol :cl-ssl))
              (t (error "CL-SSL: ~A is missing from the active backend package. ~
A cache built with the other :SSL-BACKEND-FFI setting is the usual cause; ~
clear the CL-SSL fasls and rebuild." name))))))

  (ensure-consumer-exports))
