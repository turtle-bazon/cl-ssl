;;;; package.lisp -- Package definition for cl-ssl-ffi
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(uiop:define-package :cl-ssl-ffi
  (:use :cl :cffi)
  (:nicknames :ssl-ffi)
  (:documentation "Modern Common Lisp FFI bindings to libssl/libcrypto.")

  ;; Conditions
  (:export #:ssl-error
           #:ssl-initialization-error
           #:ssl-context-error
           #:ssl-connection-error
           #:ssl-io-error
           #:ssl-certificate-error
           #:ssl-verification-error
           #:ssl-shutdown-error
           #:ssl-error-code
           #:ssl-error-message
           #:ssl-error-queue)

  ;; Initialization
  (:export #:*ssl-initialized-p*
           #:ensure-initialized
           #:openssl-version-num
           #:openssl-version
           #:openssl-version-string
           #:openssl-version-text
           #:ssl-version-supported-p)

  ;; SSL Context
  (:export #:ssl-context
           #:make-ssl-context
           #:free-ssl-context
           #:ssl-context-pointer
           #:ssl-context-freed-p
           #:ssl-context-method
           #:ssl-context-ech-config-list
           #:with-ssl-context

           ;; Context options
           #:context-set-min-version
           #:context-set-max-version
           #:context-load-verify-locations
           #:context-set-default-verify-paths
           #:context-set-verify-mode
           #:context-set-certificate-file
           #:context-set-certificate-chain-file
           #:context-set-private-key-file
           #:context-set-alpn-protocols
           #:context-set-groups
           #:context-set-sigalgs
           #:context-set-servername-provider

            ;; Version constants
            #:+tls1-version+
            #:+tls1-1-version+
            #:+tls1-2-version+
            #:+tls1-3-version+
            #:+ssl3-version+

           ;; Verify mode constants
           #:+verify-none+
           #:+verify-peer+
           #:+verify-fail-if-no-peer-cert+

           ;; Method constants
           #:+tls-client-method+
           #:+tls-server-method+
           #:+tls-method+)

  ;; SSL Connection
  (:export #:ssl-connection
           #:make-ssl-connection
           #:free-ssl-connection
           #:ssl-connection-pointer
           #:ssl-connection-context
           #:ssl-connection-freed-p
           #:ssl-connect
           #:ssl-accept
           #:ssl-shutdown
           #:ssl-read
           #:ssl-write
           #:ssl-get-error
           #:ssl-get-version
           #:ssl-get-cipher
           #:ssl-get-protocol
           #:ssl-get-peer-certificate
           #:ssl-get-verify-result
           #:ssl-set-alpn-protocols
           #:ssl-set-hostname
           #:ssl-clear-server-alpn-protocols
           #:ssl-set-alpn-select-cb
           #:ssl-get-alpn-selected
           #:ssl-session-up-ref-raw
           #:ssl-set-quiet-shutdown
           #:ssl-set-fd
           #:ssl-get-session
           #:ssl-set-session
           #:ssl-new-session-ticket
           #:ssl-session-ticket
           #:ssl-do-handshake
           #:with-ssl-connection)
  
  ;; Early data (0-RTT)
  (:export #:ssl-in-early-data-p
           #:ssl-get-early-data-status
           #:ssl-set-max-early-data
           #:ssl-ctx-set-max-early-data
           #:ssl-read-early-data
           #:ssl-write-early-data)

  ;; Encrypted Client Hello
  (:export #:ech-supported-p
           #:context-set-ech-config-list
           #:ssl-set-ech-config-list
           #:context-set-ech-key-files
           #:context-set-ech-grease
           #:ssl-ech-status
           #:ssl-ech-retry-config
           #:ssl-ech-accepted-p
           #:+ssl-op-ech-grease+
           #:+ssl-ech-status-success+
           #:+ssl-ech-status-grease+
           #:+ssl-ech-status-grease-ech+
           #:+ssl-ech-status-backend+
           #:+ssl-ech-status-failed+
           #:+ssl-ech-status-not-tried+
           #:+ssl-ech-status-bad-name+
           #:+ssl-ech-status-not-configured+
           #:+ssl-ech-status-failed-ech+
           #:+ssl-ech-status-failed-ech-bad-name+)

  ;; BIO (for custom I/O)
  (:export #:bio-new
           #:bio-free
           #:bio-read
           #:bio-write
           #:bio-set
           #:bio-meth-new
           #:bio-meth-free
           #:+bio-noclose+
           #:+bio-should-read+
           #:+bio-should-write+)

  ;; Streams
  (:export #:ssl-stream
           #:make-ssl-stream
           #:ssl-stream-socket
           #:ssl-stream-context
           #:ssl-stream-underlying-stream
           #:ssl-stream-freed-p
           #:ssl-stream-input
           #:ssl-stream-output
           #:with-open-ssl-stream)

  ;; Utility
  (:export #:ssl-random-bytes
           #:ssl-get-error-string))
