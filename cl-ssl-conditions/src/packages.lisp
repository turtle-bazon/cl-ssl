(defpackage #:cl-ssl
  (:use #:cl)
  (:export
   ;; Unified error conditions
   #:tls-error
   #:tls-error-message
   #:tls-handshake-error
   #:tls-io-error
   #:tls-certificate-error
   #:tls-need-more-input
   #:tls-need-more-input-stream
   #:tls-peer-closed
   #:tls-peer-closed-what
   ;; Shared ECH status values, matching OpenSSL's SSL_ech_get1_status.
   #:+tls-ech-status-success+
   #:+tls-ech-status-grease+
   #:+tls-ech-status-grease-ech+
   #:+tls-ech-status-backend+
   #:+tls-ech-status-failed+
   #:+tls-ech-status-not-tried+
   #:+tls-ech-status-bad-name+
   #:+tls-ech-status-not-configured+
   #:+tls-ech-status-failed-ech+
   #:+tls-ech-status-failed-ech-bad-name+))