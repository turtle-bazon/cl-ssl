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
   #:tls-peer-closed-what))