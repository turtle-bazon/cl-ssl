(defpackage #:cl-ssl.handshake
  (:use #:cl)
  (:export #:handshake-state
           #:make-handshake-state
           #:process-handshake
           #:get-handshake-message
           #:handshake-complete-p
           #:handshake-finished-p
           #:handshake-server-hello-done-p
           #:handshake-client-key-exchange
           #:handshake-change-cipher-spec
           #:handshake-finished
            #:handshake-state-negotiated-alpn
            #:handshake-state-cipher-suite
            #:handshake-state-server-random
            #:handshake-state-client-random
            #:handshake-state-master-secret
            #:handshake-state-shared-secret
            #:handshake-state-private-key
            #:handshake-state-key-material
            #:handshake-state-pending-write-state
            #:handshake-state-pending-read-state
            #:handshake-state-write-state
            #:handshake-state-read-state
            #:handshake-state-handshake-messages
            #:handshake-state-server-certificate
            #:handshake-state-server-key-pub
           #:append-handshake-message
           #:negotiate-alpn
           #:encode-alpn
           #:decode-alpn
           #:decode-alpn-extension
           #:encode-alpn-extension-for-server-hello
           #:encode-server-hello-extensions
            #:encode-server-hello
            #:decode-server-hello
            #:transition-state
            #:cipher-state
            #:make-cipher-state
            #:cipher-state-key
            #:cipher-state-iv
            #:cipher-state-mac-key
            #:cipher-state-encryption-key
            #:cipher-state-sequence-number
            #:cipher-state-pending-p
            #:increment-sequence-number
            #:encode-sequence-number
           #:+handshake-client-hello+
           #:+handshake-server-hello+
           #:+handshake-certificate+
           #:+handshake-server-key-exchange+
           #:+handshake-server-hello-done+
           #:+handshake-client-key-exchange+
           #:+handshake-change-cipher-spec+
           #:+handshake-finished+
           #:+tls-version-1-2+
           #:+tls-ecdhe-rsa-with-aes-128-gcm-sha256+
           #:+tls-ecdhe-rsa-with-aes-256-gcm-sha384+
           #:+tls-rsa-with-aes-128-gcm-sha256+
           #:+tls-rsa-with-aes-256-gcm-sha384+
           #:+tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
           #:+tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+))

(defpackage #:cl-ssl
  (:use #:cl)
  (:import-from #:cl-ssl.handshake
                #:+tls-ecdhe-rsa-with-aes-128-gcm-sha256+
                #:+tls-ecdhe-rsa-with-aes-256-gcm-sha384+
                #:+tls-rsa-with-aes-128-gcm-sha256+
                #:+tls-rsa-with-aes-256-gcm-sha384+
                #:+tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
                #:+tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+
                #:+tls-version-1-2+)
  (:export #:make-tls-context
           #:tls-handshake
           #:tls-encrypt
           #:tls-decrypt
           #:tls-close
           #:tls-get-alpn
           #:tls-context-protocols
           #:tls-context-certificate
           #:tls-context-private-key
           #:tls-context-alpn-protocols
           #:tls-context-negotiated-alpn
           #:tls-context-load-certificate
           #:tls-context-load-private-key
           #:tls-context-write-state
           #:tls-context-read-state
           #:tls-context-handshake-state
           #:tls-context-stream))

(defpackage #:cl-ssl.asn1
  (:use #:cl)
  (:export #:parse-asn1
           #:parse-asn1-sequence
           #:asn1-tag
           #:asn1-length
           #:asn1-value
           #:asn1-integer
           #:asn1-bit-string
           #:asn1-octet-string
           #:asn1-object-identifier
           #:asn1-sequence
           #:asn1-set
           #:asn1-tagged
           #:asn1-element-tag
           #:asn1-element-length
           #:asn1-element-value
           #:asn1-element-children
           #:asn1-tag-class
           #:asn1-tag-number
           #:asn1-tag-constructed
           #:asn1-utc-time
           #:asn1-generalized-time))

(defpackage #:cl-ssl.x509
  (:use #:cl)
  (:export #:parse-certificate
           #:pem-decode
           #:x509-certificate-version
           #:x509-certificate-serial-number
           #:x509-certificate-signature-algorithm
           #:x509-certificate-issuer
           #:x509-certificate-subject
           #:x509-certificate-not-before
           #:x509-certificate-not-after
           #:x509-certificate-public-key
           #:x509-certificate-signature))

(defpackage #:cl-ssl.crypto
  (:use #:cl)
  (:export #:sha256
           #:sha384
           #:hmac-sha256
           #:hmac-sha384
           #:aes-128-cbc-encrypt
           #:aes-128-cbc-decrypt
           #:aes-256-cbc-encrypt
           #:aes-256-cbc-decrypt
           #:aes-128-gcm-encrypt
           #:aes-128-gcm-decrypt
           #:ecdh-generate-key
           #:ecdh-agree
           #:generate-random-bytes
           #:pkcs7-pad
           #:pkcs7-unpad
           #:tls-prf
           #:compute-master-secret
           #:key-expansion
           #:p-hash
           #:compute-record-mac
           #:record-encrypt
           #:record-decrypt
           #:encode-sequence-number
           #:cipher-suite-mac-key-length
           #:cipher-suite-enc-key-length
           #:cipher-suite-iv-length
           #:derive-cipher-states
           #:compute-verify-data
           #:sign-ecdsa
           #:verify-ecdsa
           #:encode-ecdsa-signature
           #:decode-ecdsa-signature
           #:make-signed-server-key-exchange
           #:verify-server-key-exchange-signature))

(defpackage #:cl-ssl.record
  (:use #:cl)
  (:export #:tls-record
           #:make-tls-record
           #:tls-record-type
           #:tls-record-version
           #:tls-record-length
           #:tls-record-payload
           #:encode-record
           #:decode-record
           #:+content-change-cipher-spec+
           #:+content-alert+
           #:+content-handshake+
           #:+content-application-data+
           #:+tls-version-1-0+
            #:+tls-version-1-1+
            #:+tls-version-1-2+))

