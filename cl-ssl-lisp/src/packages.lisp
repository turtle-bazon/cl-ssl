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
             #:handshake-state-hostname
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
            #:+tls13-aes-128-ccm-8-sha256+))

;;; When this package is loaded only as the crypto dependency of the FFI
;;; unified backend, the high-level CL-SSL package belongs to backend-ffi.
#-ssl-backend-ffi
(defpackage #:cl-ssl
  (:use #:cl)
  (:import-from #:cl-ssl.handshake
                ;; The server has to be able to answer the ALPN extension the
                ;; client offered, and it does that from here.
                #:encode-alpn-extension-for-server-hello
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
                #:+tls13-aes-128-ccm-8-sha256+)
  (:export #:tls-error #:tls-error-message #:tls-handshake-error #:tls-io-error
           #:tls-certificate-error #:tls-need-more-input #:tls-need-more-input-stream
           #:tls-peer-closed #:tls-peer-closed-what
           #:make-tls-context
           #:make-default-context
           #:tls13-send-new-session-ticket
           #:tls13-recv-new-session-ticket
           #:tls13-set-resumption-ticket
           #:tls13-session-entry-valid-p
           #:tls13-resumption-offered-p
           #:tls13-resumption-accepted-p
           #:tls13-send-key-update
           #:tls12-store-session
           #:tls12-lookup-session
           #:tls-context-session-cache
           #:tls-context-ocsp-response
           #:tls-context-peer-ocsp-response
           #:tls-context-preferred-group
           #:tls-handshake
           #:tls-encrypt
           #:tls-decrypt
           #:tls-close
           #:tls-get-alpn
           #:tls-negotiated-version
           #:tls-negotiated-cipher-suite
           #:tls-context-protocols
           #:tls-context-certificate
           #:tls-context-private-key
           #:tls-context-private-key-plist
           #:tls-context-cipher-suites
           #:tls-context-alpn-protocols
           #:tls-context-negotiated-alpn
           #:tls-context-hostname
           #:tls-context-load-certificate
           #:tls-context-load-private-key
           #:tls-context-load-ca-certificates
           #:tls-context-set-verify-mode
           #:tls-context-set-hostname
           #:tls-context-verify-mode
           #:tls-context-ca-certificates
           #:tls-context-write-state
           #:tls-context-read-state
           #:tls-context-handshake-state
           #:tls-context-stream
           #:tls-send-application-data
           #:tls-receive-application-data
           #:tls-stream
           #:make-tls-stream
           #:with-tls-stream
           #:tls-stream-context
           ;; A stream over bytes the caller already has, for a handshake that
           ;; must not block. See buffered-stream.lisp.
           #:make-tls-buffered-stream
           #:tls-buffered-feed
           #:tls-buffered-output
           #:tls-buffered-pending-p
           #:tls-buffered-drain-buffer
           ;; X.509 certificate creation (certificate.lisp)
           #:make-self-signed-certificate
           #:der-to-pem
           ;; A handshake that is called back as bytes arrive, rather than one
           ;; that waits: call the step, and come back when it says :starved.
           #:tls-server-handshake-step
           #:tls-client-handshake-step
           #:tls-client-progress-of
           #:tls13-server-handshake-step
           #:tls-receive-application-data-step))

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
           #:pem-decode-all
           #:parse-private-key
           #:parse-rsa-private-key
           #:parse-pkcs8-private-key
           #:parse-rsa-public-key
           #:pem-decode-private-key
           #:rsa-private-key-to-integer-list
           #:x509-certificate-version
           #:x509-certificate-serial-number
           #:x509-certificate-signature-algorithm
           #:x509-certificate-issuer
           #:x509-certificate-subject
           #:x509-certificate-not-before
           #:x509-certificate-not-after
           #:x509-certificate-public-key
            #:x509-certificate-signature-bytes
            #:x509-certificate-raw-tbs
            #:x509-certificate-raw-der
            #:x509-certificate-extensions
            #:verify-hostname
            #:parse-subject-alt-names
            #:extract-cn
            #:hostname-matches-p
            #:verify-certificate-signature
            #:verify-certificate-chain
            #:verify-certificate-hostname
            #:check-certificate-validity
            #:has-basic-constraints-ca-p
            #:self-signed-p
            #:cert-issuer-matches-p
            #:make-ca-store
            #:ca-store-add-cert
            #:ca-store-load-pem
            #:ca-store-find-issuer
            #:ca-store-find-anchor
            #:make-default-ca-store
            #:load-pem-bundle
            #:signature-algorithm-hash
            #:signature-algorithm-type
            #:public-key-type
            #:key-usage-bits
            #:has-key-usage-p
            #:extended-key-usages
            #:rsa-public-key-size
            #:hostname-matches-p
            ;; CRLs
            #:x509-crl
            #:x509-crl-version
            #:x509-crl-signature-algorithm
            #:x509-crl-issuer
            #:x509-crl-this-update
            #:x509-crl-next-update
            #:x509-crl-revoked
            #:x509-crl-raw-tbs
            #:x509-crl-signature-bytes
            #:parse-crl
            #:crl-valid-p
            #:crl-revoked-p
            #:verify-crl-signature
            #:crl-distribution-points
            #:fetch-crl
            #:*crl-fetcher*))

(defpackage #:cl-ssl.crypto
  (:use #:cl)
  (:export #:sha1
           #:sha256
           #:sha384
           #:sha512
           #:md5
           #:hmac-sha1
           #:hmac-sha256
           #:hmac-sha384
           #:hmac-md5
           #:aes-128-cbc-encrypt
           #:aes-128-cbc-decrypt
           #:aes-256-cbc-encrypt
           #:aes-256-cbc-decrypt
           #:aes-128-gcm-encrypt
           #:aes-128-gcm-decrypt
           #:ecdh-generate-key
           #:ecdh-agree
           #:x25519mlkem768-key-pair
           #:x25519mlkem768-encapsulate
           #:x25519mlkem768-decapsulate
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
            #:cipher-suite-mac-output-length
            #:cipher-suite-mac-hash-type
            #:cipher-suite-prf-hash
            #:cipher-suite-aes-bits
            #:tls-version-prf-hash
            #:derive-cipher-states
            #:compute-verify-data
            #:sign-ecdsa
           #:verify-ecdsa
           #:verify-ecdsa-digest
           #:encode-ecdsa-signature
           #:decode-ecdsa-signature
           #:make-signed-server-key-exchange
           #:verify-server-key-exchange-signature
            #:make-rsa-private-key
            #:make-rsa-public-key
            #:rsa-pss-verify #:rsa-pss-sign #:rsa-pss-mgf1
            #:rsa-decrypt
            #:rsa-encrypt
            #:rsa-verify
            #:rsa-sign
            #:rsa-key-bits
            #:generate-pre-master-secret
            #:rsa-encrypt-pre-master-secret
            #:rsa-decrypt-pre-master-secret
            #:hkdf-extract
            #:hkdf-expand
            #:hkdf
            #:tls13-extract-secret
            #:tls13-expand-secret
            #:tls13-derive-secret
            #:tls13-derive-traffic-secret
            #:tls13-derive-traffic-key
            #:tls13-derive-traffic-iv
            #:tls13-build-nonce
            #:tls13-record-encrypt
            #:tls13-record-decrypt
            #:aes-256-gcm-encrypt
            #:aes-256-gcm-decrypt
            #:tls13-resumption-master-secret
            #:tls13-resumption-psk
            #:tls13-compute-finished-key
            #:tls13-compute-finished-verify-data
            #:tls13-certificate-verify-content
            #:tls13-sign-certificate-verify
            #:tls13-verify-certificate-verify
            #:+tls13-cert-verify-context-server+
            #:+tls13-cert-verify-context-client+
            #:+tls13-sig-algo-ecdsa-secp256r1-sha256+
            #:+tls13-sig-algo-rsa-pss-rsae-sha256+
            #:+tls13-sig-algo-ml-dsa-44+
            #:+tls13-sig-algo-ml-dsa-65+
            #:+tls13-sig-algo-ml-dsa-87+))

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

