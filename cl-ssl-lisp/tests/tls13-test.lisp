(in-package #:cl-ssl-lisp-tests)

;;; TLS 1.3 tests (RFC 8446)

(defun run-tls-1.3-tests (check)
  ;; --- Version constants ---
  (funcall check "TLS 1.3 version constant"
    (lambda ()
      (= cl-ssl.handshake::+tls-version-1-3+ #x0304)))

  (funcall check "TLS 1.3 version-to-protocol mapping"
    (lambda ()
      (eql (cl-ssl::version-to-protocol #x0304) :tls-1.3)))

  ;; --- TLS 1.3 cipher suite constants ---
  (funcall check "TLS 1.3 cipher suite AES-128-GCM"
    (lambda ()
      (= cl-ssl.handshake::+tls13-aes-128-gcm-sha256+ #x1301)))

  (funcall check "TLS 1.3 cipher suite AES-256-GCM"
    (lambda ()
      (= cl-ssl.handshake::+tls13-aes-256-gcm-sha384+ #x1302)))

  (funcall check "TLS 1.3 cipher suite ChaCha20-Poly1305"
    (lambda ()
      (= cl-ssl.handshake::+tls13-chacha20-poly1305-sha256+ #x1303)))

  (funcall check "TLS 1.3 cipher suite AES-128-CCM"
    (lambda ()
      (= cl-ssl.handshake::+tls13-aes-128-ccm-sha256+ #x1304)))

  (funcall check "TLS 1.3 cipher suite AES-128-CCM-8"
    (lambda ()
      (= cl-ssl.handshake::+tls13-aes-128-ccm-8-sha256+ #x1305)))

  ;; --- TLS 1.3 cipher suites are all AEAD (GCM) ---
  (funcall check "All TLS 1.3 suites are AEAD"
    (lambda ()
      (and (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls13-aes-128-gcm-sha256+)
           (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls13-aes-256-gcm-sha384+))))

  ;; --- HKDF tests (RFC 5869) ---
  (funcall check "HKDF-Extract produces hash-length output"
    (lambda ()
      (let ((salt (cl-ssl.crypto:generate-random-bytes 32))
            (ikm (cl-ssl.crypto:generate-random-bytes 32)))
        (= (length (cl-ssl.crypto:hkdf-extract salt ikm :sha256)) 32))))

  (funcall check "HKDF-Extract SHA-384 produces 48-byte output"
    (lambda ()
      (let ((salt (cl-ssl.crypto:generate-random-bytes 48))
            (ikm (cl-ssl.crypto:generate-random-bytes 48)))
        (= (length (cl-ssl.crypto:hkdf-extract salt ikm :sha384)) 48))))

  (funcall check "HKDF-Extract is deterministic"
    (lambda ()
      (let ((salt (cl-ssl.crypto:generate-random-bytes 32))
            (ikm (cl-ssl.crypto:generate-random-bytes 32)))
        (equalp (cl-ssl.crypto:hkdf-extract salt ikm :sha256)
                (cl-ssl.crypto:hkdf-extract salt ikm :sha256)))))

  (funcall check "HKDF-Expand produces requested length"
    (lambda ()
      (let ((prk (cl-ssl.crypto:generate-random-bytes 32))
            (info (cl-ssl.crypto:generate-random-bytes 10)))
        (and (= (length (cl-ssl.crypto:hkdf-expand prk info 32 :sha256)) 32)
             (= (length (cl-ssl.crypto:hkdf-expand prk info 64 :sha256)) 64)
             (= (length (cl-ssl.crypto:hkdf-expand prk info 128 :sha256)) 128)))))

  (funcall check "HKDF-Expand is deterministic"
    (lambda ()
      (let ((prk (cl-ssl.crypto:generate-random-bytes 32))
            (info (cl-ssl.crypto:generate-random-bytes 10)))
        (equalp (cl-ssl.crypto:hkdf-expand prk info 32 :sha256)
                (cl-ssl.crypto:hkdf-expand prk info 32 :sha256)))))

  (funcall check "HKDF-Expand different info produces different output"
    (lambda ()
      (let ((prk (cl-ssl.crypto:generate-random-bytes 32))
            (info1 (flexi-streams:string-to-octets "info1" :external-format :utf-8))
            (info2 (flexi-streams:string-to-octets "info2" :external-format :utf-8)))
        (not (equalp (cl-ssl.crypto:hkdf-expand prk info1 32 :sha256)
                     (cl-ssl.crypto:hkdf-expand prk info2 32 :sha256))))))

  (funcall check "HKDF one-shot computation"
    (lambda ()
      (let ((salt (cl-ssl.crypto:generate-random-bytes 32))
            (ikm (cl-ssl.crypto:generate-random-bytes 32))
            (info (cl-ssl.crypto:generate-random-bytes 10)))
        (let ((result (cl-ssl.crypto:hkdf salt ikm info 32 :sha256)))
          (= (length result) 32)))))

  ;; --- HKDF test vectors (RFC 5869 Section A.1 Test Case 1) ---
  (funcall check "HKDF test vector (RFC 5869 A.1)"
    (lambda ()
      (let ((ikm (ironclad-unsafe:hex-string-to-byte-array
                  "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"))
            (salt (ironclad-unsafe:hex-string-to-byte-array "000102030405060708090a0b0c"))
            (info (ironclad-unsafe:hex-string-to-byte-array "f0f1f2f3f4f5f6f7f8f9"))
            (expected-prk (ironclad-unsafe:hex-string-to-byte-array
                           "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"))
            (expected-okm (ironclad-unsafe:hex-string-to-byte-array
                           "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")))
        (let ((prk (cl-ssl.crypto:hkdf-extract salt ikm :sha256)))
          (and (equalp prk expected-prk)
               (equalp (cl-ssl.crypto:hkdf-expand prk info 42 :sha256)
                       expected-okm))))))

  ;; --- TLS 1.3 Key Schedule ---
  (funcall check "RFC 8448 0-RTT binder key derivation"
    (lambda ()
      ;; early_secret from RFC 8448 section 4.  The finished key is
      ;; HKDF-Expand-Label(binder_key, "finished", "") and the RFC gives
      ;; both the early secret and the expanded key, so this catches the
      ;; "res binder" step being skipped.
      (let ((early (ironclad-unsafe:hex-string-to-byte-array
                    "9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"))
            (expected (ironclad-unsafe:hex-string-to-byte-array
                       "5588673e72cb59c87d220caffe94f2dea9a3b1609f7d50e90a48227db9ed7eaa")))
        (equalp (cl-ssl.crypto:tls13-compute-finished-key
                 (cl-ssl.crypto:tls13-compute-binder-key early :sha256)
                 :sha256)
                expected))))

  (funcall check "TLS 1.3 extract secret (zero salt = PSK)"
    (lambda ()
      (let ((empty-salt (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
            (ikm (cl-ssl.crypto:generate-random-bytes 32)))
        (let ((secret (cl-ssl.crypto:tls13-extract-secret empty-salt ikm :sha256)))
          (= (length secret) 32)))))

  (funcall check "TLS 1.3 expand secret (HKDF-Expand-Label)"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32)))
        (let ((result (cl-ssl.crypto:tls13-expand-secret secret "derived" #() :sha256)))
          (= (length result) 32)))))

  (funcall check "TLS 1.3 expand secret different labels produce different output"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32)))
        (let ((r1 (cl-ssl.crypto:tls13-expand-secret secret "c traffic key" #() :sha256))
              (r2 (cl-ssl.crypto:tls13-expand-secret secret "s traffic key" #() :sha256)))
          (not (equalp r1 r2))))))

  (funcall check "TLS 1.3 derive-secret with transcript"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32))
            (messages (cl-ssl.crypto:generate-random-bytes 100)))
        (let ((result (cl-ssl.crypto:tls13-derive-secret secret "derived" messages :sha256)))
          (= (length result) 32)))))

  (funcall check "TLS 1.3 derive-traffic-key"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32)))
        ;; Key derived from a single traffic secret with label "key"
        (= (length (cl-ssl.crypto:tls13-derive-traffic-key secret :sha256)) 16))))

  (funcall check "TLS 1.3 derive-traffic-key SHA-384 gives 32 bytes"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48)))
        (= (length (cl-ssl.crypto:tls13-derive-traffic-key secret :sha384)) 32))))

  (funcall check "TLS 1.3 derive-traffic-iv"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32)))
        (= (length (cl-ssl.crypto:tls13-derive-traffic-iv secret :sha256)) 12))))

  (funcall check "TLS 1.3 traffic secrets differ by label"
    (lambda ()
      (let* ((secret (cl-ssl.crypto:generate-random-bytes 32))
             (transcript (cl-ssl.crypto:generate-random-bytes 32))
             (c-hs (cl-ssl.crypto:tls13-derive-traffic-secret secret "c hs traffic" transcript :sha256))
             (s-hs (cl-ssl.crypto:tls13-derive-traffic-secret secret "s hs traffic" transcript :sha256)))
        (and (= (length c-hs) 32)
             (= (length s-hs) 32)
             (not (equalp c-hs s-hs))))))

  ;; --- TLS 1.3 Key Schedule full flow ---
  (funcall check "TLS 1.3 full key schedule"
    (lambda ()
      (let ((zeros (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
        (let ((early-secret (cl-ssl.crypto:tls13-extract-secret zeros zeros :sha256)))
          (let ((derived (cl-ssl.crypto:tls13-derive-secret early-secret "derived" #() :sha256)))
            (let ((ecdhe-secret (cl-ssl.crypto:generate-random-bytes 32)))
              (let ((handshake-secret (cl-ssl.crypto:tls13-extract-secret derived ecdhe-secret :sha256)))
                (let* ((transcript (cl-ssl.crypto:generate-random-bytes 32))
                       (c-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                                      handshake-secret "c hs traffic" transcript :sha256))
                       (s-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                                      handshake-secret "s hs traffic" transcript :sha256)))
                  (let ((client-key (cl-ssl.crypto:tls13-derive-traffic-key c-hs-traffic :sha256))
                        (server-key (cl-ssl.crypto:tls13-derive-traffic-key s-hs-traffic :sha256))
                        (client-iv (cl-ssl.crypto:tls13-derive-traffic-iv c-hs-traffic :sha256))
                        (server-iv (cl-ssl.crypto:tls13-derive-traffic-iv s-hs-traffic :sha256)))
                    (and (= (length client-key) 16)
                         (= (length server-key) 16)
                         (= (length client-iv) 12)
                         (= (length server-iv) 12)
                         (not (equalp client-key server-key))
                         (not (equalp c-hs-traffic s-hs-traffic))))))))))))

  ;; --- TLS 1.3 Nonce construction ---
  (funcall check "TLS 1.3 nonce length is 12"
    (lambda ()
      (let ((iv (cl-ssl.crypto:generate-random-bytes 12))
            (seq-num 42))
        (let ((nonce (cl-ssl.crypto:tls13-build-nonce seq-num iv)))
          (= (length nonce) 12)))))

  (funcall check "TLS 1.3 nonce uses IV for bytes 8-11"
    (lambda ()
      (let ((iv (cl-ssl.crypto:generate-random-bytes 12))
            (seq-num 0))
        (let ((nonce (cl-ssl.crypto:tls13-build-nonce seq-num iv)))
          (equalp (subseq nonce 8 12) (subseq iv 8 12))))))

  (funcall check "TLS 1.3 nonce different from TLS 1.2 nonce"
    (lambda ()
      (let ((iv (cl-ssl.crypto:generate-random-bytes 12))
            (seq-num 0))
        (let ((nonce-13 (cl-ssl.crypto:tls13-build-nonce seq-num iv)))
          (not (equalp nonce-13 (cl-ssl.crypto::build-gcm-nonce seq-num (subseq iv 0 4))))))))

  ;; --- TLS 1.3 Record Protection (RFC 8446 Section 5.2) ---
  (funcall check "TLS 1.3 record encrypt produces correct format"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 16))
            (iv (cl-ssl.crypto:generate-random-bytes 12))
            (data (flexi-streams:string-to-octets "hello tls 1.3" :external-format :utf-8)))
        (let ((encrypted (cl-ssl.crypto:tls13-record-encrypt key iv 0 23 data :sha256)))
          ;; encrypted_record = ciphertext(data+1 bytes) || tag(16)
          (and (= (length encrypted) (+ 1 (length data) 16))
               (not (equalp (subseq encrypted 0 (length data)) data)))))))

  (funcall check "TLS 1.3 AES-256-GCM record roundtrip"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 32))
            (iv (cl-ssl.crypto:generate-random-bytes 12))
            (data (flexi-streams:string-to-octets "aes256 test" :external-format :utf-8)))
        (let ((encrypted (cl-ssl.crypto:tls13-record-encrypt key iv 5 23 data :sha384)))
          (multiple-value-bind (ct plaintext)
              (cl-ssl.crypto:tls13-record-decrypt key iv 5 encrypted :sha384)
            (and (= ct 23)
                 (equalp plaintext data)))))))

  (funcall check "TLS 1.3 record encrypt/decrypt roundtrip"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 16))
            (iv (cl-ssl.crypto:generate-random-bytes 12))
            (data (flexi-streams:string-to-octets "roundtrip test 1.3" :external-format :utf-8)))
        (let ((encrypted (cl-ssl.crypto:tls13-record-encrypt key iv 0 23 data :sha256)))
          (multiple-value-bind (ct plaintext)
              (cl-ssl.crypto:tls13-record-decrypt key iv 0 encrypted :sha256)
            (and (= ct 23)
                 (equalp plaintext data)))))))

  (funcall check "TLS 1.3 record decrypt rejects tampered data"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 16))
            (iv (cl-ssl.crypto:generate-random-bytes 12))
            (data (flexi-streams:string-to-octets "tamper test" :external-format :utf-8)))
        (let ((encrypted (cl-ssl.crypto:tls13-record-encrypt key iv 0 23 data :sha256)))
          (setf (aref encrypted 2) (logxor (aref encrypted 2) #xFF))
          (null (cl-ssl.crypto:tls13-record-decrypt key iv 0 encrypted :sha256))))))

  (funcall check "TLS 1.3 record multiple records with incrementing seq"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 16))
            (iv (cl-ssl.crypto:generate-random-bytes 12))
            (data1 (flexi-streams:string-to-octets "msg1" :external-format :utf-8))
            (data2 (flexi-streams:string-to-octets "msg2" :external-format :utf-8)))
        (let ((enc1 (cl-ssl.crypto:tls13-record-encrypt key iv 0 23 data1 :sha256))
              (enc2 (cl-ssl.crypto:tls13-record-encrypt key iv 1 23 data2 :sha256)))
          (multiple-value-bind (ct1 p1)
              (cl-ssl.crypto:tls13-record-decrypt key iv 0 enc1 :sha256)
            (multiple-value-bind (ct2 p2)
                (cl-ssl.crypto:tls13-record-decrypt key iv 1 enc2 :sha256)
              (and (= ct1 23)
                   (= ct2 23)
                   (equalp p1 data1)
                   (equalp p2 data2))))))))

  ;; --- TLS 1.3 version negotiation ---
  (funcall check "TLS 1.3 can be negotiated via supported_versions"
    (lambda ()
      (= (cl-ssl::select-tls-version #x0304 '(:tls-1.2 :tls-1.3)) #x0304)))

  (funcall check "TLS 1.3 fallback to 1.2 when client only supports 1.2"
    (lambda ()
      (and (= (cl-ssl::select-tls-version #x0303 '(:tls-1.2 :tls-1.3)) #x0303)
           (null (cl-ssl::select-tls-version #x0303 '(:tls-1.3))))))

  ;; --- TLS 1.3 handshake support ---
  (funcall check "TLS 1.3 enabled in default context"
    (lambda ()
      (let ((ctx (cl-ssl::make-default-context)))
        (member :tls-1.3 (cl-ssl:tls-context-protocols ctx)))))

  (funcall check "TLS 1.3 cipher suites in default context"
    (lambda ()
      (let ((ctx (cl-ssl::make-default-context)))
        (and (member cl-ssl.handshake::+tls13-aes-128-gcm-sha256+
                     (cl-ssl:tls-context-cipher-suites ctx))
             (member cl-ssl.handshake::+tls13-aes-256-gcm-sha384+
                     (cl-ssl:tls-context-cipher-suites ctx))))))

  (funcall check "tls13-cipher-suite-p detection"
    (lambda ()
      (and (cl-ssl::tls13-cipher-suite-p cl-ssl.handshake::+tls13-aes-128-gcm-sha256+)
           (cl-ssl::tls13-cipher-suite-p cl-ssl.handshake::+tls13-aes-256-gcm-sha384+)
           (not (cl-ssl::tls13-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+)))))

  (funcall check "TLS 1.3 suite hash types"
    (lambda ()
      (and (eq (cl-ssl::tls13-suite-hash-type cl-ssl.handshake::+tls13-aes-128-gcm-sha256+) :sha256)
           (eq (cl-ssl::tls13-suite-hash-type cl-ssl.handshake::+tls13-aes-256-gcm-sha384+) :sha384))))

  ;; --- TLS 1.3 Finished ---
  (funcall check "TLS 1.3 Finished verify data is 32 bytes"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 32))
            (transcript (cl-ssl.crypto:generate-random-bytes 32)))
        (= (length (cl-ssl.crypto:tls13-compute-finished-verify-data secret transcript :sha256))
           32))))

  (funcall check "TLS 1.3 Finished verify data SHA-384 is 48 bytes"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (transcript (cl-ssl.crypto:generate-random-bytes 48)))
        (= (length (cl-ssl.crypto:tls13-compute-finished-verify-data secret transcript :sha384))
           48))))

  (funcall check "TLS 1.3 CertificateVerify content structure"
    (lambda ()
      (let ((content (cl-ssl.crypto:tls13-certificate-verify-content
                      cl-ssl.crypto:+tls13-cert-verify-context-server+
                      (cl-ssl.crypto:generate-random-bytes 32))))
        ;; 64 spaces + context string + 0x00 + hash(32)
        (= (length content)
           (+ 64 (length cl-ssl.crypto:+tls13-cert-verify-context-server+) 1 32)))))

  (funcall check "TLS 1.3 CertificateVerify sign/verify roundtrip (ECDSA P-384)"
    (lambda ()
      (handler-case
          (let* ((pair (multiple-value-list (cl-ssl.crypto:ecdh-generate-key :secp384r1)))
                 (priv-x (first pair))
                 (pub (second pair))
                 (plist (list :type :ecdsa :curve :secp384r1
                              :private-key-x priv-x))
                 (transcript (cl-ssl.crypto:generate-random-bytes 48)))
            (multiple-value-bind (algo sig)
                (cl-ssl.crypto:tls13-sign-certificate-verify
                 plist cl-ssl.crypto:+tls13-cert-verify-context-server+ transcript)
              (and (= algo #x0503)
                   (cl-ssl.crypto:tls13-verify-certificate-verify
                    pub algo cl-ssl.crypto:+tls13-cert-verify-context-server+
                    transcript sig))))
        (error (e) (format t "  [CV ECDSA P-384 error: ~A]" e) nil))))

  (funcall check "TLS 1.3 CertificateVerify sign/verify roundtrip (ECDSA)"
    (lambda ()
      (handler-case
          (let* ((pair (multiple-value-list (cl-ssl.crypto:ecdh-generate-key :secp256r1)))
                 (priv-x (first pair))
                 (pub (second pair))
                 (plist (list :type :ecdsa :curve :secp256r1
                              :private-key-x priv-x))
                 (transcript (cl-ssl.crypto:generate-random-bytes 32)))
            (multiple-value-bind (algo sig)
                (cl-ssl.crypto:tls13-sign-certificate-verify
                 plist cl-ssl.crypto:+tls13-cert-verify-context-server+ transcript)
              (and (= algo #x0403)
                   (cl-ssl.crypto:tls13-verify-certificate-verify
                    pub algo cl-ssl.crypto:+tls13-cert-verify-context-server+
                    transcript sig))))
        (error (e) (format t "  [CV ECDSA error: ~A]" e) nil)))))


;;; Certificate verification feature tests

(defun x509-time-element (tag string)
  "A DER time element: tag, length, contents."
  (let ((body (map 'vector #'char-code string)))
    (cl-ssl.asn1:parse-asn1
     (concatenate '(vector (unsigned-byte 8)) (list tag (length body)) body))))

(defun utc-stamp (string)
  "What a UTCTime element encodes, as a universal time."
  (cl-ssl.asn1:asn1-utc-time (x509-time-element #x17 string)))

(defun generalized-stamp (string)
  "What a GeneralizedTime element encodes, as a universal time."
  (cl-ssl.asn1:asn1-generalized-time (x509-time-element #x18 string)))

(defun zoned (second minute hour day month year zone-minutes)
  "The UTC instant of a local time stated ZONE-MINUTES east of Greenwich.
ENCODE-UNIVERSAL-TIME takes no zone, so the offset is applied here."
  (let ((value (encode-universal-time second minute hour day month year)))
    (if (zerop zone-minutes) value (- value (* zone-minutes 60)))))

(defun run-x509-time-tests (check)
  ;; A chain check asks a certificate's validity first, and a UTCTime is a
  ;; two-digit year that may drop seconds or carry a zone: read loosely it
  ;; lands a century or a half-day out, and a v1 certificate's dates are the
  ;; clearest case, because nothing else in the TBS is optional.
  (funcall check "UTCTime with seconds"
    (lambda ()
      (= (utc-stamp "260928051500Z")
         (encode-universal-time 0 15 5 28 9 2026))))
  (funcall check "UTCTime without seconds"
    (lambda ()
      (= (utc-stamp "2609280515Z")
         (encode-universal-time 0 15 5 28 9 2026))))
  (funcall check "UTCTime year 49 is 2049"
    (lambda ()
      (= (utc-stamp "4912312359Z")
         (encode-universal-time 0 59 23 31 12 2049))))
  (funcall check "UTCTime year 50 is 1950"
    (lambda ()
      (= (utc-stamp "5001010000Z")
         (encode-universal-time 0 0 0 1 1 1950))))
  (funcall check "UTCTime zone east of Greenwich"
    (lambda ()
      (= (utc-stamp "260928051500+0200")
         (zoned 0 15 5 28 9 2026 120))))
  (funcall check "UTCTime zone west of Greenwich"
    (lambda ()
      (= (utc-stamp "260928051500-0500")
         (zoned 0 15 5 28 9 2026 -300))))
  (funcall check "GeneralizedTime"
    (lambda ()
      (= (generalized-stamp "20260928051500Z")
         (encode-universal-time 0 15 5 28 9 2026))))
  (funcall check "GeneralizedTime with a fraction"
    (lambda ()
      (= (generalized-stamp "20260928051500.123Z")
         (encode-universal-time 0 15 5 28 9 2026))))
  (funcall check "GeneralizedTime with a zone"
    (lambda ()
      (= (generalized-stamp "20260928051500+0100")
         (zoned 0 15 5 28 9 2026 60))))
  (funcall check "A time that is not digits reads as no time"
    (lambda ()
      (and (null (utc-stamp "not-a-time"))
           (null (utc-stamp "2609"))
           (null (generalized-stamp "2026AB28"))))))

(defun run-cert-verify-tests (check)
  ;; Wildcard matching per RFC 6125
  (funcall check "Wildcard matches single label"
    (lambda ()
      (and (cl-ssl.x509:hostname-matches-p "*.example.com" "foo.example.com")
           (cl-ssl.x509:hostname-matches-p "*.example.com" "FOO.example.com"))))
  (funcall check "Wildcard does not match multiple labels"
    (lambda ()
      (not (cl-ssl.x509:hostname-matches-p "*.example.com" "a.b.example.com"))))

  (funcall check "Wildcard does not match bare domain"
    (lambda ()
      (not (cl-ssl.x509:hostname-matches-p "*.example.com" "example.com"))))
  (funcall check "Exact match works"
    (lambda ()
      (cl-ssl.x509:hostname-matches-p "example.com" "example.com")))
  (funcall check "Different domain rejected"
    (lambda ()
      (not (cl-ssl.x509:hostname-matches-p "*.example.com" "foo.other.org"))))

  ;; Key usage parsing on the test certificate
  (funcall check "Key usage parsing returns list or nil"
    (lambda ()
      (let* ((cert (cl-ssl.x509:parse-certificate
                    (cl-ssl.x509:pem-decode
                     (cl-ssl-lisp-tests::slurp-file (cl-ssl-lisp-tests::ip-san-cert-file "server-cert.pem"))))))
        (or (null (cl-ssl.x509:key-usage-bits cert))
            (listp (cl-ssl.x509:key-usage-bits cert))))))

  (funcall check "RSA public key size detection"
    (lambda ()
      (let* ((cert (cl-ssl.x509:parse-certificate
                    (cl-ssl.x509:pem-decode
                     (cl-ssl-lisp-tests::slurp-file (cl-ssl-lisp-tests::ip-san-cert-file "server-cert.pem"))))))
        (= (cl-ssl.x509:rsa-public-key-size cert) 2048))))

  (funcall check "Public key type detection"
    (lambda ()
      (let* ((cert (cl-ssl.x509:parse-certificate
                    (cl-ssl.x509:pem-decode
                     (cl-ssl-lisp-tests::slurp-file (cl-ssl-lisp-tests::ip-san-cert-file "server-cert.pem")))))
             (pub-info (cl-ssl.x509:x509-certificate-public-key cert)))
        (eq (cl-ssl.x509:public-key-type pub-info) :rsa)))))

(defun slurp-file (path)
  (with-open-file (s path :element-type '(unsigned-byte 8))
    (let ((b (make-array (file-length s) :element-type '(unsigned-byte 8))))
      (read-sequence b s) b)))

;;; --- TLS 1.3 handshake message buffer (RFC 8446 5.1) ---
;;; A record may carry several handshake messages and a message may span
;;; several records. The client used to take one message per record: a
;;; server that sent EncryptedExtensions, Certificate, CertificateVerify and
;;; Finished in one record (Cloudflare does) left the handshake waiting
;;; forever for messages it had already received.

(defun %hs-msg (type len)
  "A handshake message of TYPE with a LEN-byte body of TYPE bytes."
  (concatenate '(vector (unsigned-byte 8))
               (vector type (ldb (byte 8 16) len) (ldb (byte 8 8) len) (ldb (byte 8 0) len))
               (make-array len :element-type '(unsigned-byte 8) :initial-element type)))

(defun %with-stub-records (records thunk)
  "Run THUNK with TLS13-RECV-RECORD returning the handshake RECORDS in turn,
then signalling tls-need-more-input like a starved stream."
  (let ((old (fdefinition 'cl-ssl::tls13-recv-record)))
    (unwind-protect
         (progn
           (setf (fdefinition 'cl-ssl::tls13-recv-record)
                 (lambda (stream hs-state phase)
                   (declare (ignore stream hs-state phase))
                   (if records
                       (values cl-ssl.record::+content-handshake+ (pop records))
                       (error 'cl-ssl::tls-need-more-input))))
           (funcall thunk))
      (setf (fdefinition 'cl-ssl::tls13-recv-record) old))))

(defun run-tls13-handshake-buffer-tests (check)
  (funcall check "TLS 1.3: several handshake messages in one record"
    (lambda ()
      (let ((hs (cl-ssl.handshake::make-handshake-state)))
        (%with-stub-records
         (list (concatenate '(vector (unsigned-byte 8))
                            (%hs-msg 8 3) (%hs-msg 11 40) (%hs-msg 15 9) (%hs-msg 20 32)))
         (lambda ()
           (loop for type in '(8 11 15 20)
                 for len in '(3 40 9 32)
                 always (multiple-value-bind (ty msg)
                            (cl-ssl::tls13-next-handshake-message nil hs)
                          (and (= ty type) (= (length msg) (+ 4 len))))))))))
  (funcall check "TLS 1.3: a handshake message split over records"
    (lambda ()
      (let* ((hs (cl-ssl.handshake::make-handshake-state))
             (cert (%hs-msg 11 5000))
             (fin (%hs-msg 20 32)))
        (%with-stub-records
         (list (subseq cert 0 2) (subseq cert 2 3000)
               (concatenate '(vector (unsigned-byte 8)) (subseq cert 3000) fin))
         (lambda ()
           (and (equalp cert (nth-value 1 (cl-ssl::tls13-next-handshake-message nil hs)))
                (equalp fin (nth-value 1 (cl-ssl::tls13-next-handshake-message nil hs)))))))))
  (funcall check "TLS 1.3: starved part way keeps the bytes received"
    (lambda ()
      (let* ((hs (cl-ssl.handshake::make-handshake-state))
             (cert (%hs-msg 11 100)))
        (and (eq :starved
                 (%with-stub-records (list (subseq cert 0 50))
                   (lambda ()
                     (handler-case (cl-ssl::tls13-next-handshake-message nil hs)
                       (cl-ssl::tls-need-more-input () :starved)))))
             (%with-stub-records (list (subseq cert 50))
               (lambda ()
                 (equalp cert (nth-value 1 (cl-ssl::tls13-next-handshake-message nil hs)))))))))
  (funcall check "TLS 1.3: peeking does not take the message"
    (lambda ()
      (let ((hs (cl-ssl.handshake::make-handshake-state)))
        (%with-stub-records
         (list (concatenate '(vector (unsigned-byte 8)) (%hs-msg 11 4) (%hs-msg 15 4)))
         (lambda ()
           (and (= 11 (cl-ssl::tls13-peek-handshake-type nil hs))
                (= 11 (cl-ssl::tls13-next-handshake-message nil hs))
                (= 15 (cl-ssl::tls13-peek-handshake-type nil hs))
                (= 15 (cl-ssl::tls13-next-handshake-message nil hs)))))))))

;;; --- ClientHello extension encodings ---
;;; Strict servers drop a ClientHello with a malformed extension without an
;;; alert: renegotiation_info was two zero bytes and status_request was two
;;; zero bytes, and the Kilo AI gateway closed every connection.

(defun %client-hello-extensions (hello)
  "The extensions of the encoded ClientHello HELLO as an alist type -> data."
  (let* ((p (+ 4 2 32))
         (p (+ p 1 (aref hello p)))
         (p (+ p 2 (logior (ash (aref hello p) 8) (aref hello (1+ p)))))
         (p (+ p 1 (aref hello p)))
         (end (+ p 2 (logior (ash (aref hello p) 8) (aref hello (1+ p)))))
         (p (+ p 2))
         (exts '()))
    (loop while (< p end)
          do (let ((type (logior (ash (aref hello p) 8) (aref hello (1+ p))))
                   (len (logior (ash (aref hello (+ p 2)) 8) (aref hello (+ p 3)))))
               (push (cons type (subseq hello (+ p 4) (+ p 4 len))) exts)
               (incf p (+ 4 len))))
    (nreverse exts)))

(defun run-client-hello-encoding-tests (check)
  (dolist (version (list #x0304 #x0303))
    (let ((version version))
      (funcall check (format nil "ClientHello ~4,'0X: renegotiation_info is one zero byte" version)
        (lambda ()
          (let* ((hs (cl-ssl.handshake::make-handshake-state))
                 (exts (progn (setf (cl-ssl.handshake::handshake-state-version hs) version
                                    (cl-ssl.handshake::handshake-state-hostname hs) "example.com")
                              (%client-hello-extensions
                               (cl-ssl.handshake::encode-client-hello hs)))))
            (equalp #(0) (cdr (assoc #xff01 exts))))))))
  (funcall check "ClientHello 1.3: status_request is ocsp with two empty lists"
    (lambda ()
      (let* ((hs (cl-ssl.handshake::make-handshake-state))
             (exts (progn (setf (cl-ssl.handshake::handshake-state-version hs) #x0304
                                (cl-ssl.handshake::handshake-state-hostname hs) "example.com")
                          (%client-hello-extensions
                           (cl-ssl.handshake::encode-client-hello hs)))))
        (equalp #(1 0 0 0 0) (cdr (assoc 5 exts)))))))
