;;; dtls-message.lisp -- DTLS 1.2 handshake bodies, extensions and helpers.

(in-package #:cl-ssl)

(defconstant +dtls-ext-server-name+ #x0000)
(defconstant +dtls-ext-supported-groups+ #x000A)
(defconstant +dtls-ext-ec-point-formats+ #x000B)
(defconstant +dtls-ext-signature-algorithms+ #x000D)
(defconstant +dtls-ext-use-srtp+ #x000E)
(defconstant +dtls-ext-extended-master-secret+ #x0017)
(defconstant +dtls-ext-renegotiation-info+ #xFF01)

(defun dtls-group-id (group)
  (case group
    (:secp256r1 #x0017)
    (:secp384r1 #x0018)
    (:secp521r1 #x0019)
    (:x25519 #x001D)
    (otherwise nil)))

(defun dtls-id-group (id)
  (case id
    (#x0017 :secp256r1)
    (#x0018 :secp384r1)
    (#x0019 :secp521r1)
    (#x001D :x25519)
    (otherwise nil)))

(defun dtls-group-public-length (group)
  (case group
    (:x25519 32)
    (:secp256r1 65)
    (:secp384r1 97)
    (:secp521r1 133)
    (otherwise 0)))

(defun dtls-encode-extension (type data)
  (let ((out (make-array (+ 4 (length data))
                         :element-type '(unsigned-byte 8))))
    (%dtls-put-u16 out 0 type)
    (%dtls-put-u16 out 2 (length data))
    (replace out data :start1 4)
    out))

(defun dtls-encode-extensions (entries)
  "ENTRIES is a list of (type . data-vector)."
  (let* ((body (apply #'%dtls-concat
                      (mapcar (lambda (e)
                                (dtls-encode-extension (car e) (cdr e)))
                              entries)))
         (out (make-array (+ 2 (length body))
                          :element-type '(unsigned-byte 8))))
    (%dtls-put-u16 out 0 (length body))
    (replace out body :start1 2)
    out))

(defun dtls-parse-extensions (bytes start end)
  "Parse extension TLVs in BYTES[START,END).  Returns a list of
\(TYPE . VALUE-VECTOR), or NIL if the block is malformed."
  (when (< end start) (return-from dtls-parse-extensions nil))
  (let ((pos start)
        (result nil))
    (loop while (< pos end)
          do (when (> (+ pos 4) end)
               (return-from dtls-parse-extensions nil))
             (let* ((type (%dtls-get-u16 bytes pos))
                    (len (%dtls-get-u16 bytes (+ pos 2)))
                    (vstart (+ pos 4))
                    (vend (+ vstart len)))
               (when (> vend end)
                 (return-from dtls-parse-extensions nil))
               (push (cons type (subseq bytes vstart vend)) result)
               (setf pos vend)))
    (nreverse result)))

(defun dtls-ext-value (extensions type)
  (cdr (assoc type extensions)))

(defun dtls-parse-u16-list (value)
  "Parse a 2-byte length prefixed list of uint16 values."
  (when (and value (>= (length value) 2))
    (let ((len (%dtls-get-u16 value 0)))
      (when (and (evenp len) (= (+ 2 len) (length value)))
        (loop for pos from 2 below (+ 2 len) by 2
              collect (%dtls-get-u16 value pos))))))

(defun dtls-encode-u16-list (values)
  (let ((out (make-array (+ 2 (* 2 (length values)))
                         :element-type '(unsigned-byte 8)))
        (pos 2))
    (%dtls-put-u16 out 0 (* 2 (length values)))
    (dolist (v values out)
      (setf pos (%dtls-put-u16 out pos v)))))

(defun dtls-encode-use-srtp-data (profiles &optional (mki #()))
  (let* ((mki (%dtls-octets (or mki #())))
         (out (make-array (+ 2 (* 2 (length profiles)) 1 (length mki))
                          :element-type '(unsigned-byte 8)))
         (pos 2))
    (%dtls-put-u16 out 0 (* 2 (length profiles)))
    (dolist (p profiles)
      (setf pos (%dtls-put-u16 out pos p)))
    (setf (aref out pos) (length mki))
    (incf pos)
    (replace out mki :start1 pos)
    out))

(defun dtls-parse-use-srtp-data (value &key server-p)
  "Parse a use_srtp extension body.  Returns (VALUES PROFILES MKI) or NIL."
  (when (and value (>= (length value) 3))
    (let ((plen (%dtls-get-u16 value 0)))
      (when (and (evenp plen) (>= plen 2)
                 (<= (+ 2 plen 1) (length value)))
        (let* ((profiles (loop for pos from 2 below (+ 2 plen) by 2
                               collect (%dtls-get-u16 value pos)))
               (mki-len (aref value (+ 2 plen)))
               (mki-start (+ 3 plen)))
          (when (= (+ mki-start mki-len) (length value))
            (when (and server-p (/= (length profiles) 1))
              (return-from dtls-parse-use-srtp-data nil))
            (values profiles (subseq value mki-start (+ mki-start mki-len)))))))))

(defun dtls-encode-client-hello-body (client-random cookie groups
                                      &key use-ems srtp-profiles srtp-mki hostname)
  (let* ((cookie (%dtls-octets (or cookie #())))
         (group-ids (remove nil (mapcar #'dtls-group-id groups)))
         (entries nil))
    (when group-ids
      (push (cons +dtls-ext-supported-groups+
                  (dtls-encode-u16-list group-ids)) entries))
    (push (cons +dtls-ext-ec-point-formats+ #(1 0)) entries)
    (push (cons +dtls-ext-signature-algorithms+
                (dtls-encode-u16-list '(#x0403 #x0503 #x0603 #x0401 #x0501 #x0601)))
          entries)
    (push (cons +dtls-ext-renegotiation-info+ #(0)) entries)
    (when use-ems
      (push (cons +dtls-ext-extended-master-secret+ #()) entries))
    (when srtp-profiles
      (push (cons +dtls-ext-use-srtp+
                  (dtls-encode-use-srtp-data srtp-profiles srtp-mki))
            entries))
    (when hostname
      (let* ((name (%dtls-octets hostname))
             (entry (make-array (+ 1 2 (length name))
                                :element-type '(unsigned-byte 8))))
        (setf (aref entry 0) 0)
        (%dtls-put-u16 entry 1 (length name))
        (replace entry name :start1 3)
        (let ((out (make-array (+ 2 (length entry))
                               :element-type '(unsigned-byte 8))))
          (%dtls-put-u16 out 0 (length entry))
          (replace out entry :start1 2)
          (push (cons +dtls-ext-server-name+ out) entries))))
    (let* ((ext-bytes (dtls-encode-extensions (nreverse entries)))
           (body (make-array (+ 2 32 1 (length cookie) 1 2 2 1 1
                                  (length ext-bytes))
                             :element-type '(unsigned-byte 8)))
           (pos 0))
      (%dtls-put-u16 body 0 +dtls-version-1-2+) (incf pos 2)
      (replace body client-random :start1 pos) (incf pos 32)
      (setf (aref body pos) 0) (incf pos)       ; empty session id
      (setf (aref body pos) (length cookie)) (incf pos)
      (replace body cookie :start1 pos) (incf pos (length cookie))
      (%dtls-put-u16 body pos 2) (incf pos 2)   ; cipher_suites length
      (%dtls-put-u16 body pos +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+)
      (incf pos 2)
      (setf (aref body pos) 1) (incf pos)       ; compression methods length
      (setf (aref body pos) 0) (incf pos)       ; null
      (replace body ext-bytes :start1 pos)
      body)))

(defun dtls-decode-client-hello-body (body)
  "Decode a DTLS ClientHello body.  Returns a plist or NIL."
  (handler-case
      (let ((pos 0) (len (length body)))
        (when (< len (+ 2 32 1 1))
          (return-from dtls-decode-client-hello-body nil))
        (let ((version (%dtls-get-u16 body 0)))
          (incf pos 2)
          (let ((random (subseq body pos (+ pos 32))))
            (incf pos 32)
            (let ((sid-len (aref body pos)))
              (incf pos)
              (when (> (+ pos sid-len) len)
                (return-from dtls-decode-client-hello-body nil))
              (let ((session-id (subseq body pos (+ pos sid-len))))
                (incf pos sid-len)
                (when (> pos len)
                  (return-from dtls-decode-client-hello-body nil))
                (let ((cookie-len (aref body pos)))
                  (incf pos)
                  (when (> (+ pos cookie-len) len)
                    (return-from dtls-decode-client-hello-body nil))
                  (let ((cookie (subseq body pos (+ pos cookie-len))))
                    (incf pos cookie-len)
                    (when (> (+ pos 2) len)
                      (return-from dtls-decode-client-hello-body nil))
                    (let ((suites-len (%dtls-get-u16 body pos)))
                      (incf pos 2)
                      (when (or (oddp suites-len)
                                (> (+ pos suites-len) len))
                        (return-from dtls-decode-client-hello-body nil))
                      (let ((suites
                              (loop for p from pos below (+ pos suites-len) by 2
                                    collect (%dtls-get-u16 body p))))
                        (incf pos suites-len)
                        (when (> pos len)
                          (return-from dtls-decode-client-hello-body nil))
                        (let ((comp-len (aref body pos)))
                          (incf pos)
                          (when (> (+ pos comp-len) len)
                            (return-from dtls-decode-client-hello-body nil))
                          (incf pos comp-len)
                          (let ((extensions nil))
                            (when (< pos len)
                              (when (> (+ pos 2) len)
                                (return-from dtls-decode-client-hello-body nil))
                              (let ((ext-len (%dtls-get-u16 body pos)))
                                (incf pos 2)
                                (when (/= (+ pos ext-len) len)
                                  (return-from dtls-decode-client-hello-body nil))
                                (let ((parsed (dtls-parse-extensions
                                               body pos (+ pos ext-len))))
                                  (unless parsed
                                    (return-from dtls-decode-client-hello-body nil))
                                  (setf extensions parsed))))
                            (let ((srtp (dtls-ext-value extensions +dtls-ext-use-srtp+))
                                  (srtp-values nil))
                              (when srtp
                                (setf srtp-values
                                      (multiple-value-list
                                       (dtls-parse-use-srtp-data srtp))))
                              (list :version version
                                    :client-random random
                                    :session-id session-id
                                    :cookie cookie
                                    :cipher-suites suites
                                    :compression-len comp-len
                                    :extensions extensions
                                    :supported-groups
                                    (dtls-parse-u16-list
                                     (dtls-ext-value extensions +dtls-ext-supported-groups+))
                                    :signature-algorithms
                                    (dtls-parse-u16-list
                                     (dtls-ext-value extensions +dtls-ext-signature-algorithms+))
                                    :extended-master-secret-p
                                    (not (null (assoc +dtls-ext-extended-master-secret+ extensions)))
                                    :renegotiation-info-p
                                    (not (null (assoc +dtls-ext-renegotiation-info+ extensions)))
                                    :ec-point-formats-p
                                    (not (null (assoc +dtls-ext-ec-point-formats+ extensions)))
                                    :use-srtp-p (not (null srtp))
                                    :use-srtp-profiles (first srtp-values)
                                    :use-srtp-mki (second srtp-values))))))))))))))
    (error () nil)))

(defun dtls-encode-server-hello-body (server-random
                                      &key use-ems srtp-profile srtp-mki
                                        renegotiation-info ec-point-formats)
  (let ((entries nil))
    (when renegotiation-info
      (push (cons +dtls-ext-renegotiation-info+ #(0)) entries))
    (when ec-point-formats
      (push (cons +dtls-ext-ec-point-formats+ #(1 0)) entries))
    (when use-ems
      (push (cons +dtls-ext-extended-master-secret+ #()) entries))
    (when srtp-profile
      (push (cons +dtls-ext-use-srtp+
                  (dtls-encode-use-srtp-data (list srtp-profile) srtp-mki))
            entries))
    (let* ((ext-bytes (dtls-encode-extensions (nreverse entries)))
           (body (make-array (+ 2 32 1 2 1 (length ext-bytes))
                             :element-type '(unsigned-byte 8)))
           (pos 0))
      (%dtls-put-u16 body 0 +dtls-version-1-2+) (incf pos 2)
      (replace body server-random :start1 pos) (incf pos 32)
      (setf (aref body pos) 0) (incf pos)
      (%dtls-put-u16 body pos +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+)
      (incf pos 2)
      (setf (aref body pos) 0) (incf pos)
      (replace body ext-bytes :start1 pos)
      body)))

(defun dtls-decode-server-hello-body (body)
  "Decode a DTLS ServerHello body.  Returns a plist or NIL."
  (handler-case
      (let ((pos 0) (len (length body)))
        (when (< len (+ 2 32 1 2 1))
          (return-from dtls-decode-server-hello-body nil))
        (let ((version (%dtls-get-u16 body 0)))
          (incf pos 2)
          (let ((random (subseq body pos (+ pos 32))))
            (incf pos 32)
            (let ((sid-len (aref body pos)))
              (incf pos)
              (when (> (+ pos sid-len) len)
                (return-from dtls-decode-server-hello-body nil))
              (let ((session-id (subseq body pos (+ pos sid-len))))
                (incf pos sid-len)
                (when (> (+ pos 3) len)
                  (return-from dtls-decode-server-hello-body nil))
                (let ((suite (%dtls-get-u16 body pos)))
                  (incf pos 2)
                  (let ((compression (aref body pos)))
                    (incf pos)
                    (let ((extensions nil))
                      (when (< pos len)
                        (when (> (+ pos 2) len)
                          (return-from dtls-decode-server-hello-body nil))
                        (let ((ext-len (%dtls-get-u16 body pos)))
                          (incf pos 2)
                          (when (/= (+ pos ext-len) len)
                            (return-from dtls-decode-server-hello-body nil))
                          (let ((parsed (dtls-parse-extensions
                                         body pos (+ pos ext-len))))
                            (unless parsed
                              (return-from dtls-decode-server-hello-body nil))
                            (setf extensions parsed))))
                      (let ((srtp (dtls-ext-value extensions +dtls-ext-use-srtp+))
                            (srtp-values nil))
                        (when srtp
                          (setf srtp-values
                                (multiple-value-list
                                 (dtls-parse-use-srtp-data srtp :server-p t))))
                        (list :version version
                              :server-random random
                              :session-id session-id
                              :cipher-suite suite
                              :compression compression
                              :extensions extensions
                              :extended-master-secret-p
                              (not (null (assoc +dtls-ext-extended-master-secret+ extensions)))
                              :use-srtp-p (not (null srtp))
                              :use-srtp-profile (first (first srtp-values))
                              :use-srtp-mki (second srtp-values)))))))))))
    (error () nil)))

;;; TLS 1.2 certificate / certificate request / key exchange bodies.

(defun dtls-encode-certificate-body (cert-list)
  (let* ((entries
           (mapcar (lambda (cert)
                     (let ((entry (make-array (+ 3 (length cert))
                                              :element-type '(unsigned-byte 8))))
                       (%dtls-put-u24 entry 0 (length cert))
                       (replace entry cert :start1 3)
                       entry))
                   cert-list))
         (list-len (reduce #'+ entries :key #'length :initial-value 0))
         (payload (make-array (+ 3 list-len)
                              :element-type '(unsigned-byte 8)))
         (pos 3))
    (%dtls-put-u24 payload 0 list-len)
    (dolist (entry entries payload)
      (replace payload entry :start1 pos)
      (incf pos (length entry)))))

(defun dtls-decode-certificate-body (body)
  "Return the list of DER certificate vectors, or NIL if malformed."
  (handler-case
      (let ((len (length body)))
        (when (< len 3)
          (return-from dtls-decode-certificate-body nil))
        (let ((list-len (%dtls-get-u24 body 0)))
          (when (/= (+ 3 list-len) len)
            (return-from dtls-decode-certificate-body nil))
          (let ((pos 3)
                (end (+ 3 list-len))
                (certs nil))
            (loop while (< pos end)
                  do (when (> (+ pos 3) end)
                       (return-from dtls-decode-certificate-body nil))
                     (let ((clen (%dtls-get-u24 body pos)))
                       (incf pos 3)
                       (when (> (+ pos clen) end)
                         (return-from dtls-decode-certificate-body nil))
                       (push (subseq body pos (+ pos clen)) certs)
                       (incf pos clen)))
            (when (= pos end)
              (nreverse certs)))))
    (error () nil)))

;;; HelloVerifyRequest body: server_version(2) || cookie_length(1) || cookie.
;;; RFC 6347 uses #xFEFF (DTLS 1.0) in this one message even for DTLS 1.2.

(defun dtls-encode-hello-verify-request-body (cookie)
  (let* ((cookie (%dtls-octets (or cookie #())))
         (out (make-array (+ 3 (length cookie))
                          :element-type '(unsigned-byte 8))))
    (when (> (length cookie) 255)
      (error 'tls-handshake-error
             :message "DTLS HelloVerifyRequest cookie is too long"))
    (%dtls-put-u16 out 0 +dtls-version-1-0+)
    (setf (aref out 2) (length cookie))
    (replace out cookie :start1 3)
    out))

(defun dtls-decode-hello-verify-request-body (body)
  "Decode a HelloVerifyRequest body.  Returns (VALUES VERSION COOKIE) or NIL."
  (handler-case
      (when (and body (>= (length body) 3))
        (let ((version (%dtls-get-u16 body 0))
              (cookie-len (aref body 2)))
          (when (= (+ 3 cookie-len) (length body))
            (values version (subseq body 3 (+ 3 cookie-len))))))
    (error () nil)))

(defun dtls-encode-certificate-request-body ()
  (let ((out (make-array 11 :element-type '(unsigned-byte 8))))
    ;; certificate_types: length 2, rsa_sign (1) and ecdsa_sign (64)
    (setf (aref out 0) 2 (aref out 1) #x01 (aref out 2) #x40)
    ;; supported_signature_algorithms: length 4,
    ;; ecdsa_secp256r1_sha256 and rsa_pkcs1_sha256
    (%dtls-put-u16 out 3 4)
    (%dtls-put-u16 out 5 #x0403)
    (%dtls-put-u16 out 7 #x0401)
    ;; certificate_authorities: empty
    (%dtls-put-u16 out 9 0)
    out))

(defun dtls-decode-certificate-request-body (body)
  (handler-case
      (let ((pos 0) (len (length body)))
        (when (< len 1)
          (return-from dtls-decode-certificate-request-body nil))
        (let ((types-len (aref body pos)))
          (incf pos)
          (when (> (+ pos types-len) len)
            (return-from dtls-decode-certificate-request-body nil))
          (let ((types (subseq body pos (+ pos types-len))))
            (incf pos types-len)
            (when (> (+ pos 2) len)
              (return-from dtls-decode-certificate-request-body nil))
            (let ((algs-len (%dtls-get-u16 body pos)))
              (incf pos 2)
              (when (or (oddp algs-len) (> (+ pos algs-len) len))
                (return-from dtls-decode-certificate-request-body nil))
              (let ((algs (loop for p from pos below (+ pos algs-len) by 2
                                collect (%dtls-get-u16 body p))))
                (incf pos algs-len)
                (when (> (+ pos 2) len)
                  (return-from dtls-decode-certificate-request-body nil))
                (let ((ca-len (%dtls-get-u16 body pos)))
                  (incf pos 2)
                  (when (> (+ pos ca-len) len)
                    (return-from dtls-decode-certificate-request-body nil))
                  (list :certificate-types types
                        :signature-algorithms algs
                        :authorities-len ca-len)))))))
    (error () nil)))

(defun dtls-encode-client-key-exchange-body (public-key)
  (let ((out (make-array (1+ (length public-key))
                         :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (length public-key))
    (replace out public-key :start1 1)
    out))

(defun dtls-decode-client-key-exchange-body (body)
  (handler-case
      (when (and body (>= (length body) 1))
        (let ((len (aref body 0)))
          (when (= (+ 1 len) (length body))
            (subseq body 1 (+ 1 len)))))
    (error () nil)))

(defun dtls-encode-certificate-verify-body (algorithm signature)
  (let* ((sig (%dtls-octets signature))
         (out (make-array (+ 4 (length sig))
                          :element-type '(unsigned-byte 8))))
    (%dtls-put-u16 out 0 algorithm)
    (%dtls-put-u16 out 2 (length sig))
    (replace out sig :start1 4)
    out))

(defun dtls-decode-certificate-verify-body (body)
  (handler-case
      (when (and body (>= (length body) 4))
        (let ((alg (%dtls-get-u16 body 0))
              (len (%dtls-get-u16 body 2)))
          (when (= (+ 4 len) (length body))
            (list :algorithm alg
                  :signature (subseq body 4 (+ 4 len))))))
    (error () nil)))
