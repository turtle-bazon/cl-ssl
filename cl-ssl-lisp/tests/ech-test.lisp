(in-package #:cl-ssl-lisp-tests)

;; ECL miscompiles one of the reconstruction closures at higher speed.
(declaim (optimize (speed 1) (safety 3) (debug 1)))

(defun test-hex (string)
  (ironclad-unsafe:hex-string-to-byte-array string))

(defun test-octets (&rest pieces)
  (apply #'concatenate '(vector (unsigned-byte 8)) pieces))

(defun test-ech-config-list-bytes ()
  "A live ECHConfigList from crypto.cloudflare.com's HTTPS record."
  (cl-base64:base64-string-to-usb8-array
   "AEX+DQBBQAAgACCH2/yaAfKQ1cQDgGS8Qf9AA14/1OFe49ZVIvjWCKBuJAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="))

(defun test-find-client-hello-extension (body type)
  "The value of extension TYPE in a ClientHello body, or NIL."
  (let* ((sid-len (aref body 34))
         (pos (+ 2 32 1 sid-len))
         (cs-len (logior (ash (aref body pos) 8) (aref body (1+ pos))))
         (pos (+ pos 2 cs-len))
         (comp-len (aref body pos))
         (pos (+ pos 1 comp-len))
         (ext-len (logior (ash (aref body pos) 8) (aref body (1+ pos))))
         (end (+ pos 2 ext-len)))
    (incf pos 2)
    (loop while (< pos end)
          do (let ((ext-type (logior (ash (aref body pos) 8)
                                     (aref body (1+ pos))))
                   (len (logior (ash (aref body (+ pos 2)) 8)
                                (aref body (+ pos 3)))))
               (when (= ext-type type)
                 (return-from test-find-client-hello-extension
                   (subseq body (+ pos 4) (+ pos 4 len))))
               (incf pos (+ 4 len))))
    nil))

(defun test-make-ech-config (public-key public-name max-name)
  (let ((suite (cl-ssl.ech:make-ech-hpke-cipher-suite :kdf-id 1 :aead-id 1)))
    (values
     (cl-ssl.ech:make-ech-config
      :version cl-ssl.ech:+ech-version+
      :contents (cl-ssl.ech:make-ech-config-contents
                 :key-config (cl-ssl.ech:make-ech-hpke-key-config
                              :config-id 7
                              :kem-id cl-ssl.ech:+hpke-kem-x25519-sha256+
                              :public-key public-key
                              :cipher-suites (list suite))
                 :maximum-name-length max-name
                 :public-name public-name
                 :extensions (make-array 0 :element-type '(unsigned-byte 8))))
     suite)))

(defun test-hello-message (random)
  (cl-ssl.handshake::encode-handshake
   cl-ssl.handshake::+handshake-client-hello+
   (test-octets (vector 3 3) random
                (make-array 10 :element-type '(unsigned-byte 8)
                            :initial-element 0))))

(defun test-ech-server-context (config private-key)
  (let ((ctx (make-server-context)))
    (setf (cl-ssl:tls-context-ech-server-configs ctx)
          (list (list :config config :private-key private-key)))
    ctx))

(defun test-ech-server-context-from-file (config private-key)
  (let ((path (merge-pathnames "cl-ssl-ech-server-test.pem"
                               (uiop:temporary-directory))))
    (unwind-protect
         (progn
           (cl-ssl.ech:write-ech-key-pem config private-key path)
           (cl-ssl:make-tls-context
            :certificate (namestring (cert-file "server-cert.pem"))
            :private-key (namestring (cert-file "server-key.pem"))
            :ech-key-files (list path)))
      (ignore-errors (delete-file path)))))

(defun test-ech-client-context (config hostname)
  (let ((ctx (make-client-context :hostname hostname :verify t)))
    (setf (cl-ssl:tls-context-ech-configs ctx) (list config))
    ctx))

(defun test-make-ech-state (config suite hostname)
  (let ((state (cl-ssl.handshake::init-handshake-state)))
    (setf (cl-ssl.handshake::handshake-state-version state) #x0304
          (cl-ssl.handshake::handshake-state-hostname state) hostname
          (cl-ssl.handshake::handshake-state-session-id state)
          (cl-ssl.crypto:generate-random-bytes 32)
          (cl-ssl.handshake::handshake-state-ech-config state) config
          (cl-ssl.handshake::handshake-state-ech-cipher-suite state) suite)
    state))

(defun test-ech-client-hello (config suite private-key hostname)
  "Build an ECH ClientHello, then decrypt the inner one as the server would.
Returns a plist describing what the test saw."
  (let* ((state (test-make-ech-state config suite hostname)))
    (multiple-value-bind (outer inner ech-p)
        (cl-ssl.handshake::encode-client-hello state)
      (let* ((outer-body (subseq outer 4))
             (inner-body (subseq inner 4))
             (outer-ch (cl-ssl.handshake::decode-client-hello outer-body))
             (inner-ch (cl-ssl.handshake::decode-client-hello inner-body))
             (ech-data (test-find-client-hello-extension
                        outer-body
                        cl-ssl.handshake::+ext-encrypted-client-hello+))
             (decoded (cl-ssl.ech:decode-ech-outer-extension-data ech-data))
             (payload (getf decoded :payload))
             (aad (copy-seq outer-body))
             (inner-ech-data (test-find-client-hello-extension
                              inner-body
                              cl-ssl.handshake::+ext-encrypted-client-hello+)))
        (fill aad 0 :start (- (length outer-body) (length payload)))
        (let* ((ctx (cl-ssl.ech:hpke-setup-base-r
                     (getf decoded :enc) private-key
                     (cl-ssl.ech:ech-config-info config)))
               (plain (cl-ssl.ech:hpke-open ctx aad payload))
               (plain-ch (cl-ssl.handshake::decode-client-hello plain)))
          (list :ech-p ech-p
                :outer-sni (getf outer-ch :server-name)
                :inner-sni (getf inner-ch :server-name)
                :outer-random (subseq outer-body 2 34)
                :inner-random (subseq inner-body 2 34)
                :inner-marker (cl-ssl.ech:decode-ech-outer-extension-data
                               inner-ech-data)
                :plain-sni (getf plain-ch :server-name)
                :plain-length (length plain)))))))

(defun run-ech-tests (check)
  (funcall check "HPKE RFC 9180 A.1.1 decrypts and seals"
    (lambda ()
      (let* ((info (test-hex "4f6465206f6e2061204772656369616e2055726e"))
             (sk-r (test-hex "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8"))
             (enc (test-hex "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"))
             (expected-shared
               (test-hex "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"))
             (shared (cl-ssl.ech::hpke-decap enc sk-r))
             (ctx (cl-ssl.ech:hpke-key-schedule shared info 32 1 1))
             (expected-key (test-hex "4531685d41d65f03dc48f6b8302c05b0"))
             (expected-nonce (test-hex "56d890e5accaaf011cff4b7d"))
             (pt (test-hex "4265617574792069732074727574682c20747275746820626561757479"))
             (aad (test-hex "436f756e742d30"))
             (ct (cl-ssl.ech:hpke-seal ctx aad pt))
             (expected-ct
               (test-hex "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"))
             (receiver (cl-ssl.ech:hpke-key-schedule shared info 32 1 1)))
        (and (equalp shared expected-shared)
             (equalp (cl-ssl.ech:hpke-context-key ctx) expected-key)
             (equalp (cl-ssl.ech:hpke-context-base-nonce ctx) expected-nonce)
             (equalp ct expected-ct)
             (equalp (cl-ssl.ech:hpke-open receiver aad ct) pt)))))

  (funcall check "ECHConfigList parses and selects X25519/AES-128-GCM"
    (lambda ()
      (let* ((configs (cl-ssl.ech:parse-ech-config-list
                       (test-ech-config-list-bytes))))
        (multiple-value-bind (config suite)
            (cl-ssl.ech:select-ech-config configs)
          (let ((contents (cl-ssl.ech:ech-config-contents config)))
            (and config
                 suite
                 (= (length configs) 1)
                 (string= (cl-ssl.ech:ech-config-contents-public-name contents)
                          "cloudflare-ech.com")
                 (= (cl-ssl.ech:ech-hpke-cipher-suite-kdf-id suite) 1)
                 (= (cl-ssl.ech:ech-hpke-cipher-suite-aead-id suite) 1)))))))

  (funcall check "ECHConfig serialization round-trips"
    (lambda ()
      (let* ((bytes (test-ech-config-list-bytes))
             (config (first (cl-ssl.ech:parse-ech-config-list bytes)))
             (again (cl-ssl.ech:serialize-ech-config-list (list config))))
        (equalp bytes again))))

  (funcall check "ECH padding rounds the inner ClientHello to 32 bytes"
    (lambda ()
      (let ((with-sni (cl-ssl.ech:ech-padding-length 100 32 10))
            (without-sni (cl-ssl.ech:ech-padding-length 100 32 0)))
        (and (= (mod (+ 100 with-sni) 32) 0)
             (= (mod (+ 100 without-sni) 32) 0)
             (>= without-sni with-sni)))))

  (funcall check "ECH outer hides the real SNI and the inner decrypts"
    (lambda ()
      (multiple-value-bind (sk pk)
          (cl-ssl.crypto:ecdh-generate-key :x25519)
        (multiple-value-bind (config suite)
            (test-make-ech-config pk "public.example" 32)
          (let ((seen (test-ech-client-hello
                       config suite sk "secret.example")))
            (and (getf seen :ech-p)
                 (string= (getf seen :outer-sni) "public.example")
                 (string= (getf seen :inner-sni) "secret.example")
                 (not (equalp (getf seen :outer-random)
                              (getf seen :inner-random)))
                 (eql (getf seen :inner-marker) :inner)
                 (string= (getf seen :plain-sni) "secret.example")
                 (zerop (mod (getf seen :plain-length) 32))))))))

  (funcall check "ECH accept confirmation is checked against ServerHello.random"
    (lambda ()
      (let* ((state (cl-ssl.handshake::init-handshake-state))
             (ctx (cl-ssl:make-tls-context))
             (inner-random (cl-ssl.crypto:generate-random-bytes 32))
             (inner (cl-ssl.handshake::encode-handshake
                     cl-ssl.handshake::+handshake-client-hello+
                     (test-octets (vector 3 3) inner-random
                                  (make-array 10 :element-type '(unsigned-byte 8)
                                              :initial-element 0))))
             (sh (cl-ssl.handshake::encode-handshake
                  cl-ssl.handshake::+handshake-server-hello+
                  (test-octets (vector 3 3)
                               (make-array 32 :element-type '(unsigned-byte 8)
                                           :initial-element 0)
                               (vector 0) (vector #x13 #x01) (vector 0)
                               (vector 0 0)))))
        (setf (cl-ssl.handshake::handshake-state-version state) #x0304
              (cl-ssl.handshake::handshake-state-ech-config state)
              (cl-ssl.ech:make-ech-config)
              (cl-ssl.handshake::handshake-state-ech-offered-p state) t
              (cl-ssl.handshake::handshake-state-ech-inner-random state)
              inner-random)
        (cl-ssl.handshake:append-handshake-message state inner)
        (cl-ssl.handshake:append-handshake-message state sh)
        (let* ((transcript-hash (cl-ssl.crypto:sha256 (test-octets inner sh)))
               (confirmation (cl-ssl.ech:ech-accept-confirmation
                              inner-random transcript-hash :sha256))
               (sh-data (list :cipher-suite #x1301
                              :server-random
                              (test-octets
                               (make-array 24 :element-type '(unsigned-byte 8)
                                           :initial-element 0)
                               confirmation))))
          (and (cl-ssl::tls-client-check-ech-server-hello
                state sh sh-data ctx)
               (cl-ssl:tls-ech-accepted-p ctx))))))

  (funcall check "ECH rejection switches the transcript to ClientHelloOuter"
    (lambda ()
      (let* ((state (cl-ssl.handshake::init-handshake-state))
             (ctx (cl-ssl:make-tls-context))
             (inner-random (cl-ssl.crypto:generate-random-bytes 32))
             (inner (test-hello-message inner-random))
             (outer (test-hello-message
                     (cl-ssl.crypto:generate-random-bytes 32)))
             (sh (cl-ssl.handshake::encode-handshake
                  cl-ssl.handshake::+handshake-server-hello+
                  (test-octets (vector 3 3)
                               (make-array 32 :element-type '(unsigned-byte 8)
                                           :initial-element 0)
                               (vector 0) (vector #x13 #x01) (vector 0)
                               (vector 0 0)))))
        (setf (cl-ssl.handshake::handshake-state-version state) #x0304
              (cl-ssl.handshake::handshake-state-ech-config state)
              (cl-ssl.ech:make-ech-config)
              (cl-ssl.handshake::handshake-state-ech-offered-p state) t
              (cl-ssl.handshake::handshake-state-ech-public-name state)
              "public.example"
              (cl-ssl.handshake::handshake-state-ech-inner-random state)
              inner-random
              (cl-ssl.handshake::handshake-state-ech-inner-message state) inner
              (cl-ssl.handshake::handshake-state-ech-outer-message state) outer)
        (cl-ssl.handshake:append-handshake-message state inner)
        (cl-ssl.handshake:append-handshake-message state sh)
        (let ((sh-data (list :cipher-suite #x1301
                             :server-random
                             (cl-ssl.crypto:generate-random-bytes 32))))
          (and (cl-ssl::tls-client-check-ech-server-hello
                state sh sh-data ctx)
               (cl-ssl.handshake::handshake-state-ech-rejected-p state)
               (not (cl-ssl.handshake::handshake-state-ech-accepted state))
               (string= (cl-ssl.handshake::handshake-state-hostname state)
                        "public.example")
               (equalp (subseq
                        (cl-ssl.handshake::handshake-state-handshake-messages
                         state)
                        0 (length outer))
                       outer)
               (not (cl-ssl:tls-ech-accepted-p ctx)))))))

  (funcall check "ECH retry configurations parse from EncryptedExtensions"
    (lambda ()
      (let* ((bytes (test-ech-config-list-bytes))
             (ext (test-octets
                   (vector #xfe #x0d
                           (ldb (byte 8 8) (length bytes))
                           (ldb (byte 8 0) (length bytes)))
                   bytes))
             (ee (test-octets
                  (vector (ldb (byte 8 8) (length ext))
                          (ldb (byte 8 0) (length ext)))
                  ext))
             (state (cl-ssl.handshake::init-handshake-state)))
        (setf (cl-ssl.handshake::handshake-state-ech-offered-p state) t
              (cl-ssl.handshake::handshake-state-ech-rejected-p state) t)
        (cl-ssl::tls13-note-ech-retry-configs state ee)
        (let ((configs
                (cl-ssl.handshake::handshake-state-ech-retry-configs state)))
          (and (= (length configs) 1)
               (string=
                (cl-ssl.ech:ech-config-contents-public-name
                 (cl-ssl.ech:ech-config-contents (first configs)))
                "cloudflare-ech.com"))))))

  (funcall check "ECH rejection carries retry configurations"
    (lambda ()
      (let* ((state (cl-ssl.handshake::init-handshake-state))
             (config (first (cl-ssl.ech:parse-ech-config-list
                             (test-ech-config-list-bytes)))))
        (setf (cl-ssl.handshake::handshake-state-ech-rejected-p state) t
              (cl-ssl.handshake::handshake-state-ech-public-name state)
              "public.example"
              (cl-ssl.handshake::handshake-state-ech-retry-configs state)
              (list config))
        (handler-case
            (progn
              (cl-ssl::tls-client-finish-ech
               (cl-ssl:make-tls-context) state)
              nil)
          (cl-ssl:tls-ech-rejected (condition)
            (and (string=
                  (cl-ssl:tls-ech-rejected-public-name condition)
                  "public.example")
                 (equal (cl-ssl:tls-ech-rejected-retry-configs condition)
                        (list config))))))))

  (funcall check "ECH rejection in HRR retries as ClientHelloOuter"
    (lambda ()
      (multiple-value-bind (sk pk)
          (cl-ssl.crypto:ecdh-generate-key :x25519)
        (declare (ignore sk))
        (multiple-value-bind (config suite)
            (test-make-ech-config pk "localhost" 9)
          (declare (ignore suite))
          (let ((client-ctx nil))
            (handler-case
                (progn
                  (e2e-run
                   (list :server-context-fn #'make-server-context
                         :server-preferred-group #x0018
                         :client-context-fn
                         (lambda ()
                           (setf client-ctx
                                 (make-client-context
                                  :hostname "secret.example" :verify t))
                           (setf (cl-ssl:tls-context-ech-configs client-ctx)
                                 (list config))
                           client-ctx))
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil)
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil))
                  nil)
              (cl-ssl:tls-ech-rejected (condition)
                (and (string=
                      (cl-ssl:tls-ech-rejected-public-name condition)
                      "localhost")
                     (null (cl-ssl:tls-ech-rejected-retry-configs condition))
                     (not (cl-ssl:tls-ech-accepted-p client-ctx))
                     (eql (cl-ssl:tls-ech-status client-ctx)
                          cl-ssl:+tls-ech-status-failed+)))))))))

  (funcall check "ECH rejection authenticates the public name before reporting"
    (lambda ()
      (multiple-value-bind (sk pk)
          (cl-ssl.crypto:ecdh-generate-key :x25519)
        (declare (ignore sk))
        (multiple-value-bind (config suite)
            (test-make-ech-config pk "localhost" 9)
          (declare (ignore suite))
          (let ((client-ctx nil))
            (handler-case
                (progn
                  (e2e-run
                   (list :server-context-fn #'make-server-context
                         :client-context-fn
                         (lambda ()
                           (setf client-ctx
                                 (make-client-context
                                  :hostname "secret.example" :verify t))
                           (setf (cl-ssl:tls-context-ech-configs client-ctx)
                                 (list config))
                           client-ctx))
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil)
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil))
                  nil)
              (cl-ssl:tls-ech-rejected (condition)
                (and (string=
                      (cl-ssl:tls-ech-rejected-public-name condition)
                      "localhost")
                     (null (cl-ssl:tls-ech-rejected-retry-configs condition))
                     (not (cl-ssl:tls-ech-accepted-p client-ctx))
                     (eql (cl-ssl:tls-ech-status client-ctx)
                          cl-ssl:+tls-ech-status-failed+))))))))))

(defun run-ech-server-tests (check)
  (funcall check "ECH server accepts a decryptable ClientHelloOuter"
    (lambda ()
      (multiple-value-bind (config private-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (let ((accepted nil))
          (e2e-run
           (list :server-context-fn
                 (lambda () (test-ech-server-context config private-key))
                 :client-context-fn
                 (lambda () (test-ech-client-context config "localhost")))
           (lambda (stream ctx)
             (declare (ignore stream))
             (setf accepted
                   (and (cl-ssl:tls-ech-accepted-p ctx)
                        (eql (cl-ssl:tls-ech-status ctx)
                             cl-ssl:+tls-ech-status-success+)))
             accepted)
           (lambda (stream ctx)
             (declare (ignore stream ctx))
             nil))
          accepted))))

  (funcall check "ECH server accepts from an OpenSSL ECH PEM key file"
    (lambda ()
      (multiple-value-bind (config private-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (let ((accepted nil))
          (e2e-run
           (list :server-context-fn
                 (lambda ()
                   (test-ech-server-context-from-file config private-key))
                 :client-context-fn
                 (lambda () (test-ech-client-context config "localhost")))
           (lambda (stream ctx)
             (declare (ignore stream))
             (setf accepted
                   (and (cl-ssl:tls-ech-accepted-p ctx)
                        (eql (cl-ssl:tls-ech-status ctx)
                             cl-ssl:+tls-ech-status-success+)))
             accepted)
           (lambda (stream ctx)
             (declare (ignore stream ctx))
             nil))
          accepted))))

  (funcall check "ECH server accepts over HelloRetryRequest"
    (lambda ()
      (multiple-value-bind (config private-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (let ((accepted nil))
          (e2e-run
           (list :server-context-fn
                 (lambda () (test-ech-server-context config private-key))
                 :server-preferred-group #x0018
                 :client-context-fn
                 (lambda () (test-ech-client-context config "localhost")))
           (lambda (stream ctx)
             (declare (ignore stream))
             (setf accepted
                   (and (cl-ssl:tls-ech-accepted-p ctx)
                        (eql (cl-ssl:tls-ech-status ctx)
                             cl-ssl:+tls-ech-status-success+)))
             accepted)
           (lambda (stream ctx)
             (declare (ignore stream ctx))
             nil))
          accepted))))

  (funcall check "ECH server rejection returns its retry configs"
    (lambda ()
      (multiple-value-bind (server-config server-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (multiple-value-bind (client-config client-key)
            (cl-ssl.ech:generate-ech-config
             "localhost" :maximum-name-length 32)
          (declare (ignore client-key))
          (let ((client-ctx nil))
            (handler-case
                (progn
                  (e2e-run
                   (list :server-context-fn
                         (lambda ()
                           (test-ech-server-context server-config server-key))
                         :client-context-fn
                         (lambda ()
                           (setf client-ctx
                                 (test-ech-client-context
                                  client-config "localhost"))
                           client-ctx))
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil)
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil))
                  nil)
              (cl-ssl:tls-ech-rejected (condition)
                (let ((retry
                        (cl-ssl:tls-ech-rejected-retry-configs condition)))
                  (and (string=
                        (cl-ssl:tls-ech-rejected-public-name condition)
                        "localhost")
                       (= (length retry) 1)
                       (string=
                        (cl-ssl.ech:ech-config-contents-public-name
                         (cl-ssl.ech:ech-config-contents (first retry)))
                        "public.example")
                       (not (cl-ssl:tls-ech-accepted-p client-ctx))
                     (eql (cl-ssl:tls-ech-status client-ctx)
                          cl-ssl:+tls-ech-status-failed+))))))))))

  (funcall check "ECH server rejection over HRR returns retry configs"
    (lambda ()
      (multiple-value-bind (server-config server-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (multiple-value-bind (client-config client-key)
            (cl-ssl.ech:generate-ech-config
             "localhost" :maximum-name-length 32)
          (declare (ignore client-key))
          (let ((client-ctx nil))
            (handler-case
                (progn
                  (e2e-run
                   (list :server-context-fn
                         (lambda ()
                           (test-ech-server-context server-config server-key))
                         :server-preferred-group #x0018
                         :client-context-fn
                         (lambda ()
                           (setf client-ctx
                                 (test-ech-client-context
                                  client-config "localhost"))
                           client-ctx))
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil)
                   (lambda (stream ctx)
                     (declare (ignore stream ctx))
                     nil))
                  nil)
              (cl-ssl:tls-ech-rejected (condition)
                (let ((retry
                        (cl-ssl:tls-ech-rejected-retry-configs condition)))
                  (and (string=
                        (cl-ssl:tls-ech-rejected-public-name condition)
                        "localhost")
                       (= (length retry) 1)
                       (string=
                        (cl-ssl.ech:ech-config-contents-public-name
                         (cl-ssl.ech:ech-config-contents (first retry)))
                        "public.example")
                       (not (cl-ssl:tls-ech-accepted-p client-ctx))
                     (eql (cl-ssl:tls-ech-status client-ctx)
                          cl-ssl:+tls-ech-status-failed+)))))))))))

(defun test-hello-body (session-id random extensions)
  (let ((state (cl-ssl.handshake::make-handshake-state
                :version #x0303
                :client-random random
                :session-id session-id)))
    (cl-ssl.handshake::encode-client-hello-payload
     state
     (vector #x13 #x01)
     (vector 0)
     extensions
     (reduce #'+ extensions :key #'length :initial-value 0))))

(defun test-raw-extension (entries type)
  (cdr (assoc type entries)))

(defun test-key-share-value ()
  (concatenate '(vector (unsigned-byte 8))
               (vector 0 #x1d 0 32)
               (make-array 32 :element-type '(unsigned-byte 8)
                           :initial-element 7)))

(defun run-ech-reconstruction-tests (check)
  (funcall check "ECH server resolves ech_outer_extensions"
    (lambda ()
      (let* ((random (cl-ssl.crypto:generate-random-bytes 32))
             (outer
               (test-hello-body
                (vector 1 2 3 4) random
                (list (cl-ssl.handshake::encode-sni "public.example")
                      (cl-ssl.handshake::encode-extension
                       #x0033 (test-key-share-value))
                      (cl-ssl.handshake::encode-extension
                       #x002b (vector 2 3 4)))))
             (inner
               (test-hello-body
                (vector) random
                (list (cl-ssl.handshake::encode-sni "secret.example")
                      (cl-ssl.handshake::encode-extension
                       #xfd00 (vector 0 #x33 0 #x2b))
                      (cl-ssl.handshake::encode-extension
                       #xfe0d (vector 1)))))
             (padded
               (concatenate '(vector (unsigned-byte 8))
                            inner
                            (make-array 5 :element-type '(unsigned-byte 8)
                                        :initial-element 0)))
             (recon (cl-ssl.handshake::reconstruct-ech-client-hello-inner
                     outer padded)))
        (multiple-value-bind (entries fields)
            (cl-ssl.handshake::client-hello-raw-extensions recon)
          (and (equalp (getf fields :session-id) (vector 1 2 3 4))
               (string= (getf (cl-ssl.handshake::decode-client-hello recon)
                              :server-name)
                        "secret.example")
               (equalp (test-raw-extension entries #x0033)
                       (test-key-share-value))
               (equalp (test-raw-extension entries #x002b)
                       (vector 2 3 4))
               (null (test-raw-extension entries #xfd00)))))))

  (funcall check "ECH server rejects non-zero ClientHelloInner padding"
    (lambda ()
      (let* ((random (cl-ssl.crypto:generate-random-bytes 32))
             (outer
               (test-hello-body
                (vector 1 2 3 4) random
                (list (cl-ssl.handshake::encode-sni "public.example"))))
             (inner
               (test-hello-body
                (vector) random
                (list (cl-ssl.handshake::encode-sni "secret.example"))))
             (bad (concatenate '(vector (unsigned-byte 8))
                               inner (vector 1)))))
        (handler-case
            (progn
              (cl-ssl.handshake::reconstruct-ech-client-hello-inner
               outer bad)
              nil)
          (error () t)))))

(defun run-ech-grease-tests (check)
  (funcall check "GREASE ECH sends a plausible extension without a config"
    (lambda ()
      (let* ((ctx (cl-ssl:make-tls-context
                   :hostname "localhost"
                   :protocols '(:tls-1.3)
                   :ech-grease t))
             (state (cl-ssl.handshake::init-handshake-state)))
        (cl-ssl::tls-client-init-state ctx state)
        (let* ((message (cl-ssl.handshake::encode-client-hello state))
               (body (subseq message 4))
               (data (test-find-client-hello-extension body #xfe0d)))
          (and data
               (let ((decoded
                       (cl-ssl.ech:decode-ech-outer-extension-data data)))
                 (and (eq (getf decoded :type) :outer)
                      (= (length (getf decoded :enc)) 32)
                      (<= 128 (length (getf decoded :payload)) 255)
                      (not (cl-ssl.handshake::handshake-state-ech-offered-p
                            state))
                      (not (cl-ssl:tls-ech-accepted-p ctx))
                      (eql (cl-ssl:tls-ech-status ctx)
                           cl-ssl:+tls-ech-status-grease+))))))))

  (funcall check "GREASE ECH does not disturb a normal handshake"
    (lambda ()
      (let ((accepted nil))
        (e2e-run
         (list :server-context-fn #'make-server-context
               :client-context-fn
               (lambda ()
                 (let ((ctx (make-client-context
                             :hostname "localhost" :verify t)))
                   (setf (cl-ssl:tls-context-ech-grease ctx) t)
                   ctx)))
         (lambda (stream ctx)
           (declare (ignore stream))
           (setf accepted (cl-ssl:tls-ech-accepted-p ctx))
           t)
         (lambda (stream ctx)
           (declare (ignore stream ctx))
           nil))
        (not accepted)))))

(defun run-ech-key-file-tests (check)
  (funcall check "OpenSSL ECH PEM key files round-trip through the pure backend"
    (lambda ()
      (multiple-value-bind (config private-key)
          (cl-ssl.ech:generate-ech-config
           "public.example" :maximum-name-length 32)
        (let ((path (merge-pathnames "cl-ssl-ech-test.pem"
                                     (uiop:temporary-directory))))
          (unwind-protect
               (progn
                 (cl-ssl.ech:write-ech-key-pem config private-key path)
                 (multiple-value-bind (parsed-config parsed-key)
                     (cl-ssl.ech:parse-ech-key-file path)
                   (and parsed-config
                        (equalp (cl-ssl.ech:serialize-ech-config parsed-config)
                                (cl-ssl.ech:serialize-ech-config config))
                        (equalp parsed-key private-key)
                        (let ((ctx (cl-ssl:make-tls-context
                                    :ech-key-files (list path))))
                          (= (length
                              (cl-ssl:tls-context-ech-server-configs ctx))
                             1)))))
            (ignore-errors (delete-file path))))))))
