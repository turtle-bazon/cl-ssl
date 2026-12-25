;;; dtls.lisp -- DTLS 1.2 connection state machine (RFC 6347).
;;;
;;; This is a pure Common Lisp DTLS 1.2 client and server.  It owns no
;;; socket: every outgoing datagram goes to the :SEND callback and incoming
;;; datagrams are passed to DTLS-RECEIVE.  Application data is delivered
;;; through the :ON-DATA callback, one call per application record.

(in-package #:cl-ssl)

;;; Internal conditions and structs.

(define-condition dtls-abort (error)
  ((message :initarg :message :reader dtls-abort-message)
   (alert :initarg :alert :reader dtls-abort-alert :initform +dtls-alert-handshake-failure+))
  (:report (lambda (c s) (format s "DTLS handshake abort: ~A" (dtls-abort-message c)))))

(defstruct (dtls-reassembly (:constructor %make-dtls-reassembly))
  type
  total
  data
  bits
  (received 0))

(defstruct (dtls-ready-message (:constructor %make-dtls-ready-message))
  type
  seq
  body
  canonical
  record-seq)

(defstruct (dtls-flight-entry (:constructor %make-dtls-flight-entry))
  kind            ; :handshake or :ccs
  type
  body
  message-seq
  epoch
  version)

(defstruct (dtls-connection (:constructor %make-dtls-connection-object)
                            (:copier nil))
  role
  context
  send-callback
  on-data-callback
  (state :new)
  error
  retransmit-timeout
  max-retransmit-timeout
  max-retransmits
  groups
  request-client-certificate
  srtp-profiles
  srtp-mki
  cookie-exchange
  max-fragment-size
  max-datagram-size
  ;; Handshake material.
  client-random
  server-random
  cookie
  expected-cookie
  (send-message-seq 0)
  (recv-next-message-seq 0)
  transcript
  epoch0
  epoch1
  ;; Reassembly and bounded queues.
  reassembly
  ready
  (reassembly-bytes 0)
  (ready-bytes 0)
  (pending-epoch1 nil)
  (pending-epoch1-bytes 0)
  (pending-app-data nil)
  (pending-app-bytes 0)
  ;; Retransmission.
  last-flight
  flight-deadline
  (retransmit-count 0)
  (current-retransmit-timeout 0)
  (duplicate-detected-p nil)
  ;; Protocol flags.
  (hvr-sent-p nil)
  (hvr-message-seq 0)
  (client-hello-sent-p nil)
  (server-hello-received-p nil)
  (server-certificate-received-p nil)
  (server-ske-received-p nil)
  (server-cert-request-received-p nil)
  (server-hello-done-received-p nil)
  (server-finished-received-p nil)
  (server-flight-sent-p nil)
  (client-flight-sent-p nil)
  (client-cert-received-p nil)
  (client-cert-sent-p nil)
  (client-cert-empty-p nil)
  (client-cert-requested-p nil)
  (client-cke-received-p nil)
  (client-cv-received-p nil)
  (client-finished-received-p nil)
  (peer-ccs-received-p nil)
  (write-ccs-sent-p nil)
  (keys-derived-p nil)
  (peer-close-notify-p nil)
  (client-ems-offered-p nil)
  (client-groups nil)
  (client-srtp-profiles nil)
  (client-srtp-mki nil)
  ;; Peer certificate and negotiated parameters.
  peer-certificate
  peer-certificate-chain
  peer-certificate-object
  peer-public-key
  server-group
  server-ephemeral-private
  server-ephemeral-public
  client-ephemeral-private
  client-ephemeral-public
  shared-secret
  master-secret
  negotiated-cipher-suite
  negotiated-srtp-profile
  negotiated-srtp-mki
  (extended-master-secret-p nil))

;;; Small helpers.

(defun dtls-now ()
  (/ (get-internal-real-time) (float internal-time-units-per-second)))

(defun dtls-connection-epoch-state (conn epoch)
  (case epoch
    (0 (dtls-connection-epoch0 conn))
    (1 (dtls-connection-epoch1 conn))
    (otherwise nil)))

(defun dtls-transcript-append (conn bytes)
  (let ((tr (dtls-connection-transcript conn)))
    (loop for b across bytes do (vector-push-extend b tr)))
  conn)

(defun dtls-transcript-reset (conn)
  (setf (fill-pointer (dtls-connection-transcript conn)) 0)
  conn)

(defun dtls-transcript-bytes (conn)
  (copy-seq (dtls-connection-transcript conn)))

(defun dtls-send-datagram (conn datagram)
  (let ((send (dtls-connection-send-callback conn)))
    (unless send
      (error 'tls-io-error :message "DTLS connection has no :SEND callback"))
    (funcall send datagram))
  conn)

(defun dtls-abort (conn message &optional (alert +dtls-alert-handshake-failure+))
  (error 'dtls-abort :message message :alert alert))

(defun dtls-send-alert (conn level description)
  "Best-effort alert transmission.  Uses epoch 1 once we have sent our
ChangeCipherSpec and have epoch 1 write keys; epoch 0 otherwise."
  (let* ((epoch1 (dtls-connection-epoch1 conn))
         (use-epoch1 (and (dtls-connection-write-ccs-sent-p conn)
                          (dtls-epoch-state-write-key epoch1)
                          (dtls-epoch-state-write-iv epoch1)))
         (payload (make-array 2 :element-type '(unsigned-byte 8)
                              :initial-contents (list level description))))
    (if use-epoch1
        (multiple-value-bind (record)
            (dtls-encode-record epoch1 1 +dtls-content-alert+ payload
                                :version +dtls-version-1-2+)
          (dtls-send-datagram conn record))
        (multiple-value-bind (record)
            (dtls-encode-record (dtls-connection-epoch0 conn) 0
                                +dtls-content-alert+ payload
                                :version +dtls-version-1-2+)
          (dtls-send-datagram conn record)))
    conn))

(defun dtls-fail (conn message &key alert condition)
  (unless (member (dtls-connection-state conn) '(:failed :closed))
    (when alert
      (ignore-errors (dtls-send-alert conn 2 alert)))
    (setf (dtls-connection-state conn) :failed
          (dtls-connection-error conn)
          (or condition
              (if (typep message 'error)
                  message
                  (make-condition 'tls-handshake-error :message message)))
          (dtls-connection-flight-deadline conn) nil
          (dtls-connection-last-flight conn) nil)
    (setf (dtls-connection-pending-app-data conn) nil
          (dtls-connection-pending-app-bytes conn) 0
          (dtls-connection-pending-epoch1 conn) nil
          (dtls-connection-pending-epoch1-bytes conn) 0))
  conn)

(defun dtls-arm-timer (conn &key reset-count)
  (when reset-count
    (setf (dtls-connection-retransmit-count conn) 0
          (dtls-connection-current-retransmit-timeout conn)
          (dtls-connection-retransmit-timeout conn)))
  (let ((timeout (dtls-connection-current-retransmit-timeout conn)))
    (unless (plusp timeout)
      (setf timeout (dtls-connection-retransmit-timeout conn)
            (dtls-connection-current-retransmit-timeout conn) timeout))
    (setf (dtls-connection-flight-deadline conn) (+ (dtls-now) timeout)))
  conn)

(defun dtls-cancel-timer (conn)
  (setf (dtls-connection-flight-deadline conn) nil)
  conn)

(defun dtls-mark-connected (conn)
  (setf (dtls-connection-state conn) :connected
        (dtls-connection-flight-deadline conn) nil
        (dtls-connection-retransmit-count conn) 0)
  (dtls-flush-pending-app-data conn)
  conn)

(defun dtls-flush-pending-app-data (conn)
  (let ((pending (dtls-connection-pending-app-data conn))
        (callback (dtls-connection-on-data-callback conn)))
    (setf (dtls-connection-pending-app-data conn) nil
          (dtls-connection-pending-app-bytes conn) 0)
    (when callback
      (dolist (chunk pending)
        (funcall callback chunk))))
  conn)

;;; Certificate and key helpers.

(defun dtls-context-certificate-chain (ctx)
  (let ((cert (tls-context-certificate ctx)))
    (or (tls-context-certificate-chain ctx)
        (and cert (list cert)))))

(defun dtls-context-private-key-plist (ctx)
  (or (tls-context-private-key-plist ctx)
      (let ((key (tls-context-private-key ctx)))
        (and (listp key) (getf key :type) key))))

(defun dtls-ecdsa-private-key-x (plist)
  (let ((type (and plist (getf plist :type))))
    (when (member type '(:ecdsa :ec))
      (getf plist :private-key-x))))

(defun dtls-certificate-public-key (leaf)
  (let* ((pub-info (cl-ssl.x509:x509-certificate-public-key leaf))
         (type (cl-ssl.x509:public-key-type pub-info)))
    (unless (eq type :ecdsa)
      (dtls-abort nil "DTLS cipher suite requires an ECDSA peer certificate"
                  +dtls-alert-unsupported-certificate+))
    (let ((key (tls13-certificate-key-bytes leaf)))
      (if (listp key) (getf key :key-bytes) key))))

(defun dtls-verify-peer-certificate (conn certs leaf &key hostname)
  (let* ((ctx (dtls-connection-context conn))
         (mode (tls-context-verify-mode ctx)))
    (when (and hostname (member mode '(:peer :fail-if-no-peer-cert)))
      (unless (cl-ssl.x509:verify-hostname leaf hostname)
        (dtls-abort conn
                    (format nil "DTLS certificate hostname verification failed for ~A"
                            hostname)
                    +dtls-alert-bad-certificate+)))
    (when (member mode '(:peer :fail-if-no-peer-cert))
      (let ((store (tls-context-ca-certificates ctx)))
        (unless store
          (dtls-abort conn "DTLS certificate verification requires CA certificates"
                      +dtls-alert-unknown-ca+))
        (handler-case
            (cl-ssl.x509:verify-certificate-chain certs store
                                                  :verify-hostname nil
                                                  :hostname hostname)
          (error (e)
            (dtls-abort conn
                        (format nil "DTLS certificate verification failed: ~A" e)
                        +dtls-alert-bad-certificate+)))))
    t))

(defun dtls-parse-certificate-list (ders)
  (handler-case
      (mapcar #'cl-ssl.x509:parse-certificate ders)
    (error () nil)))

;;; Groups and SRTP options.

(defun dtls-normalize-group (g)
  (let ((group (if (integerp g) (dtls-id-group g) g)))
    (case group
      (:x25519 :x25519)
      (:secp256r1 :secp256r1)
      (:secp384r1 :secp384r1)
      (otherwise nil))))

(defun dtls-normalize-groups (groups)
  (let ((result (remove nil (mapcar #'dtls-normalize-group groups))))
    (or result '(:x25519 :secp256r1))))

(defun dtls-normalize-srtp-profile (p)
  (case p
    ((#x0001 :srtp-aes128-cm-hmac-sha1-80) +srtp-aes128-cm-hmac-sha1-80+)
    ((#x0002 :srtp-aes128-cm-hmac-sha1-32) +srtp-aes128-cm-hmac-sha1-32+)
    ((#x0007 :srtp-aead-aes128-gcm) +srtp-aead-aes128-gcm+)
    ((#x0008 :srtp-aead-aes256-gcm) +srtp-aead-aes256-gcm+)
    (otherwise (if (integerp p) p nil))))

(defun dtls-normalize-srtp-profiles (profiles)
  (remove nil (mapcar #'dtls-normalize-srtp-profile profiles)))

(defun dtls-build-ecdh-params (group public-key)
  (let* ((id (or (dtls-group-id group)
                 (dtls-abort nil (format nil "Unsupported DTLS group ~A" group))))
         (out (make-array (+ 4 (length public-key))
                          :element-type '(unsigned-byte 8))))
    (setf (aref out 0) 3)             ; named_curve
    (%dtls-put-u16 out 1 id)
    (setf (aref out 3) (length public-key))
    (replace out public-key :start1 4)
    out))

(defun dtls-parse-ske-body (conn body)
  "Parse ServerKeyExchange body, verify its signature and return
\(VALUES GROUP SERVER-PUBLIC-KEY)."
  (unless (and body (>= (length body) 4))
    (dtls-abort conn "Malformed DTLS ServerKeyExchange" +dtls-alert-decode-error+))
  (let ((curve-type (aref body 0))
        (curve-id (%dtls-get-u16 body 1))
        (key-len (aref body 3)))
    (unless (= curve-type 3)
      (dtls-abort conn "Unsupported DTLS ECDH curve type" +dtls-alert-illegal-parameter+))
    (let ((group (dtls-id-group curve-id)))
      (unless group
        (dtls-abort conn
                    (format nil "Unsupported DTLS ECDH named curve #x~4,'0X" curve-id)
                    +dtls-alert-illegal-parameter+))
      (unless (member group (dtls-connection-groups conn))
        (dtls-abort conn
                    (format nil "Server selected ECDH group ~A not offered by client" group)
                    +dtls-alert-illegal-parameter+))
      (when (> (+ 4 key-len) (length body))
        (dtls-abort conn "Truncated DTLS ServerKeyExchange public key"
                    +dtls-alert-decode-error+))
      (let ((pub (subseq body 4 (+ 4 key-len))))
        (unless (= (length pub) (dtls-group-public-length group))
          (dtls-abort conn "DTLS ServerKeyExchange public key has wrong length"
                      +dtls-alert-illegal-parameter+))
        (let ((cert-key (dtls-connection-peer-public-key conn)))
          (unless cert-key
            (dtls-abort conn "No server certificate public key for ServerKeyExchange verification"
                        +dtls-alert-handshake-failure+))
          (unless (cl-ssl.crypto:verify-server-key-exchange-signature
                   cert-key
                   (dtls-connection-client-random conn)
                   (dtls-connection-server-random conn)
                   body)
            (dtls-abort conn "DTLS ServerKeyExchange signature verification failed"
                        +dtls-alert-decrypt-error+))
          (values group pub))))))

;;; Key derivation.

(defun dtls-derive-master-secret (conn pre-master-secret)
  (if (dtls-connection-extended-master-secret-p conn)
      (let* ((session-hash (cl-ssl.crypto:sha256 (dtls-transcript-bytes conn))))
        (cl-ssl.crypto:tls-prf pre-master-secret "extended master secret"
                               session-hash 48 :sha256))
      (let ((seed (%dtls-concat (dtls-connection-client-random conn)
                                (dtls-connection-server-random conn))))
        (cl-ssl.crypto:tls-prf pre-master-secret "master secret" seed 48 :sha256))))

(defun dtls-install-epoch1-keys (conn pre-master-secret)
  (let ((master (dtls-derive-master-secret conn pre-master-secret)))
    (setf (dtls-connection-master-secret conn) master)
    (multiple-value-bind (client-state server-state)
        (cl-ssl.crypto:derive-cipher-states
         +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
         master
         (dtls-connection-client-random conn)
         (dtls-connection-server-random conn)
         #x0303)
      (let* ((client-key (cl-ssl.handshake:cipher-state-encryption-key client-state))
             (client-iv (cl-ssl.handshake:cipher-state-iv client-state))
             (server-key (cl-ssl.handshake:cipher-state-encryption-key server-state))
             (server-iv (cl-ssl.handshake:cipher-state-iv server-state))
             (epoch1 (dtls-connection-epoch1 conn)))
        (if (eq (dtls-connection-role conn) :client)
            (progn
              (dtls-epoch-set-write-keys epoch1 client-key client-iv)
              (dtls-epoch-set-read-keys epoch1 server-key server-iv))
            (progn
              (dtls-epoch-set-write-keys epoch1 server-key server-iv)
              (dtls-epoch-set-read-keys epoch1 client-key client-iv)))))
    (setf (dtls-connection-keys-derived-p conn) t)
    master))

;;; Flight construction and encoding.

(defun dtls-next-message-seq (conn)
  (prog1 (dtls-connection-send-message-seq conn)
    (incf (dtls-connection-send-message-seq conn))))

(defun dtls-make-handshake-entry (conn type body epoch version
                                  &key (append-transcript t))
  (let* ((seq (dtls-next-message-seq conn))
         (canonical (dtls-wrap-handshake-message type body seq)))
    (when append-transcript
      (dtls-transcript-append conn canonical))
    (%make-dtls-flight-entry :kind :handshake :type type :body body
                             :message-seq seq :epoch epoch :version version)))

(defun dtls-make-ccs-entry (version)
  (%make-dtls-flight-entry :kind :ccs :epoch 0 :version version))

(defun dtls-encode-flight (conn entries &key first-record-seq)
  "Encode ENTRIES into DTLS records, pack records into datagrams no larger
than MAX-DATAGRAM-SIZE and hand each datagram to the send callback.
Returns the number of datagrams emitted."
  (let* ((max-datagram (dtls-connection-max-datagram-size conn))
         (max-fragment (dtls-connection-max-fragment-size conn))
         (current (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0))
         (datagram-count 0))
    (when (and first-record-seq (<= 0 first-record-seq))
      (setf (dtls-epoch-state-write-seq (dtls-connection-epoch0 conn))
            first-record-seq))
    (labels ((flush ()
               (when (plusp (fill-pointer current))
                 (dtls-send-datagram conn (copy-seq current))
                 (setf (fill-pointer current) 0)
                 (incf datagram-count)))
             (emit-record (record)
               (when (and (plusp (fill-pointer current))
                          (> (+ (fill-pointer current) (length record))
                             max-datagram))
                 (flush))
               (when (> (length record) max-datagram)
                 (error 'tls-handshake-error
                        :message "DTLS record does not fit in configured datagram size"))
               (loop for b across record do (vector-push-extend b current))))
      (dolist (entry entries)
        (ecase (dtls-flight-entry-kind entry)
          (:ccs
           (let* ((version (dtls-flight-entry-version entry))
                  (record (dtls-encode-record
                           (dtls-connection-epoch0 conn) 0
                           +dtls-content-change-cipher-spec+ #(1)
                           :version version)))
             (emit-record record)))
          (:handshake
           (let* ((epoch (dtls-flight-entry-epoch entry))
                  (version (dtls-flight-entry-version entry))
                  (state (dtls-connection-epoch-state conn epoch))
                  (type (dtls-flight-entry-type entry))
                  (body (dtls-flight-entry-body entry))
                  (msg-seq (dtls-flight-entry-message-seq entry))
                  (total (length body))
                  (overhead (if (= epoch 1) 24 0))
                  (frag-limit (min max-fragment
                                   (- max-datagram
                                      +dtls-record-header-size+
                                      overhead
                                      +dtls-handshake-header-size+))))
             (when (<= frag-limit 0)
               (error 'tls-handshake-error
                      :message "DTLS max-datagram-size is too small for a handshake fragment"))
             (if (zerop total)
                 (let* ((frag (dtls-encode-fragment type 0 msg-seq 0 body 0 0))
                        (record (dtls-encode-record state epoch
                                                    +dtls-content-handshake+
                                                    frag :version version)))
                   (emit-record record))
                 (loop for offset from 0 below total by frag-limit
                       do (let* ((end (min total (+ offset frag-limit)))
                                 (frag (dtls-encode-fragment
                                        type total msg-seq offset body offset end))
                                 (record (dtls-encode-record
                                          state epoch +dtls-content-handshake+
                                          frag :version version)))
                            (emit-record record))))))))
      (flush))
    datagram-count))

(defun dtls-send-new-flight (conn entries &key first-record-seq (arm-timer t))
  (setf (dtls-connection-last-flight conn) entries)
  (dtls-encode-flight conn entries :first-record-seq first-record-seq)
  (when arm-timer
    (dtls-arm-timer conn :reset-count t))
  conn)

(defun dtls-resend-last-flight (conn)
  (let ((entries (dtls-connection-last-flight conn)))
    (when entries
      (dtls-encode-flight conn entries)
      (when (eq (dtls-connection-state conn) :handshaking)
        (let ((timeout (dtls-connection-current-retransmit-timeout conn)))
          (setf (dtls-connection-flight-deadline conn)
                (+ (dtls-now) timeout))))))
  conn)

;;; Reassembly and ready-message queues.

(defun dtls-queue-pending-epoch1 (conn record)
  (let ((bytes (length (dtls-record-payload record))))
    (when (and (< (length (dtls-connection-pending-epoch1 conn)) 64)
               (<= (+ (dtls-connection-pending-epoch1-bytes conn) bytes)
                   (* 256 1024)))
      (setf (dtls-connection-pending-epoch1 conn)
            (append (dtls-connection-pending-epoch1 conn) (list record))
            (dtls-connection-pending-epoch1-bytes conn)
            (+ (dtls-connection-pending-epoch1-bytes conn) bytes))))
  conn)

(defun dtls-clear-handshake-receive-state (conn)
  (clrhash (dtls-connection-reassembly conn))
  (clrhash (dtls-connection-ready conn))
  (setf (dtls-connection-reassembly-bytes conn) 0
        (dtls-connection-ready-bytes conn) 0))

(defun dtls-handle-handshake-fragments (conn payload record-seq)
  "Split PAYLOAD into DTLS handshake fragments, reassemble complete messages
and enqueue them for in-order processing.  Duplicate old message sequence
numbers set DUPLICATE-DETECTED-P so the caller can retransmit our flight."
  (let ((pos 0)
        (end (length payload))
        (recv-next (dtls-connection-recv-next-message-seq conn)))
    (loop while (< pos end)
          do (let ((hdr (dtls-parse-handshake-header payload pos)))
               (unless hdr
                 (return))
               (let* ((type (getf hdr :type))
                      (total (getf hdr :total))
                      (seq (getf hdr :seq))
                      (offset (getf hdr :offset))
                      (frag-len (getf hdr :fragment-length))
                      (data-start (getf hdr :data-start))
                      (next-pos (+ pos +dtls-handshake-header-size+ frag-len)))
                 (cond
                   ((< seq recv-next)
                    (setf (dtls-connection-duplicate-detected-p conn) t))
                   ((> seq (+ recv-next 64))
                    ;; Too far ahead of the receive window; drop the fragment.
                    nil)
                   (t
                    (let ((entry (gethash seq (dtls-connection-reassembly conn))))
                      (when (and entry
                                 (or (/= type (dtls-reassembly-type entry))
                                     (/= total (dtls-reassembly-total entry))))
                        (remhash seq (dtls-connection-reassembly conn))
                        (decf (dtls-connection-reassembly-bytes conn)
                              (dtls-reassembly-total entry))
                        (setf entry nil))
                      (when (and (null entry)
                                 (or (>= (hash-table-count
                                          (dtls-connection-reassembly conn))
                                         +dtls-max-reassembly-messages+)
                                     (> (+ (dtls-connection-reassembly-bytes conn)
                                           total)
                                        +dtls-max-reassembly-bytes+)))
                        ;; Bound retained incomplete-message memory.
                        (setf entry :drop))
                      (cond
                        ((eq entry :drop) nil)
                        (t
                         (unless entry
                           (setf entry
                                 (%make-dtls-reassembly
                                  :type type :total total
                                  :data (make-array total
                                                    :element-type '(unsigned-byte 8)
                                                    :initial-element 0)
                                  :bits (make-array total
                                                    :element-type 'bit
                                                    :initial-element 0)
                                  :received 0))
                           (setf (gethash seq (dtls-connection-reassembly conn)) entry)
                           (incf (dtls-connection-reassembly-bytes conn) total))
                         (replace (dtls-reassembly-data entry) payload
                                  :start1 offset :start2 data-start
                                  :end2 (+ data-start frag-len))
                         (let ((bits (dtls-reassembly-bits entry))
                               (new-bits 0))
                           (loop for i from offset below (+ offset frag-len)
                                 do (unless (= (aref bits i) 1)
                                      (setf (aref bits i) 1)
                                      (incf new-bits)))
                           (incf (dtls-reassembly-received entry) new-bits))
                         (when (or (zerop total)
                                   (= (dtls-reassembly-received entry) total))
                           (remhash seq (dtls-connection-reassembly conn))
                           (decf (dtls-connection-reassembly-bytes conn) total)
                           (let* ((body (dtls-reassembly-data entry))
                                  (canonical (dtls-wrap-handshake-message
                                              type body seq))
                                  (existing (gethash seq
                                                     (dtls-connection-ready conn))))
                             (if existing
                                 ;; Retransmission of a complete message that is
                                 ;; still waiting for an earlier sequence number.
                                 (setf (dtls-ready-message-record-seq existing)
                                       record-seq)
                                 (when (and (< (hash-table-count
                                                (dtls-connection-ready conn))
                                               +dtls-max-ready-messages+)
                                            (<= (+ (dtls-connection-ready-bytes conn)
                                                   (length canonical))
                                                +dtls-max-ready-bytes+))
                                   (let ((ready (%make-dtls-ready-message
                                                 :type type :seq seq :body body
                                                 :canonical canonical
                                                 :record-seq record-seq)))
                                     (setf (gethash seq
                                                    (dtls-connection-ready conn))
                                           ready)
                                     (incf (dtls-connection-ready-bytes conn)
                                           (length canonical))))))))))))
                 (setf pos next-pos)))))
  conn)

(defun dtls-process-ready (conn)
  "Process complete received handshake messages in message_seq order."
  (loop
    (let* ((seq (dtls-connection-recv-next-message-seq conn))
           (msg (gethash seq (dtls-connection-ready conn))))
      (unless msg (return))
      ;; Finished is only processed after the peer's ChangeCipherSpec.
      (when (and (= (dtls-ready-message-type msg) +handshake-finished+)
                 (not (dtls-connection-peer-ccs-received-p conn)))
        (return))
      (remhash seq (dtls-connection-ready conn))
      (decf (dtls-connection-ready-bytes conn)
            (length (dtls-ready-message-canonical msg)))
      (incf (dtls-connection-recv-next-message-seq conn))
      (dtls-dispatch-handshake-message conn msg)))
  conn)

(defun dtls-dispatch-handshake-message (conn msg)
  (let ((role (dtls-connection-role conn)))
    (case (dtls-ready-message-type msg)
      (#.+handshake-client-hello+
       (when (eq role :server)
         (dtls-handle-client-hello conn msg)))
      (#.+dtls-handshake-hello-verify-request+
       (when (eq role :client)
         (dtls-handle-hello-verify-request conn msg)))
      (#.+handshake-server-hello+
       (when (eq role :client)
         (dtls-handle-server-hello conn msg)))
      (#.+handshake-certificate+
       (if (eq role :client)
           (dtls-handle-server-certificate conn msg)
           (dtls-handle-client-certificate conn msg)))
      (#.+handshake-server-key-exchange+
       (when (eq role :client)
         (dtls-handle-server-key-exchange conn msg)))
      (#.+dtls-handshake-certificate-request+
       (when (eq role :client)
         (dtls-handle-certificate-request conn msg)))
      (#.+handshake-server-hello-done+
       (when (eq role :client)
         (dtls-handle-server-hello-done conn msg)))
      (#.+handshake-new-session-ticket+
       (when (eq role :client)
         ;; TLS 1.2 NewSessionTicket is part of the transcript for the
         ;; server Finished, even though DTLS session resumption is not used.
         (dtls-transcript-append conn (dtls-ready-message-canonical msg))))
      (#.+dtls-handshake-client-key-exchange+
       (when (eq role :server)
         (dtls-handle-client-key-exchange conn msg)))
      (#.+dtls-handshake-certificate-verify+
       (when (eq role :server)
         (dtls-handle-client-certificate-verify conn msg)))
      (#.+handshake-finished+
       (if (eq role :client)
           (dtls-handle-server-finished conn msg)
           (dtls-handle-client-finished conn msg)))
      (otherwise
       ;; Unknown handshake types are ignored; they may be extensions from a
       ;; newer peer that we do not need for DTLS 1.2.
       nil)))
  conn)

;;; Client-side handshake handlers.

(defun dtls-handle-hello-verify-request (conn msg)
  (multiple-value-bind (version cookie)
      (dtls-decode-hello-verify-request-body (dtls-ready-message-body msg))
    (declare (ignore version))
    (unless cookie
      (dtls-abort conn "Malformed DTLS HelloVerifyRequest"
                  +dtls-alert-decode-error+))
    (setf (dtls-connection-cookie conn) cookie)
    ;; A HelloVerifyRequest restarts the transcript.  Send a fresh ClientHello
    ;; carrying the cookie with the next client message sequence number.
    (dtls-transcript-reset conn)
    (dtls-clear-handshake-receive-state conn)
    (setf (dtls-connection-server-hello-received-p conn) nil
          (dtls-connection-server-certificate-received-p conn) nil
          (dtls-connection-server-ske-received-p conn) nil
          (dtls-connection-server-cert-request-received-p conn) nil
          (dtls-connection-server-hello-done-received-p conn) nil
          (dtls-connection-recv-next-message-seq conn)
          (1+ (dtls-ready-message-seq msg)))
    (let* ((ctx (dtls-connection-context conn))
           (body (dtls-encode-client-hello-body
                  (dtls-connection-client-random conn)
                  cookie
                  (dtls-connection-groups conn)
                  :use-ems t
                  :srtp-profiles (dtls-connection-srtp-profiles conn)
                  :srtp-mki (dtls-connection-srtp-mki conn)
                  :hostname (tls-context-hostname ctx)))
           (entry (dtls-make-handshake-entry
                   conn +handshake-client-hello+ body 0 +dtls-version-1-0+)))
      (dtls-send-new-flight conn (list entry))))
  conn)

(defun dtls-handle-server-hello (conn msg)
  (when (dtls-connection-server-hello-received-p conn)
    (dtls-abort conn "Duplicate DTLS ServerHello" +dtls-alert-unexpected-message+))
  (let ((hello (dtls-decode-server-hello-body (dtls-ready-message-body msg))))
    (unless hello
      (dtls-abort conn "Malformed DTLS ServerHello" +dtls-alert-decode-error+))
    (unless (= (getf hello :version) +dtls-version-1-2+)
      (dtls-abort conn
                  (format nil "Unsupported DTLS ServerHello version #x~4,'0X"
                          (getf hello :version))
                  +dtls-alert-illegal-parameter+))
    (unless (= (getf hello :cipher-suite)
               +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+)
      (dtls-abort conn
                  (format nil "Unsupported DTLS cipher suite #x~4,'0X"
                          (getf hello :cipher-suite))
                  +dtls-alert-illegal-parameter+))
    (unless (zerop (getf hello :compression))
      (dtls-abort conn "Unsupported DTLS compression method"
                  +dtls-alert-illegal-parameter+))
    (setf (dtls-connection-server-random conn) (getf hello :server-random)
          (dtls-connection-negotiated-cipher-suite conn)
          +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
          (dtls-connection-extended-master-secret-p conn)
          (not (null (getf hello :extended-master-secret-p)))
          (dtls-connection-server-hello-received-p conn) t)
    (when (getf hello :use-srtp-p)
      (let ((profile (getf hello :use-srtp-profile))
            (mki (or (getf hello :use-srtp-mki) #()))
            (offered (dtls-connection-srtp-profiles conn))
            (offered-mki (or (dtls-connection-srtp-mki conn) #())))
        (unless (and profile (member profile offered))
          (dtls-abort conn "Server selected an SRTP profile the client did not offer"
                      +dtls-alert-illegal-parameter+))
        (when (and (plusp (length mki))
                   (not (equalp mki offered-mki)))
          (dtls-abort conn "Server returned an unexpected SRTP MKI"
                      +dtls-alert-illegal-parameter+))
        (setf (dtls-connection-negotiated-srtp-profile conn) profile
              (dtls-connection-negotiated-srtp-mki conn) (copy-seq mki))))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg)))
  conn)

(defun dtls-handle-server-certificate (conn msg)
  (unless (dtls-connection-server-hello-received-p conn)
    (dtls-abort conn "DTLS Certificate before ServerHello" +dtls-alert-unexpected-message+))
  (let* ((body (dtls-ready-message-body msg))
         (ders (dtls-decode-certificate-body body)))
    (when (and (zerop (length ders)) (not (equalp body #(0 0 0))))
      (dtls-abort conn "Malformed DTLS Certificate message" +dtls-alert-decode-error+))
    (unless ders
      (dtls-abort conn "Server sent an empty DTLS Certificate"
                  +dtls-alert-bad-certificate+))
    (let ((certs (dtls-parse-certificate-list ders)))
      (unless certs
        (dtls-abort conn "Invalid server certificate" +dtls-alert-bad-certificate+))
      (let ((leaf (first certs)))
        (dtls-verify-peer-certificate
         conn certs leaf
         :hostname (tls-context-hostname (dtls-connection-context conn)))
        (setf (dtls-connection-peer-certificate conn) (first ders)
              (dtls-connection-peer-certificate-chain conn) ders
              (dtls-connection-peer-certificate-object conn) leaf
              (dtls-connection-peer-public-key conn)
              (dtls-certificate-public-key leaf)
              (dtls-connection-server-certificate-received-p conn) t)))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg)))
  conn)

(defun dtls-handle-server-key-exchange (conn msg)
  (unless (dtls-connection-server-certificate-received-p conn)
    (dtls-abort conn "DTLS ServerKeyExchange before Certificate"
                +dtls-alert-unexpected-message+))
  (let ((body (dtls-ready-message-body msg)))
    (multiple-value-bind (group public-key)
        (dtls-parse-ske-body conn body)
      (setf (dtls-connection-server-group conn) group
            (dtls-connection-server-ephemeral-public conn) public-key
            (dtls-connection-server-ske-received-p conn) t))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg)))
  conn)

(defun dtls-handle-certificate-request (conn msg)
  (unless (dtls-connection-server-certificate-received-p conn)
    (dtls-abort conn "DTLS CertificateRequest before Certificate"
                +dtls-alert-unexpected-message+))
  (unless (dtls-decode-certificate-request-body (dtls-ready-message-body msg))
    (dtls-abort conn "Malformed DTLS CertificateRequest"
                +dtls-alert-decode-error+))
  (setf (dtls-connection-server-cert-request-received-p conn) t)
  (dtls-transcript-append conn (dtls-ready-message-canonical msg))
  conn)

(defun dtls-handle-server-hello-done (conn msg)
  (unless (and (dtls-connection-server-hello-received-p conn)
               (dtls-connection-server-certificate-received-p conn)
               (dtls-connection-server-ske-received-p conn))
    (dtls-abort conn "DTLS ServerHelloDone before server flight completed"
                +dtls-alert-unexpected-message+))
  (unless (zerop (length (dtls-ready-message-body msg)))
    (dtls-abort conn "Malformed DTLS ServerHelloDone" +dtls-alert-decode-error+))
  (dtls-transcript-append conn (dtls-ready-message-canonical msg))
  (setf (dtls-connection-server-hello-done-received-p conn) t)
  (dtls-client-send-flight conn)
  conn)

(defun dtls-client-send-flight (conn)
  (let* ((ctx (dtls-connection-context conn))
         (group (dtls-connection-server-group conn))
         (entries nil))
    ;; Optional client Certificate (empty when the server asked but we have none).
    (when (dtls-connection-server-cert-request-received-p conn)
      (let* ((chain (dtls-context-certificate-chain ctx))
             (key-plist (dtls-context-private-key-plist ctx))
             (key-x (dtls-ecdsa-private-key-x key-plist))
             (send-cert (and chain key-x)))
        (if send-cert
            (setf (dtls-connection-client-cert-sent-p conn) t
                  (dtls-connection-client-cert-empty-p conn) nil)
            (setf (dtls-connection-client-cert-sent-p conn) nil
                  (dtls-connection-client-cert-empty-p conn) t))
        (let ((body (dtls-encode-certificate-body (if send-cert chain nil))))
          (setf entries
                (append entries
                        (list (dtls-make-handshake-entry
                               conn +handshake-certificate+ body 0
                               +dtls-version-1-2+)))))))
    ;; Ephemeral key and ClientKeyExchange.
    (multiple-value-bind (priv pub) (cl-ssl.crypto:ecdh-generate-key group)
      (setf (dtls-connection-client-ephemeral-private conn) priv
            (dtls-connection-client-ephemeral-public conn) pub)
      (let* ((shared (handler-case
                         (cl-ssl.crypto:ecdh-agree
                          priv (dtls-connection-server-ephemeral-public conn) group)
                       (error (e)
                         (dtls-abort conn
                                     (format nil "DTLS ECDH key agreement failed: ~A" e)
                                     +dtls-alert-illegal-parameter+))))
             (body (dtls-encode-client-key-exchange-body pub)))
        (setf (dtls-connection-shared-secret conn) shared)
        (setf entries
              (append entries
                      (list (dtls-make-handshake-entry
                             conn +dtls-handshake-client-key-exchange+ body 0
                             +dtls-version-1-2+))))))
    ;; Master secret and epoch 1 keys.  EMS hashes the transcript through
    ;; ClientKeyExchange inclusive, before CertificateVerify.
    (dtls-install-epoch1-keys conn (dtls-connection-shared-secret conn))
    ;; CertificateVerify over the transcript through ClientKeyExchange.
    (when (dtls-connection-client-cert-sent-p conn)
      (let* ((key-plist (dtls-context-private-key-plist ctx))
             (key-x (dtls-ecdsa-private-key-x key-plist))
             (transcript (dtls-transcript-bytes conn))
             (sig (handler-case
                      (multiple-value-bind (r s)
                          (cl-ssl.crypto:sign-ecdsa key-x transcript)
                        (cl-ssl.crypto:encode-ecdsa-signature r s))
                    (error (e)
                      (dtls-abort conn
                                  (format nil "DTLS client CertificateVerify signing failed: ~A" e)
                                  +dtls-alert-handshake-failure+))))
             (body (dtls-encode-certificate-verify-body #x0403 sig)))
        (setf entries
              (append entries
                      (list (dtls-make-handshake-entry
                             conn +dtls-handshake-certificate-verify+ body 0
                             +dtls-version-1-2+))))))
    ;; ChangeCipherSpec (not in transcript), then encrypted Finished.
    (setf entries (append entries (list (dtls-make-ccs-entry +dtls-version-1-2+))))
    (let* ((verify-data (cl-ssl.crypto:tls-prf
                         (dtls-connection-master-secret conn)
                         "client finished"
                         (cl-ssl.crypto:sha256 (dtls-transcript-bytes conn))
                         12 :sha256))
           (finished-entry (dtls-make-handshake-entry
                            conn +handshake-finished+ verify-data 1
                            +dtls-version-1-2+)))
      (setf entries (append entries (list finished-entry))))
    (dtls-send-new-flight conn entries)
    (setf (dtls-connection-write-ccs-sent-p conn) t
          (dtls-connection-client-flight-sent-p conn) t))
  conn)

(defun dtls-handle-server-finished (conn msg)
  (unless (dtls-connection-client-flight-sent-p conn)
    (dtls-abort conn "DTLS Finished before client flight" +dtls-alert-unexpected-message+))
  (unless (dtls-connection-peer-ccs-received-p conn)
    (dtls-abort conn "DTLS Finished before ChangeCipherSpec"
                +dtls-alert-unexpected-message+))
  (let ((body (dtls-ready-message-body msg)))
    (unless (= (length body) 12)
      (dtls-abort conn "Malformed DTLS Finished" +dtls-alert-decode-error+))
    (let ((expected (cl-ssl.crypto:tls-prf
                     (dtls-connection-master-secret conn)
                     "server finished"
                     (cl-ssl.crypto:sha256 (dtls-transcript-bytes conn))
                     12 :sha256)))
      (unless (cl-ssl.crypto::constant-time-equalp body expected)
        (dtls-abort conn "DTLS server Finished verification failed"
                    +dtls-alert-decrypt-error+)))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg))
    (setf (dtls-connection-server-finished-received-p conn) t)
    (dtls-mark-connected conn))
  conn)

;;; Server-side handshake handlers.

(defun dtls-select-server-group (conn offered)
  (loop for group in (dtls-connection-groups conn)
        when (member (dtls-group-id group) offered) return group))

(defun dtls-server-choose-srtp (conn client-profiles client-mki)
  (let ((server-profiles (dtls-connection-srtp-profiles conn)))
    (when (and client-profiles server-profiles)
      (let ((selected (or (find-if (lambda (p) (member p server-profiles))
                                   client-profiles)
                          (find-if (lambda (p) (member p client-profiles))
                                   server-profiles))))
        (when selected
          (values selected (or client-mki #())))))))

(defun dtls-handle-client-hello (conn msg)
  (let* ((body (dtls-ready-message-body msg))
         (ch (dtls-decode-client-hello-body body))
         (record-seq (dtls-ready-message-record-seq msg)))
    (unless ch
      (dtls-abort conn "Malformed DTLS ClientHello" +dtls-alert-decode-error+))
    (unless (= (getf ch :version) +dtls-version-1-2+)
      (dtls-abort conn
                  (format nil "Unsupported DTLS ClientHello version #x~4,'0X"
                          (getf ch :version))
                  +dtls-alert-illegal-parameter+))
    (unless (member +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
                    (getf ch :cipher-suites))
      (dtls-abort conn "Client does not offer the required DTLS cipher suite"
                  +dtls-alert-handshake-failure+))
    (let* ((offered-groups (getf ch :supported-groups))
           (group (dtls-select-server-group conn offered-groups)))
      (unless group
        (dtls-abort conn "No common DTLS ECDH group"
                    +dtls-alert-insufficient-security+))
      ;; Cookie exchange.
      (let ((cookie (getf ch :cookie)))
        (when (dtls-connection-cookie-exchange conn)
          (let ((expected (dtls-connection-expected-cookie conn)))
            (unless (and expected (equalp cookie expected))
              (unless expected
                (setf expected (cl-ssl.crypto:generate-random-bytes 32)
                      (dtls-connection-expected-cookie conn) expected))
              (unless (dtls-connection-hvr-sent-p conn)
                (setf (dtls-connection-hvr-message-seq conn)
                      (dtls-next-message-seq conn)
                      (dtls-connection-hvr-sent-p conn) t))
              (let* ((hvr-body (dtls-encode-hello-verify-request-body expected))
                     (entry (%make-dtls-flight-entry
                             :kind :handshake
                             :type +dtls-handshake-hello-verify-request+
                             :body hvr-body
                             :message-seq (dtls-connection-hvr-message-seq conn)
                             :epoch 0
                             :version +dtls-version-1-0+)))
                (setf (dtls-connection-state conn) :handshaking)
                (dtls-send-new-flight conn (list entry)
                                      :first-record-seq record-seq)
                (return-from dtls-handle-client-hello conn))))))
      ;; Cookie accepted (or not required): start a fresh transcript with this
      ;; ClientHello and build the server flight.
      (setf (dtls-connection-state conn) :handshaking
            (dtls-connection-client-random conn) (getf ch :client-random)
            (dtls-connection-client-groups conn) offered-groups
            (dtls-connection-client-ems-offered-p conn)
            (getf ch :extended-master-secret-p)
            (dtls-connection-client-srtp-profiles conn) (getf ch :use-srtp-profiles)
            (dtls-connection-client-srtp-mki conn) (getf ch :use-srtp-mki)
            (dtls-connection-extended-master-secret-p conn)
            (not (null (getf ch :extended-master-secret-p))))
      (multiple-value-bind (profile mki)
          (dtls-server-choose-srtp conn (getf ch :use-srtp-profiles)
                                   (getf ch :use-srtp-mki))
        (setf (dtls-connection-negotiated-srtp-profile conn) profile
              (dtls-connection-negotiated-srtp-mki conn) (or mki #())))
      (dtls-transcript-reset conn)
      (dtls-transcript-append conn (dtls-ready-message-canonical msg))
      (dtls-server-send-flight conn group record-seq)
      conn)))

(defun dtls-server-send-flight (conn group record-seq)
  (let* ((ctx (dtls-connection-context conn))
         (chain (dtls-context-certificate-chain ctx))
         (key-plist (dtls-context-private-key-plist ctx))
         (key-x (dtls-ecdsa-private-key-x key-plist))
         (entries nil))
    (unless (and chain key-x)
      (dtls-abort conn "DTLS server requires an ECDSA certificate and private key"
                  +dtls-alert-handshake-failure+))
    (let* ((server-random (cl-ssl.crypto:generate-random-bytes 32))
           (hello-body (dtls-encode-server-hello-body
                        server-random
                        :use-ems (dtls-connection-extended-master-secret-p conn)
                        :srtp-profile (dtls-connection-negotiated-srtp-profile conn)
                        :srtp-mki (dtls-connection-negotiated-srtp-mki conn)
                        :renegotiation-info t
                        :ec-point-formats t)))
      (setf (dtls-connection-server-random conn) server-random
            (dtls-connection-negotiated-cipher-suite conn)
            +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+)
      (setf entries
            (append entries
                    (list (dtls-make-handshake-entry
                           conn +handshake-server-hello+ hello-body 0
                           +dtls-version-1-2+)))))
    ;; Certificate.
    (setf entries
          (append entries
                  (list (dtls-make-handshake-entry
                         conn +handshake-certificate+
                         (dtls-encode-certificate-body chain) 0
                         +dtls-version-1-2+))))
    ;; Ephemeral ECDH key and signed ServerKeyExchange.
    (multiple-value-bind (priv pub) (cl-ssl.crypto:ecdh-generate-key group)
      (setf (dtls-connection-server-group conn) group
            (dtls-connection-server-ephemeral-private conn) priv
            (dtls-connection-server-ephemeral-public conn) pub)
      (let* ((params (dtls-build-ecdh-params group pub))
             (ske-body (cl-ssl.crypto:make-signed-server-key-exchange
                        key-plist
                        (dtls-connection-client-random conn)
                        (dtls-connection-server-random conn)
                        params)))
        (setf entries
              (append entries
                      (list (dtls-make-handshake-entry
                             conn +handshake-server-key-exchange+ ske-body 0
                             +dtls-version-1-2+))))))
    ;; CertificateRequest.
    (when (dtls-connection-request-client-certificate conn)
      (setf (dtls-connection-client-cert-requested-p conn) t)
      (setf entries
            (append entries
                    (list (dtls-make-handshake-entry
                           conn +dtls-handshake-certificate-request+
                           (dtls-encode-certificate-request-body) 0
                           +dtls-version-1-2+)))))
    ;; ServerHelloDone.
    (setf entries
          (append entries
                  (list (dtls-make-handshake-entry
                         conn +handshake-server-hello-done+ #() 0
                         +dtls-version-1-2+))))
    (setf (dtls-connection-server-flight-sent-p conn) t)
    (dtls-send-new-flight conn entries :first-record-seq record-seq))
  conn)

(defun dtls-handle-client-certificate (conn msg)
  (unless (dtls-connection-server-flight-sent-p conn)
    (dtls-abort conn "DTLS client Certificate before server flight"
                +dtls-alert-unexpected-message+))
  (let* ((body (dtls-ready-message-body msg))
         (ders (dtls-decode-certificate-body body)))
    (when (and (null ders) (not (equalp body #(0 0 0))))
      (dtls-abort conn "Malformed DTLS client Certificate"
                  +dtls-alert-decode-error+))
    (cond
      ((null ders)
       (setf (dtls-connection-client-cert-empty-p conn) t
             (dtls-connection-client-cert-received-p conn) t)
       (when (member (tls-context-verify-mode (dtls-connection-context conn))
                     '(:peer :fail-if-no-peer-cert))
         (dtls-abort conn "Client did not provide a certificate"
                     +dtls-alert-certificate-unknown+)))
      (t
       (let ((certs (dtls-parse-certificate-list ders)))
         (unless certs
           (dtls-abort conn "Invalid client certificate" +dtls-alert-bad-certificate+))
         (let ((leaf (first certs)))
           (dtls-verify-peer-certificate conn certs leaf)
           (setf (dtls-connection-peer-certificate conn) (first ders)
                 (dtls-connection-peer-certificate-chain conn) ders
                 (dtls-connection-peer-certificate-object conn) leaf
                 (dtls-connection-peer-public-key conn)
                 (dtls-certificate-public-key leaf)
                 (dtls-connection-client-cert-received-p conn) t)))))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg)))
  conn)

(defun dtls-handle-client-key-exchange (conn msg)
  (unless (dtls-connection-server-flight-sent-p conn)
    (dtls-abort conn "DTLS ClientKeyExchange before server flight"
                +dtls-alert-unexpected-message+))
  (let ((pub (dtls-decode-client-key-exchange-body (dtls-ready-message-body msg)))
        (group (dtls-connection-server-group conn))
        (priv (dtls-connection-server-ephemeral-private conn)))
    (unless (and pub priv group)
      (dtls-abort conn "Malformed DTLS ClientKeyExchange"
                  +dtls-alert-decode-error+))
    (unless (= (length pub) (dtls-group-public-length group))
      (dtls-abort conn "DTLS ClientKeyExchange public key has wrong length"
                  +dtls-alert-illegal-parameter+))
    (let ((shared (handler-case
                      (cl-ssl.crypto:ecdh-agree priv pub group)
                    (error (e)
                      (dtls-abort conn
                                  (format nil "DTLS ECDH key agreement failed: ~A" e)
                                  +dtls-alert-illegal-parameter+)))))
      (setf (dtls-connection-shared-secret conn) shared))
    ;; CKE is part of the EMS session hash.
    (dtls-transcript-append conn (dtls-ready-message-canonical msg))
    (dtls-install-epoch1-keys conn (dtls-connection-shared-secret conn))
    (setf (dtls-connection-client-cke-received-p conn) t))
  conn)

(defun dtls-handle-client-certificate-verify (conn msg)
  (unless (and (dtls-connection-client-cert-received-p conn)
               (not (dtls-connection-client-cert-empty-p conn))
               (dtls-connection-peer-public-key conn))
    (dtls-abort conn "DTLS client CertificateVerify without a client certificate"
                +dtls-alert-unexpected-message+))
  (let* ((body (dtls-ready-message-body msg))
         (parsed (dtls-decode-certificate-verify-body body)))
    (unless parsed
      (dtls-abort conn "Malformed DTLS CertificateVerify"
                  +dtls-alert-decode-error+))
    (unless (= (getf parsed :algorithm) #x0403)
      (dtls-abort conn
                  (format nil "Unsupported DTLS CertificateVerify algorithm #x~4,'0X"
                          (getf parsed :algorithm))
                  +dtls-alert-illegal-parameter+))
    (multiple-value-bind (r s)
        (cl-ssl.crypto:decode-ecdsa-signature (getf parsed :signature))
      (unless (and r s
                   (cl-ssl.crypto:verify-ecdsa
                    (dtls-connection-peer-public-key conn)
                    (dtls-transcript-bytes conn)
                    r s))
        (dtls-abort conn "DTLS client CertificateVerify verification failed"
                    +dtls-alert-decrypt-error+)))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg))
    (setf (dtls-connection-client-cv-received-p conn) t))
  conn)

(defun dtls-handle-client-finished (conn msg)
  (unless (and (dtls-connection-keys-derived-p conn)
               (dtls-connection-peer-ccs-received-p conn))
    (dtls-abort conn "DTLS client Finished before keys or ChangeCipherSpec"
                +dtls-alert-unexpected-message+))
  (let ((body (dtls-ready-message-body msg)))
    (unless (= (length body) 12)
      (dtls-abort conn "Malformed DTLS client Finished" +dtls-alert-decode-error+))
    (let ((expected (cl-ssl.crypto:tls-prf
                     (dtls-connection-master-secret conn)
                     "client finished"
                     (cl-ssl.crypto:sha256 (dtls-transcript-bytes conn))
                     12 :sha256)))
      (unless (cl-ssl.crypto::constant-time-equalp body expected)
        (dtls-abort conn "DTLS client Finished verification failed"
                    +dtls-alert-decrypt-error+)))
    (dtls-transcript-append conn (dtls-ready-message-canonical msg))
    (setf (dtls-connection-client-finished-received-p conn) t)
    ;; Server final flight: ChangeCipherSpec then encrypted Finished.
    (let* ((entries (list (dtls-make-ccs-entry +dtls-version-1-2+)))
           (verify-data (cl-ssl.crypto:tls-prf
                         (dtls-connection-master-secret conn)
                         "server finished"
                         (cl-ssl.crypto:sha256 (dtls-transcript-bytes conn))
                         12 :sha256))
           (finished-entry (dtls-make-handshake-entry
                            conn +handshake-finished+ verify-data 1
                            +dtls-version-1-2+)))
      (setf entries (append entries (list finished-entry)))
      (setf (dtls-connection-last-flight conn) entries)
      (dtls-encode-flight conn entries)
      (setf (dtls-connection-write-ccs-sent-p conn) t)
      (dtls-mark-connected conn)))
  conn)

;;; Record processing.

(defun dtls-plaintext-record-valid-p (content-type plaintext)
  "Validate an unauthenticated epoch-0 record before its sequence number is
recorded in the replay window.  A forged or truncated plaintext record must
not poison the replay window for a real record that follows."
  (case content-type
    (#.+dtls-content-handshake+
     (let ((pos 0)
           (end (length plaintext)))
       (when (zerop end)
         (return-from dtls-plaintext-record-valid-p nil))
       (loop while (< pos end)
             do (let ((hdr (dtls-parse-handshake-header plaintext pos)))
                  (unless hdr
                    (return-from dtls-plaintext-record-valid-p nil))
                  (setf pos (+ pos +dtls-handshake-header-size+
                               (getf hdr :fragment-length))))
             finally (return (= pos end)))))
    (#.+dtls-content-change-cipher-spec+
     (and (= (length plaintext) 1) (= (aref plaintext 0) 1)))
    (#.+dtls-content-alert+
     (>= (length plaintext) 2))
    (otherwise nil)))

(defun dtls-process-record (conn record &key allow-queue)
  (let* ((epoch (dtls-record-epoch record))
         (content-type (dtls-record-type record))
         (state (dtls-connection-epoch-state conn epoch)))
    (when (or (null state)
              (not (member content-type
                           (list +dtls-content-change-cipher-spec+
                                 +dtls-content-alert+
                                 +dtls-content-handshake+
                                 +dtls-content-application-data+))))
      (return-from dtls-process-record :dropped))
    ;; Encrypted record before we have derived epoch 1 keys: keep it briefly
    ;; so reordering across the handshake flight does not lose it.
    (when (and (= epoch 1)
               (null (dtls-epoch-state-read-key state)))
      (if allow-queue
          (progn (dtls-queue-pending-epoch1 conn record)
                 (return-from dtls-process-record :queued))
          (return-from dtls-process-record :dropped)))
    (let ((window (dtls-epoch-state-read-replay state))
          (seq (dtls-record-seq record)))
      (unless (eq (dtls-replay-status window seq) :new)
        (return-from dtls-process-record :duplicate))
      (let ((plaintext (dtls-decrypt-record state epoch record)))
        (unless plaintext
          (return-from dtls-process-record :dropped))
        (when (and (= epoch 0)
                   (not (dtls-plaintext-record-valid-p content-type plaintext)))
          (return-from dtls-process-record :dropped))
        (dtls-replay-accept window seq)
        (dtls-dispatch-record conn content-type epoch plaintext seq)
        :ok))))

(defun dtls-dispatch-record (conn content-type epoch plaintext record-seq)
  (declare (ignore epoch))
  (case content-type
    (#.+dtls-content-handshake+
     (dtls-handle-handshake-fragments conn plaintext record-seq)
     (dtls-process-ready conn))
    (#.+dtls-content-change-cipher-spec+
     (when (and (= (length plaintext) 1) (= (aref plaintext 0) 1))
       (setf (dtls-connection-peer-ccs-received-p conn) t)
       (dtls-process-ready conn)))
    (#.+dtls-content-alert+
     (when (>= (length plaintext) 2)
       (let ((level (aref plaintext 0))
             (description (aref plaintext 1)))
         (cond
           ((= description +dtls-alert-close-notify+)
            (setf (dtls-connection-peer-close-notify-p conn) t)
            (when (eq (dtls-connection-state conn) :connected)
              (ignore-errors
                (dtls-send-alert conn 1 +dtls-alert-close-notify+)))
            (setf (dtls-connection-state conn) :closed
                  (dtls-connection-flight-deadline conn) nil))
           ((= level 2)
            (dtls-abort conn
                        (format nil "DTLS peer sent fatal alert ~A" description)
                        +dtls-alert-handshake-failure+))))))
    (#.+dtls-content-application-data+
     (cond
       ((eq (dtls-connection-state conn) :connected)
        (let ((callback (dtls-connection-on-data-callback conn)))
          (when callback
            (funcall callback (copy-seq plaintext)))))
       ((member (dtls-connection-state conn) '(:handshaking :new))
        ;; Application data may overtake the server's Finished.  Keep a
        ;; bounded amount and deliver it as soon as the handshake completes.
        (let ((bytes (length plaintext)))
          (when (and (< (length (dtls-connection-pending-app-data conn)) 32)
                     (<= (+ (dtls-connection-pending-app-bytes conn) bytes)
                         (* 256 1024)))
            (setf (dtls-connection-pending-app-data conn)
                  (append (dtls-connection-pending-app-data conn)
                          (list (copy-seq plaintext)))
                  (dtls-connection-pending-app-bytes conn)
                  (+ (dtls-connection-pending-app-bytes conn) bytes))))))))
  conn)

(defun dtls-process-pending-epoch1 (conn)
  (when (and (dtls-epoch-state-read-key (dtls-connection-epoch1 conn))
             (dtls-connection-pending-epoch1 conn))
    (let ((pending (dtls-connection-pending-epoch1 conn)))
      (setf (dtls-connection-pending-epoch1 conn) nil
            (dtls-connection-pending-epoch1-bytes conn) 0)
      (dolist (record pending)
        (unless (member (dtls-connection-state conn) '(:failed :closed))
          (dtls-process-record conn record :allow-queue nil)))))
  conn)

(defun dtls-handle-duplicate (conn)
  (when (dtls-connection-duplicate-detected-p conn)
    (setf (dtls-connection-duplicate-detected-p conn) nil)
    (let ((state (dtls-connection-state conn))
          (role (dtls-connection-role conn)))
      (cond
        ((eq state :handshaking)
         (dtls-resend-last-flight conn))
        ((and (eq state :connected) (eq role :server))
         ;; A client retransmitting its Finished means our final flight was
         ;; lost; answer with a fresh copy (new record sequence numbers).
         (dtls-resend-last-flight conn)))))
  conn)

;;; Public API.

(defun make-dtls-connection (&key role context send on-data
                                  (retransmit-timeout 1.0)
                                  (max-retransmit-timeout 60.0)
                                  (max-retransmits 8)
                                  (groups '(:x25519 :secp256r1))
                                  (request-client-certificate t)
                                  srtp-profiles srtp-mki
                                  (cookie-exchange t)
                                  (max-fragment-size 1024)
                                  (max-datagram-size 1200))
  "Create a DTLS 1.2 connection.  ROLE is :CLIENT or :SERVER.  CONTEXT is
a TLS context from MAKE-TLS-CONTEXT.  SEND is called with each outgoing
datagram; ON-DATA is called with each application record's plaintext.
No socket is owned or opened by this function."
  (let ((role (or role :client))
        (context (or context (error 'tls-error :message "DTLS requires a :CONTEXT"))))
    (unless (member role '(:client :server))
      (error 'tls-error :message (format nil "Invalid DTLS role ~A" role)))
    (unless (tls-context-p context)
      (error 'tls-error :message "DTLS :CONTEXT must be a TLS context"))
    (unless (and (realp retransmit-timeout) (>= retransmit-timeout 0))
      (error 'tls-error :message "DTLS retransmit-timeout must be non-negative"))
    (unless (and (realp max-retransmit-timeout)
                 (>= max-retransmit-timeout retransmit-timeout))
      (error 'tls-error
             :message "DTLS max-retransmit-timeout must be >= retransmit-timeout"))
    (unless (and (integerp max-retransmits) (>= max-retransmits 0))
      (error 'tls-error :message "DTLS max-retransmits must be a non-negative integer"))
    (unless (and (integerp max-fragment-size) (plusp max-fragment-size))
      (error 'tls-error :message "DTLS max-fragment-size must be positive"))
    (unless (and (integerp max-datagram-size) (>= max-datagram-size 64))
      (error 'tls-error :message "DTLS max-datagram-size must be at least 64"))
    (let* ((send-fn (when send (coerce send 'function)))
           (on-data-fn (when on-data (coerce on-data 'function)))
           (mki (%dtls-octets (or srtp-mki #())))
           (profiles (dtls-normalize-srtp-profiles srtp-profiles)))
      (when (> (length mki) 255)
        (error 'tls-error :message "DTLS SRTP MKI is longer than 255 octets"))
      (%make-dtls-connection-object
       :role role
       :context context
       :send-callback send-fn
       :on-data-callback on-data-fn
       :retransmit-timeout (float retransmit-timeout 1.0d0)
       :max-retransmit-timeout (float max-retransmit-timeout 1.0d0)
       :current-retransmit-timeout (float retransmit-timeout 1.0d0)
       :max-retransmits max-retransmits
       :groups (dtls-normalize-groups groups)
       :request-client-certificate (and request-client-certificate t)
       :srtp-profiles profiles
       :srtp-mki mki
       :cookie-exchange (and cookie-exchange t)
       :max-fragment-size max-fragment-size
       :max-datagram-size max-datagram-size
       :transcript (make-array 0 :element-type '(unsigned-byte 8)
                                 :adjustable t :fill-pointer 0)
       :epoch0 (make-dtls-epoch-state)
       :epoch1 (make-dtls-epoch-state)
       :reassembly (make-hash-table :test 'eql)
       :ready (make-hash-table :test 'eql)))))

(defun dtls-start (conn)
  "Start the DTLS handshake.  For a client this sends the initial
ClientHello; a server waits for the peer's ClientHello."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (when (eq (dtls-connection-state conn) :new)
    (setf (dtls-connection-state conn) :handshaking)
    (when (eq (dtls-connection-role conn) :client)
      (let* ((ctx (dtls-connection-context conn))
             (random (cl-ssl.crypto:generate-random-bytes 32))
             (body (dtls-encode-client-hello-body
                    random #() (dtls-connection-groups conn)
                    :use-ems t
                    :srtp-profiles (dtls-connection-srtp-profiles conn)
                    :srtp-mki (dtls-connection-srtp-mki conn)
                    :hostname (tls-context-hostname ctx))))
        (setf (dtls-connection-client-random conn) random
              (dtls-connection-client-hello-sent-p conn) t)
        (let ((entry (dtls-make-handshake-entry
                      conn +handshake-client-hello+ body 0
                      +dtls-version-1-0+)))
          (dtls-send-new-flight conn (list entry))))))
  conn)

(defun dtls-receive (conn datagram)
  "Process one received UDP datagram.  Malformed records and forged
encrypted records are silently dropped; a protocol failure marks the
connection failed with a descriptive error."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (when (member (dtls-connection-state conn) '(:failed :closed))
    (return-from dtls-receive (dtls-connection-state conn)))
  (handler-case
      (let ((records (dtls-parse-datagram (%dtls-octets datagram))))
        (unless records
          (return-from dtls-receive :ignored))
        (dolist (record records)
          (unless (member (dtls-connection-state conn) '(:failed :closed))
            (dtls-process-record conn record :allow-queue t)
            (dtls-process-ready conn)
            (dtls-handle-duplicate conn)))
        (unless (member (dtls-connection-state conn) '(:failed :closed))
          (dtls-process-pending-epoch1 conn)
          (dtls-process-ready conn)
          (dtls-handle-duplicate conn))
        (dtls-connection-state conn))
    (dtls-abort (c)
      (dtls-fail conn (dtls-abort-message c)
                 :alert (dtls-abort-alert c)
                 :condition (make-condition 'tls-handshake-error
                                            :message (dtls-abort-message c)))
      (dtls-connection-state conn))
    (error (e)
      (dtls-fail conn (format nil "~A" e)
                 :condition (if (typep e 'tls-error)
                                e
                                (make-condition 'tls-handshake-error
                                                :message (format nil "~A" e))))
      (dtls-connection-state conn))))

(defun dtls-send (conn data)
  "Encrypt and send DATA as one DTLS application-data record in one
datagram.  One call produces exactly one :ON-DATA call on the peer."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (unless (eq (dtls-connection-state conn) :connected)
    (error 'tls-error :message "DTLS connection is not established"))
  (let* ((bytes (%dtls-octets data))
         (length (length bytes)))
    (when (> length +dtls-max-plaintext+)
      (error 'tls-error :message "DTLS application data record is too large"))
    (multiple-value-bind (record)
        (dtls-encode-record (dtls-connection-epoch1 conn) 1
                            +dtls-content-application-data+ bytes
                            :version +dtls-version-1-2+)
      (dtls-send-datagram conn record))
    length))

(defun dtls-timeout (conn)
  "Seconds until the next retransmission timer expires, or NIL if no
handshake retransmission timer is pending."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (let ((deadline (dtls-connection-flight-deadline conn)))
    (when deadline
      (max 0.0d0 (- deadline (dtls-now))))))

(defun dtls-handle-timeout (conn)
  "Handle an expired retransmission timer.  Returns :RETRANSMITTED,
:FAILED or NIL when nothing was due."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (let ((deadline (dtls-connection-flight-deadline conn)))
    (when (and deadline (<= deadline (dtls-now)))
      (if (>= (dtls-connection-retransmit-count conn)
              (dtls-connection-max-retransmits conn))
          (progn
            (dtls-fail conn
                       (format nil "DTLS handshake timed out after ~D retransmissions"
                               (dtls-connection-retransmit-count conn))
                       :condition (make-condition
                                   'tls-handshake-error
                                   :message
                                   (format nil "DTLS handshake timed out after ~D retransmissions"
                                           (dtls-connection-retransmit-count conn))))
            :failed)
          (progn
            (incf (dtls-connection-retransmit-count conn))
            (let ((timeout (min (dtls-connection-max-retransmit-timeout conn)
                                (* 2 (dtls-connection-current-retransmit-timeout conn)))))
              (setf (dtls-connection-current-retransmit-timeout conn) timeout))
            (dtls-resend-last-flight conn)
            (setf (dtls-connection-flight-deadline conn)
                  (+ (dtls-now)
                     (dtls-connection-current-retransmit-timeout conn)))
            :retransmitted)))))

(defun dtls-close (conn)
  "Send a close_notify alert (when possible) and close CONN."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (unless (member (dtls-connection-state conn) '(:closed :failed))
    (ignore-errors
      (dtls-send-alert conn 1 +dtls-alert-close-notify+))
    (setf (dtls-connection-state conn) :closed
          (dtls-connection-flight-deadline conn) nil
          (dtls-connection-last-flight conn) nil))
  conn)

(defun dtls-export-keys (conn label length &optional context)
  "RFC 5705 exporter over the DTLS master secret.  CONTEXT is NIL for no
context (used by EXTRACTOR-dtls_srtp), or an octet vector/string."
  (unless (dtls-connection-p conn)
    (error 'tls-error :message "Not a DTLS connection"))
  (unless (and (integerp length) (>= length 0))
    (error 'tls-error :message "DTLS exporter length must be a non-negative integer"))
  (unless (dtls-connection-master-secret conn)
    (error 'tls-error :message "DTLS connection has no master secret yet"))
  (let* ((label-bytes (%dtls-octets label))
         (base-seed (%dtls-concat (dtls-connection-client-random conn)
                                  (dtls-connection-server-random conn)))
         (seed (if context
                   (let* ((ctx-bytes (%dtls-octets context))
                          (len (length ctx-bytes)))
                     (when (> len #xFFFF)
                       (error 'tls-error
                              :message "DTLS exporter context is too long"))
                     (let ((prefix (make-array 2 :element-type '(unsigned-byte 8))))
                       (%dtls-put-u16 prefix 0 len)
                       (%dtls-concat base-seed prefix ctx-bytes)))
                   base-seed)))
    (cl-ssl.crypto:p-hash (dtls-connection-master-secret conn)
                          (%dtls-concat label-bytes seed)
                          length :sha256)))

;;; Predicates and accessors.

(defun dtls-connected-p (conn)
  (and (dtls-connection-p conn)
       (eq (dtls-connection-state conn) :connected)))

(defun dtls-closed-p (conn)
  (and (dtls-connection-p conn)
       (member (dtls-connection-state conn) '(:closing :closed))))

(defun dtls-failed-p (conn)
  (and (dtls-connection-p conn)
       (eq (dtls-connection-state conn) :failed)))

(defun dtls-peer-certificate (conn)
  (and (dtls-connection-p conn)
       (dtls-connection-peer-certificate conn)))

(defun dtls-peer-certificate-chain (conn)
  (and (dtls-connection-p conn)
       (dtls-connection-peer-certificate-chain conn)))

(defun dtls-negotiated-cipher-suite (conn)
  (and (dtls-connection-p conn)
       (dtls-connection-negotiated-cipher-suite conn)))

(defun dtls-negotiated-srtp-profile (conn)
  (and (dtls-connection-p conn)
       (dtls-connection-negotiated-srtp-profile conn)))

(defun dtls-negotiated-srtp-mki (conn)
  (and (dtls-connection-p conn)
       (dtls-connection-negotiated-srtp-mki conn)))

(defun dtls-extended-master-secret-p (conn)
  (and (dtls-connection-p conn)
       (not (null (dtls-connection-extended-master-secret-p conn)))))
