(in-package #:cl-ssl-lisp-tests)

;;; DTLS 1.2 tests (RFC 6347) over in-memory datagram queues.
;;; No sockets: every outgoing datagram is captured by the test and
;;; delivered to the peer when the test chooses.

(defun dtls-cert-file (name)
  (merge-pathnames name
                   (merge-pathnames "tests/certs/"
                                    (asdf:system-source-directory :cl-ssl-lisp))))

(defun dtls-test-server-context (&key verify)
  (cl-ssl:make-tls-context
   :certificate (dtls-cert-file "dtls-server-cert.pem")
   :private-key (dtls-cert-file "dtls-server-key.pem")
   :verify-mode verify
   :ca-certificates (when verify
                      (dtls-cert-file "dtls-client-cert.pem"))))

(defun dtls-test-client-context (&key verify hostname cert)
  (cl-ssl:make-tls-context
   :certificate (when cert (dtls-cert-file "dtls-client-cert.pem"))
   :private-key (when cert (dtls-cert-file "dtls-client-key.pem"))
   :verify-mode verify
   :hostname hostname
   :ca-certificates (when verify
                      (dtls-cert-file "dtls-server-cert.pem"))))

(defstruct dtls-pair
  client
  server
  c2s
  s2c
  c2s-all
  s2c-all
  client-data
  server-data)

(defun dtls-pair-enqueue (pair queue-slot all-slot datagram)
  (let ((copy (copy-seq datagram)))
    (setf (slot-value pair queue-slot)
          (append (slot-value pair queue-slot) (list copy))))
  (when all-slot
    (setf (slot-value pair all-slot)
          (append (slot-value pair all-slot) (list (copy-seq datagram)))))
  datagram)

(defun dtls-dequeue (pair queue-slot)
  (let ((queue (slot-value pair queue-slot)))
    (when queue
      (setf (slot-value pair queue-slot) (cdr queue))
      (car queue))))

(defun dtls-make-pair (&key
                         (cookie t)
                         (client-cookie cookie)
                         (mutual nil)
                         (client-cert mutual)
                         (request-cert mutual)
                         (server-verify (if mutual :peer :none))
                         (client-verify :none)
                         (hostname nil)
                         (groups '(:x25519 :secp256r1))
                         (srtp-profiles nil)
                         (srtp-mki nil)
                         (server-srtp-profiles srtp-profiles)
                         (server-srtp-mki nil)
                         (max-fragment-size 1024)
                         (max-datagram-size 1200)
                         (retransmit-timeout 1.0)
                         (max-retransmit-timeout 60.0)
                         (max-retransmits 8))
  (let* ((pair (make-dtls-pair))
         (client-ctx (dtls-test-client-context
                      :verify client-verify :hostname hostname :cert client-cert))
         (server-ctx (dtls-test-server-context :verify server-verify))
         (client (cl-ssl:make-dtls-connection
                  :role :client
                  :context client-ctx
                  :send (lambda (d)
                          (dtls-pair-enqueue pair 'c2s 'c2s-all d))
                  :on-data (lambda (d)
                             (setf (dtls-pair-client-data pair)
                                   (append (dtls-pair-client-data pair)
                                           (list (copy-seq d)))))
                  :groups groups
                  :srtp-profiles srtp-profiles
                  :srtp-mki srtp-mki
                  :cookie-exchange client-cookie
                  :max-fragment-size max-fragment-size
                  :max-datagram-size max-datagram-size
                  :retransmit-timeout retransmit-timeout
                  :max-retransmit-timeout max-retransmit-timeout
                  :max-retransmits max-retransmits))
         (server (cl-ssl:make-dtls-connection
                  :role :server
                  :context server-ctx
                  :send (lambda (d)
                          (dtls-pair-enqueue pair 's2c 's2c-all d))
                  :on-data (lambda (d)
                             (setf (dtls-pair-server-data pair)
                                   (append (dtls-pair-server-data pair)
                                           (list (copy-seq d)))))
                  :groups groups
                  :srtp-profiles server-srtp-profiles
                  :srtp-mki server-srtp-mki
                  :request-client-certificate request-cert
                  :cookie-exchange cookie
                  :max-fragment-size max-fragment-size
                  :max-datagram-size max-datagram-size
                  :retransmit-timeout retransmit-timeout
                  :max-retransmit-timeout max-retransmit-timeout
                  :max-retransmits max-retransmits)))
    (setf (dtls-pair-client pair) client
          (dtls-pair-server pair) server)
    pair))

(defun dtls-pair-connected-p (pair)
  (and (cl-ssl:dtls-connected-p (dtls-pair-client pair))
       (cl-ssl:dtls-connected-p (dtls-pair-server pair))))

(defun dtls-pump (pair &key (max-steps 1000) (timeout 5.0))
  "Deliver queued datagrams oldest first until both queues are empty."
  (let ((steps 0)
        (start (get-internal-real-time)))
    (loop while (and (or (dtls-pair-c2s pair) (dtls-pair-s2c pair))
                     (< steps max-steps)
                     (< (- (get-internal-real-time) start)
                        (* timeout internal-time-units-per-second)))
          do (incf steps)
             (when (dtls-pair-c2s pair)
               (let ((d (dtls-dequeue pair 'c2s)))
                 (cl-ssl:dtls-receive (dtls-pair-server pair) d)))
             (when (dtls-pair-s2c pair)
               (let ((d (dtls-dequeue pair 's2c)))
                 (cl-ssl:dtls-receive (dtls-pair-client pair) d)))))
  pair)

(defun dtls-connect-pair (pair)
  (cl-ssl:dtls-start (dtls-pair-client pair))
  (cl-ssl:dtls-start (dtls-pair-server pair))
  (dtls-pump pair)
  pair)

(defun dtls-deliver-direction (pair direction)
  "Deliver every queued datagram in one direction only."
  (ecase direction
    (:c2s
     (loop for d = (dtls-dequeue pair 'c2s)
           while d
           do (cl-ssl:dtls-receive (dtls-pair-server pair) d)))
    (:s2c
     (loop for d = (dtls-dequeue pair 's2c)
           while d
           do (cl-ssl:dtls-receive (dtls-pair-client pair) d))))
  pair)

(defun dtls-bytes (&rest ints)
  (make-array (length ints) :element-type '(unsigned-byte 8)
              :initial-contents ints))

(defun dtls-ascii (string)
  (let ((out (make-array (length string) :element-type '(unsigned-byte 8))))
    (loop for c across string
          for i from 0
          do (setf (aref out i) (char-code c)))
    out))

(defun dtls-raw-record (record)
  "Re-encode a parsed DTLS record exactly as it was on the wire."
  (let* ((payload (cl-ssl::dtls-record-payload record))
         (out (make-array (+ 13 (length payload))
                          :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (cl-ssl::dtls-record-type record))
    (cl-ssl::%dtls-put-u16 out 1 (cl-ssl::dtls-record-version record))
    (cl-ssl::%dtls-put-u16 out 3 (cl-ssl::dtls-record-epoch record))
    (cl-ssl::%dtls-put-u48 out 5 (cl-ssl::dtls-record-seq record))
    (cl-ssl::%dtls-put-u16 out 11 (length payload))
    (replace out payload :start1 13)
    out))

(defun dtls-mutate-handshake-message (datagram msg-type)
  "Flip one bit in the last byte of the epoch-0 handshake message of
MSG-TYPE inside DATAGRAM.  Returns the new datagram or NIL when absent."
  (let ((records (cl-ssl::dtls-parse-datagram datagram))
        (changed nil)
        (out (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0)))
    (when records
      (dolist (record records)
        (let* ((payload (copy-seq (cl-ssl::dtls-record-payload record)))
               (mutated nil))
          (when (and (= (cl-ssl::dtls-record-type record) 22)
                     (= (cl-ssl::dtls-record-epoch record) 0)
                     (>= (length payload) 12)
                     (= (aref payload 0) msg-type))
            (setf (aref payload (1- (length payload)))
                  (logxor (aref payload (1- (length payload))) 1)
                  mutated t
                  changed t))
          (if mutated
              (let* ((new-record (cl-ssl::make-dtls-record
                                  :type (cl-ssl::dtls-record-type record)
                                  :version (cl-ssl::dtls-record-version record)
                                  :epoch (cl-ssl::dtls-record-epoch record)
                                  :seq (cl-ssl::dtls-record-seq record)
                                  :payload payload))
                     (raw (dtls-raw-record new-record)))
                (loop for b across raw do (vector-push-extend b out)))
              (let ((raw (dtls-raw-record record)))
                (loop for b across raw do (vector-push-extend b out))))))
      (when changed (copy-seq out)))))

(defun dtls-handshake-fragments (datagrams)
  (let ((fragments nil))
    (dolist (datagram datagrams)
      (dolist (record (cl-ssl::dtls-parse-datagram datagram))
        (when (and (= (cl-ssl::dtls-record-type record) 22)
                   (= (cl-ssl::dtls-record-epoch record) 0))
          (let ((header (cl-ssl::dtls-parse-handshake-header
                         (cl-ssl::dtls-record-payload record) 0)))
            (when header (push header fragments))))))
    (nreverse fragments)))

(defun dtls-record-counts (datagrams)
  (mapcar (lambda (d) (length (cl-ssl::dtls-parse-datagram d))) datagrams))

(defun dtls-msg-type-in-datagram-p (datagram msg-type)
  (some (lambda (record)
          (and (= (cl-ssl::dtls-record-type record) 22)
               (let ((payload (cl-ssl::dtls-record-payload record)))
                 (and (>= (length payload) 1)
                      (= (aref payload 0) msg-type)))))
        (cl-ssl::dtls-parse-datagram datagram)))

(defun dtls-next-lcg (state)
  (mod (+ (* state 1103515245) 12345) 2147483648))

(defun dtls-seeded-impairment-pump (pair seed)
  "Pump PAIR while randomly losing, duplicating, delaying and corrupting
datagrams using a deterministic LCG seeded by SEED.  Returns :connected,
:failed or :timeout."
  (let* ((state (mod (+ (* seed 7919) 12345) 2147483648))
         (pending nil) ; list of (deliver-time direction datagram)
         (start (get-internal-real-time))
         (limit (* 5 internal-time-units-per-second))
         (now-fn (lambda ()
                   (/ (get-internal-real-time)
                      (float internal-time-units-per-second))))
         (next-rand (lambda ()
                      (setf state (dtls-next-lcg state))
                      (/ state 2147483648.0)))
         (result nil))
    (labels ((queue-outgoing ()
               (flet ((drain (slot direction)
                        (loop for d = (dtls-dequeue pair slot)
                              while d
                              do (let ((r (funcall next-rand)))
                                   ;; 20% loss, 10% corruption, 15% duplicate,
                                   ;; 30% delayed (reordering).
                                   (unless (< r 0.20)
                                     (let* ((corrupt (< (funcall next-rand) 0.10))
                                            (copy (copy-seq d))
                                            (delay (if (< (funcall next-rand) 0.30)
                                                       (* 0.02 (funcall next-rand))
                                                       0.0))
                                            (deliver (+ (funcall now-fn) delay)))
                                       (when (and corrupt (> (length copy) 0))
                                         ;; Corruption of an epoch-0 record is
                                         ;; made a length corruption so the
                                         ;; datagram is dropped as malformed
                                         ;; rather than poisoning handshake
                                         ;; state.  Epoch-1 corruption hits
                                         ;; the AEAD tag and is dropped by the
                                         ;; authentication check.
                                         (let ((records
                                                 (cl-ssl::dtls-parse-datagram copy)))
                                           (if (and records
                                                    (= (cl-ssl::dtls-record-epoch
                                                        (first records))
                                                       0))
                                               (let ((len-pos (if (> (length copy) 13)
                                                                  11
                                                                  (1- (length copy)))))
                                                 (setf (aref copy len-pos)
                                                       (logxor (aref copy len-pos) #x80)))
                                               (setf (aref copy (1- (length copy)))
                                                     (logxor (aref copy (1- (length copy)))
                                                             1)))))
                                       (push (list deliver direction copy) pending)
                                       (when (< (funcall next-rand) 0.15)
                                         (push (list (+ deliver 0.005) direction
                                                     (copy-seq copy))
                                               pending))))))))
                 (drain 'c2s :c2s)
                 (drain 's2c :s2c)))
             (deliver-due ()
               (let ((now (funcall now-fn)))
                 (dolist (entry pending)
                   (when (and entry (<= (first entry) now))
                     (setf (first entry) nil)
                     (let ((direction (second entry))
                           (datagram (third entry)))
                       (if (eq direction :c2s)
                           (cl-ssl:dtls-receive (dtls-pair-server pair) datagram)
                           (cl-ssl:dtls-receive (dtls-pair-client pair) datagram))))))
               (setf pending (delete nil pending :key #'first)))
             (handle-timers ()
               (dolist (conn (list (dtls-pair-client pair)
                                   (dtls-pair-server pair)))
                 (let ((timeout (cl-ssl:dtls-timeout conn)))
                   (when (and timeout (<= timeout 0))
                     (cl-ssl:dtls-handle-timeout conn))))))
      (loop while (and (not result)
                       (< (- (get-internal-real-time) start) limit))
            do (queue-outgoing)
               (deliver-due)
               (handle-timers)
               (cond
                 ((dtls-pair-connected-p pair) (setf result :connected))
                 ((or (cl-ssl:dtls-failed-p (dtls-pair-client pair))
                      (cl-ssl:dtls-failed-p (dtls-pair-server pair)))
                  (setf result :failed))
                 (t (sleep 0.002))))
      (or result :timeout))))

(defun run-dtls-tests (check)
  (funcall check "DTLS 1.2 handshake, application data and borders"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (and (dtls-pair-connected-p pair)
             (= (cl-ssl:dtls-negotiated-cipher-suite client) #xC02B)
             (= (cl-ssl:dtls-negotiated-cipher-suite server) #xC02B)
             (> (length (cl-ssl:dtls-peer-certificate client)) 0)
             (null (cl-ssl:dtls-peer-certificate server))
             (cl-ssl:dtls-extended-master-secret-p client)
             (cl-ssl:dtls-extended-master-secret-p server)
             (null (cl-ssl:dtls-timeout client))
             (null (cl-ssl:dtls-timeout server))
             (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp" 60)
                     (cl-ssl:dtls-export-keys server "EXTRACTOR-dtls_srtp" 60))
             (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp" 56)
                     (cl-ssl:dtls-export-keys server "EXTRACTOR-dtls_srtp" 56))
             ;; Each DTLS-SEND is one record, one datagram and one callback.
             (progn
               (let ((before (length (dtls-pair-c2s-all pair))))
                 (cl-ssl:dtls-send client (dtls-bytes 1 2 3))
                 (cl-ssl:dtls-send client (dtls-bytes))
                 (cl-ssl:dtls-send client (dtls-bytes 9 8 7 6))
                 (dtls-pump pair)
                 (and (equalp (dtls-pair-server-data pair)
                              (list (dtls-bytes 1 2 3)
                                    (dtls-bytes)
                                    (dtls-bytes 9 8 7 6)))
                      (every (lambda (n) (= n 1))
                             (dtls-record-counts
                              (subseq (dtls-pair-c2s-all pair) before)))))
               (progn
                 (cl-ssl:dtls-send server (dtls-bytes 4 5))
                 (cl-ssl:dtls-send server (dtls-bytes 6))
                 (dtls-pump pair)
                 (equalp (dtls-pair-client-data pair)
                         (list (dtls-bytes 4 5)
                               (dtls-bytes 6)))))))))

  (funcall check "DTLS HelloVerifyRequest cookie exchange"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie t :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (and (dtls-pair-connected-p pair)
             ;; The server sent a HelloVerifyRequest and the client's second
             ;; ClientHello carried a non-empty cookie.
             (some (lambda (d) (dtls-msg-type-in-datagram-p d 3))
                   (dtls-pair-s2c-all pair))
             (some (lambda (d)
                     (some (lambda (record)
                             (and (= (cl-ssl::dtls-record-type record) 22)
                                  (let ((hdr (cl-ssl::dtls-parse-handshake-header
                                              (cl-ssl::dtls-record-payload record) 0)))
                                    (and hdr
                                         (= (getf hdr :type) 1)
                                         (> (length
                                             (getf (cl-ssl::dtls-decode-client-hello-body
                                                    (subseq (cl-ssl::dtls-record-payload record)
                                                            12))
                                                   :cookie))
                                            0)))))
                           (cl-ssl::dtls-parse-datagram d)))
                   (dtls-pair-c2s-all pair))
             ;; A client always accepts HelloVerifyRequest even when its own
             ;; cookie-exchange option is off.
             (let ((pair2 (dtls-make-pair :cookie t :client-cookie nil :mutual nil)))
               (dtls-connect-pair pair2)
               (dtls-pair-connected-p pair2))))))

  (funcall check "DTLS fragmented handshake messages and packed records"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil
                                   :max-fragment-size 20
                                   :max-datagram-size 300))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (let* ((c2s-frags (dtls-handshake-fragments (dtls-pair-c2s-all pair)))
               (s2c-frags (dtls-handshake-fragments (dtls-pair-s2c-all pair)))
               (all-datagrams (append (dtls-pair-c2s-all pair)
                                      (dtls-pair-s2c-all pair)))
               (record-counts (dtls-record-counts all-datagrams)))
          (and (dtls-pair-connected-p pair)
               (> (length (cl-ssl:dtls-peer-certificate client)) 0)
               ;; The Certificate message (type 11) was fragmented.
               (some (lambda (h) (and (= (getf h :type) 11)
                                      (> (getf h :offset) 0)))
                     s2c-frags)
               ;; ClientKeyExchange (type 16) was fragmented in the other
               ;; direction.
               (some (lambda (h) (and (= (getf h :type) 16)
                                      (> (getf h :offset) 0)))
                     c2s-frags)
               ;; Multiple records were packed into at least one datagram.
               (some (lambda (n) (> n 1)) record-counts)
               (progn
                 (cl-ssl:dtls-send client (dtls-bytes 1 2 3 4))
                 (cl-ssl:dtls-send server (dtls-bytes 5 6))
                 (dtls-pump pair)
                 (and (equalp (dtls-pair-server-data pair)
                              (list (dtls-bytes 1 2 3 4)))
                      (equalp (dtls-pair-client-data pair)
                              (list (dtls-bytes 5 6))))))))))

  (funcall check "DTLS out-of-order and duplicate handshake datagrams"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil
                                   :max-fragment-size 60
                                   :max-datagram-size 180))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair))
             (server-flight nil))
        (cl-ssl:dtls-start client)
        (cl-ssl:dtls-start server)
        ;; ClientHello to server; server replies with its flight.
        (let ((d (dtls-dequeue pair 'c2s)))
          (when d (cl-ssl:dtls-receive server d)))
        (loop for d = (dtls-dequeue pair 's2c)
              while d do (push d server-flight))
        (setf server-flight (nreverse server-flight))
        (and (> (length server-flight) 1)
             ;; Deliver server flight in reverse order, then duplicate one
             ;; datagram (the record replay window drops the duplicate).
             (progn
               (dolist (d (reverse server-flight))
                 (cl-ssl:dtls-receive client d))
               (cl-ssl:dtls-receive client (car server-flight))
               (dtls-pump pair)
               (dtls-pair-connected-p pair)
               (progn
                 (cl-ssl:dtls-send client (dtls-bytes 7 7))
                 (dtls-pump pair)
                 (equalp (dtls-pair-server-data pair) (list (dtls-bytes 7 7)))))))))

  (funcall check "DTLS retransmission timeout grows and fails cleanly"
    (lambda ()
      (let* ((sent nil)
             (ctx (dtls-test-client-context))
             (client (cl-ssl:make-dtls-connection
                      :role :client :context ctx
                      :send (lambda (d) (push (copy-seq d) sent))
                      :cookie-exchange nil
                      :retransmit-timeout 0.02
                      :max-retransmit-timeout 0.05
                      :max-retransmits 3)))
        (cl-ssl:dtls-start client)
        (and (= (length sent) 1)
             (let ((to (cl-ssl:dtls-timeout client)))
               (and (numberp to) (<= 0 to 0.05)))
             ;; First timeout: retransmit and double to 0.04.
             (progn
               (sleep 0.04)
               (eq (cl-ssl:dtls-handle-timeout client) :retransmitted)
               (and (= (length sent) 2)
                    (= (cl-ssl::dtls-connection-retransmit-count client) 1)
                    (coerce (cl-ssl::dtls-connection-current-retransmit-timeout
                             client)
                            'double-float)
                    (progn
                      ;; Second timeout: 0.04 -> 0.08 capped at 0.05.
                      (sleep 0.06)
                      (eq (cl-ssl:dtls-handle-timeout client) :retransmitted)
                      (and (= (length sent) 3)
                           (= (cl-ssl::dtls-connection-retransmit-count client) 2)
                           (progn
                             ;; Third timeout: another retransmission.
                             (sleep 0.07)
                             (eq (cl-ssl:dtls-handle-timeout client)
                                 :retransmitted)
                             (and (= (length sent) 4)
                                  (= (cl-ssl::dtls-connection-retransmit-count
                                      client)
                                     3)
                                  (progn
                                    (sleep 0.07)
                                    (and (eq (cl-ssl:dtls-handle-timeout client)
                                             :failed)
                                         (cl-ssl:dtls-failed-p client)
                                         (null (cl-ssl:dtls-timeout client))
                                         (typep (cl-ssl:dtls-connection-error client)
                                                'cl-ssl:tls-handshake-error)
                                         (search "timed out"
                                                 (format nil "~A"
                                                         (cl-ssl:dtls-connection-error
                                                          client)))
                                         (null (cl-ssl:dtls-handle-timeout
                                                client))))))))))))))

  (funcall check "DTLS server answers a client Finished retransmission"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil
                                   :retransmit-timeout 0.02
                                   :max-retransmit-timeout 0.1
                                   :max-retransmits 8))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (cl-ssl:dtls-start client)
        (cl-ssl:dtls-start server)
        ;; CH -> server; server flight -> client; client flight -> server.
        (dtls-deliver-direction pair :c2s)
        (dtls-deliver-direction pair :s2c)
        (dtls-deliver-direction pair :c2s)
        ;; At this point server is connected and its final flight is in s2c.
        (and (cl-ssl:dtls-connected-p server)
             (not (cl-ssl:dtls-connected-p client))
             (> (length (dtls-pair-s2c pair)) 0)
             ;; Drop the server's final flight.
             (progn
               (setf (dtls-pair-s2c pair) nil)
               (sleep 0.04)
               (eq (cl-ssl:dtls-handle-timeout client) :retransmitted)
               ;; Client retransmitted its flight; deliver it to the server.
               (dtls-deliver-direction pair :c2s)
               ;; Server must have answered the duplicate Finished with its
               ;; final flight, letting the client finish.
               (dtls-deliver-direction pair :s2c)
               (and (dtls-pair-connected-p pair)
                    (progn
                      (cl-ssl:dtls-send client (dtls-bytes 1 2 3))
                      (dtls-pump pair)
                      (equalp (dtls-pair-server-data pair)
                              (list (dtls-bytes 1 2 3))))))))))

  (funcall check "DTLS seeded loss, duplication, reordering and corruption"
    (lambda ()
      (let ((connected 0)
            (clear-failure t))
        (dotimes (i 5)
          (let* ((seed (+ i 1))
                 (pair (dtls-make-pair :cookie t :mutual nil
                                       :max-fragment-size 80
                                       :max-datagram-size 200
                                       :retransmit-timeout 0.01
                                       :max-retransmit-timeout 0.05
                                       :max-retransmits 40)))
            (cl-ssl:dtls-start (dtls-pair-client pair))
            (cl-ssl:dtls-start (dtls-pair-server pair))
            (let ((result (dtls-seeded-impairment-pump pair seed)))
              (case result
                (:connected
                 (incf connected)
                 (cl-ssl:dtls-send (dtls-pair-client pair) (dtls-bytes 1 2))
                 (dtls-pump pair)
                 (unless (equalp (dtls-pair-server-data pair)
                                 (list (dtls-bytes 1 2)))
                   (setf clear-failure nil)))
                (:failed
                 ;; A failed handshake must say why in a TLS condition.
                 (let ((err (or (cl-ssl:dtls-connection-error
                                 (dtls-pair-client pair))
                                (cl-ssl:dtls-connection-error
                                 (dtls-pair-server pair)))))
                   (unless (and err
                                (typep err
                                       'cl-ssl:tls-handshake-error)
                                (plusp (length (format nil "~A" err))))
                     (setf clear-failure nil))))
                (otherwise (setf clear-failure nil))))))
        (and clear-failure (>= connected 3)))))

  (funcall check "DTLS replay window and 48-bit record sequence numbers"
    (lambda ()
      (let ((window (cl-ssl::make-dtls-replay-window)))
        (and (eq (cl-ssl::dtls-replay-status window 0) :new)
             (progn (cl-ssl::dtls-replay-accept window 0)
                    (eq (cl-ssl::dtls-replay-status window 0) :duplicate))
             (progn (cl-ssl::dtls-replay-accept window 1)
                    (and (eq (cl-ssl::dtls-replay-status window 1) :duplicate)
                         (eq (cl-ssl::dtls-replay-status window 2) :new)))
             (progn (cl-ssl::dtls-replay-accept window 10)
                    (and (eq (cl-ssl::dtls-replay-status window 2) :new)
                         (progn (cl-ssl::dtls-replay-accept window 2)
                                (eq (cl-ssl::dtls-replay-status window 2)
                                    :duplicate))))
             (progn (cl-ssl::dtls-replay-accept window 200)
                    (eq (cl-ssl::dtls-replay-status window 0) :old))
             (let* ((state (cl-ssl::make-dtls-epoch-state))
                    (max-seq (1- (ash 1 48))))
               (setf (cl-ssl::dtls-epoch-state-write-seq state) max-seq)
               (multiple-value-bind (record used-seq)
                   (cl-ssl::dtls-encode-record state 0 23 (dtls-bytes 1 2 3))
                 (let ((parsed (first (cl-ssl::dtls-parse-datagram record))))
                   (and (= used-seq max-seq)
                        (= (cl-ssl::dtls-record-seq parsed) max-seq)
                        (= (cl-ssl::dtls-epoch-state-write-seq state) 0)
                        (multiple-value-bind (record2 used-seq2)
                            (cl-ssl::dtls-encode-record state 0 23
                                                       (dtls-bytes 4))
                          (declare (ignore record2))
                          (= used-seq2 0))))))))))

  (funcall check "DTLS forged, corrupted and replayed records are dropped"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (and (dtls-pair-connected-p pair)
             (progn
               (cl-ssl:dtls-send client (dtls-bytes 1 2 3 4))
               (let* ((datagram (dtls-dequeue pair 'c2s))
                      (corrupt (copy-seq datagram)))
                 ;; Deliver the valid datagram twice: the replay window drops
                 ;; the duplicate.
                 (cl-ssl:dtls-receive server datagram)
                 (cl-ssl:dtls-receive server datagram)
                 ;; Corrupt the tag: authentication fails and the record is
                 ;; silently dropped.
                 (setf (aref corrupt (1- (length corrupt)))
                       (logxor (aref corrupt (1- (length corrupt))) 1))
                 (cl-ssl:dtls-receive server corrupt)
                 ;; Unknown epoch/content-type and garbage are dropped too.
                 (let ((bad-epoch (copy-seq datagram)))
                   (setf (aref bad-epoch 3) 0 (aref bad-epoch 4) 2)
                   (cl-ssl:dtls-receive server bad-epoch))
                 (cl-ssl:dtls-receive server (dtls-bytes 1 2 3))
                 (cl-ssl:dtls-receive server (make-array 0 :element-type '(unsigned-byte 8)))
                 (and (cl-ssl:dtls-connected-p client)
                      (cl-ssl:dtls-connected-p server)
                      (equalp (dtls-pair-server-data pair)
                              (list (dtls-bytes 1 2 3 4)))
                      (progn
                        (cl-ssl:dtls-send client (dtls-bytes 5 6))
                        (dtls-pump pair)
                        (equalp (dtls-pair-server-data pair)
                                (list (dtls-bytes 1 2 3 4)
                                      (dtls-bytes 5 6)))))))))))

  (funcall check "DTLS exporter with and without context"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (let* ((ms (cl-ssl::dtls-connection-master-secret client))
               (cr (cl-ssl::dtls-connection-client-random client))
               (sr (cl-ssl::dtls-connection-server-random client))
               (base (cl-ssl::%dtls-concat cr sr))
               (label (dtls-ascii "EXTRACTOR-dtls_srtp"))
               (expected60 (cl-ssl.crypto:p-hash
                            ms
                            (cl-ssl::%dtls-concat label base)
                            60 :sha256))
               (expected56 (cl-ssl.crypto:p-hash
                            ms
                            (cl-ssl::%dtls-concat label base)
                            56 :sha256))
               (ctx (dtls-ascii "context-value"))
               (prefix (dtls-bytes (ash (length ctx) -8)
                                   (logand (length ctx) #xFF)))
               (expected-ctx (cl-ssl.crypto:p-hash
                              ms
                              (cl-ssl::%dtls-concat label base prefix ctx)
                              37 :sha256)))
          (and (dtls-pair-connected-p pair)
               (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp" 60)
                       expected60)
               (equalp (cl-ssl:dtls-export-keys server "EXTRACTOR-dtls_srtp" 60)
                       expected60)
               (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp" 56)
                       expected56)
               (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp"
                                                37 "context-value")
                       expected-ctx)
               (equalp (cl-ssl:dtls-export-keys server "EXTRACTOR-dtls_srtp"
                                                37 ctx)
                       expected-ctx)
               (not (equalp (cl-ssl:dtls-export-keys
                             client "EXTRACTOR-dtls_srtp" 37)
                            expected-ctx)))))))

  (funcall check "DTLS SRTP profile negotiation and MKI"
    (lambda ()
      (let ((profiles (list cl-ssl:+srtp-aes128-cm-hmac-sha1-80+
                            cl-ssl:+srtp-aead-aes128-gcm+)))
        (let* ((pair (dtls-make-pair
                      :cookie nil :mutual nil
                      :srtp-profiles profiles
                      :srtp-mki (dtls-bytes 1 2 3)))
               (client (dtls-pair-client pair))
               (server (dtls-pair-server pair)))
          (dtls-connect-pair pair)
          (let* ((pair2 (dtls-make-pair
                         :cookie nil :mutual nil
                         :srtp-profiles profiles
                         :server-srtp-profiles
                         (list cl-ssl:+srtp-aead-aes128-gcm+)))
                 (client2 (dtls-pair-client pair2))
                 (server2 (dtls-pair-server pair2))
                 (pair3 (dtls-make-pair :cookie nil :mutual nil
                                        :srtp-profiles profiles
                                        :server-srtp-profiles nil))
                 (pair4 (dtls-make-pair :cookie nil :mutual nil
                                        :srtp-profiles nil
                                        :server-srtp-profiles profiles)))
            (dtls-connect-pair pair2)
            (dtls-connect-pair pair3)
            (dtls-connect-pair pair4)
            (and (dtls-pair-connected-p pair)
                 (= (cl-ssl:dtls-negotiated-srtp-profile client) #x0001)
                 (= (cl-ssl:dtls-negotiated-srtp-profile server) #x0001)
                 (equalp (cl-ssl:dtls-negotiated-srtp-mki client)
                         (dtls-bytes 1 2 3))
                 (equalp (cl-ssl:dtls-negotiated-srtp-mki server)
                         (dtls-bytes 1 2 3))
                 (equalp (cl-ssl:dtls-export-keys client "EXTRACTOR-dtls_srtp" 60)
                         (cl-ssl:dtls-export-keys server "EXTRACTOR-dtls_srtp" 60))
                 (dtls-pair-connected-p pair2)
                 (= (cl-ssl:dtls-negotiated-srtp-profile client2) #x0007)
                 (= (cl-ssl:dtls-negotiated-srtp-profile server2) #x0007)
                 (dtls-pair-connected-p pair3)
                 (null (cl-ssl:dtls-negotiated-srtp-profile
                        (dtls-pair-client pair3)))
                 (dtls-pair-connected-p pair4)
                 (null (cl-ssl:dtls-negotiated-srtp-profile
                        (dtls-pair-client pair4)))))))))

  (funcall check "DTLS client rejects mismatched SRTP MKI"
    (lambda ()
      (let* ((ctx (dtls-test-client-context))
             (sent nil)
             (client (cl-ssl:make-dtls-connection
                      :role :client :context ctx
                      :send (lambda (d) (push (copy-seq d) sent))
                      :cookie-exchange nil
                      :srtp-profiles (list cl-ssl:+srtp-aes128-cm-hmac-sha1-80+)
                      :srtp-mki (dtls-bytes 1 2 3))))
        (cl-ssl:dtls-start client)
        (let* ((random (make-array 32 :element-type '(unsigned-byte 8)
                                      :initial-element 7))
               (body (cl-ssl::dtls-encode-server-hello-body
                      random
                      :use-ems t
                      :srtp-profile cl-ssl:+srtp-aes128-cm-hmac-sha1-80+
                      :srtp-mki (dtls-bytes 9 9)
                      :renegotiation-info t
                      :ec-point-formats t))
               (message (cl-ssl::dtls-wrap-handshake-message
                         cl-ssl.handshake:+handshake-server-hello+
                         body 0))
               (state (cl-ssl::make-dtls-epoch-state))
               (record (cl-ssl::dtls-encode-record
                        state 0 22 message
                        :record-seq 0 :version cl-ssl::+dtls-version-1-2+)))
          (cl-ssl:dtls-receive client record)
          (and (cl-ssl:dtls-failed-p client)
               (let ((err (cl-ssl:dtls-connection-error client)))
                 (and err
                      (search "MKI" (format nil "~A" err)))))))))

  (funcall check "DTLS mutual certificates and verification failures"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual t
                                   :client-verify :peer
                                   :hostname "dtls-server"))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (and (dtls-pair-connected-p pair)
             (> (length (cl-ssl:dtls-peer-certificate client)) 0)
             (> (length (cl-ssl:dtls-peer-certificate server)) 0)
             (= (length (cl-ssl:dtls-peer-certificate-chain server)) 1)
             ;; Wrong hostname fails certificate verification on the client.
             (let ((bad (dtls-make-pair :cookie nil :mutual nil
                                        :client-verify :peer
                                        :hostname "wrong.example")))
               (dtls-connect-pair bad)
               (let ((err (cl-ssl:dtls-connection-error
                           (dtls-pair-client bad))))
                 (and (cl-ssl:dtls-failed-p (dtls-pair-client bad))
                      err
                      (search "hostname" (format nil "~A" err)))))
             ;; Server requiring a certificate rejects an empty one.
             (let ((bad (dtls-make-pair :cookie nil :mutual nil
                                        :request-cert t
                                        :server-verify :peer)))
               (dtls-connect-pair bad)
               (let ((err (cl-ssl:dtls-connection-error
                           (dtls-pair-server bad))))
                 (and (cl-ssl:dtls-failed-p (dtls-pair-server bad))
                      err
                      (search "Client did not provide a certificate"
                              (format nil "~A" err)))))
             ;; Server requests a certificate but does not require one: an
             ;; empty client Certificate is accepted.
             (let ((opt (dtls-make-pair :cookie nil :mutual nil
                                        :request-cert t
                                        :client-cert nil
                                        :server-verify :none)))
               (dtls-connect-pair opt)
               (and (dtls-pair-connected-p opt)
                    (null (cl-ssl:dtls-peer-certificate
                           (dtls-pair-server opt)))))))))

  (funcall check "DTLS rejects corrupted ServerKeyExchange and CertificateVerify"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (cl-ssl:dtls-start client)
        (cl-ssl:dtls-start server)
        (cl-ssl:dtls-receive server (dtls-dequeue pair 'c2s))
        (let* ((flight nil)
               (ske-datagram nil))
          (loop for d = (dtls-dequeue pair 's2c)
                while d do (push d flight))
          (setf flight (nreverse flight))
          ;; Find and corrupt the datagram carrying ServerKeyExchange (type 12).
          (dolist (d flight)
            (let ((mutated (dtls-mutate-handshake-message d 12)))
              (when mutated
                (setf ske-datagram mutated)
                (return))))
          (and ske-datagram
               (progn
                 ;; Deliver datagrams up to and including the corrupted SKE.
                 (dolist (d flight)
                   (cl-ssl:dtls-receive
                    client
                    (if (dtls-msg-type-in-datagram-p d 12)
                        ske-datagram
                        d)))
                 (let ((err (cl-ssl:dtls-connection-error client)))
                   (and (cl-ssl:dtls-failed-p client)
                        err
                        (search "ServerKeyExchange signature verification failed"
                                (format nil "~A" err)))))
               (let* ((mpair (dtls-make-pair :cookie nil :mutual t))
                      (mclient (dtls-pair-client mpair))
                      (mserver (dtls-pair-server mpair)))
                 (cl-ssl:dtls-start mclient)
                 (cl-ssl:dtls-start mserver)
                 (dtls-deliver-direction mpair :c2s)
                 (dtls-deliver-direction mpair :s2c)
                 ;; Client flight (with CertificateVerify type 15) is now queued.
                 (let ((bad-flight nil))
                   (loop for d = (dtls-dequeue mpair 'c2s)
                         while d do
                           (let ((mutated (dtls-mutate-handshake-message d 15)))
                             (push (or mutated d) bad-flight)))
                   (dolist (d (nreverse bad-flight))
                     (cl-ssl:dtls-receive mserver d))
                   (let ((err (cl-ssl:dtls-connection-error mserver)))
                     (and (cl-ssl:dtls-failed-p mserver)
                          err
                          (search "CertificateVerify verification failed"
                                  (format nil "~A" err)))))))))))

  (funcall check "DTLS bounded reassembly and arbitrary datagrams"
    (lambda ()
      ;; Incomplete handshake fragments retain bounded memory.
      (let* ((ctx (dtls-test-server-context))
             (server (cl-ssl:make-dtls-connection
                      :role :server :context ctx
                      :send (lambda (d) (declare (ignore d)))
                      :cookie-exchange nil))
             (state (cl-ssl::make-dtls-epoch-state))
             (bounded t))
        (dotimes (i 50)
          (let* ((body (make-array 100 :element-type '(unsigned-byte 8)
                                       :initial-element i))
                 ;; Fragment header claims a 64 KiB message but sends only 100
                 ;; bytes at offset 0.
                 (frag (cl-ssl::dtls-encode-fragment
                        1 65536 i 0 body 0 100))
                 (record (cl-ssl::dtls-encode-record
                          state 0 22 frag
                          :record-seq i :version cl-ssl::+dtls-version-1-2+)))
            (cl-ssl:dtls-receive server record)
            (when (or (> (hash-table-count
                          (cl-ssl::dtls-connection-reassembly server))
                         cl-ssl::+dtls-max-reassembly-messages+)
                      (> (cl-ssl::dtls-connection-reassembly-bytes server)
                         cl-ssl::+dtls-max-reassembly-bytes+))
              (setf bounded nil))))
        ;; Malformed datagrams do not disturb a connection that then runs a
        ;; normal handshake.
        (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
               (client (dtls-pair-client pair))
               (server2 (dtls-pair-server pair)))
          (dolist (junk (list (dtls-bytes 22 254 253)
                              (dtls-bytes 22 254 253 0 0 0 0 0 0 0 0 0 0)
                              (dtls-bytes 22 254 253 0 0 0 0 0 0 0 0 0 10 1 2)
                              (make-array 500 :element-type '(unsigned-byte 8)
                                              :initial-element 255)
                              (make-array 0 :element-type '(unsigned-byte 8))))
            (cl-ssl:dtls-receive client junk)
            (cl-ssl:dtls-receive server2 junk))
          (dtls-connect-pair pair)
          (and bounded (dtls-pair-connected-p pair))))))

  (funcall check "DTLS extended master secret and close_notify"
    (lambda ()
      (let* ((pair (dtls-make-pair :cookie nil :mutual nil))
             (client (dtls-pair-client pair))
             (server (dtls-pair-server pair)))
        (dtls-connect-pair pair)
        (let* ((pms (cl-ssl::dtls-connection-shared-secret client))
               (cr (cl-ssl::dtls-connection-client-random client))
               (sr (cl-ssl::dtls-connection-server-random client))
               (standard (cl-ssl.crypto:tls-prf
                          pms "master secret"
                          (cl-ssl::%dtls-concat cr sr) 48 :sha256))
               (ems-ok (and (cl-ssl:dtls-extended-master-secret-p client)
                            (cl-ssl:dtls-extended-master-secret-p server)
                            (equalp (cl-ssl::dtls-connection-master-secret client)
                                    (cl-ssl::dtls-connection-master-secret server))
                            (not (equalp (cl-ssl::dtls-connection-master-secret client)
                                         standard)))))
          (cl-ssl:dtls-close client)
          (let ((closed-ok (and (cl-ssl:dtls-closed-p client)
                                (dtls-pump pair)
                                (cl-ssl:dtls-closed-p server))))
            (and ems-ok closed-ok
                 (handler-case
                     (progn (cl-ssl:dtls-send client (dtls-bytes 1)) nil)
                   (cl-ssl:tls-error () t)))))))))
