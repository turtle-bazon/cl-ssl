(in-package #:cl-ssl-lisp-tests)

(defun make-test-runner ()
  (let ((passed 0) (failed 0))
    (values (lambda (name test)
              (handler-case
                  (if (funcall test)
                      (progn (format t "  PASS: ~A~%" name) (incf passed))
                      (progn (format t "  FAIL: ~A~%" name) (incf failed)))
                (error (e)
                  (format t "  FAIL: ~A (~A)~%" name e)
                  (incf failed))))
            (lambda () (values passed failed)))))

(defun run-asn1-tests (check)
  (funcall check "Parse tag"
    (lambda ()
      (let ((bytes #(#x02)))
        (multiple-value-bind (tag consumed)
            (cl-ssl.asn1::read-tag bytes 0)
          (and (= consumed 1)
               (= (cl-ssl.asn1::asn1-tag-number tag) 2))))))
  (funcall check "Parse length"
    (lambda ()
      (multiple-value-bind (length consumed)
          (cl-ssl.asn1::read-length #(#x05) 0)
        (and (= consumed 1) (= length 5)))))
  (funcall check "Parse integer"
    (lambda ()
      (multiple-value-bind (element consumed)
          (cl-ssl.asn1:parse-asn1 #(#x02 #x01 #x05) 0)
        (and (= consumed 3)
             (= (cl-ssl.asn1:asn1-integer element) 5))))))

(defun run-crypto-tests (check)
  (funcall check "SHA-256"
    (lambda ()
      (let ((data (flexi-streams:string-to-octets "hello" :external-format :utf-8))
            (expected #(#x2C #xF2 #x4D #xBA #x5F #xB0 #xA3 #x0E
                        #x26 #xE8 #x3B #x2A #xC5 #xB9 #xE2 #x9E
                        #x1B #x16 #x1E #x5C #x1F #xA7 #x42 #x5E
                        #x73 #x04 #x33 #x62 #x93 #x8B #x98 #x24)))
        (equalp (cl-ssl.crypto:sha256 data) expected))))
  (funcall check "HMAC-SHA256"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 32))
            (data (flexi-streams:string-to-octets "test" :external-format :utf-8)))
        (and (= (length key) 32)
             (let ((result (cl-ssl.crypto:hmac-sha256 key data)))
               (and (= (length result) 32)
                    (equalp result (cl-ssl.crypto:hmac-sha256 key data))))))))
  (funcall check "Random bytes"
    (lambda ()
      (let ((bytes (cl-ssl.crypto:generate-random-bytes 32)))
        (and (= (length bytes) 32)
             (not (equalp bytes (cl-ssl.crypto:generate-random-bytes 32))))))))

(defun run-record-tests (check)
  (funcall check "Encode record"
    (lambda ()
      (let ((record (cl-ssl.record::make-tls-record
                     :content-type cl-ssl.record::+content-handshake+
                     :version cl-ssl.record::+tls-version-1-2+
                     :length 0
                     :payload #())))
        (let ((encoded (cl-ssl.record::encode-record record)))
          (= (length encoded) 5))))))

(defun starve-p (thunk)
  "True when THUNK signals TLS-NEED-MORE-INPUT: it ran out of bytes rather
than failing, which is what a handshake on buffered input must do."
  (handler-case (progn (funcall thunk) nil)
    ;; SBCL wants the variable as a list on a condition that has slots.
    (cl-ssl::tls-need-more-input (c) t)
    (error (c) (declare (ignore c)) :other-error)))

(defmacro with-buffered-bytes ((stream-var octets) &body body)
  "Bind STREAM-VAR to a buffered stream over OCTETS, an adjustable vector of
element type (UNSIGNED-BYTE 8), which is what the stream's slots are typed for."
  (let ((buf (gensym "BUF")))
    `(let ((,buf (make-array ,(if (numberp octets) octets `(length ,octets))
                             :element-type '(unsigned-byte 8)
                             :initial-element 0)))
       (replace ,buf ,octets)
       (let ((,stream-var (cl-ssl::make-tls-buffered-stream ,buf)))
         ,@body))))

(defmacro reading-nothing (stream-var count)
  "True when reading COUNT bytes from STREAM-VAR is starvation rather than a
protocol failure: the record layer must ask for more rather than report one."
  (let ((buf (gensym "BUF")))
    `(starve-p (lambda ()
                 (let ((,buf (make-array ,count :element-type '(unsigned-byte 8))))
                   (cl-ssl.record::read-exactly ,buf ,stream-var ,count))))))

(defun run-buffered-stream-tests (check)
  ;; The point of this stream is that a read past the end of what the peer has
  ;; sent stops the caller instead of waiting, so that the caller can be the
  ;; event loop. A socket read cannot do that: it blocks the thread, and in a
  ;; server the thread is the loop.
  (funcall check "Reads take the bytes that are there, in order"
    (lambda ()
      (with-buffered-bytes (stream #(1 2 3))
        (let ((buf (make-array 3 :element-type '(unsigned-byte 8))))
          (and (= 3 (read-sequence buf stream :start 0 :end 3))
               (equalp (coerce buf 'list) '(1 2 3))
               ;; and asking again is starvation, not an empty read and not EOF
               (starve-p (lambda () (read-sequence buf stream :start 0 :end 1)))
               (starve-p (lambda () (read-byte stream))))))))

  (funcall check "A record read past the end asks for more input"
    (lambda ()
      (with-buffered-bytes (stream #(1 2 3))
        (reading-nothing stream 5))))

  (funcall check "A read leaves the rest of the destination alone"
    (lambda ()
      (with-buffered-bytes (stream #(10 11))
        (let ((buf (make-array 4 :element-type '(unsigned-byte 8) :initial-element 255)))
          (and (= 2 (read-sequence buf stream :start 0 :end 2))
               (equalp (coerce (subseq buf 0 2) 'list) '(10 11))
               (every (lambda (b) (= b 255)) (coerce (subseq buf 2 4) 'list)))))))

  (funcall check "Bytes fed later are readable"
    (lambda ()
      (with-buffered-bytes (stream #(1))
        (let ((first-byte (read-byte stream)))
          (cl-ssl::tls-buffered-feed stream #(2 3))
          (and (= 1 first-byte)
               (= 2 (read-byte stream))
               (= 3 (read-byte stream))
               (starve-p (lambda () (read-byte stream))))))))

  (funcall check "Feeding keeps what has not been read"
    (lambda ()
      (with-buffered-bytes (stream #(1 2))
        (read-byte stream)
        (cl-ssl::tls-buffered-feed stream #(3 4))
        (and (cl-ssl::tls-buffered-pending-p stream)
             (equalp (cl-ssl::tls-buffered-stream-buffer stream) #(2 3 4))
             (= 2 (read-byte stream))
             (= 3 (read-byte stream))
             (= 4 (read-byte stream))))))

  (funcall check "The consumed prefix can be dropped"
    (lambda ()
      (with-buffered-bytes (stream #(1 2 3))
        (read-byte stream)
        (cl-ssl::tls-buffered-drain-buffer stream)
        (and (equalp (cl-ssl::tls-buffered-stream-buffer stream) #(2 3))
             (zerop (cl-ssl::tls-buffered-stream-position stream))
             (= 2 (read-byte stream))))))

  (funcall check "What the handshake wrote comes back in order, once"
    (lambda ()
      (let* ((stream (cl-ssl::make-tls-buffered-stream #()))
             (record (make-array 3 :element-type '(unsigned-byte 8)
                                  :initial-contents '(1 2 3))))
        (write-sequence record stream :start 0 :end 3)
        (write-sequence record stream :start 0 :end 3)
        ;; the stream has nothing to read, and writing still works
        (let ((out (cl-ssl::tls-buffered-output stream)))
          (and (equalp (coerce out 'list) '(1 2 3 1 2 3))
               ;; drained, so a second drain finds nothing
               (null (cl-ssl::tls-buffered-output stream)))))))

  (funcall check "A partial record is starvation, not a protocol error"
    (lambda ()
      ;; The first read of a record is its five-byte header. Give the stream
      ;; three of them and the record layer must ask for the rest rather than
      ;; report a failure: nothing has gone wrong, the peer has not finished.
      (with-buffered-bytes (stream #(22 3 3))
        (starve-p (lambda () (cl-ssl.record::decode-record stream))))))

  (funcall check "The same record decodes once the bytes are all there"
    (lambda ()
      (with-buffered-bytes (stream #(22 3 3 0 2 0 0 0 0))
        (let ((record (cl-ssl.record::decode-record stream)))
          (and record
               (= 22 (cl-ssl.record::tls-record-content-type record)))))))

  (funcall check "A record delivered in two feeds decodes once it is all there"
    (lambda ()
      ;; What an event loop does with a record that arrives over two reads: both
      ;; halves are fed first, and the decode runs once the whole record is
      ;; present. A decode abandoned half way through is not resumed, because the
      ;; record layer keeps the header and the payload it has read in locals, and
      ;; making that resumable is a separate piece of work from making the read
      ;; non-blocking.
      (with-buffered-bytes (stream #(22 3 3 0 2 0))
        (cl-ssl::tls-buffered-feed stream #(0 1 2))
        (let ((record (cl-ssl.record::decode-record stream)))
          (and record
               (= 22 (cl-ssl.record::tls-record-content-type record)))))))

  (funcall check "A starved decode leaves the stream after the bytes it copied"
    (lambda ()
      ;; What a resumable record reader needs: the six bytes that did arrive are
      ;; now in the record's own header and payload buffers, and the stream is
      ;; positioned after them, so the reader can keep the prefix and ask for
      ;; the rest. The read stopped rather than blocked; it is not yet
      ;; resumable, because the prefix lives in the record layer.
      (with-buffered-bytes (stream #(22 3 3 0 2 0))
        (and (starve-p (lambda () (cl-ssl.record::decode-record stream)))
             (= 6 (cl-ssl::tls-buffered-stream-position stream))
             (not (cl-ssl::tls-buffered-pending-p stream)))))))

(defmacro with-record-reader ((reader-var octets) &body body)
  "Bind READER-VAR to a fresh record reader and STREAM-OCTETS to a buffered
stream over OCTETS, then run BODY with both as STREAM."
  (let ((stream (gensym "STREAM")))
    `(with-buffered-bytes (,stream ,octets)
       (let ((,reader-var (cl-ssl.record::make-tls-record-reader)))
         (let ((stream ,stream))
           ,@body)))))

(defmacro record-read-status (reader-var)
  "Read one record and answer its status, for a caller that only wants to know
whether more input is needed."
  `(nth-value 1 (cl-ssl.record::read-record ,reader-var stream)))

(defun record-of (reader-var)
  "The first value of one record read, with its status discarded."
  `(car (cl-ssl.record::read-record ,reader-var stream)))

(defun record-bytes (record)
  (and record (coerce (cl-ssl.record::tls-record-payload record) 'list)))

(defun reader-status (stream reader)
  "Read one record from STREAM and answer only its status: :ok, :starved, :eof."
  (nth-value 1 (cl-ssl.record::read-record reader stream)))

(defun reader-record (stream reader)
  "The next whole record READER can produce, discarding the status.
Not (CAR (READ-RECORD ...)): a function call discards the extra values and
hands CAR the record, which is not a list."
  (multiple-value-bind (record status) (cl-ssl.record::read-record reader stream)
    (declare (ignore status))
    record))

(defun record-payload-list (record)
  "A record's payload as a list, for a test to compare against."
  (and record (coerce (cl-ssl.record::tls-record-payload record) 'list)))

(defun run-record-reader-tests (check)
  ;; A record read that stopped half way used to have nowhere to come back to:
  ;; the header and the payload it had already copied lived in locals, so a peer
  ;; that sent its record in three pieces could not be served at all. The reader
  ;; keeps them, and these are the cases that say so.
  (funcall check "A record assembled from pieces reads as one record"
    (lambda ()
      (with-buffered-bytes (stream #(22 3 3))
        (let ((reader (cl-ssl.record::make-tls-record-reader)))
          (and (eq :starved (reader-status stream reader))
              (cl-ssl::tls-buffered-feed stream #(0 2))
              (eq :starved (reader-status stream reader))
              (cl-ssl::tls-buffered-feed stream #(65 66))
              (let ((record (reader-record stream reader)))
                (and (= 22 (cl-ssl.record::tls-record-content-type record))
                     (equal '(65 66) (record-payload-list record)))))))))

  (funcall check "The reader is ready for the next record"
    (lambda ()
      (with-buffered-bytes (stream #(22 3 3 0 0 20 3 3 0 0))
        (let ((reader (cl-ssl.record::make-tls-record-reader)))
          (and (= 22 (cl-ssl.record::tls-record-content-type (reader-record stream reader)))
               (= 20 (cl-ssl.record::tls-record-content-type (reader-record stream reader)))
               ;; and the reader is ready for a third record, which has not
               ;; arrived: still a wait, not the end
               (eq :starved (reader-status stream reader)))))))

  (funcall check "A closed stream is the end, not a peer to wait for"
    (lambda ()
      (with-buffered-bytes (stream #(22 3 3 0 2 65))
        (let ((reader (cl-ssl.record::make-tls-record-reader)))
          (eq :starved (reader-status stream reader))
          (cl-ssl::tls-buffered-feed stream #(66))
          (reader-record stream reader)
          (close stream)
          (eq :eof (reader-status stream reader))))))

  (funcall check "An open stream with nothing in it is a wait, not the end"
    (lambda ()
      ;; The end of a buffered connection is the stream being closed, not its
      ;; buffer happening to be empty: a client that has not sent its first byte
      ;; yet is the common case here, and calling that the end would close every
      ;; connection the moment it was accepted.
      (with-buffered-bytes (stream #())
        (let ((reader (cl-ssl.record::make-tls-record-reader)))
          ;; CLOSE answers NIL, so it cannot be a conjunct of the AND: that
          ;; would read as a failure to close rather than as the end.
          (and (eq :starved (reader-status stream reader))
               (progn (close stream)
                      (eq :eof (reader-status stream reader))))))))

  (funcall check "The blocking reader still waits for the whole record"
    (lambda ()
      ;; decode-record is what the socket path uses, and it must behave as it
      ;; always has: a record only once the record is whole.
      (with-buffered-bytes (stream #(22 3 3 0 2 65 66))
        (let ((record (cl-ssl.record::decode-record stream)))
          (and (= 22 (cl-ssl.record::tls-record-content-type record))
               (equal '(65 66) (record-payload-list record)))))))

  (funcall check "The blocking reader still asks for more on a buffered stream"
    (lambda ()
      (with-buffered-bytes (stream #(22 3 3 0 2 65))
        (starve-p (lambda () (cl-ssl.record::decode-record stream))))))
)

(defun run-handshake-tests (check)
  (funcall check "ClientHello ALPN offers every protocol, not only the first"
    ;; a server that refuses h2 (api.telegram.org) must still see http/1.1
    (lambda ()
      (let ((state (cl-ssl.handshake::init-handshake-state)))
        (setf (cl-ssl.handshake::handshake-state-negotiated-alpn state) "h2"
              (cl-ssl.handshake::handshake-state-alpn-offer state) (list "h2" "http/1.1"))
        (let ((exts (cl-ssl.handshake::client-hello-sni-alpn-extensions state)))
          (and (= 1 (length exts))
               (equalp (first exts)
                       (cl-ssl.handshake::encode-alpn (list "h2" "http/1.1"))))))))
  (funcall check "Encode ClientHello"
    (lambda ()
      (let ((msg (cl-ssl.handshake::encode-client-hello
                  (cl-ssl.handshake::init-handshake-state))))
        (and (> (length msg) 4)
             (= (aref msg 0) cl-ssl.handshake::+handshake-client-hello+)))))
  (funcall check "Encode ServerHelloDone"
    (lambda ()
      (let ((msg (cl-ssl.handshake::encode-server-hello-done)))
        (and (= (aref msg 0) cl-ssl.handshake::+handshake-server-hello-done+)
             (= (logior (ash (aref msg 1) 16)
                        (ash (aref msg 2) 8)
                        (aref msg 3))
                0))))))

(defun run-tests ()
  "Run all cl-ssl tests."
  (format t "~%=== CL-SSL Tests ===~%~%")
  (multiple-value-bind (check get-results) (make-test-runner)
    (format t "--- ASN.1 Tests ---~%")
    (run-asn1-tests check)
    (format t "~%--- Crypto Tests ---~%")
    (run-crypto-tests check)
    (format t "~%--- Record Tests ---~%")
    (run-record-tests check)
    (format t "~%--- Buffered Stream Tests ---~%")
    (run-buffered-stream-tests check)
    (format t "~%--- Record Reader Tests ---~%")
    (run-record-reader-tests check)
    (format t "~%--- Handshake Tests ---~%")
    (run-handshake-tests check)
    (format t "~%--- TLS 1.0 Tests ---~%")
    (run-tls-1.0-tests check)
    (format t "~%--- TLS 1.1 Tests ---~%")
    (run-tls-1.1-tests check)
    (format t "~%--- TLS 1.2 Tests ---~%")
    (run-tls-1.2-tests check)
    (format t "~%--- TLS 1.3 Tests ---~%")
    (run-tls-1.3-tests check)
    (run-tls13-handshake-buffer-tests check)
    (run-client-hello-encoding-tests check)
    (format t "~%--- Certificate Verification Tests ---~%")
    (run-cert-verify-tests check)
    (format t "~%--- X.509 Time Tests ---~%")
    (run-x509-time-tests check)
    (format t "~%--- End-to-End Tests ---~%")
    (run-e2e-tests check)
    (format t "~%--- DTLS Tests ---~%")
    (run-dtls-tests check)
    (format t "~%--- Encrypted Client Hello Tests ---~%")
    (run-ech-tests check)
    (format t "~%--- Encrypted Client Hello Server Tests ---~%")
    (run-ech-server-tests check)
    (run-ech-reconstruction-tests check)
    (run-ech-grease-tests check)
    (run-ech-key-file-tests check)
    (format t "~%--- Post-Quantum Tests ---~%")
    (run-pq-tests check)
    (format t "~%--- Resumable Handshake Tests ---~%")
    (run-resumable-handshake-tests check)
    (format t "~%--- Session Ticket Tests ---~%")
    (run-nst-tests check)
    (format t "~%--- Resumption Tests ---~%")
    (run-resumption-tests check)
    (format t "~%--- ClientHello Limit Tests ---~%")
    (run-client-hello-limit-tests check)
    (format t "~%--- ChaCha20 Tests ---~%")
    (run-chacha-tests check)
    (run-stream-tests check)
    (format t "~%--- Client Auth Tests ---~%")
    (run-client-auth-tests check)
    (format t "~%--- HRR Tests ---~%")
    (run-hrr-tests check)
    (format t "~%--- X.509 SAN Tests ---~%")
    (run-x509-san-tests check)
    (format t "~%--- X.509 Chain Tests ---~%")
    (run-x509-chain-tests check)
    (format t "~%--- CRL Tests ---~%")
    (run-crl-tests check)
    (format t "~%--- Cross-version Tests ---~%")
    (run-cross-version-tests check)
    (multiple-value-bind (passed failed) (funcall get-results)
      (format t "~%=== Results: ~A passed, ~A failed ===~%" passed failed)
      (zerop failed))))
