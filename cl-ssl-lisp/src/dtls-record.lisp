;;; dtls-record.lisp -- DTLS 1.2 record layer, epochs and replay windows.
;;;
;;; A DTLS record header is 13 bytes:
;;;   type(1) version(2) epoch(2) sequence_number(6) length(2)
;;; Epoch 0 is plaintext.  Epoch 1 uses AES-128-GCM as in RFC 5288 with the
;;; DTLS twist from RFC 6347: the 8-byte explicit nonce is epoch||seq and the
;;; AAD is epoch||seq||type||version||plaintext_length.  The existing TLS 1.2
;;; GCM helpers take a 64-bit sequence number, so passing
;;; (epoch << 48) | seq gives exactly that layout.

(in-package #:cl-ssl)

(defconstant +dtls-version-1-2+ #xFEFD)
(defconstant +dtls-version-1-0+ #xFEFF)
(defconstant +dtls-record-header-size+ 13)
(defconstant +dtls-handshake-header-size+ 12)
(defconstant +dtls-max-plaintext+ 16384)
;; RFC 6347 allows 2^14 + 2048 bytes of plaintext in a record.
(defconstant +dtls-max-record-plaintext+ (+ 16384 2048))
(defconstant +dtls-max-record-payload+ (+ +dtls-max-record-plaintext+ 24))
(defconstant +dtls-max-handshake-message+ 65536)
(defconstant +dtls-max-reassembly-bytes+ (* 4 1024 1024))
(defconstant +dtls-max-reassembly-messages+ 32)
(defconstant +dtls-max-ready-bytes+ (* 256 1024))
(defconstant +dtls-max-ready-messages+ 32)

(defconstant +srtp-aes128-cm-hmac-sha1-80+ #x0001)
(defconstant +srtp-aes128-cm-hmac-sha1-32+ #x0002)
(defconstant +srtp-aead-aes128-gcm+ #x0007)
(defconstant +srtp-aead-aes256-gcm+ #x0008)

(defconstant +dtls-content-change-cipher-spec+ 20)
(defconstant +dtls-content-alert+ 21)
(defconstant +dtls-content-handshake+ 22)
(defconstant +dtls-content-application-data+ 23)

(defconstant +dtls-handshake-hello-verify-request+ 3)
(defconstant +dtls-handshake-certificate-request+ 13)
(defconstant +dtls-handshake-certificate-verify+ 15)
(defconstant +dtls-handshake-client-key-exchange+ 16)

(defconstant +dtls-alert-close-notify+ 0)
(defconstant +dtls-alert-unexpected-message+ 10)
(defconstant +dtls-alert-bad-record-mac+ 20)
(defconstant +dtls-alert-handshake-failure+ 40)
(defconstant +dtls-alert-bad-certificate+ 42)
(defconstant +dtls-alert-unsupported-certificate+ 43)
(defconstant +dtls-alert-certificate-unknown+ 46)
(defconstant +dtls-alert-illegal-parameter+ 47)
(defconstant +dtls-alert-unknown-ca+ 48)
(defconstant +dtls-alert-decode-error+ 50)
(defconstant +dtls-alert-decrypt-error+ 51)
(defconstant +dtls-alert-insufficient-security+ 71)

;;; Byte helpers (all bounds-safe for callers that need them).

(defun %dtls-put-u16 (vec pos n)
  (setf (aref vec pos) (ldb (byte 8 8) n)
        (aref vec (1+ pos)) (ldb (byte 8 0) n))
  (+ pos 2))

(defun %dtls-put-u24 (vec pos n)
  (setf (aref vec pos) (ldb (byte 8 16) n)
        (aref vec (1+ pos)) (ldb (byte 8 8) n)
        (aref vec (+ pos 2)) (ldb (byte 8 0) n))
  (+ pos 3))

(defun %dtls-put-u48 (vec pos n)
  (loop for i from 0 below 6
        do (setf (aref vec (+ pos i))
                 (ldb (byte 8 (* (- 5 i) 8)) n)))
  (+ pos 6))

(defun %dtls-get-u16 (vec pos)
  (logior (ash (aref vec pos) 8) (aref vec (1+ pos))))

(defun %dtls-get-u24 (vec pos)
  (logior (ash (aref vec pos) 16)
          (ash (aref vec (1+ pos)) 8)
          (aref vec (+ pos 2))))

(defun %dtls-get-u48 (vec pos)
  (let ((n 0))
    (loop for i from 0 below 6
          do (setf n (logior (ash n 8) (aref vec (+ pos i)))))
    n))

(defun %dtls-octets (thing)
  "Coerce THING (string or octet vector) to an octet vector."
  (cond
    ((stringp thing)
     (flexi-streams:string-to-octets thing :external-format :utf-8))
    ((typep thing '(simple-array (unsigned-byte 8) (*))) thing)
    ((and (vectorp thing)
          (every (lambda (b) (and (integerp b) (<= 0 b 255))) thing))
     (let ((out (make-array (length thing) :element-type '(unsigned-byte 8))))
       (replace out thing)
       out))
    (t (error 'tls-error :message "Expected a string or octet vector"))))

(defun %dtls-concat (&rest pieces)
  (let* ((total (reduce #'+ pieces :key #'length :initial-value 0))
         (out (make-array total :element-type '(unsigned-byte 8)))
         (pos 0))
    (dolist (p pieces out)
      (replace out p :start1 pos)
      (incf pos (length p)))))

(defstruct dtls-record
  type
  version
  epoch
  seq
  payload)

(defun dtls-parse-datagram (datagram)
  "Parse every record in DATAGRAM.  Returns a list of DTLS-RECORDs, or NIL
when the datagram is truncated or contains an impossible record.  Every
length is checked before allocating or slicing."
  (let ((total (length datagram))
        (pos 0)
        (records nil))
    (loop while (< pos total)
          do (when (< (- total pos) +dtls-record-header-size+)
               (return-from dtls-parse-datagram nil))
             (let* ((type (aref datagram pos))
                    (version (%dtls-get-u16 datagram (+ pos 1)))
                    (epoch (%dtls-get-u16 datagram (+ pos 3)))
                    (seq (%dtls-get-u48 datagram (+ pos 5)))
                    (length (%dtls-get-u16 datagram (+ pos 11)))
                    (payload-start (+ pos +dtls-record-header-size+)))
               (when (or (> length +dtls-max-record-payload+)
                         (> (+ payload-start length) total))
                 (return-from dtls-parse-datagram nil))
               (push (make-dtls-record
                      :type type :version version :epoch epoch :seq seq
                      :payload (subseq datagram payload-start
                                       (+ payload-start length)))
                     records)
               (setf pos (+ payload-start length))))
    (nreverse records)))

;;; Replay window: 64-bit sliding window over 48-bit record sequence numbers.

(defstruct dtls-replay-window
  (initialized nil)
  (max-seq -1)
  (bitmap 0))

(defun dtls-replay-reset (window)
  (setf (dtls-replay-window-initialized window) nil
        (dtls-replay-window-max-seq window) -1
        (dtls-replay-window-bitmap window) 0)
  window)

(defun dtls-replay-status (window seq)
  "Return :NEW, :DUPLICATE or :OLD for SEQ without changing WINDOW."
  (cond
    ((not (dtls-replay-window-initialized window)) :new)
    ((> seq (dtls-replay-window-max-seq window)) :new)
    (t (let ((diff (- (dtls-replay-window-max-seq window) seq)))
         (cond
           ((>= diff 64) :old)
           ((logbitp diff (dtls-replay-window-bitmap window)) :duplicate)
           (t :new))))))

(defun dtls-replay-accept (window seq)
  "Record SEQ in WINDOW."
  (let ((mask (1- (ash 1 64))))
    (cond
      ((not (dtls-replay-window-initialized window))
       (setf (dtls-replay-window-initialized window) t
             (dtls-replay-window-max-seq window) seq
             (dtls-replay-window-bitmap window) 1))
      ((> seq (dtls-replay-window-max-seq window))
       (let ((shift (- seq (dtls-replay-window-max-seq window))))
         (setf (dtls-replay-window-bitmap window)
               (if (>= shift 64)
                   1
                   (logior (logand (ash (dtls-replay-window-bitmap window) shift)
                                   mask)
                           1))
               (dtls-replay-window-max-seq window) seq)))
      (t
       (let ((diff (- (dtls-replay-window-max-seq window) seq)))
         (when (< diff 64)
           (setf (dtls-replay-window-bitmap window)
                 (logior (dtls-replay-window-bitmap window)
                         (ash 1 diff)))))))
    window))

;;; Epoch state: write sequence/key and read key/replay window.

(defstruct dtls-epoch-state
  (write-seq 0)
  (write-key nil)
  (write-iv nil)
  (read-key nil)
  (read-iv nil)
  (read-replay (make-dtls-replay-window)))

(defun dtls-epoch-reset (state)
  (setf (dtls-epoch-state-write-seq state) 0
        (dtls-epoch-state-write-key state) nil
        (dtls-epoch-state-write-iv state) nil
        (dtls-epoch-state-read-key state) nil
        (dtls-epoch-state-read-iv state) nil)
  (dtls-replay-reset (dtls-epoch-state-read-replay state))
  state)

(defun dtls-epoch-set-write-keys (state key iv)
  (setf (dtls-epoch-state-write-key state) key
        (dtls-epoch-state-write-iv state) iv
        (dtls-epoch-state-write-seq state) 0)
  state)

(defun dtls-epoch-set-read-keys (state key iv)
  (setf (dtls-epoch-state-read-key state) key
        (dtls-epoch-state-read-iv state) iv)
  (dtls-replay-reset (dtls-epoch-state-read-replay state))
  state)

(defun %dtls-combined-seq (epoch seq)
  (logior (ash epoch 48) seq))

(defun dtls-encode-record (epoch-state epoch content-type plaintext
                           &key record-seq (advance t)
                             (version +dtls-version-1-2+))
  "Encode one DTLS record.  Returns (VALUES RECORD-BYTES USED-SEQ).
When RECORD-SEQ is supplied it is used instead of the write counter, and
the write counter is moved past it when ADVANCE is true.  VERSION is the
record-layer version placed in the header and in the AEAD AAD; DTLS 1.2
uses #xFEFF for the initial ClientHello/HelloVerifyRequest exchange and
#xFEFD afterwards, matching RFC 6347 and OpenSSL."
  (let* ((seq (or record-seq (dtls-epoch-state-write-seq epoch-state)))
         (payload
           (if (= epoch 0)
               plaintext
               (let ((key (dtls-epoch-state-write-key epoch-state))
                     (iv (dtls-epoch-state-write-iv epoch-state)))
                 (unless (and key iv)
                   (error 'tls-handshake-error
                          :message "DTLS epoch 1 keys are not available"))
                 (let ((tmp (cl-ssl.handshake:make-cipher-state
                             :encryption-key key :iv iv
                             :sequence-number (%dtls-combined-seq epoch seq))))
                   (cl-ssl.crypto:record-encrypt
                    +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
                    tmp content-type plaintext version)))))
         (length (length payload))
         (record (make-array (+ +dtls-record-header-size+ length)
                             :element-type '(unsigned-byte 8))))
    (when (>= length (ash 1 16))
      (error 'tls-handshake-error :message "DTLS record is too large"))
    (setf (aref record 0) content-type)
    (%dtls-put-u16 record 1 version)
    (%dtls-put-u16 record 3 epoch)
    (%dtls-put-u48 record 5 seq)
    (%dtls-put-u16 record 11 length)
    (replace record payload :start1 +dtls-record-header-size+)
    (cond
      ((and record-seq advance)
       (setf (dtls-epoch-state-write-seq epoch-state)
             (max (dtls-epoch-state-write-seq epoch-state) (1+ seq))))
      (advance
       (setf (dtls-epoch-state-write-seq epoch-state)
             (mod (1+ seq) (ash 1 48)))))
    (values record seq)))

(defun dtls-decrypt-record (epoch-state epoch record)
  "Return the plaintext of RECORD, or NIL on authentication failure.
The caller is responsible for replay checks; this function only decrypts."
  (let ((payload (dtls-record-payload record))
        (content-type (dtls-record-type record))
        (version (dtls-record-version record))
        (seq (dtls-record-seq record)))
    (if (= epoch 0)
        payload
        (let ((key (dtls-epoch-state-read-key epoch-state))
              (iv (dtls-epoch-state-read-iv epoch-state)))
          (when (and key iv (>= (length payload) 24))
            (handler-case
                (let ((tmp (cl-ssl.handshake:make-cipher-state
                            :encryption-key key :iv iv
                            :sequence-number (%dtls-combined-seq epoch seq))))
                  (cl-ssl.crypto:record-decrypt
                   +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
                   tmp content-type payload version))
              (error () nil)))))))

;;; DTLS handshake message header helpers.
;;; type(1) length(3) message_seq(2) fragment_offset(3) fragment_length(3)

(defun dtls-encode-handshake-header (msg-type total-length message-seq
                                     fragment-offset fragment-length)
  (let ((hdr (make-array +dtls-handshake-header-size+
                         :element-type '(unsigned-byte 8))))
    (setf (aref hdr 0) msg-type)
    (%dtls-put-u24 hdr 1 total-length)
    (%dtls-put-u16 hdr 4 message-seq)
    (%dtls-put-u24 hdr 6 fragment-offset)
    (%dtls-put-u24 hdr 9 fragment-length)
    hdr))

(defun dtls-wrap-handshake-message (msg-type body message-seq)
  "Wrap an unfragmented handshake message with its 12-byte DTLS header."
  (let* ((len (length body))
         (out (make-array (+ +dtls-handshake-header-size+ len)
                          :element-type '(unsigned-byte 8))))
    (replace out (dtls-encode-handshake-header msg-type len message-seq 0 len))
    (replace out body :start1 +dtls-handshake-header-size+)
    out))

(defun dtls-encode-fragment (msg-type total-length message-seq
                             fragment-offset body start end)
  (let* ((frag-len (- end start))
         (out (make-array (+ +dtls-handshake-header-size+ frag-len)
                          :element-type '(unsigned-byte 8))))
    (replace out (dtls-encode-handshake-header msg-type total-length
                                               message-seq fragment-offset
                                               frag-len))
    (replace out body :start1 +dtls-handshake-header-size+ :start2 start :end2 end)
    out))

(defun dtls-parse-handshake-header (bytes pos)
  "Parse a handshake fragment header at POS.  Returns a plist or NIL."
  (when (< (- (length bytes) pos) +dtls-handshake-header-size+)
    (return-from dtls-parse-handshake-header nil))
  (let ((type (aref bytes pos))
        (total (%dtls-get-u24 bytes (+ pos 1)))
        (seq (%dtls-get-u16 bytes (+ pos 4)))
        (offset (%dtls-get-u24 bytes (+ pos 6)))
        (frag-len (%dtls-get-u24 bytes (+ pos 9))))
    (when (or (> total +dtls-max-handshake-message+)
              (> frag-len total)
              (> (+ offset frag-len) total)
              (> (+ pos +dtls-handshake-header-size+ frag-len)
                 (length bytes)))
      (return-from dtls-parse-handshake-header nil))
    (list :type type :total total :seq seq :offset offset
          :fragment-length frag-len
          :data-start (+ pos +dtls-handshake-header-size+))))
