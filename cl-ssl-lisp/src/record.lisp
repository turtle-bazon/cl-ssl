(in-package #:cl-ssl.record)

;;; TLS record layer (RFC 5246 Section 6)

;;; Content types
(defconstant +content-change-cipher-spec+ 20)
(defconstant +content-alert+ 21)
(defconstant +content-handshake+ 22)
(defconstant +content-application-data+ 23)

;;; TLS versions
(defconstant +tls-version-1-0+  #x0301)
(defconstant +tls-version-1-1+  #x0302)
(defconstant +tls-version-1-2+  #x0303)

(defstruct tls-record
  content-type
  version
  length
  payload)

(defun encode-record (record)
  "Encode TLS record to bytes. Signals an error if payload exceeds
the maximum TLS record size."
  (let ((payload (tls-record-payload record)))
    (when (> (length payload) 16640)
      (error "TLS record payload too large: ~D bytes" (length payload)))
    (let ((bytes (make-array (+ 5 (length payload)) :element-type '(unsigned-byte 8))))
      ;; Content type
      (setf (aref bytes 0) (tls-record-content-type record))
      ;; Version (16 bits)
      (setf (aref bytes 1) (logand (ash (tls-record-version record) -8) #xFF))
      (setf (aref bytes 2) (logand (tls-record-version record) #xFF))
      ;; Length (16 bits)
      (setf (aref bytes 3) (logand (ash (length payload) -8) #xFF))
      (setf (aref bytes 4) (logand (length payload) #xFF))
      ;; Payload
      (when payload
        (replace bytes payload :start1 5))
      bytes)))

(defconstant +max-tls-record-size+ 16640
  "Maximum TLS record size: 2^14 + 256 for encrypted records.")

(defun read-exactly (buffer stream count)
  "Read exactly COUNT bytes into BUFFER starting at index 0.
Returns T on success, NIL if EOF reached before COUNT bytes read.
Propagates TLS-NEED-MORE-INPUT from a buffered stream that has run out of
bytes without being closed: nothing has gone wrong, the peer has not finished
sending, and a caller that catches the condition waits for the next read rather
than deciding the connection has failed. Nothing is consumed that is not copied
first, so the caller can see how much of its request is still outstanding."
  (let ((total 0))
    (loop while (< total count)
          do (let ((n (read-sequence buffer stream
                                     :start total :end count)))
               (when (zerop n)
                 (return-from read-exactly nil))
               (incf total n)))
    t))

(defun tls-content-type-p (content-type)
  "True for the content types a TLS record may carry (RFC 8446 5.1)."
  (or (= content-type +content-change-cipher-spec+)
      (= content-type +content-alert+)
      (= content-type +content-handshake+)
      (= content-type +content-application-data+)))

(defvar *decode-record-count* 0
  "Records handed to callers since load, kept because it is the one number that
says whether a peer is sending data or empty records.")

(defstruct (tls-record-reader (:constructor make-tls-record-reader))
  ;; Where a record read got to, so a read abandoned half way through can be
  ;; finished when the rest of the bytes arrive. The record layer cannot decide
  ;; for itself whether a short read means "wait" or "the peer is gone", so it
  ;; reports which and the caller acts on it; a caller that cannot wait, such as
  ;; the blocking path in decode-record, simply reads again.
  (phase :header)
  (header (make-array 5 :element-type '(unsigned-byte 8)))
  (header-got 0)
  (payload nil)
  (payload-got 0)
  (content-type 0)
  (version 0)
  (length 0))

(defun read-available-once (stream)
  "One octet from STREAM, or NIL at the end of the connection."
  (let ((byte (read-byte stream)))
    (and byte (if (> byte 255) (logand byte #xFF) byte))))

(defun %read-available-bytes (buffer stream start count total)
  "Fill BUFFER from START with up to COUNT octets, COUNT being what is still
wanted and TOTAL how many are already there. A byte at a time, and a NIL from
the stream is the end of the connection rather than an octet."
  (loop while (< total count)
        do (let ((byte (read-available-once stream)))
             (if (null byte)
                 (return-from %read-available-bytes total)
                 (progn
                   (setf (aref buffer (+ start total)) byte)
                   (incf total)))))
  total)

(defun %read-available-buffered (buffer stream start count)
  "The same for a buffered stream, which is asked for what it has and reports
what it handed over rather than what it was asked for."
  (if (or (zerop count)
          (>= start (length buffer))
          (cl-ssl::tls-buffered-stream-closed-p stream))
      0
      (let ((before (cl-ssl::tls-buffered-stream-position stream)))
        (handler-case (read-sequence buffer stream
                                     :start start :end (+ start count))
          (cl-ssl::tls-need-more-input () nil))
        (- (cl-ssl::tls-buffered-stream-position stream) before))))

(defun read-available (buffer stream start count)
  "Copy up to COUNT bytes into BUFFER starting at START. Returns how many.
Never signals: a stream that says it needs more input is treated as having no
more for now, and a stream that has ended is treated the same way.

On a buffered stream it measures what the stream handed over rather than
trusting the count that comes back from READ-SEQUENCE, because on a byte array
of known element type SBCL implements that as a loop over READ-BYTE and the
condition comes out of the call with the bytes already copied and no count."
  (if (typep stream 'cl-ssl::tls-buffered-stream)
      (%read-available-buffered buffer stream start count)
      (%read-available-bytes buffer stream start count 0)))
(defun read-record-header (reader stream)
  "Fill in the five header bytes of READER, resuming where it stopped.
Returns how many are still wanted, so NIL-free to read: zero means the header
is complete and the caller can check it."
  (let* ((got (tls-record-reader-header-got reader))
         (read (read-available (tls-record-reader-header reader) stream got
                               (- 5 got))))
    (setf (tls-record-reader-header-got reader) (+ got read))
    (- 5 (tls-record-reader-header-got reader))))

(defun read-record-check-header (reader)
  "Check the header that has just been read in full, and set up the payload.
Signals on a protocol violation, as the record layer always has: a content type
that is not one TLS defines, or a record longer than the format allows, is not
something to wait for."
  (let* ((header (tls-record-reader-header reader))
         (content-type (aref header 0))
         (length (logior (ash (aref header 3) 8) (aref header 4))))
    (unless (tls-content-type-p content-type)
      (error "Invalid TLS record content type: ~D" content-type))
    (when (> length +max-tls-record-size+)
      (error "TLS record too large: ~D bytes" length))
    (setf (tls-record-reader-content-type reader) content-type
          (tls-record-reader-version reader) (logior (ash (aref header 1) 8)
                                                     (aref header 2))
          (tls-record-reader-length reader) length
          (tls-record-reader-payload reader) (make-array length
                                                         :element-type '(unsigned-byte 8))
          (tls-record-reader-payload-got reader) 0
          (tls-record-reader-phase reader) :payload)
    reader))

(defun read-short-status (stream)
  "Whether a read that came up short is a peer to wait for or a connection that
ended.
Only a buffered stream can come up short while still being open, and an open
one is a peer that has not sent the rest: a socket read blocks until it has the
bytes or the connection is over, so a short read there is the end by definition."
  (if (and (typep stream 'cl-ssl::tls-buffered-stream)
           (cl-ssl::tls-buffered-starved-p stream))
      :starved
      :eof))

(defun read-record (reader stream)
  "One record from STREAM, resuming wherever READER stopped last time.
Returns (values record status), where STATUS is:

  :ok      - RECORD is a whole record
  :starved - the peer has not sent the rest yet; call again when more arrives
  :eof     - the connection ended first

Nothing is consumed that is not kept: a starved read leaves READER holding the
header and payload bytes it has already taken, which is the whole point. A
header that has arrived but no payload, or a payload that is three bytes short,
is the normal case on a network, not an error to report."
  (when (eq (tls-record-reader-phase reader) :header)
    (unless (zerop (read-record-header reader stream))
      (return-from read-record (values nil (read-short-status stream))))
    (read-record-check-header reader))
  (let* ((length (tls-record-reader-length reader))
         (got (tls-record-reader-payload-got reader)))
    (unless (= got length)
      (let ((read (read-available (tls-record-reader-payload reader) stream got
                                 (- length got))))
        (incf (tls-record-reader-payload-got reader) read)
        (unless (= (tls-record-reader-payload-got reader) length)
          (return-from read-record (values nil (read-short-status stream))))))
    (let ((record (make-tls-record
                   :content-type (tls-record-reader-content-type reader)
                   :version (tls-record-reader-version reader)
                   :length (tls-record-reader-length reader)
                   :payload (tls-record-reader-payload reader))))
      ;; Not PROG1: it binds its first form, which throws away every value past
      ;; the first, and the status is the second.
      (incf *decode-record-count*)
      (setf (tls-record-reader-phase reader) :header
            ;; HEADER-GOT has to go back to zero as well, or the next record
            ;; asks for no header at all and is read out of the one before it.
            (tls-record-reader-header-got reader) 0
            (tls-record-reader-payload reader) nil
            (tls-record-reader-payload-got reader) 0)
      (values record :ok))))

(defvar *record-reader* nil
  "The reader DECODE-RECORD resumes, or NIL for a fresh one.

A record that arrives in three pieces has to be read from the first piece on
three separate occasions when the caller is being called back between arrivals,
and the bytes already taken have to be remembered somewhere other than the call
stack. A caller that blocks does not care, and is best served by starting fresh
every time, which is what NIL does.")

(defun active-record-reader ()
  (or *record-reader* (make-tls-record-reader)))

(defun decode-record (stream)
  "Read and decode TLS record from stream. Returns tls-record or NIL on EOF.
Signals an error on protocol violations (bad content type, oversized record).
Loops over read-record until the record is whole, which on a socket is the
behaviour this has always had: the read blocks. A buffered stream has no
blocking read, so a peer that has not sent the rest signals
TLS-NEED-MORE-INPUT and the caller's loop takes over from there. Bind
*RECORD-READER* to have the part-read record carried over to the next call."
  (let ((reader (active-record-reader)))
    (loop
      (multiple-value-bind (record status) (read-record reader stream)
        (cond ((eq status :ok) (return record))
              ((eq status :eof) (return nil))
              (t (error 'cl-ssl::tls-need-more-input :stream stream)))))))

(defun encode-record-bytes (content-type version payload)
  "Encode a TLS record to bytes."
  (encode-record (make-tls-record
                  :content-type content-type
                  :version version
                  :length (length payload)
                  :payload payload)))
