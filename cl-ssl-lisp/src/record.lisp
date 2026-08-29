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
Returns T on success, NIL if EOF reached before COUNT bytes read."
  (let ((total 0))
    (loop while (< total count)
          do (let ((n (read-sequence buffer stream
                                     :start total :end count)))
               (when (zerop n)
                 (return-from read-exactly nil))
               (incf total n)))
    t))

(defvar *decode-record-count* 0)

(defun decode-record (stream)
  "Read and decode TLS record from stream. Returns tls-record or NIL on EOF.
Signals an error on protocol violations (bad content type, oversized record).
Handles partial reads correctly by looping until the full record is received."
  (let ((header (make-array 5 :element-type '(unsigned-byte 8))))
    ;; Read exactly 5 header bytes
    (unless (read-exactly header stream 5)
      (return-from decode-record nil))
    (incf *decode-record-count*)
    (let ((content-type (aref header 0))
          (version (logior (ash (aref header 1) 8) (aref header 2)))
          (length (logior (ash (aref header 3) 8) (aref header 4))))
      ;; Log raw bytes
      (with-open-file (f "/tmp/raw-reads.txt" :direction :output
                         :if-exists :append :if-does-not-exist :create)
        (format f "REC#~D header=~{~2,'0X~}~%" *decode-record-count*
                (coerce header 'list)))
      ;; Validate content type
      (unless (or (= content-type +content-change-cipher-spec+)
                  (= content-type +content-alert+)
                  (= content-type +content-handshake+)
                  (= content-type +content-application-data+))
        (error "Invalid TLS record content type: ~D" content-type))
      ;; Sanity check size
      (when (> length +max-tls-record-size+)
        (error "TLS record too large: ~D bytes" length))
      ;; Read payload with proper partial-read handling
      (let ((payload (make-array length :element-type '(unsigned-byte 8))))
        (when (> length 0)
          (unless (read-exactly payload stream length)
            (error "Connection closed mid-record")))
        (when (<= length 512)
          (with-open-file (f "/tmp/record-dump.bin" :direction :output
                             :element-type '(unsigned-byte 8) :if-exists :append
                             :if-does-not-exist :create)
            (write-sequence header f)
            (write-sequence payload f)))
        (make-tls-record
         :content-type content-type
         :version version
         :length length
         :payload payload)))))
(defun encode-record-bytes (content-type version payload)
  "Encode a TLS record to bytes."
  (encode-record (make-tls-record
                  :content-type content-type
                  :version version
                  :length (length payload)
                  :payload payload)))
