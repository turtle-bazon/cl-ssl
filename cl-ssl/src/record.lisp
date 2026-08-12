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
  "Encode TLS record to bytes."
  (let ((payload (tls-record-payload record)))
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

(defun decode-record (stream)
  "Read and decode TLS record from stream. Returns record or NIL."
  (let ((header (make-array 5 :element-type '(unsigned-byte 8))))
    ;; Read header
    (let ((bytes-read (read-sequence header stream)))
      (when (< bytes-read 5)
        (return-from decode-record nil)))
    (let ((content-type (aref header 0))
          (version (logior (ash (aref header 1) 8) (aref header 2)))
          (length (logior (ash (aref header 3) 8) (aref header 4))))
      ;; Sanity check
      (when (> length 16709)  ;; Max record size + overhead
        (error "Record too large: ~A bytes" length))
      ;; Read payload
      (let ((payload (make-array length :element-type '(unsigned-byte 8))))
        (when (> length 0)
          (let ((bytes-read (read-sequence payload stream)))
            (when (< bytes-read length)
              (return-from decode-record nil))))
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
