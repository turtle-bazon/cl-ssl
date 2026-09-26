(in-package #:cl-ssl.asn1)

;;; ASN.1 DER parser (ITU-T X.680, X.690)

(defstruct asn1-tag
  class       ; 0=universal, 1=application, 2=context, 3=private
  constructed ; bit 5
  number)     ; tag number

(defstruct asn1-element
  tag
  length
  value
  children)

;;; Tag numbers
(defconstant +tag-boolean+      #x01)
(defconstant +tag-integer+      #x02)
(defconstant +tag-bit-string+   #x03)
(defconstant +tag-octet-string+ #x04)
(defconstant +tag-null+         #x05)
(defconstant +tag-oid+          #x06)
(defconstant +tag-enum+         #x0A)
(defconstant +tag-utf8-string+  #x0C)
(defconstant +tag-sequence+     #x10)
(defconstant +tag-set+          #x11)
(defconstant +tag-printable+    #x13)
(defconstant +tag-t61-string+   #x14)
(defconstant +tag-ia5-string+   #x16)
(defconstant +tag-utc-time+     #x17)
(defconstant +tag-generalized-time+ #x18)
(defconstant +tag-tagged+       #xA0)

(defun read-tag (bytes offset)
  "Read ASN.1 tag from bytes at offset. Returns (values tag bytes-consumed)."
  (when (>= offset (length bytes))
    (return-from read-tag (values nil 0)))
  (let* ((first-byte (aref bytes offset))
         (class (ash first-byte -6))
         (constructed (logbitp 5 first-byte))
         (low-number (logand first-byte #x1F))
         (number low-number)
         (consumed 1))
    ;; Multi-byte tag number
    (when (= low-number #x1F)
      (setf number 0)
      (loop
        (when (>= (+ offset consumed) (length bytes))
          (return-from read-tag (values nil 0)))
        (let ((byte (aref bytes (+ offset consumed))))
          (incf consumed)
          (setf number (logior (ash number 7) (logand byte #x7F)))
          (when (zerop (logand byte #x80))
            (return)))))
    (values (make-asn1-tag :class class :constructed constructed :number number)
            consumed)))

(defun read-length (bytes offset)
  "Read ASN.1 length from bytes at offset. Returns (values length bytes-consumed)."
  (when (>= offset (length bytes))
    (return-from read-length (values nil 0)))
  (let* ((first-byte (aref bytes offset))
         (consumed 1))
    (if (< first-byte #x80)
        ;; Short form
        (values first-byte consumed)
        ;; Long form
        (let ((num-bytes (logand first-byte #x7F)))
          (when (> (+ offset consumed num-bytes) (length bytes))
            (return-from read-length (values nil 0)))
          (let ((length 0))
            (dotimes (i num-bytes)
              (setf length (logior (ash length 8) (aref bytes (+ offset consumed i)))))
            (values length (+ consumed num-bytes)))))))

(defun parse-asn1 (bytes &optional (offset 0) (end (length bytes)))
  "Parse ASN.1 element from bytes. Returns (values element bytes-consumed)."
  (multiple-value-bind (tag tag-len)
      (read-tag bytes offset)
    (unless tag
      (return-from parse-asn1 (values nil 0)))
    (multiple-value-bind (length len-len)
        (read-length bytes (+ offset tag-len))
      (unless length
        (return-from parse-asn1 (values nil 0)))
      (let* ((value-start (+ offset tag-len len-len))
             (value-end (min (+ value-start length) end))
             (actual-length (- value-end value-start)))
        ;; Adjust length if we hit end boundary
        (when (< actual-length length)
          (setf length actual-length))
        (let ((value (make-array length :element-type '(unsigned-byte 8))))
          (when (> length 0)
            (replace value bytes :start1 0 :start2 value-start :end2 value-end))
          (values (make-asn1-element
                   :tag tag
                   :length length
                   :value value
                   :children nil)
                  (+ tag-len len-len length)))))))

(defun parse-asn1-sequence (bytes &optional (offset 0))
  "Parse ASN.1 SEQUENCE or SET and return list of child elements."
  (multiple-value-bind (element consumed)
      (parse-asn1 bytes offset)
    (when (and element
               (asn1-tag-constructed (asn1-element-tag element)))
      (let ((children nil)
            (child-offsets nil)
            (pos (+ offset (- consumed (asn1-element-length element))))
            (end (+ offset consumed)))
        (loop while (< pos end)
              do (multiple-value-bind (child child-consumed)
                     (parse-asn1 bytes pos)
                   (when child
                     (push pos child-offsets)
                     (push child children)
                     (incf pos child-consumed))))
        (setf (asn1-element-children element) (nreverse children))
        ;; Recursively parse constructed children
        (loop for child in (asn1-element-children element)
              for cpos in (nreverse child-offsets)
              when (asn1-tag-constructed (asn1-element-tag child))
              do (let ((parsed (parse-asn1-sequence bytes cpos)))
                   (when parsed
                     (setf (asn1-element-children child)
                           (asn1-element-children parsed)))))
        (values element consumed)))))

;;; Helper functions

(defun asn1-integer (element)
  "Get integer value from ASN.1 INTEGER element."
  (let ((value 0))
    (dotimes (i (asn1-element-length element))
      (setf value (logior (ash value 8) (aref (asn1-element-value element) i))))
    value))

(defun asn1-bit-string (element)
  "Get bit string from ASN.1 BIT STRING element."
  (let ((unused-bits (aref (asn1-element-value element) 0))
        (data (make-array (1- (asn1-element-length element))
                          :element-type '(unsigned-byte 8))))
    (replace data (asn1-element-value element) :start1 0 :start2 1)
    (values data unused-bits)))

(defun asn1-octet-string (element)
  "Get octet string from ASN.1 OCTET STRING element."
  (asn1-element-value element))

(defun asn1-object-identifier (element)
  "Get OID as list of integers from ASN.1 OBJECT IDENTIFIER element."
  (let ((value (asn1-element-value element))
        (oids nil))
    (when (> (length value) 0)
      ;; First byte encodes 40*X + Y
      (let ((first-byte (aref value 0)))
        (push (floor first-byte 40) oids)
        (push (mod first-byte 40) oids))
      ;; Remaining bytes use standard variable-length encoding
      (let ((current 0))
        (loop for i from 1 below (length value)
              do (let ((byte (aref value i)))
                   (setf current (logior (ash current 7) (logand byte #x7F)))
                   (when (zerop (logand byte #x80))
                     (push current oids)
                     (setf current 0))))))
    (nreverse oids)))

(defun asn1-sequence (element)
  "Get children of ASN.1 SEQUENCE element."
  (asn1-element-children element))

(defun asn1-set (element)
  "Get children of ASN.1 SET element."
  (asn1-element-children element))

(defun asn1-tagged (element)
  "Get the tag number of a context-specific tagged element."
  (asn1-tag-number (asn1-element-tag element)))

(defun asn1-utc-time (element)
  "Parse ASN.1 UTCTime to universal time."
  (let ((str (map 'string #'code-char (asn1-element-value element))))
    ;; Format: YYMMDDHHMMSSZ or YYMMDDHHMM+HHMM
    (let ((year (parse-integer (subseq str 0 2)))
          (month (parse-integer (subseq str 2 4)))
          (day (parse-integer (subseq str 4 6)))
          (hour (parse-integer (subseq str 6 8)))
          (min (parse-integer (subseq str 8 10)))
          (sec (parse-integer (subseq str 10 12))))
      ;; UTCTime carries two digits: 00-49 mean 2000-2049, 50-99 mean
      ;; 1950-1999. Adding 1900 with INCF put every certificate a century
      ;; and a quarter in the past, so no certificate ever looked valid.
      (setf year (if (< year 50) (+ year 2000) (+ year 1900)))
      (encode-universal-time sec min hour day month year 0))))

(defun asn1-generalized-time (element)
  "Parse ASN.1 GeneralizedTime to universal time."
  (let ((str (map 'string #'code-char (asn1-element-value element))))
    ;; Format: YYYYMMDDHHMMSSZ
    (let ((year (parse-integer (subseq str 0 4)))
          (month (parse-integer (subseq str 4 6)))
          (day (parse-integer (subseq str 6 8)))
          (hour (parse-integer (subseq str 8 10)))
          (min (parse-integer (subseq str 10 12)))
          (sec (parse-integer (subseq str 12 14))))
      (encode-universal-time sec min hour day month year 0))))
