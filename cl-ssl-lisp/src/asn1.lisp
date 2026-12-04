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
      ;; First byte encodes 40*X + Y. X is 0, 1 or 2; for X=2 the second
      ;; component can be larger than 39, so floor/mod is wrong (2.16 is 96,
      ;; not 2.0).
      (let ((first-byte (aref value 0)))
        (cond ((< first-byte 40)
               (push 0 oids)
               (push first-byte oids))
              ((< first-byte 80)
               (push 1 oids)
               (push (- first-byte 40) oids))
              (t
               (push 2 oids)
               (push (- first-byte 80) oids))))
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

(defun %asn1-digits (str)
  "STRS digits, or NIL when STRS is not all digits."
  (and (plusp (length str))
       (every #'digit-char-p str)
       (parse-integer str)))

(defun %asn1-leading-digits (str)
  "How many leading characters of STR are digits."
  (or (position-if-not #'digit-char-p str) (length str)))

(defun %asn1-zone-minutes (str start)
  "The zone offset STR carries from START, in minutes, sign included.
RFC 5280 4.1.2.5 asks for Z, but +HHMM and -HHMM do turn up, and reading the
digits while dropping the zone leaves the time up to 14 hours out."
  (let ((zone (subseq str start)))
    (cond ((zerop (length zone)) 0)
          ((char= (char zone 0) #\Z) 0)
          ((or (char= (char zone 0) #\+) (char= (char zone 0) #\-))
           (let ((sign (if (char= (char zone 0) #\-) -1 1))
                 (hh (%asn1-digits (subseq zone 1 3)))
                 (mm (and (>= (length zone) 5) (%asn1-digits (subseq zone 3 5)))))
             (if (and hh mm) (* sign (+ (* hh 60) mm)) 0)))
          (t 0))))

(defun %asn1-time-value (str widths)
  "The universal time STR encodes, given the digit width of each of
year/month/day/hour/minute in turn; seconds and the zone follow.
Returns NIL when the string is too short or a field is not a number: a
malformed time is not a date, and reading one anyway put certificate dates in
the wrong century."
  (let* ((end (%asn1-leading-digits str))
         (want (reduce #'+ widths))
         (pos 0)
         (nums (loop for w in widths
                     for start = pos
                     do (setf pos (+ pos w))
                     collect (if (<= pos end)
                                 (%asn1-digits (subseq str start pos))
                                 nil))))
    (unless (and (<= want end) (every #'identity nums))
      (return-from %asn1-time-value nil))
    (let ((sec (if (<= (+ want 2) end)
                   (%asn1-digits (subseq str want (+ want 2)))
                   0))
          (zone (%asn1-zone-minutes str end)))
      (destructuring-bind (year month day hour minute) nums
        (unless sec (return-from %asn1-time-value nil))
        ;; A two-digit year: 00-49 mean 2000-2049, 50-99 mean 1950-1999.
        (when (< year 100)
          (incf year (if (< year 50) 2000 1900)))
        ;; ENCODE-UNIVERSAL-TIME has no zone argument: it yields seconds since
        ;; the epoch as UTC, so a time stated in a zone east of Greenwich is
        ;; that much earlier in UTC.
        (let ((stamp (encode-universal-time sec minute hour day month year)))
          (if (zerop zone) stamp (- stamp (* zone 60))))))))

(defun asn1-utc-time (element)
  "Parse ASN.1 UTCTime, which carries a two-digit year and may omit seconds."
  (%asn1-time-value (map 'string #'code-char (asn1-element-value element))
                    '(2 2 2 2 2)))

(defun asn1-generalized-time (element)
  "Parse ASN.1 GeneralizedTime, which carries a four-digit year."
  (%asn1-time-value (map 'string #'code-char (asn1-element-value element))
                    '(4 2 2 2 2)))
