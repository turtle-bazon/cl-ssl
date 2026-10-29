;;; A stream over bytes the caller already has, for a handshake that must not
;;; block.
;;;
;;; fast-http's parser takes (DATA &KEY START END) and keeps its state in the
;;; object it was made from: it is handed whatever arrived, consumes what it
;;; can, and leaves the rest. A TLS handshake that wants the same property
;;; needs a stream with the same shape, and there is no way to get that out of
;;; a file descriptor: a socket read blocks the thread, and in a server the
;;; thread that runs the handshake is the event loop.
;;;
;;; So the transport keeps the bytes and hands them over. This stream holds
;;; what has arrived and collects what the handshake writes. Reading past what
;;; it has signals TLS-NEED-MORE-INPUT, which the loop answers by waiting for
;;; the next read callback rather than by blocking; a socket stream still
;;; returns NIL at EOF, so a starved read and a closed connection stay
;;; distinguishable.
;;;
;;; It is a TRIVIAL-GRAY-STREAM rather than a structure with STREAM-* functions:
;;; those functions are generics on the stream class, and a function of the same
;;; name defined here would be a different one that nothing calls.

(in-package #:cl-ssl)

(define-condition tls-error (error)
  ((message :initarg :message :reader tls-error-message :initform nil))
  (:report (lambda (c s) (format s "TLS error: ~A" (tls-error-message c)))))

(define-condition tls-need-more-input (tls-error)
  ((stream :initarg :stream :reader tls-need-more-input-stream))
  (:report (lambda (c s)
             (declare (ignore c))
             (format s "TLS: the peer has not sent the next record yet"))))

(define-condition tls-peer-closed (tls-error)
  ((what :initarg :what :reader tls-peer-closed-what))
  (:report (lambda (c s)
             (format s "Connection closed while reading ~A"
                     (tls-peer-closed-what c)))))

(defun peer-closed (what)
  "The connection ended in the middle of WHAT, which is not the same as WHAT
never having arrived: a caller that waits for more input would wait forever."
  (error 'tls-peer-closed :what what))

(defclass tls-buffered-stream
    (trivial-gray-streams:trivial-gray-stream-mixin
     ;; The fundamental classes, not a ready-made stream class: the package
     ;; exports the mixin and the mirror classes rather than a concrete stream,
     ;; and the mixin is what ties a method to the right one.
     trivial-gray-streams:fundamental-binary-input-stream
     trivial-gray-streams:fundamental-binary-output-stream)
  ((buffer :initform #() :initarg :buffer :accessor tls-buffered-stream-buffer
           :documentation "Bytes from the peer that have not been consumed.
A fill pointer would be the usual way to track that, but SBCL treats an
adjustable vector and a fill-pointer vector as different kinds of object and
REPLACE will not extend one, so the count of consumed bytes is kept separately
and the buffer is compacted by hand.")
   (position :initform 0 :initarg :position :accessor tls-buffered-stream-position
             :documentation "How much of BUFFER has been consumed.")
   (output :initform nil :initarg :output :accessor tls-buffered-stream-output
           :documentation "Records the handshake wrote, most recent first.
Drained by the caller with tls-buffered-output, which is what makes the write
side as non-blocking as the read side.")
   (closed-p :initform nil :initarg :closed-p :accessor tls-buffered-stream-closed-p))
  (:documentation "A stream that reads octets the caller already has."))

(defun tls-octets (data)
  "DATA as a vector of octets.
A literal #(...) is a general vector, not a (VECTOR (UNSIGNED-BYTE 8)), so the
test is on the element type rather than on VECTORP."
  (if (typep data '(vector (unsigned-byte 8)))
      data
      (coerce data '(vector (unsigned-byte 8)))))

(defun make-tls-buffered-stream (data &optional output)
  "A stream that reads DATA, an octet vector the caller has already received."
  (make-instance 'tls-buffered-stream
                 :buffer (tls-octets data)
                 :output (or output nil)))

(defun tls-buffered-feed (stream data)
  "Append DATA, more bytes from the peer, to STREAM's unread buffer.
This is the whole integration: the read callback calls it, then runs the
handshake, which consumes what it can and signals when it wants more."
  (let ((stream-buffer (tls-buffered-stream-buffer stream))
        (position (tls-buffered-stream-position stream))
        ;; Copy: the caller (cl-pnet) reuses its read buffer across reads,
        ;; so retaining DATA directly would let the next read overwrite bytes
        ;; the handshake has not consumed yet.
        (bytes (copy-seq (tls-octets data))))
    ;; Take the buffer wholesale only when there is nothing unread in it. A
    ;; zero POSITION means nothing has been consumed yet, not that the buffer is
    ;; empty, and taking it wholesale there threw away bytes the handshake had
    ;; not been given yet.
    (if (zerop (- (length stream-buffer) position))
        (setf (tls-buffered-stream-buffer stream) bytes
              (tls-buffered-stream-position stream) 0)
        (let* ((unread (- (length stream-buffer) position))
               (merged (make-array (+ unread (length bytes))
                                   :element-type '(unsigned-byte 8))))
          ;; What is already there and not yet read comes first: the consumed
          ;; prefix is dropped, not the bytes still waiting to be parsed.
          (replace merged stream-buffer :start2 position)
          (replace merged bytes :start1 unread)
          (setf (tls-buffered-stream-buffer stream) merged
                (tls-buffered-stream-position stream) 0)))
    stream))

(defun tls-buffered-pending-p (stream)
  "True when STREAM holds bytes the handshake has not read yet."
  (< (tls-buffered-stream-position stream)
     (length (tls-buffered-stream-buffer stream))))

(defun tls-buffered-output (stream)
  "The octets the handshake has written since the last drain, in order, and
forgets them. NIL when it wrote nothing.
One vector rather than the list of writes it was made of, because that is what
the caller wants: a TLS record layer is a stream of bytes and does not care
where the writes fell. WRITE-SEQUENCE on a byte stream is permitted to call
WRITE-BYTE once per element, and SBCL does, so a handshake that wrote three
records comes back here as one buffer of all three rather than as a list of
single bytes."
  (let ((written (nreverse (tls-buffered-stream-output stream))))
    (setf (tls-buffered-stream-output stream) nil)
    (when written
      (let ((out (make-array (reduce #'+ written :key #'length :initial-value 0)
                             :element-type '(unsigned-byte 8)))
            (at 0))
        (dolist (chunk written out)
          (replace out chunk :start1 at)
          (incf at (length chunk)))))))

(defun tls-buffered-drain-buffer (stream)
  "Drop the consumed prefix of the buffer. Called by the loop when the
handshake is done with a pass, so a connection that sends a long stream of
records does not hold every byte it ever sent."
  (when (plusp (tls-buffered-stream-position stream))
    (setf (tls-buffered-stream-buffer stream)
          (subseq (tls-buffered-stream-buffer stream)
                  (tls-buffered-stream-position stream))
          (tls-buffered-stream-position stream) 0))
  stream)

(defun tls-buffered-starved-p (stream)
  "True when STREAM has bytes still to give the peer has not sent yet.
This is the whole contract of the stream, and it is a deliberate departure from
a general-purpose stream: asked for bytes that have not arrived, it signals
TLS-NEED-MORE-INPUT rather than reporting end of input. A peer that has not
finished sending is not a peer that has gone, and the record layer above cannot
tell those apart if the stream says EOF for both.

It is also the only workable answer here. READ-SEQUENCE into a byte array of
known element type is implemented per element, and SBCL stores whatever READ-BYTE
returns without looking at the end-of-file flag, so a stream that answers an
empty read with NIL breaks the destination array. Returning a short count for a
request that spans what has arrived and what has not is still right, and that is
what the read method below does: nothing is consumed that is not copied, so a
caller that catches the condition knows exactly how much of its request is
still outstanding."
  (and (not (tls-buffered-pending-p stream))
       (not (tls-buffered-stream-closed-p stream))))

(defun %tls-buffered-read (stream buffer start end)
  "Copy what STREAM has into BUFFER between START and END, and return the count.
Assumes the bytes are there: the caller has already signalled for the ones that
are not."
  (let* ((from (tls-buffered-stream-position stream))
         (count (min (- end start)
                     (- (length (tls-buffered-stream-buffer stream)) from))))
    (replace buffer (tls-buffered-stream-buffer stream)
             :start1 start :end1 (+ start count) :start2 from)
    (incf (tls-buffered-stream-position stream) count)
    count))

;; STREAM-ELEMENT-TYPE and STREAM-WRITE-ELEMENT-TYPE are the CL generics, not
   ;; trivial-gray-streams ones: that package exports only the gray functions it
   ;; re-exports, and these are the standard stream functions READ-SEQUENCE calls
   ;; before it reads anything.
   (defmethod stream-element-type ((stream tls-buffered-stream))
  ;; Spelled out rather than inherited: READ-SEQUENCE asks for this before it
  ;; reads anything, so a stream without it cannot be read at all.
  (declare (ignore stream))
  '(unsigned-byte 8))

(defmethod stream-write-element-type ((stream tls-buffered-stream))
  (declare (ignore stream))
  '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-read-sequence
    ((stream tls-buffered-stream) buffer start end &key)
  ;; &KEY is not decoration: the generic accepts :ELEMENT-TYPE, and a method
  ;; that does not accept it cannot be added to the generic at all.
  ;;
  ;; A condition, not a short read. READ-SEQUENCE is entitled to call the stream
  ;; again until the request is satisfied, so it is the stream that has to be
  ;; able to say it has run dry; the count it would otherwise return is not
  ;; usable, because SBCL implements a read into a byte array as a READ-BYTE
  ;; loop and a condition from the second call comes out of READ-SEQUENCE with
  ;; the bytes already copied and no count. The record layer measures what it
  ;; got instead of asking.
  (cond ((tls-buffered-pending-p stream)
         (%tls-buffered-read stream buffer start end))
        ((tls-buffered-stream-closed-p stream) 0)
        (t (error 'tls-need-more-input :stream stream))))

(defmethod trivial-gray-streams:stream-read-byte ((stream tls-buffered-stream))
  (cond ((tls-buffered-pending-p stream)
         (prog1 (aref (tls-buffered-stream-buffer stream)
                      (tls-buffered-stream-position stream))
           (incf (tls-buffered-stream-position stream))))
        ((tls-buffered-stream-closed-p stream)
         (values nil t))
        (t (error 'tls-need-more-input :stream stream))))

(defmethod trivial-gray-streams:stream-listen ((stream tls-buffered-stream))
  (tls-buffered-pending-p stream))

(defmethod trivial-gray-streams:stream-read-line ((stream tls-buffered-stream))
  ;; Nobody in the TLS path reads lines; saying so beats returning something
  ;; that looks like one.
  (error "TLS buffered stream: no line protocol here"))

(defmethod trivial-gray-streams:stream-unread-char ((stream tls-buffered-stream) character)
  (declare (ignore stream character))
  (error "TLS buffered stream: characters are not decoded, read octets"))

(defmethod trivial-gray-streams:stream-write-sequence
    ((stream tls-buffered-stream) buffer start end &key)
  (let ((bytes (make-array (- end start) :element-type '(unsigned-byte 8))))
    (replace bytes buffer :start1 0 :start2 start :end2 end)
    (push bytes (tls-buffered-stream-output stream))
    (- end start)))

(defmethod trivial-gray-streams:stream-write-byte ((stream tls-buffered-stream) byte)
  (push (vector byte) (tls-buffered-stream-output stream))
  byte)

(defmethod trivial-gray-streams:stream-write-string ((stream tls-buffered-stream) string &optional start end)
  (declare (ignore start end))
  (stream-write-byte stream (char-code (char string 0))))

(defmethod trivial-gray-streams:stream-finish-output ((stream tls-buffered-stream))
  (declare (ignore stream))
  nil)

(defmethod trivial-gray-streams:stream-force-output ((stream tls-buffered-stream))
  (declare (ignore stream))
  nil)

(defmethod trivial-gray-streams:stream-clear-output ((stream tls-buffered-stream))
  (setf (tls-buffered-stream-output stream) nil)
  nil)

(defmethod close ((stream tls-buffered-stream) &key abort)
  (declare (ignore abort))
  (setf (tls-buffered-stream-closed-p stream) t)
  nil)

(defmethod interactive-p (stream)
  (declare (ignore stream))
  nil)
