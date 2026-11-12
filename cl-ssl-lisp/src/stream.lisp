;;;; stream.lisp -- Gray streams front-end over the TLS context.
;;;
;;; TLS-STREAM is a bidirectional binary gray stream: WRITE-SEQUENCE
;;; encrypts application data into TLS records and READ-SEQUENCE decrypts
;;; them, so existing I/O code works unmodified.

(in-package #:cl-ssl)

(defparameter *tls-stream-max-record* 16384
  "Maximum plaintext bytes buffered before a record is emitted.")

(defclass tls-stream
    (trivial-gray-streams:trivial-gray-stream-mixin
     trivial-gray-streams:fundamental-binary-input-stream
     trivial-gray-streams:fundamental-binary-output-stream)
  ((context :initarg :context :reader tls-stream-context
            :type tls-context)
   (in-buffer :initform nil
              :type (or null (simple-array (unsigned-byte 8) (*))))
   (in-pos :initform 0 :type fixnum)
   (eof-p :initform nil :type boolean)
   (out-buffer :initform (make-array 16 :element-type '(unsigned-byte 8)
                                     :adjustable t :fill-pointer 0))
   (closed-p :initform nil :type boolean)))

(defun make-tls-stream (ctx)
  "Return a binary gray stream wrapping the handshaked TLS context CTX.
Writes become encrypted application-data records; reads return decrypted
plaintext. Closing the stream flushes pending writes, sends close_notify
and closes the underlying connection."
  (make-instance 'tls-stream :context ctx))

(defmacro with-tls-stream ((var ctx) &body body)
  "Bind VAR to a TLS-STREAM over handshaked context CTX for BODY,
closing it afterwards."
  `(let ((,var (make-tls-stream ,ctx)))
     (unwind-protect (progn ,@body)
       (when (open-stream-p ,var)
         (close ,var)))))

;;; ---------------------------------------------------------------- write

(defun %tls-stream-flush-out (stream)
  "Encrypt+send everything pending in OUT-BUFFER."
  (with-slots (context out-buffer) stream
    (when (plusp (length out-buffer))
      (tls-send-application-data context out-buffer)
      (setf (fill-pointer out-buffer) 0))))

(defmethod trivial-gray-streams:stream-write-byte ((stream tls-stream) byte)
  (with-slots (out-buffer closed-p) stream
    (when closed-p (error 'stream-error :stream stream))
    (vector-push-extend byte out-buffer)
    (when (>= (length out-buffer) *tls-stream-max-record*)
      (%tls-stream-flush-out stream)))
  byte)

(defmethod trivial-gray-streams:stream-write-sequence
    ((stream tls-stream) seq start end &key)
  ;; Flush any small buffered bytes first so ordering is preserved, then
  ;; hand vector data straight to the record layer (which splits into
  ;; multiple records as needed).
  (%tls-stream-flush-out stream)
  (let ((end (or end (length seq))))
    (if (and (vectorp seq)
             (typep seq '(vector (unsigned-byte 8))))
        (when (> end start)
          (tls-send-application-data (tls-stream-context stream) seq
                                     :start start :end end))
        ;; Non-(unsigned-byte 8) sequence fallback.
        (loop for i from start below end
              do (trivial-gray-streams:stream-write-byte stream (elt seq i)))))
  seq)

(defmethod trivial-gray-streams:stream-force-output ((stream tls-stream))
  (%tls-stream-flush-out stream)
  (ignore-errors (force-output (tls-context-stream (tls-stream-context stream))))
  nil)

(defmethod trivial-gray-streams:stream-finish-output ((stream tls-stream))
  (%tls-stream-flush-out stream)
  (ignore-errors (finish-output (tls-context-stream (tls-stream-context stream))))
  nil)

;;; ----------------------------------------------------------------- read

(defun %tls-stream-refill (stream)
  "Pull the next application-data record's plaintext into IN-BUFFER.
Returns T if data is available, NIL on clean close/alert."
  (with-slots (context in-buffer in-pos eof-p) stream
    (loop
      (let ((plain (tls-receive-application-data context)))
        (cond
          ((null plain)
           (setf eof-p t)
           (return nil))
          ((plusp (length plain))
           (setf in-buffer plain in-pos 0)
           (return t)))
        ;; Empty plaintext: keep reading.
        ))))

(defmethod trivial-gray-streams:stream-read-byte ((stream tls-stream))
  (with-slots (in-buffer in-pos eof-p) stream
    (loop
      (cond (eof-p (return :eof))
            ((null in-buffer)
             (unless (%tls-stream-refill stream) (return :eof)))
            ((< in-pos (length in-buffer))
             (return (prog1 (aref in-buffer in-pos) (incf in-pos))))
            (t (setf in-buffer nil))))))

(defmethod trivial-gray-streams:stream-read-sequence
    ((stream tls-stream) seq start end &key)
  (loop with index = start
        do (cond
             ((>= index end) (return index))
             ((slot-value stream 'eof-p) (return index))
             ((slot-value stream 'in-buffer)
              (with-slots (in-buffer in-pos) stream
                (let* ((avail (- (length in-buffer) in-pos))
                       (want (- end index))
                       (n (min avail want)))
                  (replace seq in-buffer :start1 index :start2 in-pos
                                         :end2 (+ in-pos n))
                  (incf index n)
                  (incf in-pos n)
                  (when (>= in-pos (length in-buffer))
                    (setf (slot-value stream 'in-buffer) nil)))))
             (t
              (unless (%tls-stream-refill stream) (return index))))))

;;; ------------------------------------------------------------ lifecycle

(defmethod trivial-gray-streams:stream-listen ((stream tls-stream))
  (not (null (slot-value stream 'in-buffer))))

(defmethod close ((stream tls-stream) &key abort)
  (with-slots (context closed-p) stream
    (unless closed-p
      (setf closed-p t)
      (unless abort
        (ignore-errors (%tls-stream-flush-out stream)))
      ;; close_notify, then underlying close; tolerate dead peers.
      (ignore-errors (tls-close context))
      (ignore-errors (close (tls-context-stream context)))))
  (values))

(defmethod interactive-p ((stream tls-stream)) nil)
