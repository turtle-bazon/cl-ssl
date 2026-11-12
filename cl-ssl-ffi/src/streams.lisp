;;;; streams.lisp -- Gray streams integration for SSL
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; SSL Stream class
;;; ---------------------------------------------------------------------------

(defclass ssl-stream (trivial-gray-streams:fundamental-binary-input-stream
                      trivial-gray-streams:fundamental-binary-output-stream)
  ((connection
    :initarg :connection
    :accessor ssl-stream-connection
    :documentation "The SSL connection.")
   (context
    :initarg :context
    :accessor ssl-stream-context
    :documentation "The SSL context.")
   (underlying-stream
    :initarg :underlying-stream
    :accessor ssl-stream-underlying-stream
    :documentation "The underlying socket/stream for I/O.")
   (input-buffer
    :initform (make-array 4096 :element-type '(unsigned-byte 8))
    :accessor ssl-stream-input-buffer
    :documentation "Input buffer for unprocessed data.")
   (input-pos
    :initform 0
    :accessor ssl-stream-input-pos
    :documentation "Current position in input buffer.")
   (input-len
    :initform 0
    :accessor ssl-stream-input-len
    :documentation "Number of valid bytes in input buffer.")
   (output-buffer
    :initform (make-array 4096 :element-type '(unsigned-byte 8))
    :accessor ssl-stream-output-buffer
    :documentation "Output buffer.")
   (output-pos
    :initform 0
    :accessor ssl-stream-output-pos
    :documentation "Current position in output buffer.")
   (freed-p
    :initform nil
    :accessor ssl-stream-freed-p
    :documentation "Whether the stream has been closed."))
  (:documentation "A Gray stream that performs SSL/TLS encryption/decryption."))

(defmethod print-object ((stream ssl-stream) s)
  (print-unreadable-object (stream s :type t)
    (if (ssl-stream-freed-p stream)
        (format s "CLOSED")
        (format s "~A" (underlying-stream-info stream)))))

(defun underlying-stream-info (stream)
  "Get a description of the underlying stream."
  (if (ssl-stream-underlying-stream stream)
      (type-of (ssl-stream-underlying-stream stream))
      "none"))

;;; ---------------------------------------------------------------------------
;;; Stream creation
;;; ---------------------------------------------------------------------------

(defun make-ssl-stream (underlying-stream &key context (method :client)
                                              certificate-file
                                              private-key-file
                                              verify-mode
                                              ca-file
                                              ca-path
                                              alpn-protocols
                                              server-name)
  "Create an SSL stream wrapping UNDERLYING-STREAM.
Returns an ssl-stream object ready for TLS communication.

UNDERLYING-STREAM should be a socket stream or similar bidirectional stream.
CONTEXT, if provided, is an existing ssl-context to use.
METHOD is :client or :server.
CERTIFICATE-FILE, PRIVATE-KEY-FILE, CA-FILE, CA-PATH configure the context.
VERIFY-NAME specifies the verification mode.
ALPN-PROTOCOLS is a list of protocol strings for ALPN negotiation.
SERVER-NAME is the hostname for SNI."
  ;; Create or reuse context
  (let* ((ctx (or context
                  (make-ssl-context :method method
                                    :certificate-file certificate-file
                                    :private-key-file private-key-file
                                    :verify-mode verify-mode
                                    :ca-file ca-file
                                    :ca-path ca-path
                                    :alpn-protocols alpn-protocols)))
         (conn (make-ssl-connection ctx)))
    ;; We'll set up BIO later when we have the socket FD
    (let ((stream (make-instance 'ssl-stream
                                :connection conn
                                :context (or context ctx)
                                :underlying-stream underlying-stream)))
      stream)))

;;; ---------------------------------------------------------------------------
;;; BIO setup for Lisp streams
;;; ---------------------------------------------------------------------------

(defun setup-ssl-stream-bio (stream)
  "Set up the BIO for an SSL stream using Lisp stream callbacks.
This bridges OpenSSL I/O to the underlying Common Lisp stream."
  (let ((conn (ssl-stream-connection stream))
        (underlying (ssl-stream-underlying-stream stream)))
    (let ((rbio (bio-new underlying #'lisp-bio-read #'lisp-bio-write))
          (wbio (bio-new underlying #'lisp-bio-read #'lisp-bio-write)))
      (ssl-set-bio-raw (ssl-connection-pointer conn) rbio wbio))))

;;; ---------------------------------------------------------------------------
;;; Handshake
;;; ---------------------------------------------------------------------------

(defun ssl-stream-connect (stream)
  "Perform the TLS handshake on an SSL stream."
  (setup-ssl-stream-bio stream)
  (let ((conn (ssl-stream-connection stream)))
    (ssl-connect conn)))

(defun ssl-stream-accept (stream)
  "Perform the server-side TLS handshake on an SSL stream."
  (setup-ssl-stream-bio stream)
  (let ((conn (ssl-stream-connection stream)))
    (ssl-accept conn)))

;;; ---------------------------------------------------------------------------
;;; Gray stream methods
;;; ---------------------------------------------------------------------------

(defmethod trivial-gray-streams:stream-read-byte ((stream ssl-stream))
  "Read a single byte from the SSL stream."
  (with-foreign-pointer (buf 1)
    (let ((result (ssl-read (ssl-stream-connection stream) buf 1)))
      (cond
        ((= result 1) (mem-ref buf :unsigned-char))
        ((= result 0) :eof)
        (t :eof)))))

(defmethod trivial-gray-streams:stream-read-sequence ((stream ssl-stream)
                                                       sequence
                                                       start end
                                                       &key &allow-other-keys)
  "Read a sequence of bytes from the SSL stream."
  (let ((end (or end (length sequence)))
        (bytes-read 0))
    (with-foreign-pointer (buf 4096)
      (loop while (< (+ start bytes-read) end)
            do (let* ((remaining (- end start bytes-read))
                      (to-read (min remaining 4096))
                      (result (ssl-read (ssl-stream-connection stream) buf to-read)))
                 (cond
                   ((plusp result)
                    (loop for i below result
                          do (setf (elt sequence (+ start bytes-read i))
                                   (mem-ref buf :unsigned-char i)))
                    (incf bytes-read result))
                   ((= result 0)
                    (return))
                   (t (return))))))
    bytes-read))

(defmethod trivial-gray-streams:stream-write-byte ((stream ssl-stream) byte)
  "Write a single byte to the SSL stream."
  (with-foreign-pointer (buf 1)
    (setf (mem-ref buf :unsigned-char) byte)
    (ssl-write (ssl-stream-connection stream) buf 1)))

(defmethod trivial-gray-streams:stream-write-sequence ((stream ssl-stream)
                                                        sequence
                                                        start end
                                                        &key &allow-other-keys)
  "Write a sequence of bytes to the SSL stream."
  (let ((end (or end (length sequence)))
        (bytes-written 0))
    (with-foreign-pointer (buf 4096)
      (loop while (< (+ start bytes-written) end)
            do (let* ((remaining (- end start bytes-written))
                      (to-write (min remaining 4096)))
                 (loop for i below to-write
                       do (setf (mem-ref buf :unsigned-char i)
                                (elt sequence (+ start bytes-written i))))
                 (let ((result (ssl-write (ssl-stream-connection stream) buf to-write)))
                   (when (plusp result)
                     (incf bytes-written result))))))
    bytes-written))

(defmethod trivial-gray-streams:stream-force-output ((stream ssl-stream))
  "Force output of any buffered data."
  (force-output (ssl-stream-underlying-stream stream)))

(defmethod trivial-gray-streams:stream-finish-output ((stream ssl-stream))
  "Finish output, flushing any buffered data."
  (force-output (ssl-stream-underlying-stream stream)))

(defmethod close ((stream ssl-stream) &key abort)
  "Close the SSL stream."
  (unless (ssl-stream-freed-p stream)
    (unless abort
      (ignore-errors
        (ssl-shutdown (ssl-stream-connection stream))))
    (free-ssl-connection (ssl-stream-connection stream))
    (setf (ssl-stream-freed-p stream) t))
  t)

;;; ---------------------------------------------------------------------------
;;; Convenience macro
;;; ---------------------------------------------------------------------------

(defmacro with-open-ssl-stream ((var stream &rest args) &body body)
  "Open an SSL stream, bind it to VAR, execute BODY, then close."
  `(let ((,var ,stream))
     (unwind-protect
          (progn ,@body)
       (close ,var))))

;;; ---------------------------------------------------------------------------
;;; Connection info
;;; ---------------------------------------------------------------------------

(defun ssl-stream-peer-certificate (stream)
  "Get the peer certificate from an SSL stream."
  (ssl-get-peer-certificate (ssl-stream-connection stream)))

(defun ssl-stream-cipher (stream)
  "Get the cipher name from an SSL stream."
  (ssl-get-cipher (ssl-stream-connection stream)))

(defun ssl-stream-version (stream)
  "Get the TLS version from an SSL stream."
  (ssl-get-version (ssl-stream-connection stream)))

(defun ssl-stream-alpn-selected (stream)
  "Get the ALPN protocol selected by the peer."
  (ssl-get-alpn-selected (ssl-stream-connection stream)))

(defun ssl-stream-verify-result (stream)
  "Get the peer certificate verification result."
  (ssl-get-verify-result (ssl-stream-connection stream)))

;;; ---------------------------------------------------------------------------
;;; Random bytes
;;; ---------------------------------------------------------------------------

(defun ssl-random-bytes (size)
  "Generate SIZE cryptographically secure random bytes.
Returns a byte vector."
  (let ((result (make-array size :element-type '(unsigned-byte 8))))
    (with-foreign-pointer (buf size)
      (let ((ret (rand-bytes buf size)))
        (when (zerop ret)
          (error 'ssl-error
                 :error-message "Failed to generate random bytes")))
      (loop for i below size
            do (setf (aref result i) (mem-ref buf :unsigned-char i))))
    result))
