;;;; bio.lisp -- Custom BIO implementation for portable I/O
;;;;
;;;; This file implements a custom BIO_METHOD that bridges OpenSSL's I/O
;;;; with Common Lisp streams. This allows SSL connections to work over
;;;; any Common Lisp stream, not just raw file descriptors.
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0 (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; BIO state management
;;; ---------------------------------------------------------------------------

(defparameter *bio-streams* (make-hash-table :test 'eql)
  "Mapping from BIO pointer addresses to Lisp stream objects.
Each entry is (stream read-fn write-fn).")

(defstruct bio-state
  "State for a custom BIO bridging to a Lisp stream."
  (stream nil)
  (read-fn nil)
  (write-fn nil)
  (ctrl-fn nil)
  (eof-p nil))

;;; ---------------------------------------------------------------------------
;;; Custom BIO callbacks
;;; ---------------------------------------------------------------------------

(defcallback bio-write-callback :int
    ((b bio)
     (buf :pointer)
     (num :int))
  "Callback for BIO write operations. Delegates to the Lisp write function."
  (let* ((addr (pointer-address b))
         (state (gethash addr *bio-streams*)))
    (unless state
      (return-from bio-write-callback -1))
    (handler-case
        (let ((result (funcall (bio-state-write-fn state)
                               (bio-state-stream state)
                               buf
                               num)))
          (if (plusp result) result -1))
      (error (e)
        (declare (ignore e))
        -1))))

(defcallback bio-read-callback :int
    ((b bio)
     (buf :pointer)
     (num :int))
  "Callback for BIO read operations. Delegates to the Lisp read function."
  (let* ((addr (pointer-address b))
         (state (gethash addr *bio-streams*)))
    (unless state
      (return-from bio-read-callback -1))
    (handler-case
        (let ((result (funcall (bio-state-read-fn state)
                               (bio-state-stream state)
                               buf
                               num)))
          (if (>= result 0) result -1))
      (error (e)
        (declare (ignore e))
        -1))))

(defcallback bio-ctrl-callback :long
    ((b bio)
     (cmd :int)
     (larg :long)
     (parg :pointer))
  "Callback for BIO control operations."
  (let* ((addr (pointer-address b))
         (state (gethash addr *bio-streams*)))
    (unless state
      (return-from bio-ctrl-callback 0))
    (case cmd
      ;; BIO_CTRL_INFO -- return bytes available
      ((#x03))
      ;; BIO_CTRL_RESET
      ((#x01) 0)
      ;; BIO_CTRL_EOF
      ((#x02) (if (bio-state-eof-p state) 1 0))
      ;; BIO_C_SET_MEM_EOF_RETURN
      ((#x0d)
       (setf (bio-state-eof-p state) (not (zerop larg)))
       0)
      ;; BIO_C_GET_MEM_PTR
      ((#x05) 0)
      ;; BIO_C_SET_MEM_PTR
      ((#x06) 0)
      ;; BIO_C_FILE_SEEK
      ((#x08) 0)
      ;; BIO_C_FILE_TELL
      ((#x09) 0)
      ;; Default -- try custom ctrl
      (t
       (if (bio-state-ctrl-fn state)
           (funcall (bio-state-ctrl-fn state)
                    (bio-state-stream state)
                    cmd larg parg)
           0)))))

(defcallback bio-create-callback :int
    ((b bio))
  "Callback for BIO creation."
  (declare (ignore b))
  1)

(defcallback bio-destroy-callback :int
    ((b bio))
  "Callback for BIO destruction."
  (let* ((addr (pointer-address b))
         (state (gethash addr *bio-streams*)))
    (when state
      (remhash addr *bio-streams*)))
  1)

;;; ---------------------------------------------------------------------------
;;; Custom BIO creation
;;; ---------------------------------------------------------------------------

(defvar *custom-bio-method* nil
  "The custom BIO_METHOD for Lisp streams.")

(defun ensure-custom-bio-method ()
  "Ensure the custom BIO_METHOD is created."
  (unless *custom-bio-method*
    (setf *custom-bio-method* (bio-meth-new #x001 "cl-ssl-ffi-bio"))
    (bio-meth-set-write *custom-bio-method* (callback bio-write-callback))
    (bio-meth-set-read *custom-bio-method* (callback bio-read-callback))
    (bio-meth-set-ctrl *custom-bio-method* (callback bio-ctrl-callback))
    (bio-meth-set-create *custom-bio-method* (callback bio-create-callback))
    (bio-meth-set-destroy *custom-bio-method* (callback bio-destroy-callback)))
  *custom-bio-method*)

#+sbcl
(progn
  (defun reset-bio-foreign-state-for-save ()
    "Forget the custom BIO method and its stream table before a core is
written.

The method lives in C malloc, which does not survive save/restore: after a
restart the cached pointer dangles, but the UNLESS guard above sees non-NIL
and hands OpenSSL garbage - every BIO made from it is stillborn. NILing it
here makes the next use recreate it fresh. The stream table goes with it:
its keys are BIO addresses from the dying process, and malloc reuse after
restart could map a live BIO onto a stale entry."
    (setf *custom-bio-method* nil)
    (clrhash *bio-streams*)
    (values))
  (pushnew 'reset-bio-foreign-state-for-save sb-ext:*save-hooks*))

(defun bio-new (&optional stream read-fn write-fn ctrl-fn)
  "Create a new BIO that delegates to Lisp functions.
When STREAM is provided, stores the stream mapping for callbacks."
  (ensure-initialized)
  (ensure-custom-bio-method)
  (let ((b (bio-new-raw *custom-bio-method*)))
    (when stream
      (setf (gethash (pointer-address b) *bio-streams*)
            (make-bio-state :stream stream
                            :read-fn (or read-fn #'default-bio-read)
                            :write-fn (or write-fn #'default-bio-write)
                            :ctrl-fn ctrl-fn)))
    b))

(defun bio-free (b)
  "Free a BIO."
  (bio-free-raw b))

(defun bio-set (ssl rbio wbio)
  "Set the BIO pair for an SSL connection."
  (ssl-set-bio ssl rbio wbio))

;;; ---------------------------------------------------------------------------
;;; Default I/O functions (for socket FD-based BIOs)
;;; ---------------------------------------------------------------------------

(defun default-bio-read (stream buf num)
  "Default read function: reads from a raw socket."
  (declare (ignore stream))
  (cffi:foreign-funcall "read"
                        :int 0  ; placeholder -- will be overridden
                        :pointer buf
                        :int num
                        :int))

(defun default-bio-write (stream buf num)
  "Default write function: writes to a raw socket."
  (declare (ignore stream))
  (cffi:foreign-funcall "write"
                        :int 0  ; placeholder -- will be overridden
                        :pointer buf
                        :int num
                        :int))

;;; ---------------------------------------------------------------------------
;;; Lisp stream BIO functions
;;; ---------------------------------------------------------------------------

(defun lisp-bio-read (stream buf num)
  "Read from a Lisp stream into a foreign buffer."
  (let ((byte-vector (make-array num :element-type '(unsigned-byte 8))))
    (let ((bytes-read (read-sequence byte-vector stream)))
      (when (plusp bytes-read)
        (loop for i below bytes-read
              do (setf (mem-ref buf :unsigned-char i) (aref byte-vector i)))
        bytes-read))))

(defun lisp-bio-write (stream buf num)
  "Write from a foreign buffer to a Lisp stream."
  (let ((byte-vector (make-array num :element-type '(unsigned-byte 8))))
    (loop for i below num
          do (setf (aref byte-vector i) (mem-ref buf :unsigned-char i)))
    (write-sequence byte-vector stream)
    (force-output stream)
    num))
