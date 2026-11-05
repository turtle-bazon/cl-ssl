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

(defvar *bio-streams-lock* (bordeaux-threads:make-lock "cl-ssl-ffi bio streams")
  "The table above is shared by every TLS connection in every thread.")

(defmacro with-bio-streams-lock (&body body)
  `(bordeaux-threads:with-lock-held (*bio-streams-lock*) ,@body))

(defstruct bio-state
  "State for a custom BIO bridging to a Lisp stream."
  (stream nil)
  (read-fn nil)
  (write-fn nil)
  (ctrl-fn nil)
  (eof-p nil)
  (retry-p nil))

;;; ---------------------------------------------------------------------------
;;; Custom BIO callbacks
;;; ---------------------------------------------------------------------------

(defun %bio-write (b buf num)
  "The Lisp work behind both the int and the OpenSSL 3 write callbacks."
  (let* ((addr (pointer-address b))
         (state (with-bio-streams-lock (gethash addr *bio-streams*))))
    (unless state
      (return-from %bio-write -1))
    (handler-case
        (let ((result (funcall (bio-state-write-fn state)
                               (bio-state-stream state)
                               buf
                               num)))
          (if (plusp result) result -1))
      (error (e)
        (declare (ignore e))
        -1))))

(defun %bio-read (b buf num)
  "The Lisp work behind both the int and the OpenSSL 3 read callbacks."
  (let* ((addr (pointer-address b))
         (state (with-bio-streams-lock (gethash addr *bio-streams*))))
    (unless state
      (return-from %bio-read -1))
    (handler-case
        (let ((result (funcall (bio-state-read-fn state)
                                (bio-state-stream state)
                                buf
                                num)))
          (cond
            ((and result (plusp result)) result)
            (t
             ;; A short read on a non-blocking transport is WANT_READ. Without
             ;; the retry flag OpenSSL reports BIO routines::uninitialized.
             (ignore-errors
               (cl-ssl-ffi::%call-bio-set-flags b +bio-should-retry+))
             -1)))
      (error (e)
        (declare (ignore e))
        -1))))

(defcallback bio-write-callback :int
    ((b bio)
     (buf :pointer)
     (num :int))
  "Callback for BIO write operations."
  (%bio-write b buf num))

(defcallback bio-write-ex-callback :int
    ((b bio)
     (buf :pointer)
     (num :unsigned-long)
     (written :pointer))
  "Callback for OpenSSL 3's BIO_write path. On OpenSSL 3 BIO_write walks the
_ex method before the historic int one, so a method that sets only the int
callback is a method BIO_write does not call."
  (let ((n (if (<= num most-positive-fixnum)
               (%bio-write b buf (truncate num))
               -1)))
    (if (and n (plusp n))
        (progn
          (setf (cffi:mem-ref written :unsigned-long) n)
          1)
        (progn
          (setf (cffi:mem-ref written :unsigned-long) 0)
          0))))

(defcallback bio-read-callback :int
    ((b bio)
     (buf :pointer)
     (num :int))
  "Callback for BIO read operations."
  (%bio-read b buf num))

(defcallback bio-read-ex-callback :int
    ((b bio)
     (buf :pointer)
     (num :unsigned-long)
     (readbytes :pointer))
  "Callback for OpenSSL 3's BIO_read path, for the same reason as
BIO_WRITE-EX-CALLBACK."
  (let ((n (if (<= num most-positive-fixnum)
               (%bio-read b buf (truncate num))
               -1)))
    (if (and n (plusp n))
        (progn
          (setf (cffi:mem-ref readbytes :unsigned-long) n)
          1)
        (progn
          (setf (cffi:mem-ref readbytes :unsigned-long) 0)
          0))))

(defcallback bio-ctrl-callback :long
    ((b bio)
     (cmd :int)
     (larg :long)
     (parg :pointer))
  "Callback for BIO control operations."
  (let* ((addr (pointer-address b))
         (state (with-bio-streams-lock (gethash addr *bio-streams*))))
    (unless state
      (return-from bio-ctrl-callback 0))
    (case cmd
      ;; BIO_CTRL_RESET / EOF / INFO
      ((1) 0)
      ((2) (if (bio-state-eof-p state) 1 0))
      ((3) 0)
      ;; BIO_CTRL_PENDING -- bytes OpenSSL can still read.
      ((10)
       (let ((stream (bio-state-stream state)))
         (if (and (find-package :cl-ssl)
                  (find-symbol "TLS-BUFFERED-PENDING-P" :cl-ssl)
                  (fboundp (find-symbol "TLS-BUFFERED-PENDING-P" :cl-ssl))
                  (funcall (find-symbol "TLS-BUFFERED-PENDING-P" :cl-ssl) stream))
             1
             0)))
      ;; BIO_CTRL_FLUSH -- a Buffered stream has nothing to flush.
      ((11) 1)
      ;; BIO_C_SET_BUF_MEM_EOF_RETURN -- the nonblocking "call me again"
      ;; value. It is not the historic BIO_CTRL_WPENDING thirteen, and it is
      ;; the retry flag, not the fact that this BIO is at EOF.
      ((130)
       (let ((request-retry (not (zerop larg))))
         (setf (bio-state-retry-p state) request-retry))
       1)
      ;; BIO_C_SET_BUF_MEM / GET_BUF_MEM_PTR
      ((114 115) 0)
      ;; BIO_C_FILE_SEEK / TELL -- not seekable
      ((128 133) -1)
      ;; Default -- try the caller's own ctrl function
      (t
       (if (bio-state-ctrl-fn state)
           (funcall (bio-state-ctrl-fn state)
                    (bio-state-stream state)
                    cmd larg parg)
           0)))))

(defcallback bio-create-callback :int
    ((b bio))
  "Callback for BIO creation."
  ;; Without BIO_set_init the object is an uninitialized BIO to OpenSSL: a
  ;; write or read on it stops with BIO routines::uninitialized instead of
  ;; reaching the method callbacks, which is how a custom method looks dead.
  (ignore-errors
    (cl-ssl-ffi::%call-bio-set-init b 1))
  1)

(defcallback bio-destroy-callback :int
    ((b bio))
  "Callback for BIO destruction."
  (let* ((addr (pointer-address b))
         (state (with-bio-streams-lock (gethash addr *bio-streams*))))
    (when state
      (with-bio-streams-lock (remhash addr *bio-streams*))))
  1)

;;; ---------------------------------------------------------------------------
;;; Custom BIO creation
;;; ---------------------------------------------------------------------------

(defvar *custom-bio-method* nil
  "The custom BIO_METHOD for Lisp streams.")

(defvar *bio-method-callbacks* nil
  "The live C callback pointers installed in *CUSTOM-BIO-METHOD*. They are
global for the same reason the method pointer is: a CFFI callback that is only
a stack argument can be collected, and a method that points at a collected
trampoline fails as a syscall instead of calling Lisp.")

(defun %bio-method-callbacks ()
  "Create the callback pointers once and pin them in *BIO-METHOD-CALLBACKS*."
  (when *bio-method-callbacks*
    (mapc (lambda (entry)
            (let ((pointer (cdr entry)))
              (when (cffi:null-pointer-p pointer)
                (error "cl-ssl-ffi: custom BIO callback was collected: ~S"
                       (car entry)))))
          *bio-method-callbacks*))
  (unless (and *bio-method-callbacks*
               (= (length *bio-method-callbacks*) 7))
    (setf *bio-method-callbacks*
          (list (cons :write (cffi:callback bio-write-callback))
                (cons :write-ex (cffi:callback bio-write-ex-callback))
                (cons :read (cffi:callback bio-read-callback))
                (cons :read-ex (cffi:callback bio-read-ex-callback))
                (cons :ctrl (cffi:callback bio-ctrl-callback))
                (cons :create (cffi:callback bio-create-callback))
                (cons :destroy (cffi:callback bio-destroy-callback)))))
  *bio-method-callbacks*)

(defun %bio-callback (name)
  (cdr (assoc name (%bio-method-callbacks))))

(defvar *bio-method-lock* (bordeaux-threads:make-lock "cl-ssl-ffi bio method")
  "Concurrent first handshakes must not each build and overwrite the method.")

(defun ensure-custom-bio-method ()
  "Ensure the custom BIO_METHOD is created."
  (unless *custom-bio-method*
    (bordeaux-threads:with-lock-held (*bio-method-lock*)
      (unless *custom-bio-method*
        (%ensure-custom-bio-method))))
  *custom-bio-method*)

(defun %ensure-custom-bio-method ()
  (setf *custom-bio-method* (bio-meth-new #x001 "cl-ssl-ffi-bio"))
  (%bio-method-callbacks)
  (bio-meth-set-write *custom-bio-method* (%bio-callback :write))
    (bio-meth-set-write-ex *custom-bio-method*
                           (%bio-callback :write-ex))
    (bio-meth-set-read *custom-bio-method* (%bio-callback :read))
    (bio-meth-set-read-ex *custom-bio-method*
                          (%bio-callback :read-ex))
    (bio-meth-set-ctrl *custom-bio-method* (%bio-callback :ctrl))
    (bio-meth-set-create *custom-bio-method* (%bio-callback :create))
    (bio-meth-set-destroy *custom-bio-method* (%bio-callback :destroy))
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
    (setf *bio-method-callbacks* nil)
    (with-bio-streams-lock (clrhash *bio-streams*))
    (values))
  (pushnew 'reset-bio-foreign-state-for-save sb-ext:*save-hooks*))

(defun bio-new (&optional stream read-fn write-fn ctrl-fn)
  "Create a new BIO that delegates to Lisp functions.
When STREAM is provided, stores the stream mapping for callbacks."
  (ensure-initialized)
  (ensure-custom-bio-method)
  (let ((b (bio-new-raw *custom-bio-method*)))
    (when stream
      (with-bio-streams-lock
        (setf (gethash (pointer-address b) *bio-streams*)
              (make-bio-state :stream stream
                              :read-fn (or read-fn #'default-bio-read)
                              :write-fn (or write-fn #'default-bio-write)
                              :ctrl-fn ctrl-fn))))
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
