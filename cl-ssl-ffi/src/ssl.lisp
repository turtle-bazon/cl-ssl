;;;; ssl.lisp -- SSL connection management
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0 (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; SSL Connection class
;;; ---------------------------------------------------------------------------

(defclass ssl-connection ()
  ((pointer
    :initarg :pointer
    :accessor ssl-connection-pointer
    :documentation "Pointer to the SSL structure.")
   (context
    :initarg :context
    :accessor ssl-connection-context
    :documentation "The SSL context this connection was created from.")
   (freed-p
    :initform nil
    :accessor ssl-connection-freed-p
    :documentation "Whether the connection has been freed."))
  (:documentation "Wrapper around an OpenSSL SSL connection."))

(defmethod print-object ((conn ssl-connection) stream)
  (print-unreadable-object (conn stream :type t)
    (if (ssl-connection-freed-p conn)
        (format stream "FREED")
        (format stream "~A" (pointer-address (ssl-connection-pointer conn))))))

;;; ---------------------------------------------------------------------------
;;; Connection creation and destruction
;;; ---------------------------------------------------------------------------

(defun make-ssl-connection (ctx)
  "Create a new SSL connection from CTX.
CTX should be an ssl-context object."
  (let ((ssl (ssl-new (ssl-context-pointer ctx))))
    (when (null-pointer-p ssl)
      (error 'ssl-connection-error
             :error-message "Failed to create SSL connection"))
    (make-instance 'ssl-connection
                   :pointer ssl
                   :context ctx)))

(defun free-ssl-connection (conn)
  "Free an SSL connection."
  (unless (ssl-connection-freed-p conn)
    (ssl-free (ssl-connection-pointer conn))
    (setf (ssl-connection-freed-p conn) t))
  (values))

(defmacro with-ssl-connection ((var ctx) &body body)
  "Create an SSL connection, bind it to VAR, execute BODY, then free it."
  `(let ((,var (make-ssl-connection ,ctx)))
     (unwind-protect
          (progn ,@body)
       (free-ssl-connection ,var))))

;;; ---------------------------------------------------------------------------
;;; Connection setup
;;; ---------------------------------------------------------------------------

(defun ssl-set-fd (conn fd)
  "Associate an SSL connection with a file descriptor.
OpenSSL returns 1 on success, 0 on failure."
  (let ((result (ssl-set-fd-raw (ssl-connection-pointer conn) fd)))
    (when (zerop result)
      (error 'ssl-connection-error
             :error-message "Failed to set file descriptor"))))

(defun ssl-set-bio (conn rbio wbio)
  "Set custom BIO objects for an SSL connection."
  (ssl-set-bio-raw (ssl-connection-pointer conn) rbio wbio))

;;; ---------------------------------------------------------------------------
;;; Handshake
;;; ---------------------------------------------------------------------------

(defun ssl-connect (conn)
  "Perform the client-side TLS handshake."
  (let ((result (ssl-connect-raw (ssl-connection-pointer conn))))
    (case result
      (1 (values t))  ; Success
      (0              ; Failure
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result))
             (errors (collect-error-info)))
         (error 'ssl-connection-error
                :error-code error-code
                :error-message (format nil "TLS handshake failed: ~A"
                                       (ssl-error-string-from-code error-code))
                :error-queue errors)))
      ((-1)            ; Syscall error
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result))
             (errors (collect-error-info)))
         (error 'ssl-io-error
                :error-code error-code
                :error-message "TLS handshake syscall error"
                :error-queue errors)))
      (t
       (error 'ssl-connection-error
              :error-message (format nil "Unexpected handshake result: ~A" result))))))

(defun ssl-accept (conn)
  "Perform the server-side TLS handshake."
  (let ((result (ssl-accept-raw (ssl-connection-pointer conn))))
    (case result
      (1 (values t))
      (0
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result))
             (errors (collect-error-info)))
         (error 'ssl-connection-error
                :error-code error-code
                :error-message (format nil "TLS accept failed: ~A"
                                       (ssl-error-string-from-code error-code))
                :error-queue errors)))
      ((-1)
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result))
             (errors (collect-error-info)))
         (error 'ssl-io-error
                :error-code error-code
                :error-message "TLS accept syscall error"
                :error-queue errors)))
      (t
       (error 'ssl-connection-error
              :error-message (format nil "Unexpected accept result: ~A" result))))))

;;; ---------------------------------------------------------------------------
;;; Data transfer
;;; ---------------------------------------------------------------------------

(defun ssl-read (conn buffer size)
  "Read SIZE bytes from the SSL connection into BUFFER.
BUFFER must be a foreign pointer. Returns the number of bytes read."
  (let ((result (ssl-read-raw (ssl-connection-pointer conn) buffer size)))
    (cond
      ((plusp result) result)
      ((= result 0)   ; SSL_shutdown received
       0)
      (t
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result)))
         (case error-code
           (#.+ssl-error-want-read+
            (error 'ssl-io-error
                   :error-code error-code
                   :error-message "SSL_read: want read (retry needed)"))
           (#.+ssl-error-want-write+
            (error 'ssl-io-error
                   :error-code error-code
                   :error-message "SSL_read: want write (retry needed)"))
           (#.+ssl-error-zero-return+
            0)
           (t
            (let ((errors (collect-error-info)))
              (error 'ssl-io-error
                     :error-code error-code
                     :error-message (format nil "SSL_read failed: ~A"
                                            (ssl-error-string-from-code error-code))
                     :error-queue errors)))))))))

(defun ssl-write (conn buffer size)
  "Write SIZE bytes from BUFFER to the SSL connection.
BUFFER must be a foreign pointer. Returns the number of bytes written."
  (let ((result (ssl-write-raw (ssl-connection-pointer conn) buffer size)))
    (cond
      ((plusp result) result)
      ((= result 0)
       0)
      (t
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result)))
         (case error-code
           (#.+ssl-error-want-read+
            (error 'ssl-io-error
                   :error-code error-code
                   :error-message "SSL_write: want read (retry needed)"))
           (#.+ssl-error-want-write+
            (error 'ssl-io-error
                   :error-code error-code
                   :error-message "SSL_write: want write (retry needed)"))
           (t
            (let ((errors (collect-error-info)))
              (error 'ssl-io-error
                     :error-code error-code
                     :error-message (format nil "SSL_write failed: ~A"
                                            (ssl-error-string-from-code error-code))
                     :error-queue errors)))))))))

;;; ---------------------------------------------------------------------------
;;; Shutdown
;;; ---------------------------------------------------------------------------

(defun ssl-shutdown (conn)
  "Initiate SSL shutdown. Returns T if shutdown completed successfully."
  (let ((result (ssl-shutdown-raw (ssl-connection-pointer conn))))
    (case result
      (1  (values t))   ; Shutdown complete
      (0                ; Shutdown in progress, need to call again
       (values nil))
      ((-1)
       (let ((error-code (ssl-get-error-raw (ssl-connection-pointer conn) result)))
         (error 'ssl-shutdown-error
                :error-code error-code
                :error-message "SSL_shutdown failed"))))))

;;; ---------------------------------------------------------------------------
;;; Connection information
;;; ---------------------------------------------------------------------------

(defun ssl-get-error (conn ret)
  "Get the error code from the last SSL operation."
  (ssl-get-error-raw (ssl-connection-pointer conn) ret))

(defun ssl-get-version (conn)
  "Get the protocol version used by the connection."
  (ssl-get-version-raw (ssl-connection-pointer conn)))

(defun ssl-get-cipher (conn)
  "Get the cipher name used by the connection."
  (ssl-get-cipher-name (ssl-connection-pointer conn)))

(defun ssl-get-peer-certificate (conn)
  "Get the peer's certificate. Returns a pointer to X509."
  (call-ssl-get-peer-certificate (ssl-connection-pointer conn)))

(defun ssl-get-verify-result (conn)
  "Get the result of the peer certificate verification.
Returns 0 (X509_V_OK) if verification succeeded."
  (ssl-get-verify-result-raw (ssl-connection-pointer conn)))

;;; ---------------------------------------------------------------------------
;;; ALPN
;;; ---------------------------------------------------------------------------

(defun ssl-set-alpn-protocols (conn protocols)
  "Set ALPN protocols for a connection.
Uses SSL_ctrl with SSL_CTRL_SET_ALPN_PROTOS (163) directly
because SSL_set_alpn_protos() has an inverted return convention."
  (let* ((proto-data (encode-alpn-protocols protocols))
         (proto-len (length proto-data)))
    (with-foreign-pointer (buf proto-len)
      (loop for i below proto-len
            do (setf (mem-ref buf :unsigned-char i) (aref proto-data i)))
      (let ((result (ssl-ctrl (ssl-connection-pointer conn)
                              163 ; SSL_CTRL_SET_ALPN_PROTOS
                              proto-len
                              buf)))
        (unless (zerop result)
          (error 'ssl-connection-error
                 :error-message "Failed to set ALPN protocols"))))))

(defun ssl-get-alpn-selected (conn)
  "Get the ALPN protocol selected by the peer. Returns a string or NIL."
  (with-foreign-pointer (out-ptr (foreign-type-size :pointer))
    (with-foreign-pointer (outlen-ptr (foreign-type-size :unsigned-int))
      (ssl-get0-alpn-selected (ssl-connection-pointer conn) out-ptr outlen-ptr)
      (let ((len (mem-ref outlen-ptr :unsigned-int)))
        (when (plusp len)
          (let ((out (mem-ref out-ptr :pointer)))
            (foreign-string-to-lisp out :count len)))))))

;;; ---------------------------------------------------------------------------
;;; Error string helper
;;; ---------------------------------------------------------------------------

(defun ssl-error-string-from-code (code)
  "Convert an SSL error code to a human-readable string."
  (case code
    (#.+ssl-error-none+ "no error")
    (#.+ssl-error-ssl+ "SSL error")
    (#.+ssl-error-want-read+ "want read")
    (#.+ssl-error-want-write+ "want write")
    (#.+ssl-error-want-x509-lookup+ "want X509 lookup")
    (#.+ssl-error-syscall+ "syscall error")
    (#.+ssl-error-zero-return+ "connection closed")
    (#.+ssl-error-want-connect+ "want connect")
    (#.+ssl-error-want-accept+ "want accept")
    (t (format nil "unknown error (~A)" code))))

(defun ssl-get-error-string (code)
  "Get a human-readable string for an SSL error code."
  (ssl-error-string-from-code code))
