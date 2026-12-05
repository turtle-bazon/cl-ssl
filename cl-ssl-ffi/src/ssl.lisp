;;;; ssl.lisp -- SSL connection management
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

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
    (when (ssl-context-ech-config-list ctx)
      (ssl-set-ech-config-list ssl (ssl-context-ech-config-list ctx)))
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
  "Get the cipher name used by the connection. OpenSSL 3 makes the old
SSL_get_cipher_name function an internal macro, so this walks the public
SSL_get_current_cipher / SSL_CIPHER_get_name pair instead."
  (let ((ssl (ssl-connection-pointer conn)))
    (if (cffi:null-pointer-p ssl)
        nil
        (let ((cipher (%call-ssl-get-cipher ssl)))
          (if (cffi:null-pointer-p cipher)
              nil
              (%call-ssl-cipher-get-name cipher))))))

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
  "Set ALPN protocols for a connection."
  (let* ((proto-data (encode-alpn-protocols protocols))
         (proto-len (length proto-data)))
    (with-foreign-pointer (buf proto-len)
      (loop for i below proto-len
            do (setf (mem-ref buf :unsigned-char i) (aref proto-data i)))
      (let ((result (ssl-set-alpn-protos-raw (ssl-connection-pointer conn)
                                             buf
                                             proto-len)))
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
;;; Server-side ALPN selection
;;; ---------------------------------------------------------------------------

(defvar *server-alpn-protocols* (cl-cht:make-cht :test 'eql :size 256 :mode :auto)
  "The server's ALPN offer, keyed by the SSL connection pointer. OpenSSL's
server API is a callback, not a list like the client's, and the callback needs
this list to choose from.

Concurrent because one table serves every connection on every thread: the
callback reads it while other threads register and drop connections.")

(defvar *alpn-select-callback* nil
  "The pinned C callback for the ALPN select function above.")

(defun ssl-set-server-alpn-protocols (conn protocols)
  "Remember the server's ALPN protocols for CONN until the handshake is done."
  (let ((bytes (encode-alpn-protocols protocols)))
    (when bytes
      (setf (cl-cht:cht-gethash (pointer-address (ssl-connection-pointer conn))
                                *server-alpn-protocols*)
            bytes))
    bytes))

(defun ssl-clear-server-alpn-protocols (conn)
  "Drop CONN's ALPN entry, which is keyed by its SSL pointer address."
  (cl-cht:cht-remhash (pointer-address (ssl-connection-pointer conn))
                      *server-alpn-protocols*))

(defun %ssl-alpn-select-callback-pointer ()
  (unless *alpn-select-callback*
    (setf *alpn-select-callback*
          (callback alpn-select-callback)))
  *alpn-select-callback*)

(defun %alpn-parse-list (bytes)
  "The (BYTES . OFFSET) entries of an ALPN wire-format list."
  (loop for pos = 0 then (1+ (+ pos len))
        while (< pos (length bytes))
        for len = (aref bytes pos)
        for start = (1+ pos)
        collect (cons (subseq bytes start (min (length bytes)
                                               (+ start len)))
                      start)))

(defcallback alpn-select-callback :int
    ((ssl ssl-pointer)
     (out :pointer)
     (outlen :pointer)
     (in :pointer)
     (inlen :unsigned-int)
     (arg :pointer))
  "Choose one protocol from the client's list, preferring the server's list.
OpenSSL drives this as server side ALPN; the client-side API has no callback."
  (declare (ignore arg))
  (let* ((addr (pointer-address ssl))
         (server (cl-cht:cht-gethash addr *server-alpn-protocols*))
         (chosen nil))
    (when server
      (let ((client (make-array inlen :element-type '(unsigned-byte 8)))
            (server-list (%alpn-parse-list server)))
        (dotimes (i inlen)
          (setf (aref client i) (mem-ref in :unsigned-char i)))
        (setf chosen
              (find-if (lambda (candidate)
                         (assoc (car candidate) server-list :test #'equalp))
                       (%alpn-parse-list client)))))
    (if chosen
        (progn
          (setf (mem-ref out :pointer)
                (cffi:inc-pointer in (cdr chosen)))
          (setf (mem-ref outlen :unsigned-char)
                (length (car chosen)))
          0)
        ;; NOACK: no ALPN, which is a legal outcome, not a fatal alert.
        3)))

(defun ssl-set-alpn-select-cb (conn protocols)
  "Install the server ALPN callback for CONN's context and remember PROTOCOLS."
  (ssl-set-server-alpn-protocols conn protocols)
  (%call-ssl-ctx-set-alpn-select-cb
   (ssl-context-pointer (ssl-connection-context conn))
   (%ssl-alpn-select-callback-pointer))
  0)

;;; ---------------------------------------------------------------------------
;;; Server name indication
;;; ---------------------------------------------------------------------------

(defun ssl-set-hostname (conn hostname)
  "Ask for HOSTNAME in CONN's ClientHello (SSL_set_tlsext_host_name).
A server that serves several names chooses its certificate from this, so a
client that leaves it out gets whatever the listener's default is.  Returns
T when OpenSSL accepted the name."
  (when (and conn hostname (plusp (length hostname)))
    (cffi:with-foreign-string (name hostname)
      (let ((sni (= 1 (ssl-ctrl (ssl-connection-pointer conn)
                                +ssl-ctrl-set-tlsext-hostname+
                                +tlsext-nametype-host-name+
                                name))))
        ;; ECH needs the expected name on the verification parameters too:
        ;; the inner ClientHello's SNI alone is not the name OpenSSL compares
        ;; the certificate against.
        (ignore-errors
          (ssl-set1-host-raw (ssl-connection-pointer conn) hostname))
        sni))))

(defvar *servername-providers* (cl-cht:make-cht :test 'eql :size 64 :mode :auto)
  "SNI provider per SSL_CTX pointer, so one process can serve several names.
The callback only looks this up; it never builds a context or reads a file
before the provider has chosen the material.")

(defvar *servername-callback* nil
  "The pinned C callback for the servername select function above.")

(defun context-set-servername-provider (ctx provider)
  "Install PROVIDER on CTX.  PROVIDER takes the client's SNI name and returns
\(VALUES cert-path key-path), or NIL to leave the context's certificate in
place.  It is called during the handshake, before OpenSSL sends a
certificate, and the material is applied to that connection only."
  (setf (cl-cht:cht-gethash (pointer-address (ssl-context-pointer ctx))
                            *servername-providers*)
        provider)
  (ssl-ctx-callback-ctrl (ssl-context-pointer ctx)
                         +ssl-ctrl-set-tlsext-servername-cb+
                         (%ssl-servername-callback-pointer))
  0)

(defun %ssl-servername-callback-pointer ()
  (unless *servername-callback*
    (setf *servername-callback*
          (callback servername-select-callback)))
  *servername-callback*)

(defun %ssl-connection-servername (ssl)
  "The host_name SNI value SSL asked for, or NIL."
  (let ((ptr (ssl-get-servername-raw ssl +tlsext-nametype-host-name+)))
    (unless (or (null ptr) (null-pointer-p ptr))
      (foreign-string-to-lisp ptr))))

(defcallback servername-select-callback :int
    ((ssl ssl-pointer)
     (alert :pointer)
     (arg :pointer))
  "Ask the context's provider which certificate this name needs.
SSL_TLSEXT_ERR_OK leaves the current certificate alone; a provider that
answers with material but cannot load it fails the handshake with a fatal
alert rather than serving a certificate for another name."
  (declare (ignore alert arg))
  (handler-case
      (let* ((ctx (ssl-get-ssl-ctx-raw ssl))
             (provider (and ctx
                            (cl-cht:cht-gethash (pointer-address ctx)
                                                *servername-providers*))))
        (when provider
          (let ((name (%ssl-connection-servername ssl)))
            (multiple-value-bind (cert key) (funcall provider name)
              (when (and cert key)
                (unless (and (= 1 (ssl-use-certificate-chain-file
                                   ssl (namestring cert)))
                             (= 1 (ssl-use-private-key-file
                                   ssl (namestring key) +ssl-filettype-pem+)))
                  (format *error-output*
                          "cl-ssl-ffi: cannot load the certificate for ~A~%"
                          (or name "the requested name"))
                  (finish-output *error-output*)
                  (return-from servername-select-callback 2))))))
        0)
    (error (e)
      (format *error-output* "cl-ssl-ffi: SNI selection failed: ~A~%" e)
      (finish-output *error-output*)
      2)))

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

(defun ssl-get-session (conn)
  "Return the SSL_SESSION* for CONN (may be NIL)."
  (ssl-get-session-raw (ssl-connection-pointer conn)))

(defun ssl-set-session (conn session)
  "Set SESSION as the resumption session for CONN before handshake."
  (ssl-set-session-raw (ssl-connection-pointer conn) session))

(defun ssl-new-session-ticket (conn)
  "Queue a new session ticket on CONN. Returns T on success."
  (= 1 (ssl-new-session-ticket-raw (ssl-connection-pointer conn))))

(defun ssl-session-ticket (session)
  "Return the ticket bytes for SESSION as a (vector (unsigned-byte 8)), or NIL."
  (when session
    (cffi:with-foreign-objects ((tick-ptr :pointer) (len-ptr :size))
      (ssl-session-get0-ticket-raw session tick-ptr len-ptr)
      (let ((ptr (cffi:mem-ref tick-ptr :pointer))
            (len (cffi:mem-ref len-ptr :size)))
        (when (and ptr (> len 0))
          (let ((out (make-array len :element-type '(unsigned-byte 8))))
            (dotimes (i len)
              (setf (aref out i) (cffi:mem-ref ptr :unsigned-char i)))
            out))))))

(defun ssl-do-handshake (conn)
  "Drive/flush handshake and queued post-handshake messages."
  (ssl-do-handshake-raw (ssl-connection-pointer conn)))

(defun ssl-set-quiet-shutdown (conn mode)
  (ssl-set-quiet-shutdown-raw (ssl-connection-pointer conn) mode))

(defun ssl-in-early-data-p (conn)
  (= 1 (ssl-in-early-data-raw (ssl-connection-pointer conn))))

(defun ssl-get-early-data-status (conn)
  (ssl-get-early-data-status-raw (ssl-connection-pointer conn)))

(defun ssl-set-max-early-data (conn max-bytes)
  (ssl-set-max-early-data-raw (ssl-connection-pointer conn) max-bytes))

(defun ssl-ctx-set-max-early-data (ctx max-bytes)
  (ssl-ctx-set-max-early-data-raw (ssl-context-pointer ctx) max-bytes))

(defun ssl-read-early-data (conn buf size)
  (cffi:with-foreign-object (readbytes :int)
    (let ((rc (ssl-read-early-data-raw (ssl-connection-pointer conn) buf size readbytes)))
      (values rc (cffi:mem-ref readbytes :int)))))

(defun ssl-write-early-data (conn buf size)
  (cffi:with-foreign-object (written :int)
    (let ((rc (ssl-write-early-data-raw (ssl-connection-pointer conn) buf size written)))
      (values rc (cffi:mem-ref written :int)))))
