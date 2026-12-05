;;;; ech.lisp -- Encrypted Client Hello helpers for the OpenSSL backend
;;;;
;;;; OpenSSL 4 exposes ECH through OSSL_ECHSTORE and SSL_ech_* APIs.  These
;;;; symbols do not exist in OpenSSL 3, so every wrapper checks availability
;;;; before it calls one.

(in-package :cl-ssl-ffi)

;; SSL_OP_BIT(37) in OpenSSL 4.
(defconstant +ssl-op-ech-grease+ (ash 1 37))

(defconstant +ssl-ech-status-success+ cl-ssl:+tls-ech-status-success+)
(defconstant +ssl-ech-status-grease+ cl-ssl:+tls-ech-status-grease+)
(defconstant +ssl-ech-status-grease-ech+ cl-ssl:+tls-ech-status-grease-ech+)
(defconstant +ssl-ech-status-backend+ cl-ssl:+tls-ech-status-backend+)
(defconstant +ssl-ech-status-failed+ cl-ssl:+tls-ech-status-failed+)
(defconstant +ssl-ech-status-not-tried+ cl-ssl:+tls-ech-status-not-tried+)
(defconstant +ssl-ech-status-bad-name+ cl-ssl:+tls-ech-status-bad-name+)
(defconstant +ssl-ech-status-not-configured+ cl-ssl:+tls-ech-status-not-configured+)
(defconstant +ssl-ech-status-failed-ech+ cl-ssl:+tls-ech-status-failed-ech+)
(defconstant +ssl-ech-status-failed-ech-bad-name+
  cl-ssl:+tls-ech-status-failed-ech-bad-name+)

(defvar *ech-supported-p* nil
  "Cached result of the ECH symbol probe.")

(defun ech-supported-p ()
  "T when the loaded OpenSSL exposes the ECH API."
  (unless *ech-supported-p*
    (setf *ech-supported-p*
          (and (cffi:foreign-symbol-pointer "OSSL_ECHSTORE_new")
               (cffi:foreign-symbol-pointer "SSL_CTX_set1_echstore")
               (cffi:foreign-symbol-pointer "SSL_ech_get1_status")
               (cffi:foreign-symbol-pointer "SSL_ech_get1_retry_config")
               t)))
  *ech-supported-p*)

(defun %require-ech ()
  (unless (ech-supported-p)
    (error 'ssl-context-error
           :error-message
           "This OpenSSL build does not provide the ECH API (OpenSSL 4 or later is required)"))
  (ensure-initialized))

(defun context-set-ech-config-list (ctx bytes)
  "Attach a raw ECHConfigList to the SSL_CTX behind CTX."
  (%require-ech)
  (let* ((store (ossl-echstore-new (null-pointer) (null-pointer)))
         (buffer (cffi:foreign-alloc :unsigned-char
                                     :count (max 1 (length bytes)))))
    (when (cffi:null-pointer-p store)
      (cffi:foreign-free buffer)
      (error 'ssl-context-error
             :error-message "Failed to create the OpenSSL ECH store"))
    (unwind-protect
         (progn
           (loop for i from 0 below (length bytes)
                 do (setf (cffi:mem-aref buffer :unsigned-char i)
                          (aref bytes i)))
           (let ((bio (bio-new-mem-buf buffer (length bytes))))
             (when (cffi:null-pointer-p bio)
               (error 'ssl-context-error
                      :error-message "Failed to create an ECH config BIO"))
             (unwind-protect
                  (unless (= 1 (ossl-echstore-read-echconfiglist store bio))
                    (error 'ssl-context-error
                           :error-message "Failed to read the ECHConfigList"))
               (bio-free bio)))
           (unless (= 1 (ssl-ctx-set1-echstore ctx store))
             (error 'ssl-context-error
                    :error-message "Failed to attach the ECH store to SSL_CTX")))
      (ossl-echstore-free store)
      (cffi:foreign-free buffer))))

(defun ssl-set-ech-config-list (ssl bytes)
  "Attach a raw ECHConfigList to one SSL connection.
OpenSSL's SSL_set1_ech_config_list takes the base64 text form, not the DER
bytes, so encode the bytes the same way a HTTPS record exposes them."
  (%require-ech)
  (let ((text (cl-base64:usb8-array-to-base64-string bytes)))
    (cffi:with-foreign-string (buffer text)
      (unless (= 1 (ssl-set1-ech-config-list ssl buffer (length text)))
        (error 'ssl-connection-error
               :error-message "Failed to set the ECHConfigList on SSL")))))

(defun context-set-ech-key-files (ctx files &key (for-retry t))
  "Load OpenSSL ECH PEM key files into the SSL_CTX behind CTX."
  (%require-ech)
  (let ((store (ossl-echstore-new (null-pointer) (null-pointer))))
    (when (cffi:null-pointer-p store)
      (error 'ssl-context-error
             :error-message "Failed to create the OpenSSL ECH store"))
    (unwind-protect
         (progn
           (dolist (file files)
             (let ((bio (bio-new-file (namestring file) "r")))
               (when (cffi:null-pointer-p bio)
                 (error 'ssl-context-error
                        :error-message
                        (format nil "Failed to open ECH key file ~A" file)))
               (unwind-protect
                    (unless (= 1 (ossl-echstore-read-pem
                                  store bio (if for-retry 1 0)))
                      (error 'ssl-context-error
                             :error-message
                             (format nil "Failed to read ECH key file ~A" file)))
                 (bio-free bio))))
           (unless (= 1 (ssl-ctx-set1-echstore ctx store))
             (error 'ssl-context-error
                    :error-message "Failed to attach the ECH store to SSL_CTX")))
      (ossl-echstore-free store))))

(defun context-set-ech-grease (ctx)
  "Set SSL_OP_ECH_GREASE on the SSL_CTX behind CTX."
  (%require-ech)
  (ssl-ctx-set-options-raw ctx +ssl-op-ech-grease+))

(defun ssl-ech-status (conn)
  "OpenSSL ECH status for CONN, or NIL when this build has no ECH.
The API requires two char** outputs; passing NULL for them makes it return
0 regardless of the real status."
  (when (ech-supported-p)
    (let ((inner (cffi:foreign-alloc :pointer))
          (outer (cffi:foreign-alloc :pointer)))
      (unwind-protect
           (let ((status (ssl-ech-get1-status
                          (ssl-connection-pointer conn) inner outer)))
             (dolist (cell (list inner outer))
               (let ((string (cffi:mem-ref cell :pointer)))
                 (unless (cffi:null-pointer-p string)
                   (crypto-free string (null-pointer) 0))))
             status)
        (cffi:foreign-free inner)
        (cffi:foreign-free outer)))))

(defun ssl-ech-retry-config (conn)
  "The raw ECHConfigList bytes the server sent as retry config, or NIL."
  (when (ech-supported-p)
    (let ((ssl (ssl-connection-pointer conn)))
    (let ((pointer (cffi:foreign-alloc :pointer))
          (length (cffi:foreign-alloc :size)))
      (unwind-protect
           (progn
             (when (= 1 (ssl-ech-get1-retry-config ssl pointer length))
               (let ((data (cffi:mem-ref pointer :pointer))
                     (size (cffi:mem-ref length :size)))
                 (when (and data (plusp size))
                   (let ((result (make-array size
                                             :element-type '(unsigned-byte 8))))
                     (dotimes (i size)
                       (setf (aref result i)
                             (cffi:mem-aref data :unsigned-char i)))
                     (crypto-free data (null-pointer) 0)
                     result)))))
        (cffi:foreign-free pointer)
        (cffi:foreign-free length))))))

(defun ssl-ech-accepted-p (conn)
  "T when CONN reports an accepted ECH handshake."
  (let ((status (ssl-ech-status conn)))
    (member status (list +ssl-ech-status-success+
                         +ssl-ech-status-backend+
                         +ssl-ech-status-bad-name+))))
