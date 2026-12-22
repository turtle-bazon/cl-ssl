;;;; ffi.lisp -- CFFI bindings to libssl/libcrypto
;;;;
;;;; All stable functions use cffi:defcfun.
;;;; Version-dependent functions use a late-binding macro that resolves
;;;; symbols at runtime, avoiding macroexpansion-time type resolution.
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; Library loading
;;; ---------------------------------------------------------------------------

;;; The libraries are named by major version on every platform.  Prefer
;;; OpenSSL 4, then 3, and keep the unversioned name as a last fallback.
;;; The Windows list also keeps the 1.1 DLL name for existing installations.
;;; On macOS Homebrew's openssl@3 is keg-only, and SIP strips
;;; DYLD_FALLBACK_LIBRARY_PATH from processes launched through a shell, so
;;; include the standard Homebrew prefixes in the fallback search path.
(define-foreign-library libcrypto
  (:darwin (:or "libcrypto.4.dylib" "libcrypto.3.dylib" "libcrypto.dylib")
           :search-path ("/opt/homebrew/opt/openssl@4/lib/"
                         "/opt/homebrew/opt/openssl@3/lib/"
                         "/opt/homebrew/opt/openssl/lib/"
                         "/usr/local/opt/openssl@4/lib/"
                         "/usr/local/opt/openssl@3/lib/"
                         "/usr/local/opt/openssl/lib/"
                         "/opt/homebrew/lib/"
                         "/usr/local/lib/"))
  (:unix (:or "libcrypto.so.4" "libcrypto.so.3" "libcrypto.so"))
  (:windows (:or "libcrypto-4-x64.dll" "libcrypto-3-x64.dll" "libcrypto-1_1-x64.dll" "libcrypto.dll"))
  (t (:default "libcrypto")))

(define-foreign-library libssl
  (:darwin (:or "libssl.4.dylib" "libssl.3.dylib" "libssl.dylib")
           :search-path ("/opt/homebrew/opt/openssl@4/lib/"
                         "/opt/homebrew/opt/openssl@3/lib/"
                         "/opt/homebrew/opt/openssl/lib/"
                         "/usr/local/opt/openssl@4/lib/"
                         "/usr/local/opt/openssl@3/lib/"
                         "/usr/local/opt/openssl/lib/"
                         "/opt/homebrew/lib/"
                         "/usr/local/lib/"))
  (:unix (:or "libssl.so.4" "libssl.so.3" "libssl.so"))
  (:windows (:or "libssl-4-x64.dll" "libssl-3-x64.dll" "libssl-1_1-x64.dll" "libssl.dll"))
  (t (:default "libssl")))

(use-foreign-library libcrypto)
(use-foreign-library libssl)

;;; ---------------------------------------------------------------------------
;;; Late-binding macro for version-dependent functions
;;;;
;;; This macro generates a wrapper function that looks up the foreign symbol
;;; at load time and calls it via foreign-funcall-pointer. The key insight:
;;; we generate UNIQUE gensymed variables so they never conflict with CFFI's
;;; type resolution, and we quote the type keywords to keep them as literals.
;;; ---------------------------------------------------------------------------

(defvar *late-bound-funcall-cache* (cl-cht:make-cht :test 'equal :size 128 :mode :auto)
  "Cache of foreign function pointers for late-bound calls.

The cache is only ever a lookup or a store of a foreign symbol pointer, and
computing it twice yields the same pointer, so concurrent first calls need no
compound critical section.")

(defmacro defcfun-late-bound (name-and-options return-type &body arg-specs)
  "Define a function that calls a foreign function via late binding.
NAME-AND-OPTIONS is (\"foreign-name\" lisp-name).
RETURN-TYPE is the CFFI return type keyword.
ARG-SPECS is a list of (name type) pairs."
  (let* ((foreign-name (first name-and-options))
         (lisp-name (second name-and-options))
         (arg-names (mapcar #'first arg-specs))
         (arg-types (mapcar #'second arg-specs))
         (ptr-var (gensym "PTR"))
         (arg-vars (loop for i from 0 below (length arg-names)
                         collect (gensym (format nil "ARG~D" i)))))
    `(defun ,lisp-name ,arg-names
       (let ((,ptr-var (or (cl-cht:cht-gethash ,foreign-name *late-bound-funcall-cache*)
                           (setf (cl-cht:cht-gethash ,foreign-name *late-bound-funcall-cache*)
                                 (cffi:foreign-symbol-pointer ,foreign-name)))))
         (unless ,ptr-var
           (error "Foreign function ~A not found" ,foreign-name))
         ;; We bind args to gensyms so CFFI's macro never sees our parameter names
         (let (,@(loop for var in arg-vars
                       for name in arg-names
                       collect `(,var ,name)))
           ;; Use cffi:foreign-funcall-pointer with only literal types and gensymed vars
           ,(generate-funcall-pointer-call ptr-var arg-vars arg-types return-type))))))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defun generate-funcall-pointer-call (ptr-var arg-vars arg-types return-type)
    "Generate a foreign-funcall-pointer form with gensymed variables."
    `(%late-bound-funcall ,ptr-var ,return-type
      ,@(loop for var in arg-vars
              for typ in arg-types
              collect typ collect var)))

  (defmacro %late-bound-funcall (ptr-var return-type &rest type-value-pairs)
    "Internal: call a foreign function pointer with pre-bound arguments.
Return type goes LAST (CFFI convention: arg-type arg-val ... return-type)."
    (let ((args-form (loop for (typ val) on type-value-pairs by #'cddr
                           collect typ collect val)))
      `(cffi:foreign-funcall-pointer ,ptr-var nil ,@args-form ,return-type))))

;;; ---------------------------------------------------------------------------
;;; Opaque pointer types
;;; ---------------------------------------------------------------------------

(defctype ssl-method :pointer)
(defctype ssl-ctx :pointer)
(defctype ssl-pointer :pointer)
(defctype ssl-session :pointer)
(defctype x509 :pointer)
(defctype x509-store-ctx :pointer)
(defctype bio :pointer)
(defctype bio-method :pointer)

;;; ---------------------------------------------------------------------------
;;; Constants -- SSL/TLS protocol versions
;;; ---------------------------------------------------------------------------

(defconstant +ssl3-version+    #x0300)
(defconstant +tls1-version+    #x0301)
(defconstant +tls1-1-version+  #x0302)
(defconstant +tls1-2-version+  #x0303)
(defconstant +tls1-3-version+  #x0304)

;;; ---------------------------------------------------------------------------
;;; Constants -- SSL context control commands
;;; ---------------------------------------------------------------------------

(defconstant +ssl-ctrl-set-min-proto-version+ 123)
(defconstant +ssl-ctrl-set-max-proto-version+ 124)
(defconstant +ssl-ctrl-set-curves-list+ 92)
(defconstant +ssl-ctrl-set-options+ 32)
;; SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, from ssl.h.  The public
;; SSL_CTX_set_tlsext_servername_callback macro expands to a call of
;; SSL_CTX_callback_ctrl with this command.
(defconstant +ssl-ctrl-set-tlsext-servername-cb+ 53)
;; SSL_CTRL_SET_TLSEXT_HOSTNAME, the command behind the client's
;; SSL_set_tlsext_host_name macro: it is how a client puts its target name
;; in the ClientHello, and a server with several certificates needs it.
(defconstant +ssl-ctrl-set-tlsext-hostname+ 55)
(defconstant +tlsext-nametype-host-name+ 0)
(defconstant +ssl-filettype-pem+ 1)
(defconstant +ssl-op-no-ssl2+        #x01000000)
(defconstant +ssl-op-no-ssl3+        #x02000000)
(defconstant +ssl-op-no-tls1+        #x04000000)
(defconstant +ssl-op-no-tls1-1+      #x08000000)
(defconstant +ssl-op-no-tls1-2+      #x10000000)
(defconstant +ssl-op-no-tls1-3+      #x20000000)

;;; ---------------------------------------------------------------------------
;;; Constants -- SSL verify modes
;;; ---------------------------------------------------------------------------

(defconstant +verify-none+               #x00)
(defconstant +verify-peer+               #x01)
(defconstant +verify-fail-if-no-peer-cert+ #x02)
(defconstant +verify-client-once+        #x04)

;;; ---------------------------------------------------------------------------
;;; Constants -- SSL error codes
;;; ---------------------------------------------------------------------------

(defconstant +ssl-error-none+        0)
(defconstant +ssl-error-ssl+         1)
(defconstant +ssl-error-want-read+   2)
(defconstant +ssl-error-want-write+  3)
(defconstant +ssl-error-want-x509-lookup+ 4)
(defconstant +ssl-error-syscall+     5)
(defconstant +ssl-error-zero-return+ 6)
(defconstant +ssl-error-want-connect+ 7)
(defconstant +ssl-error-want-accept+ 8)

;;; ---------------------------------------------------------------------------
;;; Constants -- BIO flags
;;; ---------------------------------------------------------------------------

(defconstant +bio-flags-read+    #x01)
(defconstant +bio-flags-write+   #x02)
(defconstant +bio-flags-iospecial+ #x04)
(defconstant +bio-noclose+       #x08)
(defconstant +bio-should-read+   #x01)
(defconstant +bio-should-write+  #x02)
(defconstant +bio-should-retry+  #x08)

;;; ---------------------------------------------------------------------------
;;; Version-dependent state
;;; ---------------------------------------------------------------------------

(defvar *openssl-version-num* nil
  "Cached OpenSSL version number, set during initialization.")

;;; ---------------------------------------------------------------------------
;;; Version-dependent functions via late binding
;;; ---------------------------------------------------------------------------

(defcfun-late-bound ("OpenSSL_version_num" %raw-version-num)
    :long)

(defcfun-late-bound ("SSLeay" %raw-version-num-compat)
    :long)

(defcfun-late-bound ("OpenSSL_version" %raw-version-string-new)
    :string
  (type-index :int))

(defcfun-late-bound ("SSLeay_version" %raw-version-string-compat)
    :string
  (type-index :int))

(defcfun-late-bound ("OPENSSL_init_ssl" %call-ssl-init-ssl)
    :int
  (opts :unsigned-long)
  (settings :pointer))

(defcfun-late-bound ("SSL_library_init" %call-ssl-library-init)
    :int)

(defcfun-late-bound ("SSL_load_error_strings" %call-ssl-load-error-strings)
    :void)

(defcfun-late-bound ("TLS_client_method" %call-tls-client-method)
    :pointer)

(defcfun-late-bound ("SSLv23_client_method" %call-sslv23-client-method)
    :pointer)

(defcfun-late-bound ("TLS_server_method" %call-tls-server-method)
    :pointer)

(defcfun-late-bound ("SSLv23_server_method" %call-sslv23-server-method)
    :pointer)

(defcfun-late-bound ("TLS_method" %call-tls-method)
    :pointer)

(defcfun-late-bound ("SSLv23_method" %call-sslv23-method)
    :pointer)

(defcfun-late-bound ("SSL_get1_peer_certificate" %call-ssl-get1-peer-certificate)
    :pointer
  (ssl :pointer))

(defcfun-late-bound ("SSL_get_peer_certificate" %call-ssl-get-peer-certificate)
    :pointer
  (ssl :pointer))

(defcfun-late-bound ("BIO_meth_new" %call-bio-meth-new)
    :pointer
  (type :int)
  (name :string))

(defcfun-late-bound ("BIO_meth_free" %call-bio-meth-free)
    :void
  (biom :pointer))

(defcfun-late-bound ("BIO_meth_set_write" %call-bio-meth-set-write)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_meth_set_read" %call-bio-meth-set-read)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_meth_set_ctrl" %call-bio-meth-set-ctrl)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_meth_set_create" %call-bio-meth-set-create)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_meth_set_destroy" %call-bio-meth-set-destroy)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_set_flags" %call-bio-set-flags)
    :void
  (b :pointer)
  (flags :int))

(defcfun-late-bound ("BIO_set_init" %call-bio-set-init)
    :void
  (b :pointer)
  (v :int))

(defcfun-late-bound ("BIO_meth_set_write_ex" %call-bio-meth-set-write-ex)
    :int
  (biom :pointer)
  (cb :pointer))

(defcfun-late-bound ("BIO_meth_set_read_ex" %call-bio-meth-set-read-ex)
    :int
  (biom :pointer)
  (cb :pointer))

;;; ---------------------------------------------------------------------------
;;; Version-aware wrappers
;;; ---------------------------------------------------------------------------

(defun raw-version-num ()
  "Get the OpenSSL version number."
  (or (ignore-errors (%raw-version-num))
      (ignore-errors (%raw-version-num-compat))
      (error "Cannot determine OpenSSL version")))

(defun raw-version-string (type-index)
  "Get the OpenSSL version string."
  (or (ignore-errors (%raw-version-string-new type-index))
      (ignore-errors (%raw-version-string-compat type-index))
      ""))

(defun call-ssl-init-ssl ()
  "Call OPENSSL_init_ssl (1.1.0+)."
  (%call-ssl-init-ssl 0 (cffi:null-pointer)))

(defun call-ssl-library-init ()
  "Call SSL_library_init (1.0.x)."
  (%call-ssl-library-init))

(defun call-ssl-load-error-strings ()
  "Call SSL_load_error_strings (1.0.x)."
  (%call-ssl-load-error-strings))

(defun call-tls-client-method ()
  "Return the TLS client method."
  (or (ignore-errors (%call-tls-client-method))
      (ignore-errors (%call-sslv23-client-method))))

(defun call-tls-server-method ()
  "Return the TLS server method."
  (or (ignore-errors (%call-tls-server-method))
      (ignore-errors (%call-sslv23-server-method))))

(defun call-tls-method ()
  "Return the generic TLS method."
  (or (ignore-errors (%call-tls-method))
      (ignore-errors (%call-sslv23-method))))

(defun call-ssl-get-peer-certificate (ssl-ptr)
  "Get peer certificate, using the correct API for the loaded version."
  (or (ignore-errors (%call-ssl-get1-peer-certificate ssl-ptr))
      (ignore-errors (%call-ssl-get-peer-certificate ssl-ptr))))

(defun bio-meth-new (meth-type meth-name)
  "Create a new BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_new requires OpenSSL 1.1.0+"))
  (%call-bio-meth-new meth-type meth-name))

(defun bio-meth-free (biom-ptr)
  "Free a BIO_METHOD (1.1.0+)."
  (when (>= *openssl-version-num* #x10100000)
    (%call-bio-meth-free biom-ptr)))

(defun bio-meth-set-write (biom-ptr cb-ptr)
  "Set write callback on BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_set_write requires OpenSSL 1.1.0+"))
  (%call-bio-meth-set-write biom-ptr cb-ptr))

(defun bio-meth-set-write-ex (biom-ptr cb-ptr)
  "Set the OpenSSL 3 write-ex callback on BIO_METHOD. This is the one
BIO_write actually walks on OpenSSL 3; setting only the historic callback
silently leaves a method with no write."
  (%call-bio-meth-set-write-ex biom-ptr cb-ptr))

(defun bio-meth-set-read-ex (biom-ptr cb-ptr)
  "Set the OpenSSL 3 read-ex callback on BIO_METHOD, for the same reason as
BIO_meth_set-write-ex."
  (%call-bio-meth-set-read-ex biom-ptr cb-ptr))

(defun bio-meth-set-read (biom-ptr cb-ptr)
  "Set read callback on BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_set_read requires OpenSSL 1.1.0+"))
  (%call-bio-meth-set-read biom-ptr cb-ptr))

(defun bio-meth-set-ctrl (biom-ptr cb-ptr)
  "Set ctrl callback on BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_set_ctrl requires OpenSSL 1.1.0+"))
  (%call-bio-meth-set-ctrl biom-ptr cb-ptr))

(defun bio-meth-set-create (biom-ptr cb-ptr)
  "Set create callback on BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_set_create requires OpenSSL 1.1.0+"))
  (%call-bio-meth-set-create biom-ptr cb-ptr))

(defun bio-meth-set-destroy (biom-ptr cb-ptr)
  "Set destroy callback on BIO_METHOD (1.1.0+)."
  (unless (>= *openssl-version-num* #x10100000)
    (error 'ssl-error :error-message "BIO_meth_set_destroy requires OpenSSL 1.1.0+"))
  (%call-bio-meth-set-destroy biom-ptr cb-ptr))

;;; ---------------------------------------------------------------------------
;;; SSL_CTX functions (stable across all versions)
;;; ---------------------------------------------------------------------------

(defcfun ("SSL_CTX_new" ssl-ctx-new) ssl-ctx
  (method ssl-method))

(defcfun ("SSL_CTX_free" ssl-ctx-free) :void
  (ctx ssl-ctx))

(defcfun ("SSL_CTX_ctrl" ssl-ctx-ctrl) :long
  (ctx ssl-ctx)
  (cmd :int)
  (larg :long)
  (parg :pointer))

(defcfun ("SSL_ctrl" ssl-ctrl) :long
  (ssl ssl-pointer)
  (cmd :int)
  (larg :long)
  (parg :pointer))

(defcfun ("SSL_CTX_set_verify" ssl-ctx-set-verify) :void
  (ctx ssl-ctx)
  (mode :int)
  (callback :pointer))

(defcfun ("SSL_CTX_set_default_verify_paths" ssl-ctx-set-default-verify-paths) :int
  (ctx ssl-ctx))

(defcfun ("SSL_CTX_load_verify_locations" ssl-ctx-load-verify-locations) :int
  (ctx ssl-ctx)
  (ca-file :string)
  (ca-path :string))

(defcfun ("SSL_CTX_use_certificate_file" ssl-ctx-use-certificate-file) :int
  (ctx ssl-ctx)
  (file :string)
  (type :int))

;; SSL_CTX_use_certificate_chain_file reads the leaf and every following
;; certificate in the PEM file, which is what lets the handshake carry the
;; intermediate the client needs to build a path to a trusted root.
(defcfun ("SSL_CTX_use_certificate_chain_file" ssl-ctx-use-certificate-chain-file) :int
  (ctx ssl-ctx)
  (file :string))

(defcfun ("SSL_CTX_use_PrivateKey_file" ssl-ctx-use-private-key-file) :int
  (ctx ssl-ctx)
  (file :string)
  (type :int))

(defcfun ("SSL_CTX_check_private_key" ssl-ctx-check-private-key) :int
  (ctx ssl-ctx))

(defcfun ("SSL_CTX_set_alpn_protos" ssl-ctx-set-alpn-protos) :int
  (ctx ssl-ctx)
  (protos :pointer)
  (protoslen :unsigned-int))

;; SSL_CTX_set1_groups_list and SSL_CTX_set1_sigalgs_list are C macros over
;; SSL_CTX_ctrl (commands 92 and 98), not exported symbols. CONTEXT.LISP
;; calls SSL-CTX-CTRL directly so this works on every OpenSSL 1.1.1+ build.

;; SSL_CTX_set_tlsext_servername_callback is a macro over this function:
;; its third argument is a plain function pointer, so a CFFI :pointer is the
;; right type.  The callback runs while the ClientHello is parsed, before
;; OpenSSL picks the certificate, which is where a name can still change it.
(defcfun ("SSL_CTX_callback_ctrl" ssl-ctx-callback-ctrl) :long
  (ctx ssl-ctx)
  (cmd :int)
  (cb :pointer))

(defcfun ("SSL_get_servername" ssl-get-servername-raw) :pointer
  (ssl ssl-pointer)
  (type :int))

(defcfun ("SSL_get_SSL_CTX" ssl-get-ssl-ctx-raw) ssl-ctx
  (ssl ssl-pointer))

;; Per-connection certificate override.  The servername callback runs before
;; the certificate is sent, so these replace the shared context's material for
;; this handshake only, without cloning the context or touching ALPN.
(defcfun ("SSL_use_certificate_chain_file" ssl-use-certificate-chain-file) :int
  (ssl ssl-pointer)
  (file :string))

(defcfun ("SSL_use_PrivateKey_file" ssl-use-private-key-file) :int
  (ssl ssl-pointer)
  (file :string)
  (type :int))

;;; ---------------------------------------------------------------------------
;;; SSL connection functions
;;; ---------------------------------------------------------------------------

(defcfun ("SSL_new" ssl-new) ssl-pointer
  (ctx ssl-ctx))

(defcfun ("SSL_free" ssl-free) :void
  (ssl ssl-pointer))

(defcfun ("SSL_set_fd" ssl-set-fd-raw) :int
  (ssl ssl-pointer)
  (fd :int))

(defcfun ("SSL_set_bio" ssl-set-bio-raw) :void
  (ssl ssl-pointer)
  (rbio bio)
  (wbio bio))

(defcfun ("SSL_set_connect_state" ssl-set-connect-state) :void
  (ssl ssl-pointer))

(defcfun ("SSL_set_accept_state" ssl-set-accept-state) :void
  (ssl ssl-pointer))

(defcfun ("SSL_connect" ssl-connect-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_accept" ssl-accept-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_read" ssl-read-raw) :int
  (ssl ssl-pointer)
  (buf :pointer)
  (num :int))

(defcfun ("SSL_write" ssl-write-raw) :int
  (ssl ssl-pointer)
  (buf :pointer)
  (num :int))

(defcfun ("SSL_shutdown" ssl-shutdown-raw) :int
  (ssl ssl-pointer))
(defcfun ("SSL_set_quiet_shutdown" ssl-set-quiet-shutdown-raw) :void
  (ssl ssl-pointer)
  (mode :int))
(defcfun ("SSL_do_handshake" ssl-do-handshake-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_read_early_data" ssl-read-early-data-raw) :int
  (ssl ssl-pointer)
  (buf :pointer)
  (num :int)
  (readbytes :pointer))

(defcfun ("SSL_write_early_data" ssl-write-early-data-raw) :int
  (ssl ssl-pointer)
  (buf :pointer)
  (num :int)
  (written :pointer))

(defcfun ("SSL_in_early_data" ssl-in-early-data-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_get_early_data_status" ssl-get-early-data-status-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_CTX_set_max_early_data" ssl-ctx-set-max-early-data-raw) :int
  (ctx ssl-ctx)
  (max_early_data :unsigned-int))

(defcfun ("SSL_set_max_early_data" ssl-set-max-early-data-raw) :int
  (ssl ssl-pointer)
  (max_early_data :unsigned-int))

(defcfun ("SSL_get_error" ssl-get-error-raw) :int
  (ssl ssl-pointer)
  (ret :int))

(defcfun ("SSL_get_version" ssl-get-version-raw) :string
  (ssl ssl-pointer))

(defcfun ("SSL_get_session" ssl-get-session-raw) ssl-session
  (ssl ssl-pointer))

(defcfun ("SSL_set_session" ssl-set-session-raw) :int
  (ssl ssl-pointer)
  (session ssl-session))

(defcfun ("SSL_new_session_ticket" ssl-new-session-ticket-raw) :int
  (ssl ssl-pointer))

(defcfun ("SSL_SESSION_get0_ticket" ssl-session-get0-ticket-raw) :void
  (session ssl-session)
  (tick :pointer)
  (len :pointer))

(defcfun ("SSL_SESSION_up_ref" ssl-session-up-ref-raw) :int
  (session ssl-session))

(defcfun-late-bound ("SSL_CIPHER_get_name" %call-ssl-cipher-get-name)
    :string
  (cipher :pointer))

(defcfun-late-bound ("SSL_get_current_cipher" %call-ssl-get-cipher)
    :pointer
  (ssl ssl-pointer))

(defcfun ("SSL_get_verify_result" ssl-get-verify-result-raw) :long
  (ssl ssl-pointer))

(defcfun ("SSL_set_alpn_protos" ssl-set-alpn-protos-raw) :int
  (ssl ssl-pointer)
  (protos :pointer)
  (protoslen :unsigned-int))

(defcfun ("SSL_get0_alpn_selected" ssl-get0-alpn-selected) :void
  (ssl ssl-pointer)
  (out :pointer)
  (outlen :pointer))

(defcfun-late-bound ("SSL_CTX_set_alpn_select_cb" %call-ssl-ctx-set-alpn-select-cb)
    :void
  (ctx :pointer)
  (cb :pointer))

;;; ---------------------------------------------------------------------------
;;; BIO functions
;;; ---------------------------------------------------------------------------

(defcfun ("BIO_new" bio-new-raw) bio
  (type bio-method))

(defcfun ("BIO_new_mem_buf" bio-new-mem-buf) bio
  (buf :pointer)
  (len :int))

(defcfun ("BIO_free" bio-free-raw) :int
  (b bio))

(defcfun ("BIO_read" bio-read-raw) :int
  (b bio)
  (buf :pointer)
  (len :int))

(defcfun ("BIO_write" bio-write-raw) :int
  (b bio)
  (buf :pointer)
  (len :int))

(defcfun ("BIO_ctrl" bio-ctrl) :long
  (b bio)
  (cmd :int)
  (larg :long)
  (parg :pointer))

(defcfun ("BIO_s_mem" bio-s-mem) bio-method)

(defcfun ("BIO_int_ctrl" bio-int-ctrl) :long
  (b bio)
  (cmd :int)
  (larg :int)
  (parg :pointer))

;;; ---------------------------------------------------------------------------
;;; X509 functions
;;; ---------------------------------------------------------------------------

(defcfun ("X509_free" x509-free) :void
  (x509 x509))

(defcfun ("X509_get_subject_name" x509-get-subject-name) :pointer
  (x509 x509))

(defcfun ("X509_get_issuer_name" x509-get-issuer-name) :pointer
  (x509 x509))

(defcfun ("X509_NAME_oneline" x509-name-oneline) :string
  (name :pointer)
  (buf :pointer)
  (size :int))

(defcfun ("X509_print" x509-print) :int
  (bp :pointer)
  (x509 x509))

;;; ---------------------------------------------------------------------------
;;; X509_STORE_CTX functions
;;; ---------------------------------------------------------------------------

(defcfun ("X509_STORE_CTX_get_error" x509-store-ctx-get-error) :int
  (ctx x509-store-ctx))

(defcfun ("X509_STORE_CTX_get_error_depth" x509-store-ctx-get-error-depth) :int
  (ctx x509-store-ctx))

(defcfun ("X509_STORE_CTX_get_current_cert" x509-store-ctx-get-current-cert) x509
  (ctx x509-store-ctx))

;;; ---------------------------------------------------------------------------
;;; Random number generation
;;; ---------------------------------------------------------------------------

(defcfun ("RAND_bytes" rand-bytes) :int
  (buf :pointer)
  (num :int))

;;; ---------------------------------------------------------------------------
;;; BN functions
;;; ---------------------------------------------------------------------------

(defcfun ("BN_num_bytes" bn-num-bytes) :int
  (bn :pointer))

(defcfun ("BN_bn2bin" bn-bn2bin) :int
  (bn :pointer)
  (to :pointer))

;;; ---------------------------------------------------------------------------
;;; Encrypted Client Hello (OpenSSL 4+)
;;;
;;; These symbols are absent from OpenSSL 3, so every call is late-bound and
;;; only made after ECH-SUPPORTED-P has found the symbols.
;;; ---------------------------------------------------------------------------

(defcfun-late-bound ("OSSL_ECHSTORE_new" ossl-echstore-new) :pointer
  (libctx :pointer)
  (propq :pointer))

(defcfun-late-bound ("OSSL_ECHSTORE_free" ossl-echstore-free) :void
  (store :pointer))

(defcfun-late-bound ("OSSL_ECHSTORE_read_echconfiglist"
                     ossl-echstore-read-echconfiglist) :int
  (store :pointer)
  (input :pointer))

(defcfun-late-bound ("OSSL_ECHSTORE_read_pem" ossl-echstore-read-pem) :int
  (store :pointer)
  (input :pointer)
  (for-retry :int))

(defcfun-late-bound ("SSL_CTX_set1_echstore" ssl-ctx-set1-echstore) :int
  (ctx :pointer)
  (store :pointer))

(defcfun-late-bound ("SSL_ech_get1_status" ssl-ech-get1-status) :int
  (ssl :pointer)
  (inner-sni :pointer)
  (outer-sni :pointer))

(defcfun-late-bound ("SSL_ech_get1_retry_config"
                     ssl-ech-get1-retry-config) :int
  (ssl :pointer)
  (retry-config :pointer)
  (retry-config-len :pointer))

(defcfun ("CRYPTO_free" crypto-free) :void
  (ptr :pointer)
  (file :pointer)
  (line :int))

(defcfun ("BIO_new_file" bio-new-file) bio
  (filename :string)
  (mode :string))

(defcfun ("SSL_CTX_set_options" ssl-ctx-set-options-raw) :uint64
  (ctx ssl-ctx)
  (options :uint64))

(defcfun-late-bound ("SSL_set1_ech_config_list" ssl-set1-ech-config-list) :int
  (ssl :pointer)
  (config-list :pointer)
  (config-list-len :size))

(defcfun ("SSL_set1_host" ssl-set1-host-raw) :int
  (ssl ssl-pointer)
  (hostname :string))

(defcfun-late-bound ("SSL_get1_echstore" ssl-get1-echstore) :pointer
  (ssl :pointer))

(defcfun-late-bound ("OSSL_ECHSTORE_num_entries" ossl-echstore-num-entries) :int
  (store :pointer)
  (numentries :pointer))
