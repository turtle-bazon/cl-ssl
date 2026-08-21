(in-package #:cl-ssl)

;;; TCP/TLS socket server

(defun make-tls-listen-socket (host port &key (backlog 5))
  "Create a TCP listening socket. Returns socket object."
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket
                               :type :stream
                               :protocol :tcp)))
    (sb-bsd-sockets:socket-bind socket
                                (sb-bsd-sockets:make-inet-address host)
                                port)
    (sb-bsd-sockets:socket-listen socket backlog)
    socket))

(defun socket-to-stream (socket)
  "Convert SB-BSD-SOCKETS socket to a stream for TLS."
  (sb-bsd-sockets:socket-make-stream socket
                                     :input t
                                     :output t
                                     :buffering :full
                                     :external-format :utf-8))

(defun tls-accept-connection (listen-socket ctx &key (role :server))
  "Accept a TCP connection and perform TLS handshake.
Returns (values tls-context stream) on success, NIL on failure."
  (let ((client-socket (sb-bsd-sockets:socket-accept listen-socket)))
    (when client-socket
      (let ((stream (socket-to-stream client-socket))
            (child-ctx (make-tls-context
                         :protocols (tls-context-protocols ctx)
                         :cipher-suites (tls-context-cipher-suites ctx)
                         :certificate (tls-context-certificate ctx)
                         :private-key (tls-context-private-key ctx)
                         :private-key-plist (tls-context-private-key-plist ctx)
                         :ca-certificates (tls-context-ca-certificates ctx)
                         :verify-mode (tls-context-verify-mode ctx)
                         :alpn-protocols (tls-context-alpn-protocols ctx)
                         :hostname (tls-context-hostname ctx)
                         :session-cache (tls-context-session-cache ctx))))
        (setf (tls-context-stream child-ctx) stream)
        (handler-case
            (progn
              (tls-handshake child-ctx stream role)
              (values child-ctx stream))
          (error (e)
            (format t "TLS accept error: ~A~%" e)
            (ignore-errors (close stream))
            (ignore-errors (sb-bsd-sockets:socket-close client-socket))
            nil))))))

(defun tls-server-loop (ctx port handler &key (host "0.0.0.0") (backlog 5) (max-connections 0))
  "Start a TLS server. Accepts connections and calls HANDLER for each.
HANDLER is called with (tls-context stream) as arguments.
MAX-CONNECTIONS: stop after this many connections (0 = unlimited).
Returns NIL when the server shuts down."
  (let ((listen-socket (make-tls-listen-socket host port :backlog backlog))
        (connection-count 0)
        (shutdown nil))
    (unwind-protect
        (progn
          (format t "TLS server listening on ~A:~A~%" host port)
          (loop while (and (not shutdown)
                           (or (zerop max-connections)
                               (< connection-count max-connections)))
                do (let ((result (tls-accept-connection listen-socket ctx :role :server)))
                     (when result
                       (destructuring-bind (child-ctx stream) result
                         (incf connection-count)
                         (handler-case
                             (funcall handler child-ctx stream)
                           (error (e)
                             (format t "Handler error: ~A~%" e)))
                         (ignore-errors (tls-close child-ctx))
                         (ignore-errors (close stream)))))))
      (sb-bsd-sockets:socket-close listen-socket))))

(defun tls-connect (host port ctx &key (role :client))
  "Connect to a TLS server. Returns (values tls-context stream) on success.
Signals error on connection or handshake failure."
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket
                               :type :stream
                               :protocol :tcp)))
    (unwind-protect
        (progn
          (sb-bsd-sockets:socket-connect socket
                                         (sb-bsd-sockets:make-inet-address host)
                                         port)
          (let ((stream (socket-to-stream socket))
                (child-ctx (make-tls-context
                             :protocols (tls-context-protocols ctx)
                             :cipher-suites (tls-context-cipher-suites ctx)
                             :certificate (tls-context-certificate ctx)
                             :private-key (tls-context-private-key ctx)
                             :private-key-plist (tls-context-private-key-plist ctx)
                             :ca-certificates (tls-context-ca-certificates ctx)
                             :verify-mode (tls-context-verify-mode ctx)
                             :alpn-protocols (tls-context-alpn-protocols ctx)
                             :hostname (or (tls-context-hostname ctx) host)
                             :session-cache (tls-context-session-cache ctx))))
            (setf (tls-context-stream child-ctx) stream)
            (tls-handshake child-ctx stream role)
            (values child-ctx stream)))
      (handler-case
          (sb-bsd-sockets:socket-close socket)
        (error () nil)))))

(defun tls-send-application-data (ctx data)
  "Send application data over TLS connection."
  (tls-encrypt ctx data))

(defun tls-receive-application-data (ctx &optional (max-size 16384))
  "Receive application data from TLS connection.
Returns decrypted data vector or NIL on error/EOF."
  (let ((record (cl-ssl.record::decode-record (tls-context-stream ctx))))
    (unless record (return-from tls-receive-application-data nil))
    (let ((content-type (cl-ssl.record::tls-record-content-type record)))
      (case content-type
        (#.cl-ssl.record::+content-application-data+
         (tls-decrypt ctx record))
        (#.cl-ssl.record::+content-alert+
         (let ((payload (cl-ssl.record::tls-record-payload record)))
           (when (and payload (>= (length payload) 2))
             (let ((level (aref payload 0))
                   (desc (aref payload 1)))
               (declare (ignore level))
               (format t "TLS alert: ~A~%" desc)))
           nil))
        (#.cl-ssl.record::+content-handshake+
         ;; Handshake during data phase (e.g., NewSessionTicket)
         nil)
        (t nil)))))
