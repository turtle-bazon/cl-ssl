(in-package #:cl-ssl.crypto)

;;; Portable synchronized hash table. SBCL and ECL support :SYNCHRONIZED T;
;;; CCL uses its lock-free hash tables instead (and cannot combine that with
;;; a weak key). Other implementations get a plain table (correct
;;; single-threaded). Sharing an unsynchronized cache between the client and
;;; server threads corrupted GCM session lookups and produced intermittent
;;; authentication failures.
#+(or sbcl ecl)
(defun %make-sync-cache (&rest args)
  (apply #'make-hash-table :synchronized t args))
#+ccl
(defun %make-sync-cache (&rest args)
  (let ((clean (copy-list args)))
    (when (getf clean :weakness)
      (remf clean :weakness))
    (apply #'make-hash-table :lock-free t clean)))
#-(or sbcl ecl ccl)
(defun %make-sync-cache (&rest args)
  (let ((clean (copy-list args)))
    (when (getf clean :weakness)
      (remf clean :weakness))
    (apply #'make-hash-table clean)))


;;; Cryptographic operations using ironclad (pure CL)

(defun sha1 (data)
  "Compute SHA-1 hash."
  (ironclad-unsafe:digest-sequence :sha1 data))

(defun sha256 (data)
  "Compute SHA-256 hash."
  (if (and data (> (length data) 0))
      (ironclad-unsafe:digest-sequence :sha256 data)
      ;; SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
      (ironclad-unsafe:hex-string-to-byte-array
       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")))

(defun sha384 (data)
  "Compute SHA-384 hash."
  (if (and data (> (length data) 0))
      (ironclad-unsafe:digest-sequence :sha384 data)
      ;; SHA-384("") well-known value
      (ironclad-unsafe:hex-string-to-byte-array
       "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")))

(defun sha512 (data)
  "Compute SHA-512 hash."
  (ironclad-unsafe:digest-sequence :sha512 data))

(defun md5 (data)
  "Compute MD5 hash."
  (ironclad-unsafe:digest-sequence :md5 data))

(defun hmac-sha1 (key data)
  "Compute HMAC-SHA1."
  (let ((hmac (ironclad-unsafe:make-hmac key :sha1)))
    (ironclad-unsafe:update-hmac hmac data)
    (ironclad-unsafe:hmac-digest hmac)))

(defun hmac-sha256 (key data)
  "Compute HMAC-SHA256."
  (let ((hmac (ironclad-unsafe:make-hmac key :sha256)))
    (ironclad-unsafe:update-hmac hmac data)
    (ironclad-unsafe:hmac-digest hmac)))

(defun hmac-sha384 (key data)
  "Compute HMAC-SHA384."
  (let ((hmac (ironclad-unsafe:make-hmac key :sha384)))
    (ironclad-unsafe:update-hmac hmac data)
    (ironclad-unsafe:hmac-digest hmac)))

(defun hmac-md5 (key data)
  "Compute HMAC-MD5."
  (let ((hmac (ironclad-unsafe:make-hmac key :md5)))
    (ironclad-unsafe:update-hmac hmac data)
    (ironclad-unsafe:hmac-digest hmac)))

(defun generate-random-bytes (n)
  "Generate N random bytes."
  (ironclad-unsafe:random-data n))

;;; AES-CBC operations

(defun aes-128-cbc-encrypt (key iv data)
  "Encrypt data with AES-128-CBC."
  (let ((cipher (ironclad-unsafe:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (encrypted (copy-seq data)))
    (ironclad-unsafe:encrypt-in-place cipher encrypted)
    encrypted))

(defun aes-128-cbc-decrypt (key iv data)
  "Decrypt data with AES-128-CBC."
  (let ((cipher (ironclad-unsafe:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (decrypted (copy-seq data)))
    (ironclad-unsafe:decrypt-in-place cipher decrypted)
    decrypted))

(defun aes-256-cbc-encrypt (key iv data)
  "Encrypt data with AES-256-CBC."
  (let ((cipher (ironclad-unsafe:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (encrypted (copy-seq data)))
    (ironclad-unsafe:encrypt-in-place cipher encrypted)
    encrypted))

(defun aes-256-cbc-decrypt (key iv data)
  "Decrypt data with AES-256-CBC."
  (let ((cipher (ironclad-unsafe:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (decrypted (copy-seq data)))
    (ironclad-unsafe:decrypt-in-place cipher decrypted)
    decrypted))

;;; AES-GCM operations (RFC 5288)

(defun read-u64be (vec offset)
  "Read a 64-bit big-endian integer from VEC at OFFSET."
  (logior (ash (aref vec offset) 56) (ash (aref vec (+ offset 1)) 48)
          (ash (aref vec (+ offset 2)) 40) (ash (aref vec (+ offset 3)) 32)
          (ash (aref vec (+ offset 4)) 24) (ash (aref vec (+ offset 5)) 16)
          (ash (aref vec (+ offset 6)) 8)  (aref vec (+ offset 7))))

(defun read-u32be (vec offset)
  "Read a 32-bit big-endian integer (fits in a fixnum on 64-bit Lisp) from VEC."
  (logior (ash (aref vec offset) 24) (ash (aref vec (+ offset 1)) 16)
          (ash (aref vec (+ offset 2)) 8) (aref vec (+ offset 3))))

(defun write-u64-be (buf offset value)
  "Write a 64-bit big-endian value to BUF at OFFSET."
  (dotimes (i 8)
    ;; Byte i (0 = most significant): shift right by 8*(7-i)
    (setf (aref buf (+ offset i))
          (logand #xFF (ash value (- (* 8 (- 7 i))))))))

;;; GHASH multiply: precompute H shifted per byte-position (16x256 tables of
;;; 32-bit fixnum words) once per key. A 128-bit value is held as four
;;; (unsigned-byte 32) words so all arithmetic stays in fixnums (no bignum
;;; allocation). Each block multiply is then 16 table lookups + 16 XORs.

(declaim (inline ghash-shift))
(defun ghash-shift (v0 v1 v2 v3)
  "Shift the four-word GF(2^128) value right by one bit, reducing by
#xE1000000 when a bit falls off the top. Returns the four new words."
  (declare (optimize (speed 3) (safety 0))
           (type (unsigned-byte 32) v0 v1 v2 v3))
  (let ((carry (logand v3 1))
        (n0 (ash v0 -1))
        (n1 (logior (ash v1 -1) (ash (logand v0 1) 31)))
        (n2 (logior (ash v2 -1) (ash (logand v1 1) 31)))
        (n3 (logior (ash v3 -1) (ash (logand v2 1) 31))))
    (values (if (= carry 1) (logxor n0 #xE1000000) n0) n1 n2 n3)))

(defun ghash-shift8 (o0 o1 o2 o3)
  "Eight GHASH-SHIFTs, which moves a table entry on by one byte position."
  (declare (optimize (speed 3) (safety 0)))
  (dotimes (i 8)
    (multiple-value-setq (o0 o1 o2 o3) (ghash-shift o0 o1 o2 o3)))
  (values o0 o1 o2 o3))

(defun fill-ghash-position-zero (tab h0 h1 h2 h3)
  "Fill the byte-value entries for position 0: each is B * H, the XOR of the
hash shifted once per set bit of B."
  (declare (optimize (speed 3) (safety 0))
           (type (unsigned-byte 32) h0 h1 h2 h3))
  (dotimes (b 256)
    (let ((r0 0) (r1 0) (r2 0) (r3 0)
          (v0 h0) (v1 h1) (v2 h2) (v3 h3))
      (dotimes (p 8)
        (when (logbitp (- 7 p) b)
          (setf r0 (logxor r0 v0) r1 (logxor r1 v1)
                r2 (logxor r2 v2) r3 (logxor r3 v3)))
        (multiple-value-setq (v0 v1 v2 v3) (ghash-shift v0 v1 v2 v3)))
      (let ((base (* b 4)))
        (setf (aref tab base) r0
              (aref tab (+ base 1)) r1
              (aref tab (+ base 2)) r2
              (aref tab (+ base 3)) r3)))))

(defun fill-ghash-later-positions (tab)
  "Fill positions 1..15: each is the previous position shifted right 8 bits."
  (declare (optimize (speed 3) (safety 0)))
  (dotimes (j 15)
    (let ((dst (* (1+ j) 1024))
          (src (* j 1024)))
      (dotimes (b 256)
        (let ((o (* b 4)))
          (multiple-value-bind (v0 v1 v2 v3)
              (ghash-shift8 (aref tab (+ src o)) (aref tab (+ src o 1))
                            (aref tab (+ src o 2)) (aref tab (+ src o 3)))
            (setf (aref tab (+ dst o)) v0
                  (aref tab (+ dst o 1)) v1
                  (aref tab (+ dst o 2)) v2
                  (aref tab (+ dst o 3)) v3)))))))

(defun build-ghash-tables (h0 h1 h2 h3)
  "Build a flat (unsigned-byte 32) array of 16*256*4 words.
Entry for byte-position J and byte-value B starts at (+ (* J 1024) (* B 4))
and holds the four words of (B * H * x^(8*(15-J))) in GF(2^128)."
  (declare (optimize (speed 3) (safety 0))
           (type (unsigned-byte 32) h0 h1 h2 h3))
  (let ((tab (make-array (* 16 256 4) :element-type '(unsigned-byte 32))))
    (fill-ghash-position-zero tab h0 h1 h2 h3)
    (fill-ghash-later-positions tab)
    tab))

;; GHASH tables are cached per distinct H (key). TLS 1.3 uses separate
;; client/server keys, so at least two distinct H values are live per
;; connection; keying on the full 128-bit H avoids per-record rebuilds.
(defvar *ghash-table-cache* (%make-sync-cache :test 'equal))

(defparameter +ghash-table-cache-cap+ 1024
  "Entries before the GHASH table cache is flushed wholesale.

Each entry is a 16*256*4-word table (64 KiB), and every connection derives
its own H, so the cache is bounded rather than growing with the connection
count. Flushing costs one rebuild per active key on its next record; leaving
it unbounded leaked ~130 MB per 500 TLS connections and exhausted the heap.")

;;; Per-key GCM session data: H = AES-ECB(KEY, 0^128) and its GHASH table.
;;; Memoized by EQ on the key array (weak: entries vanish when a connection
;;; drops its key), so each connection pays the one-time cost on its first
;;; record instead of every record.
(defvar *gcm-session-cache* (%make-sync-cache :test 'eq :weakness :key))

(defun gcm-session (key)
  "Return (values h tab) for AES KEY, memoized by EQ on the key array."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) key))
  (let ((hit (gethash key *gcm-session-cache*)))
    (if hit
        (values (the (simple-array (unsigned-byte 8) (*)) (car hit))
                (the (simple-array (unsigned-byte 32) (*)) (cdr hit)))
        (let ((h (compute-aes-ecb-block
                  key (make-array 16 :element-type '(unsigned-byte 8)
                                  :initial-element 0))))
          ;; TAB stays NIL: the PCLMULQDQ path used on x86-64 does not need
          ;; the 16x256 table, and building it eagerly cost 64 KiB per key.
          (setf (gethash key *gcm-session-cache*) (cons h nil))
          (values h nil)))))

;;; Per-thread scratch for the TLS 1.3 fast record path: [0..16)=J0,
;;; [16..21)=AAD, [21..37)=CTR counter block, plus a 16-byte ECB block.
;;; Keyed weakly by thread so arrays die with their thread and concurrent
;;; connections never share a buffer.
#+sbcl
(defvar *tls13-scratch-table*
    (make-hash-table :test 'eql :weakness :key))

(defun tls13-scratch ()
  "Return (values sc ecb gh-acc gh-blk plo phi) private to thread."
  #+sbcl
  (let* ((thr sb-thread::*current-thread*)
         (hit (gethash thr *tls13-scratch-table*)))
    (if hit
        (values (car hit)
                (svref (cdr hit) 0) (svref (cdr hit) 1)
                (svref (cdr hit) 2) (svref (cdr hit) 3)
                (svref (cdr hit) 4))
        (let ((extras (vector (make-array 16 :element-type '(unsigned-byte 8))
                              (make-array 16 :element-type '(unsigned-byte 8))
                              (make-array 16 :element-type '(unsigned-byte 8))
                              (make-array 16 :element-type '(unsigned-byte 8))
                              (make-array 16 :element-type '(unsigned-byte 8)))))
          (setf (gethash thr *tls13-scratch-table*)
                (cons (make-array 96 :element-type '(unsigned-byte 8)) extras))
          (values (car (gethash thr *tls13-scratch-table*))
                  (svref extras 0) (svref extras 1)
                  (svref extras 2) (svref extras 3) (svref extras 4)))))
  #-sbcl
  (values (make-array 96 :element-type '(unsigned-byte 8))
          (make-array 16 :element-type '(unsigned-byte 8))
          (make-array 16 :element-type '(unsigned-byte 8))
          (make-array 16 :element-type '(unsigned-byte 8))
          (make-array 16 :element-type '(unsigned-byte 8))
          (make-array 16 :element-type '(unsigned-byte 8))))

(defun ghash-init (h)
  "Return the precomputed GHASH table for hash key H, building it on first
use for this H and caching it thereafter. Returns the flat table array."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) h))
  (let ((k (list (read-u32be h 0) (read-u32be h 4)
                 (read-u32be h 8) (read-u32be h 12))))
    (or (gethash k *ghash-table-cache*)
        (progn
          (when (>= (hash-table-count *ghash-table-cache*)
                    +ghash-table-cache-cap+)
            (clrhash *ghash-table-cache*))
          (setf (gethash k *ghash-table-cache*)
                (build-ghash-tables (first k) (second k) (third k) (fourth k)))))))

(declaim (inline ghash-multiply-table))
(defun ghash-multiply-table (x tab &optional (x-off 0))
  "Multiply 128-bit X[X-OFF..X-OFF+16) by H using precomputed 16x256
tables (32-bit words). Returns (values z0 z1 z2 z3).
The DOTIMES loop is unrolled by SBCL at (SPEED 3) since the trip count
is a compile-time constant."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) x)
           (type (simple-array (unsigned-byte 32) (*)) tab))
  (let ((z0 0) (z1 0) (z2 0) (z3 0))
    (declare (type (unsigned-byte 32) z0 z1 z2 z3))
    (dotimes (j 16)
      (declare (type fixnum j))
      (let ((base (+ (* j 1024) (* 4 (aref x (+ j x-off))))))
        (declare (type fixnum base))
        (setf z0 (logxor z0 (aref tab base))
              z1 (logxor z1 (aref tab (+ base 1)))
              z2 (logxor z2 (aref tab (+ base 2)))
              z3 (logxor z3 (aref tab (+ base 3))))))
    (values z0 z1 z2 z3)))

(defun ghash-write-y (buf z0 z1 z2 z3 &optional (off 0))
  "Write the 128-bit accumulator (4 u32 words) big-endian into BUF[OFF..OFF+16)."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) buf)
           (type (unsigned-byte 32) z0 z1 z2 z3))
  (setf (aref buf (+ off 0))  (logand #xFF (ash z0 -24)) (aref buf (+ off 1))  (logand #xFF (ash z0 -16))
        (aref buf (+ off 2))  (logand #xFF (ash z0 -8))  (aref buf (+ off 3))  (logand #xFF z0)
        (aref buf (+ off 4))  (logand #xFF (ash z1 -24)) (aref buf (+ off 5))  (logand #xFF (ash z1 -16))
        (aref buf (+ off 6))  (logand #xFF (ash z1 -8))  (aref buf (+ off 7))  (logand #xFF z1)
        (aref buf (+ off 8))  (logand #xFF (ash z2 -24)) (aref buf (+ off 9))  (logand #xFF (ash z2 -16))
        (aref buf (+ off 10)) (logand #xFF (ash z2 -8))  (aref buf (+ off 11)) (logand #xFF z2)
        (aref buf (+ off 12)) (logand #xFF (ash z3 -24)) (aref buf (+ off 13)) (logand #xFF (ash z3 -16))
        (aref buf (+ off 14)) (logand #xFF (ash z3 -8))  (aref buf (+ off 15)) (logand #xFF z3))
  (values))

(defun ghash-multiply-by-h (x h0 h1)
  "Reference bit-loop multiply (used by tests/validation). Kept as u64."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) x)
           (type (unsigned-byte 64) h0 h1))
  (let ((z0 (the (unsigned-byte 64) 0))
        (z1 (the (unsigned-byte 64) 0))
        (x0 (the (unsigned-byte 64) (read-u64be x 0)))
        (x1 (the (unsigned-byte 64) (read-u64be x 8)))
        (v0 (the (unsigned-byte 64) h0))
        (v1 (the (unsigned-byte 64) h1)))
    (declare (type (unsigned-byte 64) z0 z1 x0 x1 v0 v1))
    (dotimes (i 128)
      (when (if (< i 64)
                (logbitp (- 63 i) (the (unsigned-byte 64) x0))
                (logbitp (- 127 i) (the (unsigned-byte 64) x1)))
        (setf z0 (logxor z0 (the (unsigned-byte 64) v0))
              z1 (logxor z1 (the (unsigned-byte 64) v1))))
      (let ((carry (logand v1 1)))
        (setf v1 (logior (ash v1 -1) (ash (logand v0 1) 63))
              v0 (ash v0 -1))
        (when (= carry 1)
          (setf v0 (logxor v0 #xE100000000000000)))))
    (values z0 z1)))

(declaim (inline ghash-update))
(defun ghash-update (xor-buf tab z0 z1 z2 z3 data len &optional (data-start 0) (xor-off 0))
  "Process LEN bytes of DATA[DATA-START..] (zero-padded to a 16-byte
boundary) into the GHASH accumulator Z0..Z3 (four u32 words). Full blocks
use a fused write-XOR pass (accumulator byte ^ data byte in one store); the
tail is handled separately so the hot loop has no per-byte bounds test.
Returns (values z0 z1 z2 z3)."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) xor-buf data)
           (type (simple-array (unsigned-byte 32) (*)) tab)
           (type (unsigned-byte 32) z0 z1 z2 z3)
           (type fixnum len data-start))
  (let ((full (* 16 (the fixnum (floor len 16)))))
    (declare (type fixnum full))
    (do ((i 0 (+ i 16)))
        ((>= i full))
      (declare (type fixnum i))
      (let ((base (+ i data-start))
            (x (+ xor-off 0)))
        (declare (type fixnum base x))
        ;; Fused: xor-buf[x+j] = accumulator byte j ^ data byte, single pass.
        (setf (aref xor-buf x)      (logxor (aref data (+ base 0))  (logand #xFF (ash z0 -24)))
              (aref xor-buf (+ x 1))  (logxor (aref data (+ base 1))  (logand #xFF (ash z0 -16)))
              (aref xor-buf (+ x 2))  (logxor (aref data (+ base 2))  (logand #xFF (ash z0 -8)))
              (aref xor-buf (+ x 3))  (logxor (aref data (+ base 3))  (logand #xFF z0))
              (aref xor-buf (+ x 4))  (logxor (aref data (+ base 4))  (logand #xFF (ash z1 -24)))
              (aref xor-buf (+ x 5))  (logxor (aref data (+ base 5))  (logand #xFF (ash z1 -16)))
              (aref xor-buf (+ x 6))  (logxor (aref data (+ base 6))  (logand #xFF (ash z1 -8)))
              (aref xor-buf (+ x 7))  (logxor (aref data (+ base 7))  (logand #xFF z1))
              (aref xor-buf (+ x 8))  (logxor (aref data (+ base 8))  (logand #xFF (ash z2 -24)))
              (aref xor-buf (+ x 9))  (logxor (aref data (+ base 9))  (logand #xFF (ash z2 -16)))
              (aref xor-buf (+ x 10)) (logxor (aref data (+ base 10)) (logand #xFF (ash z2 -8)))
              (aref xor-buf (+ x 11)) (logxor (aref data (+ base 11)) (logand #xFF z2))
              (aref xor-buf (+ x 12)) (logxor (aref data (+ base 12)) (logand #xFF (ash z3 -24)))
              (aref xor-buf (+ x 13)) (logxor (aref data (+ base 13)) (logand #xFF (ash z3 -16)))
              (aref xor-buf (+ x 14)) (logxor (aref data (+ base 14)) (logand #xFF (ash z3 -8)))
              (aref xor-buf (+ x 15)) (logxor (aref data (+ base 15)) (logand #xFF z3))))
      (multiple-value-bind (nz0 nz1 nz2 nz3)
          (ghash-multiply-table xor-buf tab xor-off)
        (setf z0 nz0 z1 nz1 z2 nz2 z3 nz3)))
    (when (< full len)
      ;; Tail block: start from accumulator bytes, XOR present data bytes,
      ;; leave absent bytes as accumulator (zero-pad semantics).
      (ghash-write-y xor-buf z0 z1 z2 z3 xor-off)
      (do ((j full (+ j 1)))
          ((>= j len))
        (declare (type fixnum j))
        (setf (aref xor-buf (+ xor-off (- j full)))
              (logxor (aref xor-buf (+ xor-off (- j full))) (aref data (+ j data-start)))))
      (multiple-value-bind (nz0 nz1 nz2 nz3)
          (ghash-multiply-table xor-buf tab xor-off)
        (setf z0 nz0 z1 nz1 z2 nz2 z3 nz3))))
  (values z0 z1 z2 z3))

(defun %ghash-words (tab aad ct ct-start ct-len &optional (aad-len (length aad)) (aad-start 0)
                                                       (xor-buf nil xor-p) (xor-off 0)
                                                       (lb-buf nil lb-p) (lb-off 0))
  "GHASH core over AAD[AAD-START, AAD-START+AAD-LEN) and
CT[CT-START, CT-START+CT-LEN) using precomputed TAB. XOR-BUF and LB-BUF
are caller-provided scratch (allocated when NIL). Returns the accumulator
as (values z0 z1 z2 z3)."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 32) (*)) tab)
           (type (simple-array (unsigned-byte 8) (*)) aad ct)
           (type fixnum ct-start ct-len aad-len aad-start lb-off))
  (let ((xor-buf (if xor-p xor-buf (make-array 16 :element-type '(unsigned-byte 8))))
        (lb (if lb-p lb-buf (make-array 16 :element-type '(unsigned-byte 8))))
        (z0 0) (z1 0) (z2 0) (z3 0))
    (declare (type (simple-array (unsigned-byte 8) (*)) xor-buf lb)
             (type (unsigned-byte 32) z0 z1 z2 z3)
             (type fixnum aad-len))
    (when (plusp aad-len)
      (multiple-value-setq (z0 z1 z2 z3)
        (ghash-update xor-buf tab z0 z1 z2 z3 aad aad-len aad-start xor-off)))
    ;; Hash the ciphertext bytes in place from CT-START.
    (when (plusp ct-len)
      (multiple-value-setq (z0 z1 z2 z3)
        (ghash-update xor-buf tab z0 z1 z2 z3 ct ct-len ct-start xor-off)))
    ;; Length block: len(AAD) bits || len(CT) bits, big-endian u64 pair.
    (setf (aref lb (+ lb-off 0))  0 (aref lb (+ lb-off 1))  0
          (aref lb (+ lb-off 2))  0 (aref lb (+ lb-off 3))  0
          (aref lb (+ lb-off 4))  (ldb (byte 8 24) (* aad-len 8))
          (aref lb (+ lb-off 5))  (ldb (byte 8 16) (* aad-len 8))
          (aref lb (+ lb-off 6))  (ldb (byte 8 8) (* aad-len 8))
          (aref lb (+ lb-off 7))  (ldb (byte 8 0) (* aad-len 8))
          (aref lb (+ lb-off 8))  (ldb (byte 8 56) (* ct-len 8))
          (aref lb (+ lb-off 9))  (ldb (byte 8 48) (* ct-len 8))
          (aref lb (+ lb-off 10)) (ldb (byte 8 40) (* ct-len 8))
          (aref lb (+ lb-off 11)) (ldb (byte 8 32) (* ct-len 8))
          (aref lb (+ lb-off 12)) (ldb (byte 8 24) (* ct-len 8))
          (aref lb (+ lb-off 13)) (ldb (byte 8 16) (* ct-len 8))
          (aref lb (+ lb-off 14)) (ldb (byte 8 8) (* ct-len 8))
          (aref lb (+ lb-off 15)) (ldb (byte 8 0) (* ct-len 8)))
    (multiple-value-setq (z0 z1 z2 z3)
      (ghash-update xor-buf tab z0 z1 z2 z3 lb 16 lb-off xor-off))
    (values z0 z1 z2 z3)))

;; GHASH below gates the PCLMULQDQ path on this; defined here rather than in
;; the PCLMUL section further down because GHASH comes first in the file.
(defparameter *pclmul-gcm-enabled* t)

(defun ghash (h aad ciphertext &optional (end (length ciphertext)) (ct-start 0))
  "Compute GHASH(H, AAD || CT || lengths) per NIST SP 800-38D.
 AAD may be NIL. END and CT-START select the ciphertext byte range
 [CT-START, END) (used when CIPHERTEXT is a larger reused buffer). No large
 intermediate buffer is allocated; the accumulator is carried as four u32
 fixnum words. Uses PCLMULQDQ hardware when available (calibration is
 performed on first use; falls back to 16x256 byte table otherwise). The
 PCLMULQDQ path is used only for blocks >= 16 bytes (single call) where
 its per-step overhead pays off."
  (let ((aad (if (typep aad '(simple-array (unsigned-byte 8) (*)))
                 aad (if aad (coerce aad '(simple-array (unsigned-byte 8) (*))) #())))
        (ct (if (typep ciphertext '(simple-array (unsigned-byte 8) (*)))
                ciphertext (coerce ciphertext '(simple-array (unsigned-byte 8) (*))))))
    (let ((ct-len (min (- end ct-start) (- (length ct) ct-start))))
      (multiple-value-bind (z0 z1 z2 z3)
          (if (and *pclmul-gcm-enabled*
                   (%pclmul-available-p)
                   (>= ct-len 16))
              (%ghash-words-pclmul h aad ct ct-start ct-len)
              (%ghash-words (ghash-init h) aad ct ct-start ct-len))
        (let ((out (make-array 16 :element-type '(unsigned-byte 8))))
          (declare (type (simple-array (unsigned-byte 8) (*)) out))
          (ghash-write-y out z0 z1 z2 z3)
          out)))))

;;; Cached AES ciphers: the key schedule is expanded once per distinct key
;;; per thread (specials are per-thread in SBCL, so no cross-thread cipher
;;; is ever shared). The CTR counter is reset per call via
;;; REINITIALIZE-INSTANCE, eliminating the per-record key-expansion cost of
;;; IRONCLAD:MAKE-CIPHER.
(defvar *aes-ecb-cipher-cache* nil)
(defparameter +aes-ecb-cipher-cache-cap+ 512
  "Entries before a thread's ECB cipher cache is flushed wholesale.

The cache holds each connection's derived key (the cipher keeps the key
schedule, and the entry is a strong reference), so unbounded growth kept
every GCM session key alive and leaked memory with the connection count.")

(defun get-ecb-cipher (key)
  "Return an ECB-mode AES cipher for KEY, caching the key schedule per thread."
  (declare (optimize (speed 1) (safety 1))
           (type (simple-array (unsigned-byte 8) (*)) key))
  (unless *aes-ecb-cipher-cache*
    (setf *aes-ecb-cipher-cache* (%make-sync-cache :test 'equalp)))
  (or (gethash key *aes-ecb-cipher-cache*)
      (progn
        (when (>= (hash-table-count *aes-ecb-cipher-cache*)
                  +aes-ecb-cipher-cache-cap+)
          (clrhash *aes-ecb-cipher-cache*))
        (setf (gethash key *aes-ecb-cipher-cache*)
              (ironclad-unsafe:make-cipher :aes :mode :ecb :key key)))))

(defun compute-aes-ecb-block (key block)
  "Encrypt a single 16-byte block with AES-ECB (cached key schedule)."
  (let ((cipher (get-ecb-cipher key))
        (out (copy-seq block)))
    (ironclad-unsafe:encrypt-in-place cipher out)
    out))

(defun build-ghash-length-block (aad-len ct-len)
  "Build the 16-byte GHASH length block: len(AAD) in bits || len(CT) in bits."
  (let ((result (make-array 16 :element-type '(unsigned-byte 8))))
    (write-u64-be result 0 (* aad-len 8))
    (write-u64-be result 8 (* ct-len 8))
    result))

(defun build-ghash-input (aad ciphertext)
  "Build GHASH input per NIST SP 800-38D Section 7.1:
AAD || pad(AAD) || CT || pad(CT) || len(AAD)_64 || len(CT)_64
where each of AAD and CT is zero-padded to a 16-byte boundary."
  (flet ((padded-len (n) (* 16 (ceiling n 16))))
    (let* ((aad-len (length (or aad #())))
           (ct-len (length ciphertext))
           (aad-pad (padded-len aad-len))
           (ct-pad (padded-len ct-len))
           (result (make-array (+ aad-pad ct-pad 16)
                               :element-type '(unsigned-byte 8)))
           (pos 0))
      (when (plusp aad-len)
        (replace result aad :start1 pos)
        (incf pos aad-pad))
      (when (plusp ct-len)
        (replace result ciphertext :start1 pos)
        (incf pos ct-pad))
      (replace result (build-ghash-length-block aad-len ct-len) :start1 pos)
      result)))

(defun gcm-compute-tag (key h j0 aad ciphertext &optional (end (length ciphertext)) (ct-start 0))
  "Compute GCM authentication tag. END and CT-START select the ciphertext
range [CT-START, END) of CIPHERTEXT (used when CIPHERTEXT is a larger
reused buffer)."
  (let ((g (ghash h aad ciphertext end ct-start))
        (enc-j0 (compute-aes-ecb-block key j0))
        (tag (make-array 16 :element-type '(unsigned-byte 8))))
    (dotimes (i 16)
      (setf (aref tag i) (logxor (aref g i) (aref enc-j0 i))))
    tag))

(defun make-gcm-j0 (iv)
  "Build J0 block from 12-byte IV: iv || 0x00000001."
  (let ((j0 (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
    (replace j0 iv :end2 (min 12 (length iv)))
    (setf (aref j0 15) 1)
    j0))

;; AAD is a plain positional argument in all three of these. They used to
;; declare it &optional and then follow the lambda list with &key, which is not
;; a valid lambda list at all: the AAD a caller passed in the fourth (or sixth)
;; position had no defined meaning, so the GCM additional-authenticated-data
;; for the record depended on how the implementation happened to read it.
(defun aes-128-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  "Encrypt DATA in place with AES-128-GCM; DATA becomes the ciphertext.
 Operates on the byte range [START, END). Returns (values data tag)."
  (let* ((h (compute-aes-ecb-block key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
         (j0 (make-gcm-j0 iv))
         (ctr (incf-counter (copy-seq j0))))
    (declare (type (simple-array (unsigned-byte 8) (*)) ctr))
    ;; Fast path: ironclad's CTR closure loop (single dispatch per call,
    ;; AES-NI accelerated block function). Its :START handling is broken,
    ;; so non-zero starts fall back to our region implementation.
    (if (= start 0)
        (let ((cipher (ironclad-unsafe:make-cipher
                       :aes :mode :ctr :key key :initialization-vector ctr)))
          (ironclad-unsafe:encrypt cipher data data :start 0 :end end))
        (aes-ctr-xor-region key ctr data start end))
    (let ((tag (gcm-compute-tag key h j0 aad data end start)))
      (values data tag))))

(defun aes-128-gcm-encrypt (key iv data &optional aad)
  "Encrypt data with AES-128-GCM. Returns (values ciphertext tag).
IV should be 12 bytes. AAD is additional authenticated data (may be NIL)."
  (aes-128-gcm-encrypt-in-place key iv (copy-seq data) aad))

(defun aes-128-gcm-decrypt-in-place (key iv data tag &optional aad)
  "Verify TAG over DATA, then decrypt DATA in place (DATA becomes plaintext).
Returns DATA, or NIL on authentication failure."
  (let* ((h (compute-aes-ecb-block key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
         (j0 (make-gcm-j0 iv))
         (expected-tag (gcm-compute-tag key h j0 aad data)))
    (unless (constant-time-equalp tag expected-tag)
      (return-from aes-128-gcm-decrypt-in-place nil))
    (let* ((j0-inc (incf-counter (copy-seq j0)))
           (cipher (ironclad-unsafe:make-cipher :aes :mode :ctr :key key :initialization-vector j0-inc)))
      (ironclad-unsafe:decrypt-in-place cipher data)
      data)))

(defun aes-128-gcm-decrypt (key iv ciphertext tag &optional aad)
  "Decrypt AES-128-GCM ciphertext. Returns plaintext or NIL on auth failure."
  (aes-128-gcm-decrypt-in-place key iv (copy-seq ciphertext) tag aad))

(defun aes-256-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  "AES-256-GCM. Same logic as AES-128; Ironclad auto-detects key size."
  (aes-128-gcm-encrypt-in-place key iv data aad :end end :start start))

(defun aes-256-gcm-encrypt (key iv data &optional aad)
  "Encrypt data with AES-256-GCM. KEY must be 32 bytes.
Returns (values ciphertext tag)."
  (aes-256-gcm-encrypt-in-place key iv (copy-seq data) aad))

(defun aes-256-gcm-decrypt-in-place (key iv data tag &optional aad)
  "AES-256-GCM decryption. Same logic as AES-128."
  (aes-128-gcm-decrypt-in-place key iv data tag aad))

(defun aes-256-gcm-decrypt (key iv ciphertext tag &optional aad)
  "Decrypt AES-256-GCM ciphertext. KEY must be 32 bytes.
  Returns plaintext or NIL on auth failure."
  (aes-256-gcm-decrypt-in-place key iv (copy-seq ciphertext) tag aad))

(defun incf-counter (block)
  "Increment a 16-byte big-endian counter block."
  (loop for i from 15 downto 0
        do (let ((val (1+ (aref block i))))
             (setf (aref block i) (logand val #xFF))
             (when (< val 256) (return-from incf-counter block)))
        finally (return block)))

(declaim (inline %incf-counter-in-place))
(defun %incf-counter-in-place (block idx)
  "Increment the 32-bit big-endian counter at BLOCK[IDX..IDX+4) in place."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) block)
           (type fixnum idx))
  (loop for i of-type fixnum from (+ idx 3) downto idx
        do (let ((val (1+ (aref block i))))
             (setf (aref block i) (logand val #xFF))
             (when (< val 256) (return)))
        finally (values)))

(defun %build-j0 (iv seq-num out)
  "Write the 16-byte GCM J0 for TLS 1.3 into OUT[0..16):
J0 = (base_iv XOR pad64(seq)) || 0x00000001."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) iv out)
           (type (unsigned-byte 64) seq-num))
  (dotimes (i 4)
    (setf (aref out i) (aref iv i)))
  (dotimes (i 8)
    (setf (aref out (+ 4 i))
          (logxor (aref iv (+ 4 i))
                  (ldb (byte 8 (* 8 (- 7 i))) seq-num))))
  (setf (aref out 12) 0 (aref out 13) 0 (aref out 14) 0 (aref out 15) 1)
  (values))

;;; Ironclad's raw AES block-encrypt function (context in in-start out
;;; out-start). Captured once so the hot loop bypasses ENCRYPT's generic
;;; dispatch entirely.
(defvar *aes-block-fn* nil)

(defun %aes-block-fn ()
  (or *aes-block-fn*
      (setf *aes-block-fn*
            (the function (fdefinition 'ironclad-unsafe::aes-encrypt-block)))))

;;; (reverted to commit-89 body)
(defun aes-ctr-xor-region (key counter data start end &optional (ctr-off 0))
  "XOR DATA[START,END) in place with the AES-CTR keystream whose first
counter block is COUNTER[CTR-OFF, CTR-OFF+16) (incremented in place past
the last used value). Uses the cached ECB cipher directly with a 4-block
(64-byte) batched keystream, avoiding per-record cipher construction and
mode-layer overhead. Works on any region offset."
  (declare (optimize (speed 3) (safety 0))
           (type (simple-array (unsigned-byte 8) (*)) counter data)
           (type fixnum ctr-off))
  (let ((ecb (get-ecb-cipher key))
        (ks (make-array 64 :element-type '(unsigned-byte 8)))
        (k 0) (n 0) (j 0) (pos start))
    (declare (type (simple-array (unsigned-byte 8) (*)) ks)
             (type fixnum k n j pos))
    (loop while (< pos end)
          do ;; Fill KS with the next four counter blocks.
             (setf k 0)
             (loop while (< k 64)
                   do (replace ks counter :start1 k :start2 ctr-off
                                                     :end2 (+ ctr-off 16))
                      ;; Increment COUNTER's trailing 32-bit word in place.
                      (%incf-counter-in-place counter (+ ctr-off 12))
                      (incf k 16))
             (ironclad-unsafe:encrypt-in-place ecb ks)
             (setf n (min (- end pos) 64)
                   j 0)
             (loop while (< j n)
                   do (setf (aref data (+ pos j))
                            (logxor (aref data (+ pos j)) (aref ks j)))
                      (incf j))
             (incf pos n))
    (values)))

;;; PKCS#7 padding (RFC 5246 Section 6.2.3.2)

(defun pkcs7-pad (data block-size)
  "Apply PKCS#7 padding to DATA to multiple of BLOCK-SIZE."
  (let* ((pad-val (- block-size (mod (length data) block-size)))
         (result (make-array (+ (length data) pad-val)
                             :element-type '(unsigned-byte 8))))
    (replace result data)
    (fill result pad-val :start (length data))
    result))

(defun pkcs7-unpad (data block-size)
  "Remove PKCS#7 padding. Returns unpadded data or NIL on invalid padding."
  (when (and (>= (length data) block-size)
             (plusp (aref data (1- (length data)))))
    (let ((pad-val (aref data (1- (length data)))))
      (when (and (<= pad-val block-size)
                 (>= (length data) pad-val))
        (let ((valid t))
          (loop for i from (- (length data) pad-val) below (length data)
                do (unless (= (aref data i) pad-val)
                     (setf valid nil)))
          (when valid
            (subseq data 0 (- (length data) pad-val))))))))

;;; TLS PRF (RFC 2246 Section 5 / RFC 5246 Section 5)

(defun p-hash (secret seed output-length &optional (hash-type :sha256))
  "P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) || ...
A(0) = seed, A(i) = HMAC_hash(secret, A(i-1))"
  (let ((hmac-fn (ecase hash-type
                   (:md5 #'hmac-md5)
                   (:sha1 #'hmac-sha1)
                   (:sha256 #'hmac-sha256)
                   (:sha384 #'hmac-sha384)))
        (result (make-array output-length :element-type '(unsigned-byte 8) :initial-element 0))
        (pos 0))
    (let ((a (copy-seq seed)))
      (loop while (< pos output-length) do
        (setf a (funcall hmac-fn secret a))
        (let ((h (funcall hmac-fn secret (concatenate '(vector (unsigned-byte 8)) a seed))))
          (let ((copy-len (min (- output-length pos) (length h))))
            (replace result h :start1 pos :end2 copy-len)
            (incf pos copy-len)))))
    result))

(defun tls-prf (secret label seed output-length &optional (hash-type :sha256))
  "TLS 1.2 PRF(secret, label, seed) = P_hash(secret, label + seed).
For TLS 1.2, secret is used whole (no split)."
  (let ((label+seed (concatenate '(vector (unsigned-byte 8))
                                  (flexi-streams:string-to-octets label :external-format :utf-8)
                                  seed)))
    (p-hash secret label+seed output-length hash-type)))

(defun tls-prf-pre12 (secret label seed output-length)
  "TLS 1.0/1.1 PRF: split secret in half, compute P_MD5 and P_SHA1, XOR results.
PRF(secret, label, seed) = P_MD5(S1, label+seed) XOR P_SHA1(S2, label+seed)
where S1 = first half, S2 = second half of secret."
  (let* ((label+seed (concatenate '(vector (unsigned-byte 8))
                                   (flexi-streams:string-to-octets label :external-format :utf-8)
                                   seed))
         (half-len (ceiling (length secret) 2))
         (s1 (subseq secret 0 half-len))
         (s2 (subseq secret half-len))
         (p-md5 (p-hash s1 label+seed output-length :md5))
         (p-sha1 (p-hash s2 label+seed output-length :sha1))
         (result (make-array output-length :element-type '(unsigned-byte 8))))
    (dotimes (i output-length result)
      (setf (aref result i) (logxor (aref p-md5 i) (aref p-sha1 i))))))

(defun tls-version-prf-hash (version)
  "Return PRF hash type keyword for TLS version."
  (case version
    ((#x0301 #x0302) :pre12)  ; TLS 1.0/1.1 use split PRF
    (#x0303 :sha256)           ; TLS 1.2 uses SHA-256 (or SHA-384 for sha384 suites)
    (otherwise :sha256)))

(defun tls-prf-for-version (version secret label seed output-length &optional (hash-type :sha256))
  "Dispatch PRF based on TLS version."
  (if (member version '(#x0301 #x0302))
      (tls-prf-pre12 secret label seed output-length)
      (tls-prf secret label seed output-length hash-type)))

;;; Master secret derivation (RFC 5246 Section 8.1)

(defun compute-master-secret (pre-master-secret client-random server-random
                              &optional (version #x0303) (hash-type :sha256))
  "Derive 48-byte master secret from pre-master secret and randoms.
VERSION is the TLS version integer. HASH-TYPE is used for TLS 1.2 suites with SHA-384."
  (let ((seed (concatenate '(vector (unsigned-byte 8)) client-random server-random)))
    (if (member version '(#x0301 #x0302))
        (tls-prf-pre12 pre-master-secret "master secret" seed 48)
        (tls-prf pre-master-secret "master secret" seed 48 hash-type))))

;;; Key expansion (RFC 5246 Section 6.3)

(defun key-expansion (master-secret client-random server-random
                      mac-key-len enc-key-len iv-len
                      &optional (version #x0303) (hash-type :sha256))
  "Derive key material from master secret.
Returns (values client-mac-key server-mac-key client-key server-key client-iv server-iv)."
  (let* ((seed (concatenate '(vector (unsigned-byte 8)) server-random client-random))
         (total (+ (* 2 mac-key-len) (* 2 enc-key-len) (* 2 iv-len)))
         (material (if (member version '(#x0301 #x0302))
                       (tls-prf-pre12 master-secret "key expansion" seed total)
                       (tls-prf master-secret "key expansion" seed total hash-type)))
         (pos 0))
    (flet ((extract (len)
             (let ((result (make-array len :element-type '(unsigned-byte 8))))
               (replace result material :start1 0 :start2 pos :end2 (+ pos len))
               (incf pos len)
               result)))
      (values (extract mac-key-len)   ; client MAC key
              (extract mac-key-len)   ; server MAC key
              (extract enc-key-len)   ; client encryption key
              (extract enc-key-len)   ; server encryption key
              (extract iv-len)        ; client IV
              (extract iv-len)))))    ; server IV

;;; HKDF (RFC 5869) for TLS 1.3

(defun hkdf-extract (salt ikm &optional (hash-type :sha256))
  "HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM).
Returns a pseudorandom key (PRK) of HashLen bytes."
  (let ((hmac-fn (ecase hash-type
                   (:sha256 #'hmac-sha256)
                   (:sha384 #'hmac-sha384)
                   (:sha1 #'hmac-sha1))))
    (funcall hmac-fn salt ikm)))

(defun hkdf-expand (prk info length &optional (hash-type :sha256))
  "HKDF-Expand(PRK, info, L) = T(1) || T(2) || ... where T(i) = HMAC-Hash(PRK, T(i-1) || info || i).
Returns L bytes of output."
  (let ((hash-len (ecase hash-type
                    (:sha256 32)
                    (:sha384 48)
                    (:sha1 20)))
        (hmac-fn (ecase hash-type
                   (:sha256 #'hmac-sha256)
                   (:sha384 #'hmac-sha384)
                   (:sha1 #'hmac-sha1)))
        (result (make-array length :element-type '(unsigned-byte 8)))
        (pos 0)
        (prev #()))
    (loop for i from 1
          while (< pos length)
          do (let ((input (concatenate '(vector (unsigned-byte 8))
                                       prev
                                       info
                                       (vector i))))
               (setf prev (funcall hmac-fn prk input))
               (let ((copy-len (min (- length pos) hash-len)))
                 (replace result prev :start1 pos :end2 copy-len)
                 (incf pos copy-len))))
    result))

(defun hkdf (salt ikm info length &optional (hash-type :sha256))
  "HKDF(salt, IKM, info, L) = HKDF-Expand(HKDF-Extract(salt, IKM), info, L).
One-shot HKDF computation."
  (let ((prk (hkdf-extract salt ikm hash-type)))
    (hkdf-expand prk info length hash-type)))

;;; TLS 1.3 Key Schedule (RFC 8446 Section 7.1)

(defconstant +tls13-empty-hash+ :sha256)
(defconstant +tls13-default-hash+ :sha256)

(defun tls13-extract-secret (salt input &optional (hash-type :sha256))
  "TLS 1.3 Extract: early/Handshake/Master secret.
initial_keyed_secret = HKDF-Extract(salt, input)."
  (hkdf-extract salt input hash-type))

(defun tls13-expand-secret (secret label context hash-type
                            &optional (length nil length-p))
  "TLS 1.3 HKDF-Expand-Label (RFC 8446 Section 7.1).
HkdfLabel = uint16 Length || opaque label<7..255> || opaque context<0..255>.
LENGTH defaults to the hash output length when not supplied."
  (let* ((tls13-label (concatenate '(vector (unsigned-byte 8))
                                   (flexi-streams:string-to-octets
                                    (concatenate 'string "tls13 " label)
                                    :external-format :utf-8)))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (out-len (if length-p length hash-len))
         (context-len (length context))
         (full-label (concatenate '(vector (unsigned-byte 8))
                                  (vector (ash out-len -8) (logand out-len #xFF))
                                  (vector (length tls13-label))
                                  tls13-label
                                  (vector context-len)
                                  context)))
    (hkdf-expand secret full-label out-len hash-type)))

(defun tls13-derive-secret (secret label handshake-messages &optional (hash-type :sha256))
  "TLS 1.3 Derive-Secret(secret, label, Transcript-Hash(Messages)).
Expand-Label(secret, Label, Transcript-Hash(Messages), L).
OpenSSL 3.0.20's tls13_generate_secret (ssl/tls13_enc.c) for handshake/master
and prov_tls13_hkdf_expand (providers/implementations/kdfs/hkdf.c) for
traffic both call tls13_hkdf_expand which already bakes the \"derived\"
pre-extract step into the EXTRACT_ONLY path — so the caller does NOT add
an extra Derive(secret). This matches draft-ietf-tls-tls13-vectors-06
handshake_secret 5b4f… and wire SERVER_HANDSHAKE_TRAFFIC_SECRET e.g.
A331…/6803… for 0x1301; rev 114's added Derive(secret) here double-derives
and yields 3D04…/3196… which fails interop."
  (let ((transcript-hash (ecase hash-type
                            (:sha256 (sha256 handshake-messages))
                            (:sha384 (sha384 handshake-messages)))))
    (tls13-expand-secret secret label transcript-hash hash-type)))

(defun tls13-derive-traffic-secret (secret label transcript-hash &optional (hash-type :sha256))
  "TLS 1.3 traffic Derive-Secret: c/s hs traffic, c/s ap traffic.
Expand-Label(secret, label, transcript-hash, L). See tls13-derive-secret
for why no extra Derive(secret) step — it is already inside the input
secret (handshake_secret/master_secret) per OpenSSL 3.0.20."
  (tls13-expand-secret secret label transcript-hash hash-type))

(defun tls13-derive-traffic-key (secret &optional (hash-type :sha256) key-length)
  "TLS 1.3 traffic key from a traffic secret (RFC 8446 Section 7.3).
HKDF-Expand-Label(secret, \"key\", \"\", key_length).
Defaults: 16 bytes for :sha256 (AES-128), 32 for :sha384 (AES-256).
KEY-LENGTH overrides the default -- required for ChaCha20-Poly1305 which
uses a 256-bit key even with SHA-256."
  (let ((key-len (or key-length
                     (ecase hash-type (:sha256 16) (:sha384 32)))))
    (tls13-expand-secret secret "key" #() hash-type key-len)))

(defun tls13-derive-traffic-iv (secret &optional (hash-type :sha256))
  "TLS 1.3 traffic IV from a traffic secret (RFC 8446 Section 7.3).
HKDF-Expand-Label(secret, \"iv\", \"\", iv_length). Returns 12 bytes."
  (tls13-expand-secret secret "iv" #() hash-type 12))

;;; TLS 1.3 Record Protection (RFC 8446 Section 5.2)

(defun tls13-build-nonce (seq-num iv)
  "Build 12-byte TLS 1.3 nonce (RFC 8446 Section 5.3):
nonce = base_iv XOR pad(seq_num), where the 64-bit big-endian sequence
number is zero-padded on the LEFT to the IV length (i.e. it occupies the
RIGHTMOST 8 bytes of the 12-byte block)."
  (let ((nonce (make-array 12 :element-type '(unsigned-byte 8))))
    ;; Copy IV, then XOR the 8-byte big-endian seq into bytes 4..11
    (replace nonce iv)
    (dotimes (i 8)
      (setf (aref nonce (+ 4 i))
            (logxor (aref iv (+ 4 i))
                    (ldb (byte 8 (* 8 (- 7 i))) seq-num))))
    nonce))


;;; ---------- PCLMULQDQ GHASH path (hardware) ----------
;;; Within-byte bit-reversal transform, one PCLMULQDQ VOP call for the
;;; 256-bit carryless product, pure-u32 fold reduction, un-transform.
;;; Bit-for-bit identical to the table GHASH; gated on a self-test that
;;; compares both paths on deterministic vectors before first use.

;; *PCLMUL-GCM-ENABLED* lives next to GHASH above: GHASH reads it, and it
;; comes first in the file.
(defparameter *pclmul-cal* :unknown)

(defvar *ghash-hw-key-cache* (%make-sync-cache :test #'equal))
(defparameter +ghash-hw-key-cache-cap+ 4096
  "Entries before the hardware GHASH prep cache is flushed. Small entries,
but still keyed by per-connection material.")

;;; Pre-allocated scratch buffers for the PCLMULQDQ GHASH path used by
;;; ghash() and gcm-compute-tag. Mirrors the *tls13-scratch* pattern from
;;; main.lisp. Each thread gets its own copy (SBCL special variables are
;;; thread-local). Bound lazily on first call - the per-call cost is just
;;; the symbol lookup plus the PCLMULQDQ hardware ops.
;;; NOTE: the "thread-local" claim above is FALSE for plain defvar globals
;;; (SBCL shares the global value across threads), and sharing these
;;; mutable scratch arrays corrupted concurrent GHASH computations
;;; (intermittent GCM auth failures under multithreaded use).
;;; %ghash-words-pclmul now allocates fresh per-call scratch instead;
;;; these variables are retained only to avoid breaking external references.
(defvar *ghash-acc* nil
  "16-byte scratch for the GHASH accumulator; lazy-allocated on first use.")
(defvar *ghash-pad* nil
  "16-byte scratch for the GHASH padding block.")
(defvar *ghash-lo*  nil "16-byte scratch for the PCLMULQDQ low 128 bits.")
(defvar *ghash-hi*  nil "16-byte scratch for the PCLMULQDQ high 128 bits.")
(defvar *ghash-w*   nil "8-word scratch for the GHASH reduction (32-bit words).")
(defvar *ghash-tmp* nil "16-byte scratch for the GHASH untransform step.")
(defvar *ghash-lb*  nil "16-byte scratch for the GHASH length block.")

(declaim (inline %ghash-revb))
(defun %ghash-revb (b)
  "Reverse the 8 bits of B."
  (declare (type (unsigned-byte 8) b) (optimize (speed 3) (safety 0)))
  (logior (ash (ldb (byte 1 0) b) 7) (ash (ldb (byte 1 1) b) 6)
          (ash (ldb (byte 1 2) b) 5) (ash (ldb (byte 1 3) b) 4)
          (ash (ldb (byte 1 4) b) 3) (ash (ldb (byte 1 5) b) 2)
          (ash (ldb (byte 1 6) b) 1) (ldb (byte 1 7) b)))

(defun %hw-hprep-for-key (h)
  "Within-byte bit-reversed copy of the 16-byte hash key H, cached."
  (let ((k (list (aref h 0) (aref h 1) (aref h 2) (aref h 3)
                 (aref h 4) (aref h 5) (aref h 6) (aref h 7)
                 (aref h 8) (aref h 9) (aref h 10) (aref h 11)
                 (aref h 12) (aref h 13) (aref h 14) (aref h 15))))
    (or (gethash k *ghash-hw-key-cache*)
        (progn
          (when (>= (hash-table-count *ghash-hw-key-cache*)
                    +ghash-hw-key-cache-cap+)
            (clrhash *ghash-hw-key-cache*))
          (setf (gethash k *ghash-hw-key-cache*)
                (let ((hp (make-array 16 :element-type '(unsigned-byte 8))))
                  (dotimes (i 16 hp)
                    (setf (aref hp i) (%ghash-revb (aref h i))))))))))

(declaim (inline %ghash-xor-block!))
(defun %ghash-xor-block! (acc src base)
  "ACC ^= SRC[BASE..BASE+16] as four BE u32 chunks."
  (declare (type (simple-array (unsigned-byte 8) (16)) acc)
           (type (simple-array (unsigned-byte 8) (*)) src)
           (type fixnum base)
           (optimize (speed 3) (safety 0)))
  (dotimes (i 4)
    (let* ((off (+ base (* 4 i)))
           (o2 (* 4 i))
           (av (logior (ash (aref acc o2) 24) (ash (aref acc (+ o2 1)) 16)
                       (ash (aref acc (+ o2 2)) 8)  (aref acc (+ o2 3))))
           (bv (logior (ash (aref src off) 24) (ash (aref src (+ off 1)) 16)
                       (ash (aref src (+ off 2)) 8)  (aref src (+ off 3))))
           (xv (logxor av bv)))
      (declare (type (unsigned-byte 32) av bv xv))
      (setf (aref acc o2)       (ldb (byte 8 24) xv)
            (aref acc (+ o2 1)) (ldb (byte 8 16) xv)
            (aref acc (+ o2 2)) (ldb (byte 8 8)  xv)
            (aref acc (+ o2 3)) (ldb (byte 8 0)  xv)))))

(declaim (inline %ghash-load-w!))
(defun %ghash-load-w! (lo hi w)
  "Load the 256-bit product in LO/HI (LE bytes) into W as 8 LE u32 words."
  (declare (type (simple-array (unsigned-byte 8) (16)) lo hi)
           (type (simple-array (unsigned-byte 32) (*)) w)
           (optimize (speed 3) (safety 0)))
  (dotimes (i 4)
    (let ((o (* 4 i)))
      (setf (aref w i)
            (logior (aref lo o) (the (unsigned-byte 32) (ash (aref lo (+ o 1)) 8))
                    (the (unsigned-byte 32) (ash (aref lo (+ o 2)) 16))
                    (the (unsigned-byte 32) (ash (aref lo (+ o 3)) 24))))
      (setf (aref w (+ i 4))
            (logior (aref hi o) (the (unsigned-byte 32) (ash (aref hi (+ o 1)) 8))
                    (the (unsigned-byte 32) (ash (aref hi (+ o 2)) 16))
                    (the (unsigned-byte 32) (ash (aref hi (+ o 3)) 24)))))))

(declaim (inline %ghash-fold-taps!))
(defun %ghash-fold-taps! (q0 q1 q2 q3 v0 v1 v2 v3 ov shift)
  "XOR one tap-shifted copy of Q into V; return updated values.
OV collects each tap's overflow bits (all land at degree base 128)."
  (declare (type (unsigned-byte 32) q0 q1 q2 q3 v0 v1 v2 v3 ov)
           (type (integer 1 31) shift)
           (optimize (speed 3) (safety 0)))
  (let* ((inv (- shift 32))
         (c0 (ash q0 inv)) (c1 (ash q1 inv))
         (c2 (ash q2 inv)) (c3 (ash q3 inv))
         (t0 (logand #xffffffff (ash q0 shift)))
         (t1 (logand #xffffffff (logior (ash q1 shift) c0)))
         (t2 (logand #xffffffff (logior (ash q2 shift) c1)))
         (t3 (logand #xffffffff (logior (ash q3 shift) c2))))
    (values (logxor v0 t0) (logxor v1 t1) (logxor v2 t2) (logxor v3 t3)
            (logxor ov c3))))

(declaim (inline %ghash-fold!))
(defun %ghash-fold! (w)
  "Reduce W[4..7] (degrees >= 128) into W[0..3] mod x^128+x^7+x^2+x+1.
Iterates until no high words remain; pure u32, no allocation."
  (declare (type (simple-array (unsigned-byte 32) (*)) w)
           (optimize (speed 3) (safety 0)))
  (loop while (or (plusp (aref w 4)) (plusp (aref w 5))
                  (plusp (aref w 6)) (plusp (aref w 7)))
        do (multiple-value-bind (v0a v1a v2a v3a ov1)
               (%ghash-fold-taps! (aref w 4) (aref w 5) (aref w 6) (aref w 7)
                                  (aref w 4) (aref w 5) (aref w 6) (aref w 7) 0 1)
             (declare (type (unsigned-byte 32) v0a v1a v2a v3a ov1))
             (multiple-value-bind (v0b v1b v2b v3b ov2)
                 (%ghash-fold-taps! (aref w 4) (aref w 5) (aref w 6) (aref w 7)
                                    v0a v1a v2a v3a ov1 2)
               (declare (type (unsigned-byte 32) v0b v1b v2b v3b ov2))
               (multiple-value-bind (r0 r1 r2 r3 ov)
                   (%ghash-fold-taps! (aref w 4) (aref w 5) (aref w 6) (aref w 7)
                                      v0b v1b v2b v3b ov2 7)
                 (declare (type (unsigned-byte 32) r0 r1 r2 r3 ov))
                 (setf (aref w 0) (logxor (aref w 0) r0)
                       (aref w 1) (logxor (aref w 1) r1)
                       (aref w 2) (logxor (aref w 2) r2)
                       (aref w 3) (logxor (aref w 3) r3)
                       (aref w 4) ov
                       (aref w 5) 0 (aref w 6) 0 (aref w 7) 0))))))

(declaim (inline %ghash-untransform!))
(defun %ghash-untransform! (w tmp acc)
  "Write W[0..3] through the byte-un-transform back into ACC.
Inlines %ghash-revb to avoid the per-byte function call overhead
(saves ~50 ns/block vs. calling the function)."
  (declare (type (simple-array (unsigned-byte 32) (*)) w)
           (type (simple-array (unsigned-byte 8) (16)) tmp acc)
           (optimize (speed 3) (safety 0)))
  (dotimes (i 4)
    (let ((v (aref w i)))
      (declare (type (unsigned-byte 32) v))
      (setf (aref tmp (* 4 i))       (ldb (byte 8 0) v)
            (aref tmp (+ (* 4 i) 1)) (ldb (byte 8 8) v)
            (aref tmp (+ (* 4 i) 2)) (ldb (byte 8 16) v)
            (aref tmp (+ (* 4 i) 3)) (ldb (byte 8 24) v))))
  (let ((acc acc))
    (declare (type (simple-array (unsigned-byte 8) (16)) acc))
    (setf (aref acc  0) (logior (ash (ldb (byte 1 0) (aref tmp  0)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  0)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  0)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  0)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  0)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  0)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  0)) 1)
                          (ldb (byte 1 7) (aref tmp  0)))
          (aref acc  1) (logior (ash (ldb (byte 1 0) (aref tmp  1)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  1)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  1)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  1)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  1)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  1)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  1)) 1)
                          (ldb (byte 1 7) (aref tmp  1)))
          (aref acc  2) (logior (ash (ldb (byte 1 0) (aref tmp  2)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  2)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  2)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  2)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  2)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  2)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  2)) 1)
                          (ldb (byte 1 7) (aref tmp  2)))
          (aref acc  3) (logior (ash (ldb (byte 1 0) (aref tmp  3)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  3)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  3)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  3)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  3)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  3)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  3)) 1)
                          (ldb (byte 1 7) (aref tmp  3)))
          (aref acc  4) (logior (ash (ldb (byte 1 0) (aref tmp  4)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  4)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  4)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  4)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  4)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  4)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  4)) 1)
                          (ldb (byte 1 7) (aref tmp  4)))
          (aref acc  5) (logior (ash (ldb (byte 1 0) (aref tmp  5)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  5)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  5)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  5)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  5)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  5)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  5)) 1)
                          (ldb (byte 1 7) (aref tmp  5)))
          (aref acc  6) (logior (ash (ldb (byte 1 0) (aref tmp  6)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  6)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  6)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  6)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  6)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  6)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  6)) 1)
                          (ldb (byte 1 7) (aref tmp  6)))
          (aref acc  7) (logior (ash (ldb (byte 1 0) (aref tmp  7)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  7)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  7)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  7)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  7)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  7)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  7)) 1)
                          (ldb (byte 1 7) (aref tmp  7)))
          (aref acc  8) (logior (ash (ldb (byte 1 0) (aref tmp  8)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  8)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  8)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  8)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  8)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  8)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  8)) 1)
                          (ldb (byte 1 7) (aref tmp  8)))
          (aref acc  9) (logior (ash (ldb (byte 1 0) (aref tmp  9)) 7)
                          (ash (ldb (byte 1 1) (aref tmp  9)) 6)
                          (ash (ldb (byte 1 2) (aref tmp  9)) 5)
                          (ash (ldb (byte 1 3) (aref tmp  9)) 4)
                          (ash (ldb (byte 1 4) (aref tmp  9)) 3)
                          (ash (ldb (byte 1 5) (aref tmp  9)) 2)
                          (ash (ldb (byte 1 6) (aref tmp  9)) 1)
                          (ldb (byte 1 7) (aref tmp  9)))
          (aref acc 10) (logior (ash (ldb (byte 1 0) (aref tmp 10)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 10)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 10)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 10)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 10)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 10)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 10)) 1)
                          (ldb (byte 1 7) (aref tmp 10)))
          (aref acc 11) (logior (ash (ldb (byte 1 0) (aref tmp 11)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 11)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 11)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 11)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 11)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 11)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 11)) 1)
                          (ldb (byte 1 7) (aref tmp 11)))
          (aref acc 12) (logior (ash (ldb (byte 1 0) (aref tmp 12)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 12)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 12)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 12)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 12)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 12)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 12)) 1)
                          (ldb (byte 1 7) (aref tmp 12)))
          (aref acc 13) (logior (ash (ldb (byte 1 0) (aref tmp 13)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 13)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 13)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 13)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 13)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 13)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 13)) 1)
                          (ldb (byte 1 7) (aref tmp 13)))
          (aref acc 14) (logior (ash (ldb (byte 1 0) (aref tmp 14)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 14)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 14)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 14)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 14)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 14)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 14)) 1)
                          (ldb (byte 1 7) (aref tmp 14)))
          (aref acc 15) (logior (ash (ldb (byte 1 0) (aref tmp 15)) 7)
                          (ash (ldb (byte 1 1) (aref tmp 15)) 6)
                          (ash (ldb (byte 1 2) (aref tmp 15)) 5)
                          (ash (ldb (byte 1 3) (aref tmp 15)) 4)
                          (ash (ldb (byte 1 4) (aref tmp 15)) 3)
                          (ash (ldb (byte 1 5) (aref tmp 15)) 2)
                          (ash (ldb (byte 1 6) (aref tmp 15)) 1)
                          (ldb (byte 1 7) (aref tmp 15))))))

(defparameter *ghash-revb-lut*
  (let ((lut (make-array 16 :element-type '(unsigned-byte 8))))
    ;; LUT[n] = bit-reversed(n) for n = 0..15.
    ;; LUT[0] = #x0F (used as mask by the PSHUFB VOP for nibble extraction).
    (dotimes (i 16)
      (setf (aref lut i) (%ghash-revb i)))
    lut)
  "16-byte nibble bit-reversal LUT for PSHUFB.  LUT[0] = #x0F mask.")

(defparameter *ghash-revn-lut*
  (make-array 16 :element-type '(unsigned-byte 8)
              :initial-contents '(#x00 #x08 #x04 #x0C #x02 #x0A #x06 #x0E
                                  #x01 #x09 #x05 #x0D #x03 #x0B #x07 #x0F))
  "16-byte nibble bit-reversal LUT for PSHUFB: REVN[n] = reverse 4 bits of n.")

(declaim (inline %ghash-step-hw!))
(defun %ghash-step-hw! (acc src base hprep lo hi w tmp)
  "ACC <- ((ACC ^ SRC[BASE..+16]) * H) mod x^128+x^7+x^2+x+1.
XOR source block, byte-reverse via PSHUFB LUT, carry-less multiply
via PCLMULQDQ, and word-based fold.  LO/HI/W/TMP are caller-owned
scratch arrays (reused across calls to avoid per-step allocation)."
  (declare (type (simple-array (unsigned-byte 8) (16)) acc hprep lo hi tmp)
           (type (simple-array (unsigned-byte 32) (*)) w)
           (type (simple-array (unsigned-byte 8) (*)) src)
           (type fixnum base)
           (optimize (speed 3) (safety 0)))
  ;; XOR source block with ACC
  (dotimes (i 16)
    (setf (aref acc i) (logxor (aref acc i) (aref src (+ base i)))))
  ;; Byte-reverse ACC via PSHUFB LUT → LO (multiply needs reversed input)
  (cl-ssl.vm::revb-block! acc lo *ghash-revn-lut*)
  ;; Carry-less multiply: LO (reversed) × HPREP → LO, HI
  (cl-ssl.vm::pmul-lo-hi lo hprep lo hi)
  ;; Fold high128 (PHI) into low128 (PLO) mod M
  (%ghash-load-w! lo hi w)
  (%ghash-fold! w)
  ;; Untransform: convert fold output back to GHASH byte representation
  (%ghash-untransform! w tmp acc))


(defun %pclmul-available-p ()
  #+(and sbcl x86-64)
  (progn
    (when (eq *pclmul-cal* :unknown)
      (let ((ok (block calib
                  (dotimes (trial 4 t)
                    (let* ((seed (+ (* trial 7919) 13))
                           (ch   (make-array 16 :element-type '(unsigned-byte 8)))
                           (caad (make-array 11 :element-type '(unsigned-byte 8)))
                           (cct  (make-array 53 :element-type '(unsigned-byte 8))))
                      (dotimes (j 16) (setf (aref ch j) (mod (* seed (+ j 3)) 256)))
                      (dotimes (j 11) (setf (aref caad j) (mod (* seed (+ j 5)) 256)))
                      (dotimes (j 53) (setf (aref cct j) (mod (* seed (+ j 9)) 256)))
                      (multiple-value-bind (e0 e1 e2 e3)
                          (%ghash-words (ghash-init ch) caad cct 0 40 11 0)
                        (multiple-value-bind (g0 g1 g2 g3)
                            (%ghash-words-pclmul ch caad cct 0 40 11 0)
                          (unless (and (= e0 g0) (= e1 g1) (= e2 g2) (= e3 g3))
                            (return-from calib nil)))))))))
        (setf *pclmul-cal* (if ok :ok :broken))))
    (eq *pclmul-cal* :ok))
  #-(and sbcl x86-64)
  nil)

(declaim (inline %ghash-feed-bytes!))
(defun %ghash-feed-bytes! (acc src start len hprep pad lo hi w tmp)
  "Hash LEN bytes of SRC[START..] into ACC: full blocks directly, any
tail zero-padded through PAD.  LO/HI/W/TMP are caller-owned scratch."
  (declare (type (simple-array (unsigned-byte 8) (16)) acc hprep pad lo hi tmp)
           (type (simple-array (unsigned-byte 32) (*)) w)
           (type (simple-array (unsigned-byte 8) (*)) src)
           (type fixnum start len)
           (optimize (speed 3) (safety 0)))
  (let ((full (floor len 16)) (rem (mod len 16)))
    (dotimes (b full)
      (%ghash-step-hw! acc src (+ start (* b 16)) hprep lo hi w tmp))
    (when (> rem 0)
      (dotimes (i 16) (setf (aref pad i) 0))
      (dotimes (i rem)
        (setf (aref pad i) (aref src (+ start (* full 16) i))))
      (%ghash-step-hw! acc pad 0 hprep lo hi w tmp))))

(defun %ghash-length-block! (lb aad-len ct-len)
  "Fill LB with the GCM length block: [len(AAD)]64 || [len(CT)]64 BE bits."
  (declare (type (simple-array (unsigned-byte 8) (16)) lb)
           (type fixnum aad-len ct-len)
           (optimize (speed 3) (safety 0)))
  (dotimes (i 16) (setf (aref lb i) 0))
  (setf (aref lb 4)  (ldb (byte 8 24) (* aad-len 8))
        (aref lb 5)  (ldb (byte 8 16) (* aad-len 8))
        (aref lb 6)  (ldb (byte 8 8)  (* aad-len 8))
        (aref lb 7)  (ldb (byte 8 0)  (* aad-len 8))
        (aref lb 8)  (ldb (byte 8 56) (* ct-len 8))
        (aref lb 9)  (ldb (byte 8 48) (* ct-len 8))
        (aref lb 10) (ldb (byte 8 40) (* ct-len 8))
        (aref lb 11) (ldb (byte 8 32) (* ct-len 8))
        (aref lb 12) (ldb (byte 8 24) (* ct-len 8))
        (aref lb 13) (ldb (byte 8 16) (* ct-len 8))
        (aref lb 14) (ldb (byte 8 8)  (* ct-len 8))
        (aref lb 15) (ldb (byte 8 0)  (* ct-len 8)))
  (values))

(defun %ghash-words-pclmul (h aad ct ct-start ct-len &optional
                            (aad-len (length aad)) (aad-start 0))
  "GHASH over AAD || CT || length-block using PCLMULQDQ hardware.
Returns the accumulator as (values z0 z1 z2 z3), u32 big-endian words.
Uses fresh per-call scratch arrays: the old lazy-global cache shared one
set of arrays across all threads, corrupting concurrent GHASH computations."
  (declare (type (simple-array (unsigned-byte 8) (*)) aad ct)
           (type fixnum ct-start ct-len aad-len aad-start)
           (optimize (speed 3) (safety 0)))
  (when (< (length aad) (+ aad-start aad-len))
    (error "AAD slice out of bounds"))
  (let* ((hprep (%hw-hprep-for-key h))
         (acc (make-array 16 :element-type '(unsigned-byte 8)))
         (pad (make-array 16 :element-type '(unsigned-byte 8)))
         (lo (make-array 16 :element-type '(unsigned-byte 8)))
         (hi (make-array 16 :element-type '(unsigned-byte 8)))
         (w (make-array 8 :element-type '(unsigned-byte 32)))
         (tmp (make-array 16 :element-type '(unsigned-byte 8)))
         (lb (make-array 16 :element-type '(unsigned-byte 8))))
    (declare (type (simple-array (unsigned-byte 8) (16)) acc pad lo hi tmp lb)
             (type (simple-array (unsigned-byte 32) (*)) w))
    (dotimes (i 16) (setf (aref acc i) 0))
    (%ghash-feed-bytes! acc aad aad-start aad-len hprep pad lo hi w tmp)
    (%ghash-feed-bytes! acc ct ct-start ct-len   hprep pad lo hi w tmp)
    (%ghash-length-block! lb aad-len ct-len)
    (%ghash-step-hw! acc lb 0 hprep lo hi w tmp)
    (values (logior (ash (aref acc 0) 24)  (ash (aref acc 1) 16)
                    (ash (aref acc 2) 8)   (aref acc 3))
            (logior (ash (aref acc 4) 24)  (ash (aref acc 5) 16)
                    (ash (aref acc 6) 8)   (aref acc 7))
            (logior (ash (aref acc 8) 24)  (ash (aref acc 9) 16)
                    (ash (aref acc 10) 8)  (aref acc 11))
            (logior (ash (aref acc 12) 24) (ash (aref acc 13) 16)
                    (ash (aref acc 14) 8)  (aref acc 15)))))

(defun tls13-record-encrypt (key iv seq-num content-type data aead &key work-buffer (data-start 0) data-len (work-offset 0))
  "TLS 1.3 record protection (RFC 8446 Section 5.2). GCM suites use a fast
path: per-key cached H/tables, thread-local scratch buffers, tag assembled
directly into BUF. With WORK-BUFFER large enough the output is built there
(returned as a displaced view of length ilen+16). With WORK-OFFSET nonzero
(GCM only) output lands at that offset inside WORK-BUFFER and the return
value is WORK-OFFSET + ilen + 16."
  (when (member aead '(:sha256 :sha384))
    (setf aead (if (eq aead :sha384) :aes-256-gcm :aes-128-gcm)))
  (let* ((n (or data-len (- (length data) data-start)))
         (ilen (1+ n))
         (alen (+ ilen 16))
         (gcm (member (or aead :aes-128-gcm) '(:aes-128-gcm :aes-256-gcm)))
         (buf (if (and work-buffer (>= (length work-buffer) (+ work-offset ilen 16)))
                  work-buffer
                  (make-array (+ ilen 16) :element-type '(unsigned-byte 8)))))
    (declare (type fixnum n ilen alen)
             (type (simple-array (unsigned-byte 8) (*)) buf))
    ;; Inner plaintext: DATA || CONTENT-TYPE.
    (replace buf data :start1 work-offset :start2 data-start :end2 (+ data-start n))
    (setf (aref buf (+ work-offset n)) content-type)
    (if gcm
        ;; ---- GCM fast path ----
        (multiple-value-bind (h tab) (gcm-session key)
          (multiple-value-bind (sc blk) (tls13-scratch)
            ;; TLS13-SCRATCH returns six buffers; only SC and BLK are used on
            ;; the GCM path (GH-ACC/GH-BLK/PLO/PHI belong to the older one).
            (declare (type (simple-array (unsigned-byte 8) (*)) sc blk))
            (let ((o work-offset))
            (declare (type (simple-array (unsigned-byte 8) (*)) sc)
                     (type fixnum o))
            (%build-j0 iv seq-num sc)                       ; J0 -> SC[0..16)
            (replace sc sc :start1 21 :end1 37 :start2 0 :end2 16)
            (%incf-counter-in-place sc 33)                  ; counter = J0+1
            (aes-ctr-xor-region key sc buf o (+ o ilen) 21)
            (setf (aref sc 16) #x17                        ; AAD -> SC[16..21)
                  (aref sc 17) #x03
                  (aref sc 18) #x03
                  (aref sc 19) (ldb (byte 8 8) alen)
                  (aref sc 20) (ldb (byte 8 0) alen))
            (multiple-value-bind (g0 g1 g2 g3)
                (if (and *pclmul-gcm-enabled*
                         (%pclmul-available-p))
                    (%ghash-words-pclmul h sc buf o ilen 5 16)
                    (%ghash-words (or tab (ghash-init h))
                                  sc buf o ilen 5 16 sc 37 sc 53))
              (declare (type (unsigned-byte 32) g0 g1 g2 g3))
              (let ((ecb (get-ecb-cipher key)))
                (declare (type (simple-array (unsigned-byte 8) (*)) blk))
                (replace blk sc :end2 16)
                (ironclad-unsafe:encrypt-in-place ecb blk)
                (setf (aref buf (+ o ilen 0))  (logxor (logand #xFF (ash g0 -24)) (aref blk 0))
                      (aref buf (+ o ilen 1))  (logxor (logand #xFF (ash g0 -16)) (aref blk 1))
                      (aref buf (+ o ilen 2))  (logxor (logand #xFF (ash g0 -8))  (aref blk 2))
                      (aref buf (+ o ilen 3))  (logxor (logand #xFF g0)           (aref blk 3))
                      (aref buf (+ o ilen 4))  (logxor (logand #xFF (ash g1 -24)) (aref blk 4))
                      (aref buf (+ o ilen 5))  (logxor (logand #xFF (ash g1 -16)) (aref blk 5))
                      (aref buf (+ o ilen 6))  (logxor (logand #xFF (ash g1 -8))  (aref blk 6))
                      (aref buf (+ o ilen 7))  (logxor (logand #xFF g1)           (aref blk 7))
                      (aref buf (+ o ilen 8))  (logxor (logand #xFF (ash g2 -24)) (aref blk 8))
                      (aref buf (+ o ilen 9))  (logxor (logand #xFF (ash g2 -16)) (aref blk 9))
                      (aref buf (+ o ilen 10)) (logxor (logand #xFF (ash g2 -8))  (aref blk 10))
                      (aref buf (+ o ilen 11)) (logxor (logand #xFF g2)           (aref blk 11))
                      (aref buf (+ o ilen 12)) (logxor (logand #xFF (ash g3 -24)) (aref blk 12))
                      (aref buf (+ o ilen 13)) (logxor (logand #xFF (ash g3 -16)) (aref blk 13))
                      (aref buf (+ o ilen 14)) (logxor (logand #xFF (ash g3 -8))  (aref blk 14))
                      (aref buf (+ o ilen 15)) (logxor (logand #xFF g3)           (aref blk 15))))))
          (if (> work-offset 0)
              (+ work-offset alen)
              (if work-buffer
                  (make-array alen :element-type '(unsigned-byte 8)
                                  :displaced-to buf :displaced-index-offset 0)
                  buf))))
        ;; ---- ChaCha20-Poly1305 ----
        (progn
          (when (> work-offset 0)
            (error "WORK-OFFSET is not supported with :chacha20-poly1305"))
          (let ((nonce (tls13-build-nonce seq-num iv))
                (additional-data (vector #x17 #x03 #x03
                                         (ldb (byte 8 8) alen)
                                         (ldb (byte 8 0) alen))))
            (multiple-value-bind (ciphertext tag)
                (chacha20-poly1305-aead-encrypt key nonce additional-data
                                                 (subseq buf 0 ilen))
              ;; ChaCha encrypt is out-of-place: copy ciphertext back.
              (replace buf ciphertext)
              (replace buf tag :start1 ilen)
              (if work-buffer
                  (make-array alen :element-type '(unsigned-byte 8)
                                  :displaced-to buf :displaced-index-offset 0)
                  buf)))))))


(defun tls13-record-decrypt (key iv seq-num encrypted-record &optional aead)
  "TLS 1.3 record decryption (RFC 8446 Section 5.2).
ENCRYPTED-RECORD is ciphertext || tag(16). AEAD selects the cipher
(:aes-128-gcm default, :aes-256-gcm, :chacha20-poly1305); legacy
:sha256/:sha384 arguments map to AES-128/256-GCM.
Returns (values content-type plaintext) or NIL on auth failure.
Content type is extracted from the last byte of the decrypted inner plaintext."
  (when (member aead '(:sha256 :sha384))
    (setf aead (if (eq aead :sha384) :aes-256-gcm :aes-128-gcm)))
  (when (< (length encrypted-record) 17)
    (return-from tls13-record-decrypt nil))
  (let* ((nonce (tls13-build-nonce seq-num iv))
         ;; AAD covers the full TLSCiphertext header; length = len(encrypted_record)
         (additional-data (vector #x17 #x03 #x03
                                  (logand (ash (length encrypted-record) -8) #xFF)
                                  (logand (length encrypted-record) #xFF)))
         (ct (subseq encrypted-record 0 (- (length encrypted-record) 16)))
         (tag (subseq encrypted-record (- (length encrypted-record) 16))))
    (let ((plaintext (ecase (or aead :aes-128-gcm)
                       (:aes-128-gcm
                         (aes-128-gcm-decrypt-in-place key nonce ct tag additional-data))
                       (:aes-256-gcm
                         (aes-256-gcm-decrypt-in-place key nonce ct tag additional-data))
                       (:chacha20-poly1305
                        (chacha20-poly1305-aead-decrypt key nonce additional-data
                                                        ct tag)))))
      (when (and plaintext (> (length plaintext) 0))
        ;; Last byte of inner plaintext is the real content type
        (values (aref plaintext (1- (length plaintext)))
                (subseq plaintext 0 (1- (length plaintext))))))))

;;; TLS 1.3 Finished message (RFC 8446 Section 4.4.4)
;;; finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
;;; Finished = HMAC(finished_key, Transcript-Hash(Handshake Context))

(defun tls13-compute-finished-key (base-key hash-type)
  "Compute finished_key from BaseKey."
  (tls13-expand-secret base-key "finished" #() hash-type))

(defun tls13-compute-binder-key (early-secret hash-type)
  "Compute the resumption binder key (RFC 8446 7.1).

binder_key = Derive-Secret(early_secret, \"res binder\", \"\").  The early
traffic secret used by 0-RTT is a sibling derivation, not this key."
  (tls13-derive-secret early-secret "res binder" #() hash-type))

(defun tls13-compute-binder (early-secret prefix hash-type)
  "Compute a PSK binder over PREFIX (RFC 8446 4.2.11.2).

PREFIX is the truncated ClientHello, hashed with the session's hash.
finished_key = HKDF-Expand-Label(binder_key, \"finished\", \"\"), where
binder_key is Derive-Secret(early_secret, \"res binder\", \"\")."
  (let ((finished-key
          (tls13-compute-finished-key
           (tls13-compute-binder-key early-secret hash-type)
           hash-type)))
    (ecase hash-type
      (:sha256 (hmac-sha256 finished-key (sha256 prefix)))
      (:sha384 (hmac-sha384 finished-key (sha384 prefix))))))

(defun tls13-compute-finished-verify-data (base-key transcript-hash hash-type)
  "Compute TLS 1.3 Finished verify data.
BASE-KEY is the handshake traffic secret (or application traffic secret).
TRANSCRIPT-HASH is Transcript-Hash of all handshake messages so far."
  (let ((finished-key (tls13-compute-finished-key base-key hash-type)))
    (ecase hash-type
      (:sha256 (hmac-sha256 finished-key transcript-hash))
      (:sha384 (hmac-sha384 finished-key transcript-hash)))))

;;; Constant-time comparison for MAC/tag verification.
;;; Prevents timing side-channel attacks where an attacker measures how
;;; quickly tag comparison fails to determine how many leading bytes match.

(defun constant-time-equalp (a b)
  "Compare two byte arrays in constant time. Returns T if equal.
Processes every byte regardless of early differences. Returns NIL
immediately if lengths differ (length is public knowledge)."
  (if (/= (length a) (length b))
      nil
      (let ((diff 0))
        (declare (type (unsigned-byte 32) diff))
        (loop for i of-type fixnum from 0 below (length a)
              do (setf diff (logxor diff (logxor (aref a i) (aref b i)))))
        (zerop diff))))

;;; ChaCha20 stream cipher (RFC 8439 Section 2.3)

(defparameter +chacha20-constants+ #(1634760805 857760878 2036477234 1797285236)
  "expand 32-byte k as four little-endian words")

(deftype u32 () '(unsigned-byte 32))

(defun chacha20-quarter-round (state a b c d)
  "The ChaCha20 quarter round on STATE (simple-vector of u32)."
  (declare (type simple-vector state)
           (type u32 a b c d)
           (optimize (speed 3) (safety 0)))
  (macrolet ((qr (x y z w)
               `(progn
                  (setf (svref state ,x)
                        (logand (+ (svref state ,x) (svref state ,y)) #xFFFFFFFF))
                  (setf (svref state ,w)
                        (logxor (svref state ,w) (svref state ,x)))
                  (setf (svref state ,w)
                        (logand (logior (ash (svref state ,w) 16)
                                        (ash (svref state ,w) -16))
                                #xFFFFFFFF))
                  (setf (svref state ,z)
                        (logand (+ (svref state ,z) (svref state ,w)) #xFFFFFFFF))
                  (setf (svref state ,y)
                        (logxor (svref state ,y) (svref state ,z)))
                  (setf (svref state ,y)
                        (logand (logior (ash (svref state ,y) 12)
                                        (ash (svref state ,y) -20))
                                #xFFFFFFFF))
                  (setf (svref state ,x)
                        (logand (+ (svref state ,x) (svref state ,y)) #xFFFFFFFF))
                  (setf (svref state ,w)
                        (logxor (svref state ,w) (svref state ,x)))
                  (setf (svref state ,w)
                        (logand (logior (ash (svref state ,w) 8)
                                        (ash (svref state ,w) -24))
                                #xFFFFFFFF))
                  (setf (svref state ,z)
                        (logand (+ (svref state ,z) (svref state ,w)) #xFFFFFFFF))
                  (setf (svref state ,y)
                        (logxor (svref state ,y) (svref state ,z)))
                  (setf (svref state ,y)
                        (logand (logior (ash (svref state ,y) 7)
                                        (ash (svref state ,y) -25))
                                #xFFFFFFFF)))))
    (qr a b c d)))

(defun chacha20-block (key nonce counter)
  "Compute the 64-byte ChaCha20 block (RFC 8439 Section 2.3).
KEY is 32 bytes, NONCE is 12 bytes, COUNTER is a 32-bit integer."
  (declare (type (simple-array (unsigned-byte 8) (*)) key nonce)
           (type u32 counter))
  (let* ((state (make-array 16 :initial-element 0))
         (working (make-array 16 :initial-element 0)))
    ;; constants
    (dotimes (i 4)
      (setf (svref state i) (aref +chacha20-constants+ i)))
    ;; key words (little-endian)
    (loop for i from 0 below 8
          do (setf (svref state (+ 4 i))
                   (logior (aref key (* i 4))
                           (ash (aref key (+ (* i 4) 1)) 8)
                           (ash (aref key (+ (* i 4) 2)) 16)
                           (ash (aref key (+ (* i 4) 3)) 24))))
    ;; counter + nonce
    (setf (svref state 12) counter)
    (loop for i from 0 below 3
          do (setf (svref state (+ 13 i))
                   (logior (aref nonce (* i 4))
                           (ash (aref nonce (+ (* i 4) 1)) 8)
                           (ash (aref nonce (+ (* i 4) 2)) 16)
                           (ash (aref nonce (+ (* i 4) 3)) 24))))
    ;; working copy
    (dotimes (i 16) (setf (svref working i) (svref state i)))
    ;; 20 rounds = 10 double rounds
    (dotimes (i 10)
      ;; column rounds
      (chacha20-quarter-round working 0 4 8 12)
      (chacha20-quarter-round working 1 5 9 13)
      (chacha20-quarter-round working 2 6 10 14)
      (chacha20-quarter-round working 3 7 11 15)
      ;; diagonal rounds
      (chacha20-quarter-round working 0 5 10 15)
      (chacha20-quarter-round working 1 6 11 12)
      (chacha20-quarter-round working 2 7 8 13)
      (chacha20-quarter-round working 3 4 9 14))
    ;; add original state, serialize little-endian
    (let ((out (make-array 64 :element-type '(unsigned-byte 8))))
      (dotimes (i 16)
        (let ((v (logand (+ (svref state i) (svref working i)) #xFFFFFFFF)))
          (setf (aref out (* i 4))       (ldb (byte 8 0) v)
                (aref out (+ (* i 4) 1)) (ldb (byte 8 8) v)
                (aref out (+ (* i 4) 2)) (ldb (byte 8 16) v)
                (aref out (+ (* i 4) 3)) (ldb (byte 8 24) v))))
      out)))

(defun chacha20-encrypt (key nonce counter data)
  "XOR DATA with the ChaCha20 keystream starting at block COUNTER."
  (declare (type (simple-array (unsigned-byte 8) (*)) data))
  (let* ((result (copy-seq data))
         (len (length result))
         (blocks (ceiling len 64)))
    (dotimes (b blocks)
      (let* ((ks (chacha20-block key nonce (+ b counter)))
             (start (* b 64))
             (end (min len (+ start 64))))
        (loop for i from start below end
              do (setf (aref result i)
                       (logxor (aref result i) (aref ks (- i start)))))))
    result))

;;; AEAD_CHACHA20_POLY1305 (RFC 8439 Section 2.8)

(defun chacha20-poly1305-aead-mac (key nonce aad ciphertext)
  "Compute the Poly1305 tag for AEAD_CHACHA20_POLY1305 (RFC 8439 Section 2.8):
poly_key = ChaCha20 block(counter=0)[0..32),
tag = Poly1305(poly_key, pad16(aad) || pad16(ciphertext) || LE64(len(aad)) || LE64(len(ct)))."
  (let* ((mac-key (subseq (chacha20-block key nonce 0) 0 32))
         (aad-len (length (or aad #())))
         (ct-len (length ciphertext))
         (pad (lambda (n) (mod (- 0 n) 16)))
         (pad16 (lambda (v n)
                  (if (plusp n)
                      (concatenate '(vector (unsigned-byte 8)) v
                                   (make-array (funcall pad n)
                                               :element-type '(unsigned-byte 8)
                                               :initial-element 0))
                      (make-array 0 :element-type '(unsigned-byte 8)))))
         (lenblock (make-array 16 :element-type '(unsigned-byte 8)
                               :initial-element 0)))
    ;; lengths as little-endian uint64
    (setf (aref lenblock 0)  (ldb (byte 8 0)  aad-len)
          (aref lenblock 1)  (ldb (byte 8 8)  aad-len)
          (aref lenblock 2)  (ldb (byte 8 16) aad-len)
          (aref lenblock 3)  (ldb (byte 8 24) aad-len)
          (aref lenblock 8)  (ldb (byte 8 0)  ct-len)
          (aref lenblock 9)  (ldb (byte 8 8)  ct-len)
          (aref lenblock 10) (ldb (byte 8 16) ct-len)
          (aref lenblock 11) (ldb (byte 8 24) ct-len))
    (let ((mac-input (concatenate '(vector (unsigned-byte 8))
                                  (funcall pad16 aad aad-len)
                                  (funcall pad16 ciphertext ct-len)
                                  lenblock)))
      (let ((mac (ironclad-unsafe:make-poly1305 mac-key)))
        (ironclad-unsafe:update-poly1305 mac mac-input)
        (ironclad-unsafe:poly1305-digest mac)))))

(defun chacha20-poly1305-aead-encrypt (key nonce aad plaintext)
  "AEAD_CHACHA20_POLY1305 encrypt. Returns (values ciphertext tag).
KEY 32 bytes, NONCE 12 bytes."
  (let* ((ciphertext (chacha20-encrypt key nonce 1 plaintext))
         (tag (chacha20-poly1305-aead-mac key nonce aad ciphertext)))
    (values ciphertext tag)))

(defun chacha20-poly1305-tag-and-ct (key nonce aad plaintext)
  "Internal: returns (values tag ciphertext)."
  (let* ((ciphertext (chacha20-encrypt key nonce 1 plaintext))
         (tag (chacha20-poly1305-aead-mac key nonce aad ciphertext)))
    (values tag ciphertext)))

(defun chacha20-poly1305-aead-decrypt (key nonce aad ciphertext tag)
  "AEAD_CHACHA20_POLY1305 decrypt. Returns plaintext or NIL on auth failure."
  (let ((expected-tag (chacha20-poly1305-aead-mac key nonce aad ciphertext)))
    (unless (constant-time-equalp tag expected-tag)
      (return-from chacha20-poly1305-aead-decrypt nil))
    (chacha20-encrypt key nonce 1 ciphertext)))

;;; TLS 1.3 resumption PSK (RFC 8446 Sections 4.6.1, 7.1)
;;; resumption_master_secret = Derive-Secret(master, "res master",
;;;                                          ClientHello...server Finished)
;;; PSK = HKDF-Expand-Label(resumption_master_secret, "resumption",
;;;                         ticket_nonce, Hash.length)

(defun tls13-resumption-master-secret (master-secret transcript-hash
                                       &optional (hash-type :sha256))
  "Derive-Secret(master_secret, \"res master\", transcript-hash).
TRANSCRIPT-HASH is already a digest: expand directly instead of
tls13-derive-secret, which would hash it a second time."
  (tls13-derive-traffic-secret master-secret "res master" transcript-hash
                               hash-type))

(defun tls13-resumption-psk (resumption-master-secret ticket-nonce
                             &optional (hash-type :sha256))
  "HKDF-Expand-Label(rms, \"resumption\", ticket_nonce, Hash.length)."
  (let ((hash-len (ecase hash-type (:sha256 32) (:sha384 48))))
    (tls13-expand-secret resumption-master-secret "resumption"
                         ticket-nonce hash-type hash-len)))

;;; TLS 1.3 CertificateVerify (RFC 8446 Section 4.4.3)
;;; Content to sign:
;;;   0x20 repeated 64 times || context_string || 0x00 || Transcript-Hash(context)

(defconstant +tls13-sig-algo-ecdsa-secp256r1-sha256+ #x0403)
(defconstant +tls13-sig-algo-ecdsa-secp384r1-sha384+ #x0503)
(defconstant +tls13-sig-algo-ecdsa-secp521r1-sha512+ #x0603)
(defconstant +tls13-sig-algo-rsa-pss-rsae-sha256+    #x0804)
(defconstant +tls13-sig-algo-rsa-pss-rsae-sha384+    #x0805)
(defconstant +tls13-sig-algo-rsa-pss-rsae-sha512+    #x0806)
;; RFC-ietf-tls-mldsa-06: the three ML-DSA parameter sets for TLS 1.3.
(defconstant +tls13-sig-algo-ml-dsa-44+             #x0904)
(defconstant +tls13-sig-algo-ml-dsa-65+             #x0905)
(defconstant +tls13-sig-algo-ml-dsa-87+             #x0906)

(defparameter +tls13-cert-verify-context-server+
  "TLS 1.3, server CertificateVerify")
(defparameter +tls13-cert-verify-context-client+
  "TLS 1.3, client CertificateVerify")

(defun tls13-certificate-verify-content (context-string transcript-hash)
  "Build the content to be signed/verified for CertificateVerify."
  (concatenate '(vector (unsigned-byte 8))
               (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x20)
               (flexi-streams:string-to-octets context-string :external-format :ascii)
               (vector #x00)
               transcript-hash))

(defun tls13-sign-certificate-verify (private-key-plist context-string transcript-hash)
  "Sign TLS 1.3 CertificateVerify content.
PRIVATE-KEY-PLIST is (:type :rsa|:ecdsa ...). Returns (values algorithm signature).
Algorithm is ecdsa_secp256r1_sha256 (#x0403) or rsa_pss_rsae_sha256 (#x0804)."
  (let ((content (tls13-certificate-verify-content context-string transcript-hash))
        (key-type (getf private-key-plist :type)))
    (case key-type
      (:rsa
       ;; RSA-PSS with SHA-256, signed by our own RFC 8017 encoder: the one
       ;; in ironclad corrupts the padding half the time.
       (let ((key (make-rsa-private-key (getf private-key-plist :n)
                                        (getf private-key-plist :e)
                                        (getf private-key-plist :d)
                                        (getf private-key-plist :p)
                                        (getf private-key-plist :q))))
         (values +tls13-sig-algo-rsa-pss-rsae-sha256+
                 (rsa-pss-sign key :sha256 content))))
      ((:ecdsa :ec)
       (let ((curve (or (getf private-key-plist :curve) :secp256r1))
             (x (getf private-key-plist :private-key-x)))
         (ecase curve
           (:secp256r1
            (multiple-value-bind (r s)
                (sign-ecdsa x content)
              (values +tls13-sig-algo-ecdsa-secp256r1-sha256+
                      (encode-ecdsa-signature r s))))
           (:secp384r1
            (let* ((y (ironclad-unsafe:secp384r1-public-key x))
                   (key (ironclad-unsafe:make-private-key
                         :secp384r1 :x x :y y))
                   (digest (sha384 content))
                   (raw (ironclad-unsafe:sign-message
                         key digest :digest :sha384)))
              (values +tls13-sig-algo-ecdsa-secp384r1-sha384+
                      (encode-ecdsa-signature (subseq raw 0 48)
                                              (subseq raw 48 96)))))
           (:secp521r1
            (let* ((y (ironclad-unsafe:secp521r1-public-key x))
                   (key (ironclad-unsafe:make-private-key
                         :secp521r1 :x x :y y))
                   (digest (sha512 content))
                   (raw (ironclad-unsafe:sign-message
                         key digest :digest :sha512)))
              (values +tls13-sig-algo-ecdsa-secp521r1-sha512+
                      (encode-ecdsa-signature (subseq raw 0 66)
                                              (subseq raw 66 132))))))))
      ((:ml-dsa-44 :ml-dsa-65 :ml-dsa-87)
       ;; FIPS 204 with the empty context, as TLS requires.
       (let ((key (getf private-key-plist :key))
             (algorithm (ecase key-type
                          (:ml-dsa-44 +tls13-sig-algo-ml-dsa-44+)
                          (:ml-dsa-65 +tls13-sig-algo-ml-dsa-65+)
                          (:ml-dsa-87 +tls13-sig-algo-ml-dsa-87+))))
         (values algorithm
                 (coerce (ironclad-unsafe:sign-message key content)
                         '(vector (unsigned-byte 8))))))
      (t (error "Unsupported key type for CertificateVerify: ~A" key-type)))))

(defun rsa-pss-mgf1 (digest-name seed length)
  "MGF1 mask generation (RFC 8017 section 9.1.1), on ironclad's digest."
  (let* ((digest-len (ironclad-unsafe:digest-length digest-name))
         (out (make-array length :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0)))
    (loop for counter from 0 below (ceiling length digest-len)
          for block = (ironclad-unsafe:digest-sequence
                       digest-name
                       (concatenate '(vector (unsigned-byte 8)) seed
                                    (ironclad-unsafe:integer-to-octets counter :n-bits 32)))
          do (loop for b across block
                   while (< (fill-pointer out) length)
                   do (vector-push-extend b out)))
    out))

(defun rsa-pss-sign (private-key digest-name message &optional salt)
  "Produce an RSASSA-PSS signature (RFC 8017 section 9.1.1) over MESSAGE.
PRIVATE-KEY is an ironclad rsa-private-key. SALT defaults to a random value
of the digest's length.

Ironclad's pss-encode clears the top bit of maskedDB whatever the modulus
size, which for a modulus that fills its top byte throws away a bit of the
padding: half the signatures it produces are invalid, and openssl rejects
them. Only the bits above the modulus may be cleared, and only when there are
any."
  (let* ((modulus (ironclad-unsafe:rsa-key-modulus private-key))
         (bits (integer-length modulus))
         (digest-len (ironclad-unsafe:digest-length digest-name))
         (salt (or salt (ironclad-unsafe:random-data digest-len)))
         (em-len (ceiling bits 8))
         ;; RFC 8017 9.1.1: emBits is modBits - 1, so the encoded message has
         ;; one spare bit in its first byte that has to be cleared. Using
         ;; modBits instead leaves that bit as data and corrupts the padding.
         (unused (max 0 (- (* 8 em-len) (1- bits))))
         (ps-len (- em-len digest-len (length salt) 2))
         (db-len (- em-len digest-len 1))
         (ps (make-array ps-len :element-type '(unsigned-byte 8)
                         :initial-element 0))
         (db (concatenate '(vector (unsigned-byte 8)) ps (vector 1) salt))
         (h (ironclad-unsafe:digest-sequence
             digest-name
             (concatenate '(vector (unsigned-byte 8))
                          (vector 0 0 0 0 0 0 0 0)
                          (ironclad-unsafe:digest-sequence digest-name message)
                          salt)))
         (masked-db (map '(vector (unsigned-byte 8)) #'logxor db
                         (rsa-pss-mgf1 digest-name h db-len))))
    (when (plusp unused)
      (setf (aref masked-db 0)
            (logand (aref masked-db 0) (1- (ash 1 (- 8 unused))))))
    (let ((em (concatenate '(vector (unsigned-byte 8)) masked-db h (vector #xbc))))
      (ironclad-unsafe:make-signature
       :rsa
       :s (ironclad-unsafe:expt-mod (ironclad-unsafe:octets-to-integer em)
                            (ironclad-unsafe:rsa-key-exponent private-key)
                            modulus)
       :n-bits bits))))

(defun rsa-pss-verify (public-key digest-name message signature)
  "Verify an RSASSA-PSS signature (RFC 8017 section 9.1.2) over MESSAGE.
PUBLIC-KEY is an ironclad rsa-public-key; SIGNATURE is the raw signature.
Returns T when the signature is valid.

Ironclad's own pss-verify rejects signatures that its pss-encode produces -
reproducible in one process, sign then verify - so the recovery and the
checks are done here. Both halves it needs are ironclad's public API: the raw
public operation (expt-mod) and the digest. What was missing was the padding
that joins them, and a peer that signs correctly would otherwise be turned
away as an impostor."
  (handler-case
      (let* ((modulus (ironclad-unsafe:rsa-key-modulus public-key))
             (exponent (ironclad-unsafe:rsa-key-exponent public-key))
             (bits (integer-length modulus))
             (digest-len (ironclad-unsafe:digest-length digest-name))
             (em-len (ceiling bits 8))
             (em (ironclad-unsafe:integer-to-octets
                  (ironclad-unsafe:expt-mod (ironclad-unsafe:octets-to-integer signature)
                                      exponent modulus)
                  :n-bits (* 8 em-len)))
             (db-len (- em-len digest-len 1))
             ;; Bits of the first byte above emBits, which RFC 8017 puts at
             ;; modBits - 1, not modBits.
             (unused (max 0 (- (* 8 em-len) (1- bits))))
             (spare-mask (if (zerop unused)
                             0
                             (logand #xFF (ash -1 (- 8 unused))))))
        (and (>= em-len (+ digest-len 2))
             (= (aref em (1- em-len)) #xbc)
             (zerop (logand (aref em 0) spare-mask))
             (let* ((h (subseq em db-len (1- em-len)))
                    (mask (rsa-pss-mgf1 digest-name h db-len))
                    (db (map '(vector (unsigned-byte 8)) #'logxor
                             (subseq em 0 db-len) mask))
                    (ps-len (- db-len digest-len 1)))
               (setf (aref db 0)
                     (logand (aref db 0) (1- (ash 1 (- 8 unused)))))
               (and (loop for i below ps-len always (zerop (aref db i)))
                    (= (aref db ps-len) #x01)
                    (let ((salt (subseq db (1+ ps-len) db-len)))
                      (equalp h
                              (ironclad-unsafe:digest-sequence
                               digest-name
                               (concatenate '(vector (unsigned-byte 8))
                                            (vector 0 0 0 0 0 0 0 0)
                                            (ironclad-unsafe:digest-sequence digest-name message)
                                            salt))))))))
    (error () nil)))

(defun tls13-verify-certificate-verify (public-key algorithm context-string transcript-hash signature)
  "Verify TLS 1.3 CertificateVerify signature.
PUBLIC-KEY depends on ALGORITHM: plist (:n :e) for RSA, raw point bytes for ECDSA.
Returns T if valid, NIL otherwise."
  (let ((content (tls13-certificate-verify-content context-string transcript-hash)))
    (cond
      ((= algorithm +tls13-sig-algo-rsa-pss-rsae-sha256+)
       (rsa-pss-verify (make-rsa-public-key (getf public-key :n) (getf public-key :e))
                       :sha256 content signature))
      ((= algorithm +tls13-sig-algo-rsa-pss-rsae-sha384+)
       (rsa-pss-verify (make-rsa-public-key (getf public-key :n) (getf public-key :e))
                       :sha384 content signature))
      ((= algorithm +tls13-sig-algo-rsa-pss-rsae-sha512+)
       (rsa-pss-verify (make-rsa-public-key (getf public-key :n) (getf public-key :e))
                       :sha512 content signature))
      ((= algorithm +tls13-sig-algo-ecdsa-secp256r1-sha256+)
       (handler-case
           (multiple-value-bind (r s)
               (decode-ecdsa-signature signature)
             (verify-ecdsa public-key content r s))
         (error () nil)))
      ((= algorithm +tls13-sig-algo-ecdsa-secp384r1-sha384+)
       (handler-case
           (multiple-value-bind (r s)
               (decode-ecdsa-signature signature)
             (verify-ecdsa-digest public-key (sha384 content) r s :secp384r1))
         (error () nil)))
      ((= algorithm +tls13-sig-algo-ecdsa-secp521r1-sha512+)
       (handler-case
           (multiple-value-bind (r s)
               (decode-ecdsa-signature signature)
             (verify-ecdsa-digest public-key (sha512 content) r s :secp521r1))
         (error () nil)))
      ((member algorithm (list +tls13-sig-algo-ml-dsa-44+
                               +tls13-sig-algo-ml-dsa-65+
                               +tls13-sig-algo-ml-dsa-87+))
       (handler-case
           (let* ((kind (cond ((= algorithm +tls13-sig-algo-ml-dsa-44+) :ml-dsa-44)
                              ((= algorithm +tls13-sig-algo-ml-dsa-87+) :ml-dsa-87)
                              (t :ml-dsa-65)))
                  (pub (ironclad-unsafe:make-public-key kind :bytes public-key)))
             (ironclad-unsafe:verify-signature pub content signature))
         (error () nil)))
      (t nil))))

;;; Record-level MAC (RFC 5246 Section 6.2.3.1)

(defun compute-record-mac (mac-key seq-num content-type version data &optional (hash-type :sha256))
  "Compute HMAC over TLS record: seq_num || content_type || version || length || payload."
  (let ((seq-bytes (cl-ssl.handshake:encode-sequence-number seq-num))
        (len-bytes (make-array 2 :element-type '(unsigned-byte 8))))
    (setf (aref len-bytes 0) (logand (ash (length data) -8) #xFF))
    (setf (aref len-bytes 1) (logand (length data) #xFF))
    (let ((mac-input (concatenate '(vector (unsigned-byte 8))
                                   seq-bytes
                                   (vector content-type)
                                   (vector (logand (ash version -8) #xFF)
                                           (logand version #xFF))
                                   len-bytes
                                   data)))
      (ecase hash-type
        (:md5 (hmac-md5 mac-key mac-input))
        (:sha1 (hmac-sha1 mac-key mac-input))
        (:sha256 (hmac-sha256 mac-key mac-input))
        (:sha384 (hmac-sha384 mac-key mac-input))))))

(defun gcm-cipher-suite-p (suite)
  "Return T if SUITE is a GCM cipher suite."
  (member suite '(#xC02B #xC02C #xC02F #xC030 #x009C #x009D
                  #x1301 #x1302)))

(defun cipher-suite-aes-bits (suite)
  "Return AES key bits for cipher suite. 256 for sha384 suites, 128 otherwise."
  (if (member suite '(#xC030 #xC02C #x009D #xC028 #x0035 #xC014 #xC00A))
      256 128))

(defun cipher-suite-mac-hash-type (suite)
  "Return MAC/hash type keyword for cipher suite.
For GCM suites, returns the hash used for PRF/verify-data (not MAC).
For CBC suites, returns the HMAC hash type."
  (cond
    ((member suite '(#xC030 #xC02C #x009D)) :sha384)
    ((member suite '(#xC02F #xC02B #x009C #xC027 #x003C)) :sha256)
    (t :sha1)))

(defun cipher-suite-prf-hash (suite)
  "Return the PRF hash for a TLS 1.2 suite (RFC 5246 Section 5):
SHA-384 only for the _SHA384 suites; everything else - including
CBC suites whose RECORD MAC is SHA-1 - uses SHA-256."
  (if (member suite '(#xC030 #xC02C #x009D))
      :sha384
      :sha256))

(defun cipher-suite-mac-output-length (suite)
  "Return MAC output length (bytes) for cipher suite. 0 for GCM."
  (if (gcm-cipher-suite-p suite)
      0
      (case (cipher-suite-mac-hash-type suite)
        (:md5 16)
        (:sha1 20)
        (:sha256 32)
        (:sha384 48)
        (otherwise 20))))

(defun build-gcm-aad (seq-num content-type data version)
  "Build 13-byte AAD for TLS 1.2 GCM (RFC 5288 Section 5.3):
seq_num(8) || content_type(1) || version(2) || length(2)."
  (let ((aad (make-array 13 :element-type '(unsigned-byte 8))))
    (dotimes (i 8)
      (setf (aref aad i) (ldb (byte 8 (* (- 7 i) 8)) seq-num)))
    (setf (aref aad 8) content-type)
    (setf (aref aad 9) (logand (ash version -8) #xFF))
    (setf (aref aad 10) (logand version #xFF))
    (setf (aref aad 11) (ldb (byte 8 8) (length data)))
    (setf (aref aad 12) (ldb (byte 8 0) (length data)))
    aad))

(defun build-gcm-nonce (seq-num iv)
  "Build 12-byte GCM nonce from sequence number and base IV.
RFC 5288: nonce = implicit_nonce (4 bytes from IV) || explicit_nonce (8 bytes from seq-num)."
  (let ((explicit-nonce (make-array 8 :element-type '(unsigned-byte 8)))
        (nonce (make-array 12 :element-type '(unsigned-byte 8))))
    (dotimes (i 8)
      (setf (aref explicit-nonce (- 7 i))
            (logand (ash seq-num (* (- i) 8)) #xFF)))
    ;; implicit nonce (4 bytes from IV) at position 0-3
    (replace nonce iv :start1 0 :end2 4)
    ;; explicit nonce (8 bytes) at position 4-11
    (replace nonce explicit-nonce :start1 4)
    nonce))

(defun record-encrypt-gcm (enc-key iv seq-num content-type data version aes-bits)
  "Encrypt using AES-GCM."
  (let ((nonce (build-gcm-nonce seq-num iv))
        (aad (build-gcm-aad seq-num content-type data version)))
    (multiple-value-bind (ciphertext tag)
        (if (= aes-bits 256)
            (aes-256-gcm-encrypt enc-key nonce data aad)
            (aes-128-gcm-encrypt enc-key nonce data aad))
      (let ((result (make-array (+ 8 (length ciphertext) 16)
                                :element-type '(unsigned-byte 8))))
        ;; Explicit nonce is the big-endian 64-bit sequence number, identical
        ;; to the last 8 bytes of the GCM nonce built above.
        (replace result nonce :start1 0 :start2 4 :end2 12)
        (replace result ciphertext :start1 8)
        (replace result tag :start1 (+ 8 (length ciphertext)))
        result))))

(defun record-encrypt-cbc (enc-key iv mac-key seq-num content-type data
                           version mac-hash-type aes-bits)
  "Encrypt using AES-CBC + HMAC.
For TLS 1.1+ (version >= #x0302) a per-record explicit IV is generated,
prepended to the ciphertext, and used for the CBC operation; the fixed
IV from the key block applies only to TLS 1.0."
  (let* ((mac (compute-record-mac mac-key seq-num content-type version data mac-hash-type))
         (plaintext (concatenate '(vector (unsigned-byte 8)) data mac))
         ;; TLS padding (RFC 5246 §6.2.3.2): pad-length P such that
         ;; len+P+1 is a multiple of 16; append P+1 bytes each of value P.
         (p (mod (- 16 (mod (1+ (length plaintext)) 16)) 16))
         (padded (concatenate '(vector (unsigned-byte 8)) plaintext
                              (make-array (1+ p)
                                          :element-type '(unsigned-byte 8)
                                          :initial-element p)))
         (tls11+-p (>= version #x0302))
         (record-iv (if tls11+-p
                        (cl-ssl.crypto:generate-random-bytes 16)
                        iv))
         (body (if (= aes-bits 256)
                   (aes-256-cbc-encrypt enc-key record-iv padded)
                   (aes-128-cbc-encrypt enc-key record-iv padded))))
    (if tls11+-p
        (concatenate '(vector (unsigned-byte 8)) record-iv body)
        body)))

(defun record-encrypt (cipher-suite write-state content-type data
                       &optional (version #x0303))
  "Encrypt data for TLS record. Returns encrypted payload."
  (let ((enc-key (cl-ssl.handshake:cipher-state-encryption-key write-state))
        (iv (cl-ssl.handshake:cipher-state-iv write-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number write-state) 0))
        (aes-bits (cipher-suite-aes-bits cipher-suite)))
    (let ((result (if (gcm-cipher-suite-p cipher-suite)
                      (record-encrypt-gcm enc-key iv seq-num content-type data version aes-bits)
                      (record-encrypt-cbc enc-key iv
                                          (cl-ssl.handshake:cipher-state-mac-key write-state)
                                          seq-num content-type data
                                          version
                                          (cipher-suite-mac-hash-type cipher-suite)
                                          aes-bits))))
      (cl-ssl.handshake:increment-sequence-number write-state)
      result)))

(defun record-decrypt-gcm (enc-key iv seq-num content-type data version aes-bits)
  "Decrypt using AES-GCM. DATA = explicit_nonce(8) || ct || tag(16).
The explicit nonce is taken from the record itself (RFC 5288 Section 3);
it need not equal the receiver's sequence counter."
  (let ((nonce (concatenate '(vector (unsigned-byte 8))
                            (subseq iv 0 4) (subseq data 0 8)))
        (ciphertext (subseq data 8 (- (length data) 16)))
        (tag (subseq data (- (length data) 16))))
    (let ((aad (build-gcm-aad seq-num content-type ciphertext version)))
      (if (= aes-bits 256)
          (aes-256-gcm-decrypt enc-key nonce ciphertext tag aad)
          (aes-128-gcm-decrypt enc-key nonce ciphertext tag aad)))))

(defun record-decrypt-cbc (enc-key iv mac-key seq-num content-type data
                           version mac-hash-type aes-bits)
  "Decrypt AES-CBC + HMAC with Lucky13 timing mitigation.
The MAC over a plausible candidate plaintext is always computed; the
constant-time MAC comparison is the sole validity gate."
  (labels ((const-sel (a b pick-a)
             ;; constant-time select between two equal-length vectors
             (let ((out (make-array (length a) :element-type '(unsigned-byte 8))))
               (dotimes (i (length out) out)
                 (setf (aref out i)
                       (if pick-a (aref a i) (aref b i)))))))
    (let* ((mac-len (case mac-hash-type
                      (:md5 16) (:sha1 20) (:sha256 32) (:sha384 48)
                      (otherwise 20)))
           (tls11+-p (>= version #x0302))
           (effective-iv (if (and tls11+-p (>= (length data) 16))
                             (subseq data 0 16)
                             iv))
           (ciphertext (if tls11+-p (subseq data 16) data))
           (decrypted (unless (< (length ciphertext) 16)
                        (if (= aes-bits 256)
                            (aes-256-cbc-decrypt enc-key effective-iv ciphertext)
                            (aes-128-cbc-decrypt enc-key effective-iv ciphertext)))))
      (when decrypted
        (let* ((n (length decrypted))
               (pv (aref decrypted (1- n)))
               ;; TLS padding: pad-val+1 bytes total (count byte inclusive)
               (pad-valid (and (>= pv 0) (< pv n)
                               (>= n (1+ pv))
                               (loop for i from (- n (1+ pv)) below n
                                     always (= (aref decrypted i) pv))))
               (plain-len (max 0 (- n mac-len (1+ pv))))
               (mac-off plain-len)
               (good-mac (subseq decrypted mac-off (+ mac-off mac-len)))
               (bad-mac (make-array mac-len :element-type '(unsigned-byte 8)
                                             :initial-element 0))
               (mac (const-sel good-mac bad-mac pad-valid))
               (frag (subseq decrypted 0 plain-len))
               (expected (compute-record-mac mac-key seq-num content-type
                                             version frag mac-hash-type))
               (ok (and pad-valid (constant-time-equalp mac expected))))
          (when ok frag))))))
(defun record-decrypt (cipher-suite read-state content-type data
                       &optional (version #x0303))
  "Decrypt TLS record payload. Returns decrypted data or NIL on error."
  (let ((enc-key (cl-ssl.handshake:cipher-state-encryption-key read-state))
        (iv (cl-ssl.handshake:cipher-state-iv read-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number read-state) 0))
        (aes-bits (cipher-suite-aes-bits cipher-suite)))
    (handler-case
        (let ((result (if (gcm-cipher-suite-p cipher-suite)
                          (record-decrypt-gcm enc-key iv seq-num content-type data version aes-bits)
                          (record-decrypt-cbc enc-key iv
                                              (cl-ssl.handshake:cipher-state-mac-key read-state)
                                              seq-num content-type data
                                              version
                                              (cipher-suite-mac-hash-type cipher-suite)
                                              aes-bits))))
          (when result
            (cl-ssl.handshake:increment-sequence-number read-state)
            result))
      (error () nil))))

;;; Cipher suite parameters

(defun cipher-suite-mac-key-length (suite)
  "Return MAC key length for cipher suite. 0 for GCM suites."
  (if (gcm-cipher-suite-p suite)
      0
      (case (cipher-suite-mac-hash-type suite)
        (:md5 16)
        (:sha1 20)
        (:sha256 32)
        (:sha384 48)
        (otherwise 20))))

(defun cipher-suite-enc-key-length (suite)
  "Return encryption key length for cipher suite."
  (if (member suite '(#xC030 #xC02C #x009D)) 32 16)) ; 256-bit suites

(defun cipher-suite-iv-length (suite)
  "Return IV length for cipher suite. 4 for GCM (RFC 5288 implicit nonce), 16 for CBC."
  (if (gcm-cipher-suite-p suite) 4 16))

(defun derive-cipher-states (suite master-secret client-random server-random
                             &optional (version #x0303))
  "Derive cipher states from master secret.
Returns (values client-state server-state): the client state encrypts with
the client_write keys, the server state with the server_write keys."
  (multiple-value-bind (client-mac server-mac client-key server-key client-iv server-iv)
      (key-expansion master-secret client-random server-random
                     (cipher-suite-mac-key-length suite)
                     (cipher-suite-enc-key-length suite)
                     (cipher-suite-iv-length suite)
                     version
                     (cipher-suite-prf-hash suite))
    (let ((client-state (cl-ssl.handshake::make-cipher-state
                         :mac-key client-mac
                         :encryption-key client-key
                         :iv client-iv
                         :sequence-number 0))
          (server-state (cl-ssl.handshake::make-cipher-state
                         :mac-key server-mac
                         :encryption-key server-key
                         :iv server-iv
                         :sequence-number 0)))
      (values client-state server-state))))

;;; Finished message (RFC 5246 Section 7.4.9)

(defun compute-verify-data (master-secret label handshake-messages
                            &optional (version #x0303) (hash-type :sha256))
  "Compute Finished verify_data: PRF(master_secret, label, Hash(handshake_messages)).
For TLS 1.0/1.1, Hash is MD5; for TLS 1.2, Hash depends on cipher suite."
  (let ((hash (if (member version '(#x0301 #x0302))
                  (md5 handshake-messages)
                  ;; TLS 1.2 PRF is SHA-384 only for _SHA384 suites;
                  ;; everything else (incl. HMAC-SHA1 CBC suites) is SHA-256
                  (ecase hash-type
                    (:sha384 (sha384 handshake-messages))
                    ((:sha256 :sha1 :md5) (sha256 handshake-messages))))))
    (tls-prf-for-version version master-secret label hash 12)))


;;; Manual ECDSA (P-256) sign/verify built on ironclad's EC point
;;; primitives. Used instead of ironclad's high-level ECDSA whose
;;; sign/verify conventions do not interoperate with other stacks.

(defun %ecdsa-mod-n (x)
  (mod x #xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551))

(defun %ecdsa-int (bytes)
  (ironclad-unsafe:octets-to-integer bytes))

(defun %mod-exp (base exp modulus)
  "Modular exponentiation by square-and-multiply."
  (let ((result 1)
        (b (mod base modulus))
        (e exp))
    (loop while (> e 0)
          do (when (oddp e)
               (setf result (mod (* result b) modulus)))
          (setf b (mod (* b b) modulus)
                e (ash e -1)))
    result))

(defun %ecdsa-bytes (int len)
  (let ((out (make-array len :element-type '(unsigned-byte 8))))
    (dotimes (i len out)
      (setf (aref out i)
            (ldb (byte 8 (* 8 (- len 1 i))) int)))))

(defconstant +p256-gx+
  #x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296)
(defconstant +p256-gy+
  #x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
(defconstant +p256-n+
  #xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)

(defun %p256-generator ()
  (ironclad-unsafe:ec-make-point :secp256r1 :x +p256-gx+ :y +p256-gy+))

(defun ecdsa-sign-manual (scalar-x digest)
  "ECDSA-P256 sign of DIGEST (32 bytes) with private scalar SCALAR-X
(byte vector). Returns (values r s) as 32-byte big-endian vectors."
  (let* ((d (%ecdsa-int scalar-x))
         (z (%ecdsa-int digest))
         (n   +p256-n+))
    (loop
      (let* ((k (ironclad-unsafe:octets-to-integer
                 (generate-random-bytes 32)))
             (Rp (ignore-errors
                  (ironclad-unsafe:ec-scalar-mult (%p256-generator) k)))
             )
        (when Rp
          (let* ((R (ironclad-unsafe:ec-destructure-point Rp))
                 (r (mod (getf R :x) n)))
            (unless (zerop r)
              (let* ((k-inv (%mod-exp k (- n 2) n))
                     (s (mod (* k-inv (+ z (* r d))) n)))
                (unless (zerop s)
                  ;; normalize low-S per RFC 8446 requirement
                  (let ((s-final (if (> s (/ n 2)) (- n s) s)))
                    (return (values
                             (%ecdsa-bytes r 32)
                             (%ecdsa-bytes s-final 32)))))))))))))

(defun ecdsa-verify-manual (pub-point-bytes digest r-bytes s-bytes)
  "Verify ECDSA-P256. PUB-POINT-BYTES is the uncompressed public key."
  (handler-case
      (let* ((n +p256-n+)
             (r (%ecdsa-int r-bytes))
             (s (%ecdsa-int s-bytes))
             (z (%ecdsa-int digest)))
        (unless (and (plusp r) (< r n) (plusp s) (< s n))
          (return-from ecdsa-verify-manual nil))
        (let* ((w (%mod-exp s (- n 2) n))
               (u1 (mod (* z w) n))
               (u2 (mod (* r w) n))
               (G (%p256-generator))
               (Q (ironclad-unsafe:ec-decode-point :secp256r1 pub-point-bytes))
               (p1 (ironclad-unsafe:ec-scalar-mult G u1))
               (p2 (ironclad-unsafe:ec-scalar-mult Q u2))
               (sum (ironclad-unsafe:ec-add p1 p2))
               (dec (ironclad-unsafe:ec-destructure-point sum))
               (v (mod (getf dec :x) n)))
          (= v r)))
    (error () nil)))

;;; ECDH operations

(defun ecdh-generate-key (curve)
  "Generate ECDH key pair. Returns (values private-key-scalar public-key-bytes).
Supported curves: :secp256r1 (65-byte uncompressed point), :secp384r1
(97-byte uncompressed point), and :x25519 (32-byte RFC 7748 public key)."
  (ecase curve
    ((:secp256r1 :secp384r1)
     (let* ((size (if (eq curve :secp384r1) 48 32))
            (x (ironclad-unsafe:random-data size))
            (pub (if (eq curve :secp384r1)
                     (ironclad-unsafe:secp384r1-public-key x)
                     (ironclad-unsafe:secp256r1-public-key x))))
       (values x pub)))
    (:x25519
     ;; Generate a random scalar and clamp it per RFC 7748 Section 5:
     ;; octet[0] &= 248, octet[31] &= 127, octet[31] |= 64.
     ;; Clamping ourselves is required because ironclad's
     ;; curve25519-public-key does not clamp, while its X25519
     ;; Diffie-Hellman does -- publishing a public key derived from an
     ;; unclamped scalar would yield a different shared secret on the peer.
     (let* ((priv (ironclad-unsafe:random-data 32)))
       (setf (aref priv 0) (logand (aref priv 0) #xF8))
       (setf (aref priv 31) (logior (logand (aref priv 31) #x7F) #x40))
       (let ((pub (ironclad-unsafe:curve25519-public-key priv)))
         (values priv pub))))))

(defun ecdh-agree (private-key-x peer-public-key-bytes &optional (curve :secp256r1))
  "Compute ECDH shared secret. PRIVATE-KEY-X is our raw private scalar.
PEER-PUBLIC-KEY-BYTES is the peer's encoded public key (uncompressed point
for NIST curves, 32 bytes for :x25519).
Returns the shared secret used as TLS key material (X coordinate for
NIST curves, raw DH output for :x25519)."
  (ecase curve
    ((:secp256r1 :secp384r1)
     (let* ((s (ironclad-unsafe:ec-decode-scalar curve private-key-x))
            (p (ironclad-unsafe:ec-decode-point curve peer-public-key-bytes))
            (shared (ironclad-unsafe:ec-scalar-mult p s)))
       ;; Encode to affine uncompressed form (0x04 || X || Y) and return X.
       ;; ec-scalar-mult yields projective coordinates; encode-point normalizes.
       (let* ((enc (ironclad-unsafe:ec-encode-point shared))
              (coord-len (/ (1- (length enc)) 2)))
         (subseq enc 1 (1+ coord-len)))))
    (:x25519
     (let* ((ka (ironclad-unsafe:make-private-key :curve25519 :x private-key-x))
            (pb (ironclad-unsafe:make-public-key :curve25519 :y peer-public-key-bytes)))
       (ironclad-unsafe:diffie-hellman ka pb)))))

;;; X25519MLKEM768 hybrid key agreement (RFC 10024)
;;;
;;; Client share: ML-KEM-768 encapsulation key (1184) || X25519 public (32)
;;; Server share: ML-KEM-768 ciphertext (1088) || X25519 public (32)
;;; Shared secret: ML-KEM shared secret (32) || X25519 shared secret (32)
;;;
;;; The group name is historical: ML-KEM comes first in this group, unlike
;;; the SecP256r1MLKEM768 family where ECDHE comes first.

(defconstant +x25519mlkem768-client-share-size+ 1216)
(defconstant +x25519mlkem768-server-share-size+ 1120)
(defconstant +x25519mlkem768-shared-secret-size+ 64)

(defun %x25519-shared-secret (private-key-x peer-public-key-bytes)
  "X25519 shared secret, rejecting the all-zero result RFC 8446 7.4.2 forbids."
  (let ((secret (ecdh-agree private-key-x peer-public-key-bytes :x25519)))
    (when (every #'zerop secret)
      (error "X25519 shared secret is all zero"))
    secret))

(defun x25519mlkem768-key-pair ()
  "Generate an X25519MLKEM768 key pair.
Returns (values private-state client-share). PRIVATE-STATE is
\(:mlkem <ML-KEM-768 private key> :x25519 <X25519 scalar>). CLIENT-SHARE is
the ML-KEM encapsulation key followed by the X25519 public key, as RFC 10024
section 4.1 specifies."
  (multiple-value-bind (mlkem-priv mlkem-pub)
      (ironclad-unsafe:generate-key-pair :ml-kem-768)
    (multiple-value-bind (x-priv x-pub)
        (ecdh-generate-key :x25519)
      (let ((share (make-array +x25519mlkem768-client-share-size+
                               :element-type '(unsigned-byte 8))))
        (replace share (ironclad-unsafe:ml-kem-key-bytes mlkem-pub))
        (replace share x-pub :start1 1184)
        (values (list :mlkem mlkem-priv :x25519 x-priv) share)))))

(defun x25519mlkem768-encapsulate (client-share)
  "Server side of X25519MLKEM768.
Returns (values server-share shared-secret). CLIENT-SHARE is the ML-KEM
encapsulation key followed by the X25519 public key. SERVER-SHARE is the
ML-KEM ciphertext followed by the server's X25519 public key. SHARED-SECRET
is the ML-KEM secret followed by the X25519 secret."
  (unless (= (length client-share) +x25519mlkem768-client-share-size+)
    (error "X25519MLKEM768 client share is ~D bytes, expected ~D"
           (length client-share) +x25519mlkem768-client-share-size+))
  (let* ((mlkem-pub-bytes (subseq client-share 0 1184))
         (x-peer (subseq client-share 1184 1216))
         (mlkem-pub (ironclad-unsafe:make-public-key :ml-kem-768
                                                     :bytes mlkem-pub-bytes)))
    (multiple-value-bind (ciphertext mlkem-secret)
        (ironclad-unsafe:encapsulate-key mlkem-pub)
      (multiple-value-bind (x-priv x-pub)
          (ecdh-generate-key :x25519)
        (let ((x-secret (%x25519-shared-secret x-priv x-peer))
              (server-share (make-array +x25519mlkem768-server-share-size+
                                        :element-type '(unsigned-byte 8)))
              (shared (make-array +x25519mlkem768-shared-secret-size+
                                  :element-type '(unsigned-byte 8))))
          (replace server-share ciphertext)
          (replace server-share x-pub :start1 1088)
          (replace shared mlkem-secret)
          (replace shared x-secret :start1 32)
          (values server-share shared))))))

(defun x25519mlkem768-decapsulate (private-state server-share)
  "Client side of X25519MLKEM768. Returns the 64-byte shared secret."
  (unless (= (length server-share) +x25519mlkem768-server-share-size+)
    (error "X25519MLKEM768 server share is ~D bytes, expected ~D"
           (length server-share) +x25519mlkem768-server-share-size+))
  (let* ((mlkem-priv (getf private-state :mlkem))
         (x-priv (getf private-state :x25519))
         (ciphertext (subseq server-share 0 1088))
         (x-peer (subseq server-share 1088 1120))
         (mlkem-secret (ironclad-unsafe:decapsulate-key mlkem-priv ciphertext))
         (x-secret (%x25519-shared-secret x-priv x-peer))
         (shared (make-array +x25519mlkem768-shared-secret-size+
                             :element-type '(unsigned-byte 8))))
    (replace shared mlkem-secret)
    (replace shared x-secret :start1 32)
    shared))

;;; ECDSA signing (for ServerKeyExchange, RFC 5246 Section 4.7)

(defun sign-ecdsa (private-key-x data &optional (curve :secp256r1))
  "Sign DATA with ECDSA-P256 using private scalar. Returns (values r s)."
  (declare (ignore curve))
  ;; SHA-256 digest of DATA, then deterministic-free ECDSA sign (manual,
  ;; interops with other TLS stacks)
  (let ((digest (sha256 data)))
    (ecdsa-sign-manual private-key-x digest)))

(defun verify-ecdsa (public-key-bytes data r s &optional (curve :secp256r1))
  "Verify ECDSA signature on DATA using public key bytes."
  (declare (ignore curve))
  (let ((digest (sha256 data)))
    (ecdsa-verify-manual public-key-bytes digest r s)))

(defun %ecdsa-scalar-octets (bytes size)
  "Left-pad an ECDSA scalar to SIZE octets, or NIL when it is too wide."
  (when (<= (length bytes) size)
    (let ((out (make-array size :element-type '(unsigned-byte 8)
                                :initial-element 0)))
      (replace out bytes :start1 (- size (length bytes)))
      out)))

(defun verify-ecdsa-digest (public-key-bytes digest r s &optional (curve :secp256r1))
  "Verify an ECDSA signature over the already-computed DIGEST.
R and S are big-endian octet vectors. VERIFY-ECDSA hashes DATA with SHA-256
and only knows P-256, which is enough for TLS CertificateVerify; an X.509
chain names its own hash and curve, and Let's Encrypt signs with ECDSA P-384
and SHA-384, so that path needs the digest and curve passed in. IRONCLAD's
VERIFY-SIGNATURE expects a fixed-width r||s signature and the digest itself."
  (handler-case
      (let* ((size (ecase curve
                     (:secp256r1 32)
                     (:secp384r1 48)
                     (:secp521r1 66)))
             (r-octets (%ecdsa-scalar-octets r size))
             (s-octets (%ecdsa-scalar-octets s size))
             (signature (and r-octets s-octets
                             (concatenate '(simple-array (unsigned-byte 8) (*))
                                          r-octets s-octets)))
             (key (and signature
                       (ironclad-unsafe:make-public-key curve
                                                        :y public-key-bytes))))
        (and key
             (ironclad-unsafe:verify-signature key digest signature)))
    (error () nil)))

(defun der-encode-integer (v)
  "DER-encode an unsigned big-endian integer V (byte vector): strip leading
zeros, prepend 0x00 when the high bit is set, wrap as a DER INTEGER."
  (let* ((first-nonzero (position-if #'plusp v))
         (trimmed (if first-nonzero (subseq v first-nonzero) #(0)))
         (needs-pad (>= (aref trimmed 0) #x80))
         (body (if needs-pad
                   (concatenate '(vector (unsigned-byte 8)) #(0) trimmed)
                   trimmed))
         (len (length body)))
    (if (< len 128)
        (concatenate '(vector (unsigned-byte 8))
                     (vector #x02 len) body)
        (concatenate '(vector (unsigned-byte 8))
                     (vector #x02 #x81 len) body))))

(defun encode-ecdsa-signature (r s)
  "Encode ECDSA signature as DER SEQUENCE { r INTEGER, s INTEGER }
(the TLS 1.3 ECDSA SignatureValue format, RFC 8446 Section 4.4.3)."
  (let* ((r-int (der-encode-integer r))
         (s-int (der-encode-integer s))
         (body-len (+ (length r-int) (length s-int))))
    ;; DER length: short form for <128, else long form 0x81 nn
    (if (< body-len 128)
        (concatenate '(vector (unsigned-byte 8))
                     (vector #x30 body-len) r-int s-int)
        (concatenate '(vector (unsigned-byte 8))
                     (vector #x30 #x81 body-len) r-int s-int))))

(defun decode-ecdsa-signature (sig-bytes)
  "Decode a DER SEQUENCE{r INTEGER, s INTEGER} ECDSA signature
(TLS 1.3 format) to two big-endian byte-vector integers."
  (handler-case
      (let* ((seq (cl-ssl.asn1:parse-asn1-sequence sig-bytes 0))
             (children (and seq (cl-ssl.asn1:asn1-sequence seq))))
        (unless (and children (>= (length children) 2))
          (return-from decode-ecdsa-signature nil))
        (values (ironclad-unsafe:integer-to-octets
                 (cl-ssl.asn1:asn1-integer (first children)))
                (ironclad-unsafe:integer-to-octets
                 (cl-ssl.asn1:asn1-integer (second children)))))
    (error () nil)))

(defun make-signed-server-key-exchange (private-key-plist client-random server-random ecdh-params)
  "Create ServerKeyExchange with signature over client_random + server_random + params.
PRIVATE-KEY-PLIST selects the algorithm: :type :rsa signs PKCS#1 v1.5 SHA-256,
:type :ecdsa signs ECDSA SHA-256.
Payload: params + hash(1)=SHA256 + sig_algo(1)=rsa|ecdsa + sig_len(2) + sig."
  (let ((data-to-sign (concatenate '(vector (unsigned-byte 8))
                                   client-random server-random ecdh-params))
        (key-type (getf private-key-plist :type)))
    (multiple-value-bind (sig-algo-id sig-bytes)
        (case key-type
          (:rsa
           (values #x01
                   (rsa-sign (make-rsa-private-key (getf private-key-plist :n)
                                                   (getf private-key-plist :e)
                                                   (getf private-key-plist :d)
                                                   (getf private-key-plist :p)
                                                   (getf private-key-plist :q))
                             data-to-sign)))
          ((:ecdsa :ec)
           (multiple-value-bind (r s)
               (sign-ecdsa (getf private-key-plist :private-key-x) data-to-sign)
             (values #x03 (encode-ecdsa-signature r s))))
          (t (error "Unsupported SKE key type: ~A" key-type)))
      (let ((result (make-array (+ (length ecdh-params) 1 1 2 (length sig-bytes))
                                :element-type '(unsigned-byte 8)))
            (pos 0))
        ;; ECDH parameters (curve type + named curve + public key)
        (replace result ecdh-params :start1 pos) (incf pos (length ecdh-params))
        ;; Hash algorithm (SHA-256 = 4)
        (setf (aref result pos) #x04) (incf pos)
        ;; Signature algorithm (rsa=1, ecdsa=3 per TLS 1.2 SignatureAlgorithm)
        (setf (aref result pos) sig-algo-id) (incf pos)
        ;; Signature length
        (setf (aref result pos) (logand (ash (length sig-bytes) -8) #xFF)) (incf pos)
        (setf (aref result pos) (logand (length sig-bytes) #xFF)) (incf pos)
        ;; Signature
        (replace result sig-bytes :start1 pos)
        result))))

(defun verify-server-key-exchange-signature (server-pub-key client-random server-random ske-payload)
  "Verify ServerKeyExchange signature over client_random+server_random+params.
SERVER-PUB-KEY is a plist (:n :e) for RSA or raw EC point bytes for ECDSA.
Supports TLS 1.2 legacy [hash sig] algorithm pairs and modern 2-byte
signature schemes such as rsa_pss_rsae_sha256 (#x0804).
Returns T if valid, NIL otherwise."
  (handler-case
      (let ((pos 0))
        ;; ECDH params: curve_type(1) + named_curve(2) + key_len(1) + key
        (incf pos)
        (incf pos 2)
        (let ((key-len (aref ske-payload pos)))
          (incf pos)
          (let ((ecdh-params (subseq ske-payload 0 (+ 1 2 1 key-len))))
            (incf pos key-len)
            ;; SignatureAndHashAlgorithm or signature scheme
            (let* ((first-byte (aref ske-payload pos))
                   (scheme
                     (if (= first-byte #x08)
                         (let ((code (logior (ash first-byte 8)
                                             (aref ske-payload (1+ pos)))))
                           (incf pos 2)
                           (case code
                             (#x0804 :pss-sha256)
                             (#x0805 :pss-sha384)
                             (#x0806 :pss-sha512)
                             (otherwise :unknown-modern)))
                         (progn
                           (incf pos)
                           (let ((sig-alg (aref ske-payload pos)))
                             (incf pos)
                             (if (= sig-alg #x01)
                                 (case first-byte
                                   (#x02 :pkcs1-sha1)
                                   (#x04 :pkcs1-sha256)
                                   (#x05 :pkcs1-sha384)
                                   (#x06 :pkcs1-sha512)
                                   (otherwise #x01))
                                 sig-alg))))))
              (let ((sig-len (logior (ash (aref ske-payload pos) 8)
                                     (aref ske-payload (1+ pos)))))
                (incf pos 2)
                (let ((sig-bytes (subseq ske-payload pos (+ pos sig-len)))
                      (data-to-verify (concatenate '(vector (unsigned-byte 8))
                                                   client-random server-random ecdh-params)))
                  (cond
                    ((member scheme '(:pss-sha256 :pss-sha384 :pss-sha512))
                     (let ((key (or (and (listp server-pub-key)
                                         (getf server-pub-key :n)
                                         (make-rsa-public-key (getf server-pub-key :n)
                                                              (getf server-pub-key :e)))
                                    server-pub-key)))
                       (rsa-verify key data-to-verify sig-bytes scheme)))
                    ((eq scheme :unknown-modern) nil)
                    ((member scheme '(#x01 :pkcs1-sha1 :pkcs1-sha256
                                      :pkcs1-sha384 :pkcs1-sha512))
                     (let* ((key (if (and (listp server-pub-key)
                                          (getf server-pub-key :n))
                                     (make-rsa-public-key (getf server-pub-key :n)
                                                          (getf server-pub-key :e))
                                     server-pub-key))
                            (sch (if (eq scheme #x01) :pkcs1-sha256 scheme)))
                       (rsa-verify key data-to-verify sig-bytes sch)))
                    (t
                     (multiple-value-bind (r s)
                         (decode-ecdsa-signature sig-bytes)
                       (verify-ecdsa server-pub-key data-to-verify r s))))))))))
    (error () nil)))

(defun generate-pre-master-secret (&optional (version #x0303))
  "Generate 48-byte PreMasterSecret: version(2) + random(46).
First 2 bytes are the TLS version."
  (let ((pms (make-array 48 :element-type '(unsigned-byte 8))))
    (setf (aref pms 0) (logand (ash version -8) #xFF)
          (aref pms 1) (logand version #xFF))
    (replace pms (generate-random-bytes 46) :start1 2)
    pms))

(defun rsa-encrypt-pre-master-secret (server-key-pub pre-master-secret)
  "Encrypt PreMasterSecret with server RSA public key.
SERVER-KEY-PUB is either plist (:n <int> :e <int>) from parsed certificate
or raw SubjectPublicKeyInfo DER bytes.
Returns encrypted PreMasterSecret octet vector."
  (let* ((key-plist (if (and (listp server-key-pub) (getf server-key-pub :n))
                        server-key-pub
                        (cl-ssl.x509:parse-rsa-public-key server-key-pub)))
         (key (make-rsa-public-key (getf key-plist :n) (getf key-plist :e))))
    (rsa-encrypt key pre-master-secret)))

(defun rsa-decrypt-pre-master-secret (private-key encrypted-pms)
  "Decrypt PreMasterSecret with server RSA private key.
PRIVATE-KEY is an ironclad RSA private key object.
Returns decrypted PreMasterSecret octet vector."
  (rsa-decrypt private-key encrypted-pms))

;;; RSA operations (RFC 8017, for TLS 1.2 RSA key exchange)

(defun int->octets (val)
  "Convert integer to octet vector for ironclad."
  (if (integerp val)
      (ironclad-unsafe:integer-to-octets val)
      val))

(defun int->integer (val)
  "Convert octet vector or integer to integer."
  (if (integerp val)
      val
      (ironclad-unsafe:octets-to-integer val)))

(defun make-rsa-private-key (n e d p q)
  "Create ironclad RSA private key from integer components.
N, E, D, P, Q can be integers or octet vectors.
Returns ironclad-unsafe:rsa-private-key."
  (ironclad-unsafe:make-private-key :rsa
                             :n (int->integer n)
                             :e (int->integer e)
                             :d (int->integer d)
                             :p (int->integer p)
                             :q (int->integer q)))

(defun make-rsa-public-key (n e)
  "Create ironclad RSA public key from integer components.
N and E can be integers or octet vectors.
Returns ironclad-unsafe:rsa-public-key."
  (ironclad-unsafe:make-public-key :rsa
                            :n (int->integer n)
                            :e (int->integer e)))

(defun rsa-decrypt (private-key ciphertext)
  "Decrypt ciphertext with RSA private key (PKCS#1 v1.5 padding).
Returns plaintext octet vector."
  (ironclad-unsafe:decrypt-message private-key ciphertext))

(defun rsa-encrypt (public-key plaintext &optional (n-bits 2048))
  "Encrypt plaintext with RSA public key (PKCS#1 v1.5 padding).
Returns ciphertext octet vector."
  (ironclad-unsafe:encrypt-message public-key plaintext :n-bits n-bits))

(defun digest-info-prefix (digest-name)
  "DER DigestInfo header (without digest octets) for EMSA-PKCS1-v1_5."
  (case digest-name
    (:sha1   #(#x30 #x21 #x30 #x09 #x06 #x05 #x2b #x0e #x03 #x02 #x1a
               #x05 #x00 #x04 #x14))
    (:sha256 #(#x30 #x31 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65
               #x03 #x04 #x02 #x01 #x05 #x00 #x04 #x20))
    (:sha384 #(#x30 #x41 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65
               #x03 #x04 #x02 #x02 #x05 #x00 #x04 #x30))
    (:sha512 #(#x30 #x51 #x30 #x0d #x06 #x09 #x60 #x86 #x48 #x01 #x65
               #x03 #x04 #x02 #x03 #x05 #x00 #x04 #x40))
    (otherwise (error "Unsupported digest for PKCS#1 v1.5: ~A" digest-name))))

(defun pkcs1-v15-encode (digest-name message k)
  "EMSA-PKCS1-v1_5 encoding (RFC 8017 Section 9.2). K is modulus length in bytes."
  (let* ((digest (ironclad-unsafe:digest-sequence digest-name message))
         (prefix (digest-info-prefix digest-name))
         (t-len (+ (length prefix) (length digest)))
         (ps-len (- k t-len 3))
         (em (make-array k :element-type '(unsigned-byte 8))))
    (setf (aref em 0) #x00)
    (setf (aref em 1) #x01)
    (loop for i from 2 below (+ 2 ps-len)
          do (setf (aref em i) #xFF))
    (setf (aref em (+ 2 ps-len)) #x00)
    (replace em prefix :start1 (+ 3 ps-len))
    (replace em digest :start1 (+ 3 ps-len (length prefix)))
    em))

(defun rsa-sign-pkcs1-v15 (private-key digest-name message)
  "Sign MESSAGE with RSA PKCS#1 v1.5 over DIGEST-NAME.
ironclad without :pss treats its input as the raw encoded integer."
  (let* ((nbits (integer-length (ironclad-unsafe:rsa-key-modulus private-key)))
         (k (ceiling nbits 8))
         (em (pkcs1-v15-encode digest-name message k)))
    (ironclad-unsafe:sign-message private-key em)))

(defun rsa-verify-pkcs1-v15 (public-key digest-name message signature)
  "Verify RSA PKCS#1 v1.5 signature over MESSAGE using DIGEST-NAME."
  (let* ((nbits (integer-length (ironclad-unsafe:rsa-key-modulus public-key)))
         (k (ceiling nbits 8))
         (em (pkcs1-v15-encode digest-name message k)))
    (and (= k (length signature))
         (ironclad-unsafe:verify-signature public-key em signature))))

(defun rsa-sign (private-key message)
  "Sign MESSAGE with RSA PKCS#1 v1.5 SHA-256. Returns signature bytes."
  (rsa-sign-pkcs1-v15 private-key :sha256 message))

(defun rsa-verify (public-key message signature &optional scheme)
  "Verify RSA signature over MESSAGE. SCHEME selects the mode:
NIL or :pkcs1-sha256 = PKCS#1 v1.5 SHA-256; :pkcs1-sha1/384/512 likewise;
:pss-sha256/:pss-sha384/:pss-sha512 = RSA-PSS with that digest."
  (case scheme
    (:pss-sha256 (ironclad-unsafe:verify-signature public-key message signature :pss :sha256))
    (:pss-sha384 (ironclad-unsafe:verify-signature public-key message signature :pss :sha384))
    (:pss-sha512 (ironclad-unsafe:verify-signature public-key message signature :pss :sha512))
    (:pkcs1-sha1   (rsa-verify-pkcs1-v15 public-key :sha1   message signature))
    (:pkcs1-sha384 (rsa-verify-pkcs1-v15 public-key :sha384 message signature))
    (:pkcs1-sha512 (rsa-verify-pkcs1-v15 public-key :sha512 message signature))
    (otherwise     (rsa-verify-pkcs1-v15 public-key :sha256 message signature))))

(defun rsa-key-bits (key)
  "Get RSA key size in bits. KEY can be an ironclad public or private key."
  (let ((n (ironclad-unsafe:rsa-key-modulus key)))
    (integer-length n)))

