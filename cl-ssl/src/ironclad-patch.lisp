;;;; ironclad-patch.lisp -- vendored PCLMULQDQ GHASH acceleration.
;;;
;;; Fork of ironclad 0.61's gmac-mul-fast VOP, self-contained and fixed
;;; for SBCL 2.6.7. Emits ONLY the four PCLMULQDQ half-products; modular
;;; reduction is done in portable Lisp (see %GHASH-WORDS-PCLMUL).
;;;
;;; The (:TRANSLATE ...) directive tells SBCL to replace calls to
;;; %%PCLMUL-XY-INTO with inline machine code whenever argument types are
;;; provably (simple-array (unsigned-byte 8) (*)).

#+(and sbcl x86-64)
(defpackage #:cl-ssl.vm
  (:use #:common-lisp
        #:sb-c     ; DEFINE-VOP
        #:sb-assem ; INST macro
        #:sb-vm)   ; storage classes, EA, constants
  (:import-from #:sb-vm
                #:descriptor-reg
                #:double-reg
                #:simple-array-unsigned-byte-8))

#+(and sbcl x86-64)
(in-package #:cl-ssl.vm)

#+(and sbcl x86-64)
(eval-when (:compile-toplevel :load-toplevel :execute)
  (sb-c:defknown cl-ssl.crypto::%%pclmul-xy-into
      ((simple-array (unsigned-byte 8) (*))
       (simple-array (unsigned-byte 8) (*))
       (simple-array (unsigned-byte 8) (*))
       (simple-array (unsigned-byte 8) (*)))
    (values)
    (any)
    :overwrite-fndb-silently t)

  (sb-c:define-vop (%pclmul-xy-into-vop)
    (:translate cl-ssl.crypto::%%pclmul-xy-into)
    (:policy :fast-safe)
    (:args (x :scs (descriptor-reg))
           (y :scs (descriptor-reg))
           (out-lo :scs (descriptor-reg))
           (out-hi :scs (descriptor-reg)))
    (:arg-types simple-array-unsigned-byte-8
                simple-array-unsigned-byte-8
                simple-array-unsigned-byte-8
                simple-array-unsigned-byte-8)
    (:temporary (:sc double-reg) r0 r1 r2 r3 r4 r5 tmp)
    (:generator 20
      (let ((disp (- (* n-word-bytes vector-data-offset)
                     other-pointer-lowtag)))
        (declare (type fixnum disp))
        (inst movdqu r0 (sb-vm::ea disp x))
        (inst movdqu r1 (sb-vm::ea disp y))
        ;; Four 64x64 -> 128 carry-less multiplies.
        (inst movdqa r2 r0)
        (inst pclmulqdq r2 r1 0)     ; x_lo * y_lo
        (inst movdqa r3 r0)
        (inst pclmulqdq r3 r1 17)    ; x_hi * y_hi
        (inst movdqa r4 r0)
        (inst pclmulqdq r4 r1 16)    ; x_lo * y_hi
        (inst movdqa r5 r0)
        (inst pclmulqdq r5 r1 1)     ; x_hi * y_lo
        (inst pxor r4 r5)            ; cross terms combined
        ;; OUT-LO = r2 with its high qword XORed by cross-low (r4[0..8]).
        (inst movdqu (sb-vm::ea disp out-lo) r2)
        (inst movdqa tmp r4)
        (inst pslldq tmp 8)
        (inst pxor (sb-vm::ea disp out-lo) tmp)
        ;; OUT-HI = r3 with its low qword XORed by cross-high (r4[8..16]).
        (inst movdqu (sb-vm::ea disp out-hi) r3)
        (inst movdqa tmp r4)
        (inst psrldq tmp 8)
        (inst pxor (sb-vm::ea disp out-hi) tmp)))))

;;; ---- Portable side: GHASH via PCLMULQDQ --------------------------------
;;; Lives in CL-SSL.CRYPTO so tls13-record-encrypt can call it directly.

(in-package #:cl-ssl.crypto)

(defvar *gmac-hswap-cache*
    (make-hash-table :test 'eq :weakness :key :synchronized t))

(defvar *ghash-reduction-mode* nil)

(defun pclmul-ghash-available-p ()
  "T when PCLMULQDQ hardware multiply can be used."
  #+(and sbcl x86-64)
  (and (fboundp 'ironclad::pclmulqdq-supported-p)
       (ignore-errors (ironclad::pclmulqdq-supported-p)))
  #-(and sbcl x86-64)
  nil)

(defun gmac-hswap-for-key (key)
  "Return H = AES-ECB(KEY, 0^128) byte-reflected, memoized by EQ on KEY."
  (or (gethash key *gmac-hswap-cache*)
      (let ((h (compute-aes-ecb-block
                key (make-array 16 :element-type '(unsigned-byte 8)))))
        (loop for i of-type fixnum from 0 below 8
              do (rotatef (aref h i) (aref h (- 15 i))))
        (setf (gethash key *gmac-hswap-cache*) h)
        h)))

(defun %ghash-calibrate-reduction ()
  "Pick reduction direction by testing both against table path."
  (or *ghash-reduction-mode*
      (let* ((key (make-array 16 :element-type '(unsigned-byte 8)))
             (h-norm (compute-aes-ecb-block
                      key (make-array 16 :element-type '(unsigned-byte 8))))
             (tab (ghash-init h-norm))
             (hs (gmac-hswap-for-key key))
             (aad (make-array 5 :element-type '(unsigned-byte 8)
                              :initial-contents '(1 2 3 4 5)))
             (ct (make-array 19 :element-type '(unsigned-byte 8))))
        (dotimes (i 19) (setf (aref ct i) (mod (* i 7) 256)))
        (multiple-value-bind (z0 z1 z2 z3)
            (%ghash-words tab aad ct 0 19 5 0)
          (let ((ref (make-array 16 :element-type '(unsigned-byte 8))))
            (ghash-write-y ref z0 z1 z2 z3)
            (dolist (mode '(:shl :shr))
              (let ((*ghash-reduction-mode* mode))
                (multiple-value-bind (r0 r1 r2 r3)
                    (%ghash-words-pclmul hs aad ct 0 19 5 0
                                         (make-array 16 :element-type '(unsigned-byte 8))
                                         (make-array 16 :element-type '(unsigned-byte 8))
                                         (make-array 16 :element-type '(unsigned-byte 8))
                                         (make-array 16 :element-type '(unsigned-byte 8)))
                  (let ((got (make-array 16 :element-type '(unsigned-byte 8))))
                    (ghash-write-y got r0 r1 r2 r3)
                    (when (equalp got ref)
                      (setf *ghash-reduction-mode* mode)
                      (return-from %ghash-calibrate-reduction mode))))))
            nil)))))

(defun %ghash-words-pclmul (h-swap aad ct ct-start ct-len
                            &optional (aad-len (length aad)) (aad-start 0)
                              (acc (make-array 16 :element-type '(unsigned-byte 8)))
                              (blk (make-array 16 :element-type '(unsigned-byte 8)))
                              (plo (make-array 16 :element-type '(unsigned-byte 8)))
                              (phi (make-array 16 :element-type '(unsigned-byte 8))))
  "GHASH over AAD and CT regions using PCLMULQDQ. Returns (values z0 z1 z2 z3)."
  (declare (optimize (speed 3) (safety 0)))
  (flet ((mul-step ()
           (%pclmul-xy-into acc h-swap plo phi)
           (let* ((lo (ironclad:ub64ref/be plo 0))
                  (lo2 (ironclad:ub64ref/be plo 8))
                  (hi (ironclad:ub64ref/be phi 0))
                  (hi2 (ironclad:ub64ref/be phi 8))
                  (m (1- (ash 1 128))))
             (let* ((p-lo (logxor lo lo2))
                    (p-hi (logxor hi hi2))
                    (red (ecase *ghash-reduction-mode*
                           (:shl (logand m (logxor p-hi
                                                  (ldb (byte 128 0) (ash p-hi 1))
                                                  (ldb (byte 128 0) (ash p-hi 2))
                                                  (ldb (byte 128 0) (ash p-hi 7)))))
                           (:shr (logand m (logxor p-hi
                                                  (ash p-hi -1)
                                                  (ash p-hi -2)
                                                  (ash p-hi -7)))))))
               (setf (ironclad:ub64ref/be acc 0) (ldb (byte 64 0) red)
                     (ironclad:ub64ref/be acc 8) (ldb (byte 64 64) red))))))
         (absorb-region (data off len)
           (let ((full (* 16 (the fixnum (floor len 16)))))
             (do ((i off (+ i 16)))
                 ((>= i (+ off full)))
               (replace blk data :start2 i :end2 (+ i 16))
               (ironclad::gmac-swap-16 blk)
               (mul-step))
             (let ((tail (- len full)))
               (when (plusp tail)
                 (fill blk 0)
                 (replace blk data :start2 (+ off full) :end2 (+ off len))
                 (ironclad::gmac-swap-16 blk)
                 (mul-step))))))
    ;; GHASH chain
    (fill acc 0)
    (when (plusp aad-len) (absorb-region aad aad-start aad-len))
    (when (plusp ct-len) (absorb-region ct ct-start ct-len))
    ;; Length block
    (fill blk 0)
    (setf (aref blk 7)  (ldb (byte 8 0) (* aad-len 8))
          (aref blk 6)  (ldb (byte 8 8) (* aad-len 8))
          (aref blk 5)  (ldb (byte 8 16) (* aad-len 8))
          (aref blk 4)  (ldb (byte 8 24) (* aad-len 8))
          (aref blk 15) (ldb (byte 8 0) (* ct-len 8))
          (aref blk 14) (ldb (byte 8 8) (* ct-len 8))
          (aref blk 13) (ldb (byte 8 16) (* ct-len 8))
          (aref blk 12) (ldb (byte 8 24) (* ct-len 8)))
    (ironclad::gmac-swap-16 blk)
    (mul-step))
  ;; Reflect accumulator back to normal order; return words.
  (ironclad::gmac-swap-16 acc)
  (let ((w0 (ironclad:ub64ref/be acc 0))
        (w1 (ironclad:ub64ref/be acc 8)))
    (values (ldb (byte 32 32) w0) (ldb (byte 32 0) w0)
            (ldb (byte 32 32) w1) (ldb (byte 32 0) w1)))))
