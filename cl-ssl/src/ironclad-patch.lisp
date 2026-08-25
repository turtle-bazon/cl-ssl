;;;; ironclad-patch.lisp -- vendored PCLMULQDQ GHASH acceleration.
;;;
;;; Fork of ironclad 0.61's gmac-mul-fast VOP. Emits only the four
;;; PCLMULQDQ half-products; modular reduction runs in portable Lisp.
;;;
;;; The critical piece: (:TRANSLATE cl-ssl.crypto::%%pclmul-xy-into)
;;; tells SBCL to replace calls to %%PCLMUL-XY-INTO with inline machine
;;; code whenever argument types are provably correct at compile time.

#+(and sbcl x86-64)
(defpackage #:cl-ssl.vm
  (:use #:common-lisp
        #:sb-c
        #:sb-assem
        #:sb-vm)
  (:import-from #:sb-vm
                #:descriptor-reg
                #:double-reg
                #:simple-array-unsigned-byte-8))

#+(and sbcl x86-64)
(in-package #:cl-ssl.vm)

#+(and sbcl x86-64)
(eval-when (:compile-toplevel :load-toplevel :execute)
  (sb-c:defknown cl-ssl.crypto::%%gmac-mul-fast
      ((simple-array (unsigned-byte 8) (*))
       (simple-array (unsigned-byte 8) (*)))
    (values)
    (any)
    :overwrite-fndb-silently t)

  (sb-c:define-vop (%gmac-mul-fast-vop)
    (:translate cl-ssl.crypto::%%gmac-mul-fast)
    (:policy :fast-safe)
    (:args (accumulator :scs (descriptor-reg))
           (key :scs (descriptor-reg)))
    (:arg-types simple-array-unsigned-byte-8
                simple-array-unsigned-byte-8)
    (:temporary (:sc double-reg) x0 x1 x2 x3 x4 x5 x6 x7 x8 x9)
    (:generator 20
      (let ((disp (- (* n-word-bytes vector-data-offset)
                     other-pointer-lowtag)))
        (declare (type fixnum disp))
        (inst movdqu x0 (sb-vm::ea disp accumulator))
        (inst movdqu x1 (sb-vm::ea disp key))
        (inst movdqa x2 x0)
        (inst pclmulqdq x2 x1 0)
        (inst movdqa x3 x0)
        (inst pclmulqdq x3 x1 17)
        (inst movdqa x4 x0)
        (inst pclmulqdq x4 x1 16)
        (inst movdqa x5 x0)
        (inst pclmulqdq x5 x1 1)
        (inst pxor x4 x5)
        (inst movdqa x6 x4)
        (inst psrldq x6 8)
        (inst movdqa x7 x4)
        (inst pslldq x7 8)
        (inst pxor x3 x7)
        (inst pxor x2 x6)
        ;; Reduce: reflected poly 0xE100000000000000
        (inst movdqa x8 x3)
        (inst movdqa x9 x3)
        (inst pslldq x8 8)     ; x8 = low qword of x3 shifted to high
        (inst psrldq x9 8)     ; x9 = high qword of x3 shifted to low
        (inst pxor x2 x8)
        (inst pxor x0 x9)
        ;; Second reduction pass
        (inst movdqa x8 x0)
        (inst movdqa x9 x0)
        (inst pslldq x8 8)
        (inst psrldq x9 8)
        (inst pxor x2 x8)
        (inst pxor x0 x9)
        ;; Store result back into accumulator
        (inst movdqu (sb-vm::ea disp accumulator) x2)))))
