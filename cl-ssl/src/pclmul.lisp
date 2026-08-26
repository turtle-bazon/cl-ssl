;;;; pclmul.lisp -- PCLMULQDQ carry-less multiply VOPs for x86-64 SBCL.
;;;;
;;;; Self-contained: built purely on SBCL compiler primitives (SB-C,
;;;; SB-ASSEM, SB-VM). Deliberately avoids Ironclad's VOP framework,
;;;; which is incompatible with newer SBCL internals (see BENCHMARK.md).
;;;;
;;;; This file defines %%PMUL-LO-HI: a raw 128x128 -> 256-bit GF(2)
;;;; carry-less multiplier over 16-byte arrays. The GHASH pipeline that
;;;; consumes it lives in crypto.lisp (%GHASH-* functions); its Lisp
;;;; wrapper is in pclmul-glue.lisp, which must be compiled AFTER this
;;;; file so the call site sees the VOP registration.

(in-package #:cl-user)

(defpackage #:cl-ssl.vm
  (:use #:common-lisp)
  (:import-from #:sb-c #:defknown)
  (:export #:pmul-lo-hi))

(in-package #:cl-user)

(defpackage #:cl-ssl.vm-asm
  (:use #:common-lisp #:sb-c #:sb-assem)
  (:import-from #:sb-vm
                #:descriptor-reg #:double-reg
                #:simple-array-unsigned-byte-8
                #:n-word-bytes #:vector-data-offset
                #:other-pointer-lowtag
                #:ea))

(in-package #:cl-ssl.vm)

#+(and sbcl x86-64)
(defknown %%pmul-lo-hi
    ((simple-array (unsigned-byte 8) (16))
     (simple-array (unsigned-byte 8) (16))
     (simple-array (unsigned-byte 8) (16))
     (simple-array (unsigned-byte 8) (16)))
    (values)
    ()
  :overwrite-fndb-silently t)

(in-package #:cl-ssl.vm-asm)

#+(and sbcl x86-64)
(define-vop (pmul-lo-hi-vop)
  (:policy :fast-safe)
  (:translate cl-ssl.vm::%%pmul-lo-hi)
  (:args (a :scs (descriptor-reg))
         (b :scs (descriptor-reg))
         (lo :scs (descriptor-reg))
         (hi :scs (descriptor-reg)))
  (:arg-types simple-array-unsigned-byte-8 simple-array-unsigned-byte-8
              simple-array-unsigned-byte-8 simple-array-unsigned-byte-8)
  (:temporary (:sc double-reg) xa xb z0 z1 z2 m p3)
  (:generator 20
    (let ((disp (- (* n-word-bytes vector-data-offset)
                   other-pointer-lowtag)))
      ;; A = X input, B = Y input; LO/HI receive the 256-bit product as
      ;; little-endian bytes: LO = product bits [127:0], HI = [255:128].
      (inst movdqu xa (ea disp a))
      (inst movdqu xb (ea disp b))
      ;; Copies for each partial product.
      (inst movdqa z0 xa)
      (inst movdqa z1 xa)
      (inst movdqa z2 xa)
      (inst movdqa m xb)
      (inst movdqa p3 xa)
      ;; Four carry-less multiplies over the 64-bit halves.
      (inst pclmulqdq z0 xb #x00)   ; Xlo*Ylo
      (inst pclmulqdq z1 xb #x10)   ; Xhi*Ylo
      (inst pclmulqdq z2 m  #x01)   ; Xlo*Yhi
      (inst pclmulqdq p3 m  #x11)   ; Xhi*Yhi
      ;; Combine middle terms across the 128-bit boundary.
      (inst pxor z1 z2)
      (inst movdqa xb z1)
      (inst pslldq z1 8)
      (inst pxor z0 z1)
      (inst movdqu (ea disp lo) z0)
      (inst psrldq xb 8)
      (inst pxor xb p3)
      (inst movdqu (ea disp hi) xb))))

(in-package #:cl-user)

#-(and sbcl x86-64)
(defpackage #:cl-ssl.vm (:use) (:export #:pmul-lo-hi))
