;;;; pclmul.lisp -- PCLMULQDQ carry-less multiply + fused GHASH step VOPs
;;;; for x86-64 SBCL.
;;;;
;;;; Self-contained: built purely on SBCL compiler primitives (SB-C,
;;;; SB-ASSEM, SB-VM). Deliberately avoids Ironclad's VOP framework,
;;;; which is incompatible with newer SBCL internals (see BENCHMARK.md).
;;;;
;;;; Two VOPs:
;;;;   %%PMUL-LO-HI     raw 128x128 -> 256-bit GF(2) multiply
;;;;   %%GHASH-STEP-HW  fused step: ACC ^= SRC[BASE..+16], byte bit-
;;;;                    reversal via PSHUFB LUT, multiply by prepared
;;;;                    key, Barrett-reduce mod x^128+x^7+x^2+x+1 using
;;;;                    fixed constant R = 0x87, un-reverse, store ACC.
;;;;
;;;; The multiply+combine emission sequence is intentionally duplicated
;;;; in both generators: sharing it across packages via helper macros
;;;; proved fragile with SBCL's two-stage VOP compilation.

(in-package #:cl-user)

(defpackage #:cl-ssl.vm
  (:use #:common-lisp)
  (:import-from #:sb-c #:defknown)
  (:export #:pmul-lo-hi))

(in-package #:cl-user)

(defpackage #:cl-ssl.vm-asm
  (:use #:common-lisp #:sb-c #:sb-assem)
  (:import-from #:sb-vm
                #:descriptor-reg #:double-reg #:unsigned-reg #:unsigned-num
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

#+(and sbcl x86-64)
(defknown %%revb-block
    ((simple-array (unsigned-byte 8) (16))
     (simple-array (unsigned-byte 8) (16))
     (simple-array (unsigned-byte 8) (16)))
    (values)
    ()
    :overwrite-fndb-silently t)

#-(and sbcl x86-64)
(progn
  (defknown %%pmul-lo-hi (t t t t) (values) ()
    :overwrite-fndb-silently t)
  (defknown %%revb-block (t t t) (values) ()
    :overwrite-fndb-silently t))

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
  (:temporary (:sc double-reg) xa xb olo ohi m1 m2 m3)
  (:generator 20
    (let ((disp (- (* n-word-bytes vector-data-offset)
                   other-pointer-lowtag)))
      ;; X = A, Y = B; four partial products; combine into OLO/OWHI.
      (inst movdqu xa (ea disp a))
      (inst movdqu xb (ea disp b))
      (inst movdqa olo xa)
      (inst movdqa m1 xa)
      (inst movdqa m2 xa)
      (inst movdqa m3 xb)
      (inst movdqa ohi xa)
      (inst pclmulqdq olo xb #x00)   ; Xlo*Ylo
      (inst pclmulqdq m1 xb #x10)    ; Xhi*Ylo
      (inst pclmulqdq m2 m3 #x01)    ; Xlo*Yhi
      (inst pclmulqdq ohi m3 #x11)   ; Xhi*Yhi
      (inst pxor m1 m2)              ; middle term
      (inst movdqa m3 m1)
      (inst pslldq m1 8)
      (inst psrldq m3 8)
      (inst pxor olo m1)
      (inst pxor ohi m3)
      (inst movdqu (ea disp lo) olo)
      (inst movdqu (ea disp hi) ohi))))

#+(and sbcl x86-64)
(define-vop (revb-block-vop)
  (:policy :fast-safe)
  (:translate cl-ssl.vm::%%revb-block)
  (:args (src :scs (descriptor-reg))
         (dst :scs (descriptor-reg))
         (lut :scs (descriptor-reg)))
  (:arg-types simple-array-unsigned-byte-8
              simple-array-unsigned-byte-8
              simple-array-unsigned-byte-8)
  (:temporary (:sc double-reg) xa xt xlut xm tmp1)
  (:generator 10
    (let ((disp (- (* n-word-bytes vector-data-offset)
                   other-pointer-lowtag)))
      ;; PSHUFB semantics (Intel): PSHUFB dest, src
      ;;   dest[i] = (src[i] bit 7 set) ? 0 : dest[src[i] & 0xF]
      ;; So table goes in DEST, indices in SRC.
      (inst movdqu xa (ea disp src))
      (inst movdqu xlut (ea disp lut))
      ;; Build mask 0x0F in all bytes:
      ;; pcmpeqb → 0xFF, psrlw by 4 → [FF,0F] per word,
      ;; psrldq by 1 shifts 0x0F into byte0, pshufb broadcasts it.
      (inst pcmpeqb xm xm)
      (inst psrlw xm 4)
      (inst psrldq xm 1)
      (inst pxor xt xt)
      (inst pshufb xm xt)
      ;; Low nibble reversed: pshufb(lut_copy, low_nibbles)
      (inst movdqu xt xa)
      (inst pand xt xm)                   ; xt = low nibble indices
      (inst movdqu tmp1 xlut)             ; copy LUT into tmp1
      (inst pshufb tmp1 xt)               ; tmp1 = LUT[low_nib] = reversed low nibs
      (inst psllw tmp1 4)                 ; shift low nib results to high nibble pos
      ;; High nibble reversed: shift right 4, mask, then pshufb
      (inst movdqu xa (ea disp src))      ; reload source
      (inst psrlw xa 4)                   ; high nibbles → low nibble pos
      (inst pand xa xm)                   ; mask
      (inst movdqu xt xlut)               ; copy LUT into xt
      (inst pshufb xt xa)                 ; xt = LUT[high_nib] = reversed high nibs
      ;; Combine: (low_rev << 4) | high_rev = full byte reversal
      (inst por xt tmp1)
      (inst movdqu (ea disp dst) xt))))

;; Dead VOP %%ghash-step-hw removed (rev bff22b6): was a fused attempt that
;; exceeded SBCL's VOP instruction-size limit. The Lisp pipeline in
;; %ghash-step-hw! (revb-block! + pmul-lo-hi + fold) is the active path.

(in-package #:cl-user)

#-(and sbcl x86-64)
(defpackage #:cl-ssl.vm (:use) (:export #:pmul-lo-hi))
