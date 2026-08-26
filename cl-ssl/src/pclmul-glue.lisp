;;;; pclmul-glue.lisp -- Lisp wrappers over the PCLMULQDQ VOPs.
;;;;
;;;; Separate from pclmul.lisp so that, under ASDF :serial t, the
;;;; pclmul.fasl (DEFKNOWN / DEFINE-VOP registration) is loaded before
;;;; these bodies compile and the calls become direct machine code.

(in-package #:cl-ssl.vm)

#+(and sbcl x86-64)
(defun pmul-lo-hi (a b lo hi)
  "Raw 128x128 -> 256-bit GF(2) carry-less multiply.
A/B are the operands; LO receives product bits [127:0] and HI bits
[255:128], each as 16 little-endian bytes."
  (declare (type (simple-array (unsigned-byte 8) (16)) a b lo hi)
           (optimize (speed 3) (safety 0)))
  (%%pmul-lo-hi a b lo hi)
  (values))

#-(and sbcl x86-64)
(defun pmul-lo-hi (a b lo hi)
  (declare (ignore a b lo hi))
  (error "PCLMULQDQ requires SBCL on x86-64"))

#+(and sbcl x86-64)
(progn
  (defun ghash-step-hw! (acc src base hprep lut mask)
    "Fused GHASH step: ACC <- ((ACC ^ SRC[BASE..+16]) * H) mod M,
with H = PREPARED key, and byte bit-reversal handled inside. All
arrays are 16-byte u8; SRC is indexed by BASE in whole blocks."
    (declare (type (simple-array (unsigned-byte 8) (16)) acc hprep lut mask)
             (type (simple-array (unsigned-byte 8) (*)) src)
             (type fixnum base)
             (optimize (speed 3) (safety 0)))
    (%%ghash-step-hw acc src base hprep lut mask)
    (values)))

#-(and sbcl x86-64)
(defun ghash-step-hw! (acc src base hprep lut mask)
  (declare (ignore acc src base hprep lut mask))
  (error "PCLMULQDQ requires SBCL on x86-64"))
