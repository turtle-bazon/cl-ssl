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
(defun revb-block! (src dst lut)
  "Reverse bits within each byte of 16-byte SRC, write to DST.
LUT is a 16-byte nibble-reversal lookup table for PSHUFB:
LUT[n] = reverse 4 bits of n.  The VOP builds its own 0x0F mask."
  (declare (type (simple-array (unsigned-byte 8) (16)) src dst lut)
           (optimize (speed 3) (safety 0)))
  (%%revb-block src dst lut)
  (values))

#-(and sbcl x86-64)
(defun revb-block! (src dst lut)
  (declare (ignore src dst lut))
  (error "PCLMULQDQ requires SBCL on x86-64"))
