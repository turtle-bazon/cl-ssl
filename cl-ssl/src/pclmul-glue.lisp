;;;; pclmul-glue.lisp -- Lisp wrapper over the PCLMULQDQ multiply VOP.
;;;;
;;;; Separate from pclmul.lisp so that, under ASDF :serial t, the
;;;; pclmul.fasl (DEFKNOWN / DEFINE-VOP registration) is loaded before
;;;; this body compiles and the call below becomes direct machine code.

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
