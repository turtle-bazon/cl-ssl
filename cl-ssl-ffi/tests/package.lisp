;;;; package.lisp -- Test package for cl-ssl-ffi
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(uiop:define-package :cl-ssl-ffi/test
  (:use :cl :fiveam :cffi :cl-ssl-ffi)
  (:documentation "Tests for cl-ssl-ffi."))

(in-package :cl-ssl-ffi/test)

(def-suite :cl-ssl-ffi
  :description "All cl-ssl-ffi tests.")

(in-suite :cl-ssl-ffi)
