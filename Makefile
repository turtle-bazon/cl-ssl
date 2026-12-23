LISP ?= sbcl
QUICKLISP_SETUP ?= $(HOME)/quicklisp/setup.lisp
# Disable Quicklisp's local-projects searcher: tests resolve systems from the
# checkout and dists, and ECL on Windows returns NIL for file-write-date on a
# directory, which breaks the local-projects index freshness check.
QL_INIT = --load "$(QUICKLISP_SETUP)" --eval '(setf ql:*local-project-directories* nil)'
# Use the shell so a Lisp path containing spaces is not split by make's notdir.
LISP_NAME := $(shell basename "$(LISP)")

# A cold compile of the TLS tree needs more room than the test image does.
SBCL_DYNAMIC_SPACE ?= 4096

ifneq (,$(filter sbcl sbcl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS ?= --dynamic-space-size $(SBCL_DYNAMIC_SPACE)
else ifneq (,$(filter ecl ecl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --norc
LISP_HEAP_FLAGS ?=
else ifneq (,$(filter ccl lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
ifneq (,$(filter lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
CCL_DEFAULT_DIRECTORY ?= $(dir $(abspath $(LISP)))
export CCL_DEFAULT_DIRECTORY
endif
LISP_BATCH_FLAGS ?= -n --batch
LISP_HEAP_FLAGS ?=
else
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS ?=
endif

LISP_FLAGS ?= $(LISP_HEAP_FLAGS)

BUILD_DIR ?= $(CURDIR)/_build
CL_SSL_ROOT ?= $(CURDIR)

# One output cache per backend: a FASL compiled with :ssl-backend-ffi is not
# interchangeable with one compiled without it, and ASDF's default output path
# does not include the feature set.
ASDF_TRANSLATIONS = (:output-translations (t ("$(1)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)

# Discover systems from this checkout with ASDF's source registry rather than
# Quicklisp local projects, which would write a system-index.txt into the tree.
# CL_SSL_ROOT may be a Windows mixed path when native Windows Lisps run under
# MSYS2, where CURDIR would be an unusable POSIX path.
ASDF_TREE = --eval '(asdf:initialize-source-registry (list :source-registry (list :tree "$(patsubst %/,%,$(CL_SSL_ROOT))/") :inherit-configuration))'
FEATURES_FFI = --eval '(pushnew :ssl-backend-ffi *features*)'

# This Makefile only runs the test suites.
.DEFAULT_GOAL := test

.PHONY: test test-lisp test-ffi test-dispatcher test-dispatcher-lisp test-dispatcher-ffi clean

test: test-lisp test-ffi test-dispatcher

# The TLS library's own suite: crypto, record, buffered stream, handshake,
# X.509/ASN.1, TLS 1.0 through 1.3, resumption and data phase, all in process.
test-lisp:
	ASDF_OUTPUT_TRANSLATIONS='$(call ASDF_TRANSLATIONS,$(BUILD_DIR)/fasl/lisp)' \
	  "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload :cl-ssl-lisp-tests)' \
	  --eval '(in-package :cl-ssl-lisp-tests)' \
	  --eval '(uiop:quit (if (run-tests) 0 1))'

# OpenSSL bindings: library init, contexts, connections and streams over
# in-memory BIO pairs. This suite loads cl-ssl-ffi directly, without the
# dispatcher feature, so it gets its own cache: the dispatcher FFI image
# compiles cl-ssl-lisp-core with :ssl-backend-ffi, and the two layouts are
# not interchangeable.
test-ffi:
	ASDF_OUTPUT_TRANSLATIONS='$(call ASDF_TRANSLATIONS,$(BUILD_DIR)/fasl/ffi-test)' \
	  "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload :cl-ssl-ffi/test)' \
	  --eval '(uiop:quit (if (fiveam:run! :cl-ssl-ffi) 0 1))'

# The dispatcher really is the selected backend, in an image built for each
# side of the compile-time switch.
test-dispatcher: test-dispatcher-lisp test-dispatcher-ffi

test-dispatcher-ffi:
	ASDF_OUTPUT_TRANSLATIONS='$(call ASDF_TRANSLATIONS,$(BUILD_DIR)/fasl/ffi)' \
	  "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  $(FEATURES_FFI) $(ASDF_TREE) \
	  --eval '(ql:quickload :cl-ssl)' \
	  --eval '(assert (eq (cl-ssl:ssl-backend) :ffi))' \
	  --eval '(format t "dispatcher backend: ~S~%" (cl-ssl:ssl-backend))'

# Windows CI is pure Lisp only: keep a target that checks the dispatcher
# without probing for a libssl DLL.
test-dispatcher-lisp:
	ASDF_OUTPUT_TRANSLATIONS='$(call ASDF_TRANSLATIONS,$(BUILD_DIR)/fasl/lisp)' \
	  "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload :cl-ssl)' \
	  --eval '(assert (eq (cl-ssl:ssl-backend) :lisp))' \
	  --eval '(format t "dispatcher backend: ~S~%" (cl-ssl:ssl-backend))'

clean:
	rm -rf "$(BUILD_DIR)"
