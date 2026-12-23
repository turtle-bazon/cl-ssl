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

# Backend selection is compile-time: ffi pushes :ssl-backend-ffi before the
# dispatcher or any test system is loaded. Linux/FreeBSD CI runs both values;
# Windows CI runs only lisp. The Lisp-side selection is done by
# cl-ssl/tests/backend.lisp, which reads the exported SSL_BACKEND.
SSL_BACKEND ?= lisp
ifeq ($(SSL_BACKEND),ffi)
else ifneq ($(SSL_BACKEND),lisp)
$(error SSL_BACKEND must be lisp or ffi, got '$(SSL_BACKEND)')
endif
export SSL_BACKEND

# One output cache per backend: a FASL compiled with :ssl-backend-ffi is not
# interchangeable with one compiled without it, and ASDF's default output path
# does not include the feature set.
ASDF_TRANSLATIONS = (:output-translations (t ("$(1)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)

# Discover systems from this checkout with ASDF's source registry rather than
# Quicklisp local projects, which would write a system-index.txt into the tree.
# CL_SSL_ROOT may be a Windows mixed path when native Windows Lisps run under
# MSYS2, where CURDIR would be an unusable POSIX path.
ASDF_TREE = --eval '(asdf:initialize-source-registry (list :source-registry (list :tree "$(patsubst %/,%,$(CL_SSL_ROOT))/") :inherit-configuration))'

# This Makefile only runs the test suites.
.DEFAULT_GOAL := test

.PHONY: test clean

# Select the backend first, then run the unified cl-ssl test suite in an
# image built for that backend. cl-ssl/tests/backend.lisp reads SSL_BACKEND
# and sets :ssl-backend-ffi before ASDF loads cl-ssl or cl-ssl-tests.
test:
	ASDF_OUTPUT_TRANSLATIONS='$(call ASDF_TRANSLATIONS,$(BUILD_DIR)/fasl/$(SSL_BACKEND))' \
	  "$(LISP)" $(LISP_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-ssl/tests/backend.lisp \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload :cl-ssl-tests)' \
	  --eval '(uiop:quit (if (cl-ssl-cross-tests:run-cross-tests) 0 1))'

clean:
	rm -rf "$(BUILD_DIR)"
