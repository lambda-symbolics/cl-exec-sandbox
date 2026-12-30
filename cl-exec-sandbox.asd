(asdf:defsystem #:cl-exec-sandbox
  :description "Policy-driven external process sandboxing for Common Lisp."
  :author      "Lukáš Hozda"
  :license     "COLL-Attribution"
  :version     "0.1.0"
  :serial      t
  :encoding    :utf-8
  :depends-on  (#:sb-posix)
  :components  ((:module     "source"
                 :serial     t
                 :components ((:file "package")
                              (:file "conditions")
                              (:file "policy")
                              (:file "paths")
                              (:file "rules")
                              (:file "plan")
                              (:file "posix")
                              (:file "freebsd")
                              (:file "netbsd")
                              (:file "linux")
                              (:file "macos")
                             #+(or linux darwin openbsd) (:file "workspace")
                              (:file "windows")
                              (:file "backend")
                              (:file "capture")
                              (:file "execute"))))
  :in-order-to ((asdf:test-op (asdf:test-op #:cl-exec-sandbox/tests))))

(asdf:defsystem #:cl-exec-sandbox/tests
  :description "Tests for cl-exec-sandbox."
  :depends-on  (#:cl-exec-sandbox #:sb-bsd-sockets)
  :serial      t
  :components  ((:module     "tests"
                 :serial     t
                 :components ((:file "package")
                              (:file "tests")
                              (:file "capture-tests"))))
  :perform     (asdf:test-op (operation component)
                 (declare (ignore operation component))
                 (uiop:symbol-call '#:cl-exec-sandbox/tests '#:run-tests)))

(asdf:defsystem #:cl-exec-sandbox/windows-tests
  :description "Native Windows AppContainer enforcement tests."
  :depends-on  (#:cl-exec-sandbox #:sb-bsd-sockets)
  :encoding    :utf-8
  :serial      t
  :components  ((:file "tests/package")
                (:file "tests/windows-tests"))
  :perform     (asdf:test-op (operation component)
                 (declare (ignore operation component))
                 (uiop:symbol-call '#:cl-exec-sandbox/tests '#:run-windows-tests)))
