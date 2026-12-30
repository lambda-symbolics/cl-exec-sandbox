(in-package #:cl-exec-sandbox)

#+netbsd
(defun netbsd--install (data)
  "Install the versioned directory list in DATA on the current credential."
  (sb-sys:with-pinned-objects (data)
    (let ((null-pointer (sb-sys:int-sap 0)))
      (sb-alien:alien-funcall
       (sb-alien:extern-alien "sysctlbyname"
                              (function sb-alien:int sb-alien:c-string
                                        sb-alien:system-area-pointer sb-alien:system-area-pointer
                                        sb-alien:system-area-pointer sb-alien:unsigned-long))
       "security.exec_sandbox" null-pointer null-pointer (sb-sys:vector-sap data) (length data)))))

(defun netbsd-protect-directories (directories)
  "Deny traversal through existing DIRECTORIES in this process and its descendants."
  (when directories
    #-netbsd
    (error 'sandbox-unavailable :capability :netbsd-kauth :message "This policy requires NetBSD.")
    #+netbsd
    (let ((policy (with-output-to-string (stream)
                    (write-char (code-char 1) stream)
                    (dolist (directory directories)
                      (let ((name (uiop:native-namestring directory)))
                        (unless (and (uiop:absolute-pathname-p directory) (not (find #\Nul name)))
                          (error 'sandbox-policy-error :message "Expected an absolute directory name."))
                        (write-string name stream)
                        (write-char #\Nul stream))))))
      (unless (zerop (netbsd--install (sb-ext:string-to-octets policy :external-format :utf-8)))
        (error 'sandbox-unavailable :capability :netbsd-kauth
                                    :message    (format nil "security.exec_sandbox failed with errno ~D."
                                                        (sb-alien:get-errno))))))
  nil)
