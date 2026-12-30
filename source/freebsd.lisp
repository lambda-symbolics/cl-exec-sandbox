(in-package #:cl-exec-sandbox)

;;;; -- FreeBSD MAC --

(defun freebsd--apply (data)
  "Return true if the kernel accepted DATA. NIL probes the module without confinement."
  #+freebsd
  (sb-sys:with-pinned-objects (data)
    (zerop (sb-alien:alien-funcall
            (sb-alien:extern-alien "mac_syscall"
                                   (function sb-alien:int sb-alien:c-string sb-alien:int
                                             sb-alien:system-area-pointer))
            "mac_exec_sandbox" (length data)
            (if data (sb-sys:vector-sap data) (sb-sys:int-sap 0)))))
  #-freebsd
  (declare (ignore data))
  #-freebsd nil)

(defun freebsd--require-module ()
  "Signal a missing backend if the host cannot install MAC policies."
  (unless (freebsd--apply nil)
    (error 'sandbox-unavailable :capability :missing-freebsd-mac
                                :message    "FreeBSD requires the mac_exec_sandbox kernel module.")))

#+freebsd
(defun freebsd--canonical-path (name)
  "Resolve the existing prefix of NAME. Reject dangling links and inaccessible paths."
  (loop for end = (length name) then (position #\/ name :end end :from-end t)
        for prefix = (subseq name 0 end)
        do (when (zerop end)
             (return name))
           (multiple-value-bind (resolved errno) (sb-unix:unix-realpath prefix)
             (when resolved
               (return (if (and (equal resolved "/") (< end (length name)))
                           (subseq name end)
                           (concatenate 'string resolved (subseq name end)))))
             (unless (and (= errno sb-posix:enoent)
                          (handler-case (progn (sb-posix:lstat prefix) nil)
                            (sb-posix:syscall-error (condition)
                              (= (sb-posix:syscall-errno condition) sb-posix:enoent))))
               (error 'sandbox-policy-error :message (format nil "Cannot resolve ~A." name))))))

(defun freebsd--rules (rules)
  "Encode absolute rules for the kernel. Protect symlinks and their targets."
  (let ((encoded nil))
    (dolist (rule rules)
      (let* ((path   (resolved-filesystem-rule-path rule))
             (name   (uiop:native-namestring path))
             (name   (if (equal name "/") name (string-right-trim "/" name)))
             (access (ecase (resolved-filesystem-rule-access rule)
                       (:write
                        "w")
                       (:read
                        "r")
                       (:deny
                        "d"))))
        (unless (and (uiop:absolute-pathname-p path) (not (find #\Nul name))
                     (not (intersection (path--components path) '("." "..") :test #'equal)))
          (error 'sandbox-policy-error :message "FreeBSD requires absolute paths without dot components."))
        (push (concatenate 'string access name) encoded)
        #+freebsd
        (let ((target (freebsd--canonical-path name)))
          (unless (equal target name)
            (when (equal access "w")
              (error 'sandbox-policy-error :message (format nil "Use the canonical write path ~A." target)))
            ;; Cap writes through aliases without granting access to the target.
            (push (concatenate 'string (if (equal access "r") "m" "d") target) encoded)))))
    (unless (intersection encoded '("d/" "d/dev" "d/dev/null" "r/dev/null" "w/dev/null") :test #'equal)
      (push "w/dev/null" encoded))
    (nreverse encoded)))

(defun freebsd-protect-directories (directories)
  "Deny access to DIRECTORIES in this process and its descendants. Return NIL."
  (when directories
    (freebsd--require-module)
    (let* ((rules (cons (rules--resolved-rule #P"/" :write :root)
                        (loop for directory in directories
                              collect (rules--resolved-rule (pathname directory) :deny :path))))
           (data  (with-output-to-string (stream)
                    (write-char #\+ stream)
                    (dolist (rule (freebsd--rules rules))
                      (write-string rule stream)
                      (write-char #\Nul stream)))))
      (unless (freebsd--apply (sb-ext:string-to-octets data :external-format :utf-8))
        (error 'sandbox-unavailable :capability :freebsd-mac
                                    :message    (format nil "mac_exec_sandbox failed with errno ~D."
                                                        (sb-alien:get-errno))))))
  nil)

(defun freebsd--plan (program arguments &key policy cwd environment clear-environment-p)
  "Build a supervised launch with a new layer of filesystem and network restrictions."
  (let ((helper  (posix--find-process-group-helper))
        (network (sandbox-policy-network policy)))
    (when (eq network :proxy-only)
      (error 'sandbox-unavailable :capability :unsupported-network
                                  :message    "FreeBSD cannot restrict connections to proxy ports."))
    (unless helper
      (error 'sandbox-unavailable :capability :missing-native-helper
                                  :message    "FreeBSD requires the process group helper."))
    (freebsd--require-module)
    (let ((rules (rules--resolve-rules policy cwd)))
      (unless rules
        (error 'sandbox-policy-error :message "FreeBSD requires explicit filesystem rules."))
      (make-instance 'sandbox-plan
                     :program                helper
                     :arguments              (append (list "--freebsd" (string-downcase network))
                                                     (freebsd--rules rules)
                                                     (list "--" (uiop:native-namestring program)) arguments)
                     :environment            environment
                     :environment-provided-p (or (not (null environment)) clear-environment-p)
                     :working-directory      cwd
                     :cleanup-paths          nil
                     :termination-scope      :process-group))))
