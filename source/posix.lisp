(in-package #:cl-exec-sandbox)

;;;; -- Process Group Supervision --

(defun posix--process-group-supported-p ()
  "Return true on supported POSIX hosts with process-group supervision."
  (not (null (intersection '(:linux :darwin :freebsd :netbsd :openbsd)
                           *features*))))

(defun posix--find-process-group-helper ()
  "Return the installed process-group launcher pathname, or NIL."
  (let* ((override (uiop:getenv "CL_EXEC_SANDBOX_PROCESS_GROUP_HELPER"))
         (candidate
           (if override
               (pathname override)
               (asdf:system-relative-pathname
                :cl-exec-sandbox
                #P"build/cl-exec-sandbox-process-group"))))
    (when (path--executable-file-p candidate)
      (truename candidate))))

(defun posix--process-group-plan
    (program arguments &key cwd environment clear-environment-p)
  "Return a direct launch plan with process-group supervision when installed.

Fall back to direct process supervision when a packaged application did not
ship the optional helper. Full-access execution must not depend on a sandbox
or helper binary."
  (let ((helper (posix--find-process-group-helper)))
    (if helper
        (make-instance 'sandbox-plan
                       :program                helper
                       :arguments              (append (list "--" (uiop:native-namestring program))
                                                       arguments)
                       :environment            environment
                       :environment-provided-p (or (not (null environment))
                                                   clear-environment-p)
                       :working-directory      cwd
                       :cleanup-paths          nil
                       :termination-scope      :process-group)
        (make-instance 'sandbox-plan
                       :program                program
                       :arguments              arguments
                       :environment            environment
                       :environment-provided-p (or (not (null environment))
                                                   clear-environment-p)
                       :working-directory      cwd
                       :cleanup-paths          nil))))

(defun posix--terminate-process-group (process)
  "Urgently terminate the process group led by PROCESS.

Windows has no process groups, so there only the launched process itself is
terminated."
  #-win32
  (let ((process-id (uiop:process-info-pid process)))
    (when process-id
      (sb-posix:kill (- process-id) sb-posix:sigkill)))
  #+win32
  (uiop:terminate-process process :urgent t)
  nil)


;;;; -- OpenBSD --

(defun posix--openbsd-rules (rules)
  "Encode RULES for unveil. Shell redirection needs create permission on /dev/null."
  (let ((redirect-p t))
    (append
     (loop for rule in rules
           for name = (uiop:native-namestring (resolved-filesystem-rule-path rule))
           for path = (if (equal name "/") name (string-right-trim "/" name))
           for access = (resolved-filesystem-rule-access rule)
           when (or (equal path "/dev/null")
                    (and (eq access :deny) (member path '("/" "/dev") :test #'equal)))
             do (setf redirect-p nil)
           append (list (ecase access
                          (:read "rx")
                          (:write "rwxc")
                          (:deny ""))
                        path))
     (when redirect-p (list "rwc" "/dev/null")))))

(defun posix--openbsd-plan (program arguments &key policy cwd environment clear-environment-p)
  "Build a supervised unveil and pledge launch with explicit exec promises."
  (let ((helper  (posix--find-process-group-helper))
        (network (sandbox-policy-network policy))
        (rules   (rules--resolve-rules policy cwd)))
    (unless helper
      (error 'sandbox-unavailable :capability :missing-native-helper
                                  :message "OpenBSD requires the process group helper."))
    (when (eq network :proxy-only)
      (error 'sandbox-unavailable :capability :unsupported-network
                                  :message "OpenBSD cannot restrict connections to proxy ports."))
    (unless rules
      (error 'sandbox-policy-error :message "OpenBSD requires explicit filesystem rules."))
    (make-instance 'sandbox-plan
                   :program helper
                   :arguments
                   (append (list "--openbsd" (string-downcase network))
                           (posix--openbsd-rules rules)
                           (list "--" (uiop:native-namestring program)) arguments)
                   :environment environment
                   :environment-provided-p (or (not (null environment)) clear-environment-p)
                   :working-directory cwd
                   :cleanup-paths nil
                   :termination-scope :process-group)))
