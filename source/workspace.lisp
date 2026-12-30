(in-package #:cl-exec-sandbox)

;;;; -- Workspace Launches Under Mandatory Protection --

(defstruct workspace-launcher
  "A private connection to a launcher with a fixed mandatory policy."
  program process descriptor)

(defclass workspace-plan (sandbox-plan)
  ((metadata
    :initarg       :metadata
    :reader        workspace-plan-metadata
    :documentation "Read-only metadata paths that may need mount points.")
   (created
    :initform      nil
    :accessor      workspace-plan-created
    :documentation "Mount points that this command created.")
   (launcher
    :initarg       :launcher
    :reader        workspace-plan-launcher
    :documentation "The process that enforces the mandatory policy."))
  (:documentation "A command submitted over a private socket rather than launched directly."))

(defun workspace--socket-pair ()
  "Return the two descriptors of a private Unix stream socket pair."
  (sb-alien:with-alien ((pair (array sb-alien:int 2)))
    (unless (zerop (sb-alien:alien-funcall
                    (sb-alien:extern-alien "socketpair"
                                           (function sb-alien:int sb-alien:int sb-alien:int
                                                     sb-alien:int (* sb-alien:int)))
                    1 1 0 (sb-alien:addr (sb-alien:deref pair 0))))
      (error 'sandbox-unavailable :capability :workspace-launcher
                                  :message "Cannot create a workspace launcher socket."))
    (values (sb-alien:deref pair 0) (sb-alien:deref pair 1))))

(defun close-workspace-launcher (launcher)
  "Close LAUNCHER after its last command. Process exit also closes the socket."
  (when (workspace-launcher-descriptor launcher)
    (sb-posix:close (workspace-launcher-descriptor launcher))
    (setf (workspace-launcher-descriptor launcher) nil)
    (let ((process (workspace-launcher-process launcher)))
      (sb-ext:process-wait process)
      (sb-ext:process-close process)))
  nil)

(defun workspace--start (helper arguments descriptors)
  "Start HELPER with ARGUMENTS and DESCRIPTORS and wait for its readiness byte."
  (multiple-value-bind (client server) (workspace--socket-pair)
    (let ((process nil)
          (ready   nil))
      (unwind-protect
           (progn
             (sb-posix:fcntl client sb-posix:f-setfd 1)
             (with-open-stream (input (sb-sys:make-fd-stream server :input t :element-type '(unsigned-byte 8)))
               (setf server nil
                     process (sb-ext:run-program helper (cons "workspace-server" arguments)
                                                 :input        input
                                                 :output       :stream
                                                 :error        t
                                                 :directory    #P"/"
                                                 :environment  '("PATH=/usr/bin:/bin")
                                                 :preserve-fds descriptors
                                                 :wait         nil)))
             (unless (eql #\W (read-char (sb-ext:process-output process) nil))
               (error 'sandbox-unavailable :capability :workspace-launcher
                                           :message "The workspace launcher failed during startup."))
             (setf ready (make-workspace-launcher :program helper :descriptor client :process process)))
        (unless ready
          (when server (sb-posix:close server))
          (sb-posix:close client)
          (when process
            (sb-ext:process-wait process)
            (sb-ext:process-close process)))))))

(defun prepare-workspace-launcher (directories &key landlock-rights landlock-rules)
  "Prepare a private launcher before applying the same mandatory policy in the caller.
Pass canonical protected DIRECTORIES. On Linux supply the handled LANDLOCK-RIGHTS
and LANDLOCK-RULES as pairs of open descriptors and allowed rights. The caller
owns the descriptors. Return NIL if native tools are absent."
  #-linux (declare (ignore landlock-rights landlock-rules))
  (let ((paths (loop for path in directories
                     collect (string-right-trim "/" (uiop:native-namestring path)))))
    #+linux
    (let ((helper (linux--find-helper))
          (bwrap  (linux--find-bwrap)))
      (when (and helper bwrap)
        (unless (and landlock-rights landlock-rules)
          (error 'sandbox-policy-error :message "Missing mandatory Landlock policy."))
        (workspace--start helper
                          (list* (format nil "~D" landlock-rights)
                                 (uiop:native-namestring bwrap)
                                 (append (loop for (descriptor . rights) in landlock-rules
                                               collect (format nil "~D:~D" descriptor rights))
                                         paths))
                          (mapcar #'first landlock-rules))))
    #-linux
    (let ((helper (posix--find-process-group-helper)))
      (when helper
        (workspace--start helper paths nil)))))

#+linux
(defun workspace--prepare-metadata (plan)
  "Create missing mount points under the caller's mandatory policy, never in the launcher."
  (dolist (path (workspace-plan-metadata plan))
    (handler-case
        (progn
          (sb-posix:mkdir path #o700)
          (push path (workspace-plan-created plan)))
      (sb-posix:syscall-error (condition)
        (unless (= sb-posix:eexist (sb-posix:syscall-errno condition))
          (error condition))))))

#+linux
(defmethod sandbox-plan-cleanup ((plan workspace-plan))
  "Remove only empty directories that this launch created."
  (dolist (path (workspace-plan-created plan))
    (ignore-errors (sb-posix:rmdir path)))
  (setf (workspace-plan-created plan) nil))

(defun workspace--plan (policy program arguments &key directory environment clear-environment-p)
  "Encode the resolved workspace rules before the command in the client request."
  (let ((launcher (workspace-policy-launcher policy))
        (rules    (rules--resolve-rules policy directory)))
    (make-instance 'workspace-plan
                   :launcher               launcher
                   :program                (workspace-launcher-program launcher)
                   :arguments
                   (append #+linux (list (if (sandbox-policy-mount-proc-p policy) "private" "inherit"))
                           (loop for rule in rules
                                 for path = (uiop:native-namestring (resolved-filesystem-rule-path rule))
                                 unless (string= path "/")
                                   append (list (ecase (resolved-filesystem-rule-access rule)
                                                  (:read "read")
                                                  (:write "write"))
                                                (string-right-trim "/" path)))
                           (list "--" (uiop:native-namestring directory) (uiop:native-namestring program))
                           arguments)
                   ;; Do not expose loader variables to the client before confinement.
                   :environment            (loop for entry in (if (or environment clear-environment-p)
                                                                 environment
                                                                 (sb-ext:posix-environ))
                                                 collect (concatenate 'string "WORKSPACE_" entry))
                   :environment-provided-p t
                   :working-directory      directory
                   :cleanup-paths          nil
                   :metadata               (loop for rule in rules
                                                 for path = (resolved-filesystem-rule-path rule)
                                                 when (eq (resolved-filesystem-rule-origin rule)
                                                          :protected-metadata)
                                                   collect (string-right-trim "/" (uiop:native-namestring path))))))

(defun workspace--launch-client (plan arguments)
  "Pass a private descriptor to this client only. Never retry a failed launch directly."
  (let* ((launcher (workspace-plan-launcher plan))
         (socket   (workspace-launcher-descriptor launcher)))
    (unless (and socket (sb-ext:process-alive-p (workspace-launcher-process launcher)))
      (error 'sandbox-unavailable :capability :workspace-launcher
                                  :message "The protected workspace launcher stopped."))
    #+linux (workspace--prepare-metadata plan)
    (let ((copy (sb-posix:fcntl socket sb-posix:f-dupfd 4)))
      (unwind-protect
           (apply #'uiop:launch-program
                  (list* (uiop:native-namestring (sandbox-plan-program plan))
                         "workspace-client" (write-to-string copy :base 10 :radix nil)
                         (sandbox-plan-arguments plan))
                  :preserve-fds (list copy) arguments)
        (sb-posix:close copy)))))
