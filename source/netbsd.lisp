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


;;;; -- Workspace Commands --

(defun netbsd--available-p ()
  "Require the command ABI. The directory-only module rejects reads."
  #-netbsd nil
  #+netbsd
  (sb-alien:with-alien ((version sb-alien:unsigned-char 0)
                        (length  sb-alien:unsigned-long 1))
    (and (zerop (sb-alien:alien-funcall
                 (sb-alien:extern-alien "sysctlbyname"
                                        (function sb-alien:int sb-alien:c-string
                                                  (* sb-alien:unsigned-char) (* sb-alien:unsigned-long)
                                                  sb-alien:system-area-pointer sb-alien:unsigned-long))
                 "security.exec_sandbox" (sb-alien:addr version) (sb-alien:addr length) (sb-sys:int-sap 0) 0))
         (= length 1) (= version 2))))

(defun netbsd--workspace-p (policy)
  "Recognize a readable host with writable workspace and optional temporary roots."
  (let ((rules (sandbox-policy-filesystem-rules policy)))
    (and (eq (sandbox-policy-filesystem-kind policy) :restricted)
         (sandbox-policy-workspace-roots policy)
         (every (lambda (rule)
                  (and (eq (filesystem-rule-kind rule) :special)
                       (not (filesystem-rule-subpath rule))
                       (case (filesystem-rule-path rule)
                         (:root
                          (eq (filesystem-rule-access rule) :read))
                         ((:workspace-roots :tmpdir :slash-tmp)
                          (eq (filesystem-rule-access rule) :write)))))
                rules)
         (find :root rules :key #'filesystem-rule-path)
         (find :workspace-roots rules :key #'filesystem-rule-path)
         t)))

(defclass netbsd-plan (sandbox-plan)
  ((metadata :initarg :metadata :reader netbsd-plan-metadata
             :documentation "Metadata names to reserve before launching the helper.")
   (created  :initform nil :accessor netbsd-plan-created
             :documentation "Names and identities of temporary directories created by this plan."))
  (:documentation "A command with read-only metadata anchors for the NetBSD vnode listener."))

#+netbsd
(defun netbsd--reserve (plan)
  "Occupy absent metadata names so that creation cannot bypass a read-only rule."
  (dolist (name (netbsd-plan-metadata plan))
    (handler-case
        (progn
          (sb-posix:mkdir name #o500)
          (let ((stat (sb-posix:lstat name)))
            (push (list name (sb-posix:stat-dev stat) (sb-posix:stat-ino stat)) (netbsd-plan-created plan))))
      (sb-posix:syscall-error (condition)
        (unless (= (sb-posix:syscall-errno condition) sb-posix:eexist)
          (error 'sandbox-unavailable :capability :netbsd-kauth
                                      :message (format nil "Cannot reserve metadata: ~A" condition)))))))

#+netbsd
(defmethod sandbox-plan-cleanup ((plan netbsd-plan))
  "Remove only the empty reservations this launch created."
  (loop for (name device inode) in (shiftf (netbsd-plan-created plan) nil)
        do (handler-case
               (let ((stat (sb-posix:lstat name)))
                 (when (and (= device (sb-posix:stat-dev stat)) (= inode (sb-posix:stat-ino stat)))
                   (sb-posix:rmdir name)))
             (sb-posix:syscall-error (condition)
               (unless (= (sb-posix:syscall-errno condition) sb-posix:enoent)
                 (warn "Cannot remove metadata reservation: ~A" condition)))))
  nil)

(defun netbsd--plan (program arguments &key policy cwd environment clear-environment-p)
  "Build a supervised command. The helper installs the policy before exec."
  (let ((helper   (posix--find-process-group-helper))
        (network  (sandbox-policy-network policy))
        (writable nil)
        (metadata nil))
    (unless (and helper (netbsd--available-p))
      (error 'sandbox-unavailable :capability :netbsd-kauth
                                  :message "NetBSD requires the process group helper and exec_sandbox ABI 2."))
    (unless (and (netbsd--workspace-p policy) (member network '(:enabled :isolated)))
      (error 'sandbox-unavailable :capability :unsupported-policy
                                  :message "NetBSD supports workspace policies with enabled or isolated networking."))
    (dolist (rule (rules--resolve-rules policy cwd))
      (let* ((path (resolved-filesystem-rule-path rule))
             (name (string-right-trim "/" (uiop:native-namestring path))))
        (unless (and (uiop:absolute-pathname-p path) (not (find #\Nul name))
                     (not (intersection (path--components path) '("." "..") :test #'equal)))
          (error 'sandbox-policy-error :message "NetBSD requires absolute paths without dot components."))
        (cond
          ((eq (resolved-filesystem-rule-access rule) :write)
           (unless (plusp (length name))
             (error 'sandbox-policy-error :message "NetBSD cannot grant writes to the filesystem root."))
           (pushnew name writable :test #'equal))
          ((eq (resolved-filesystem-rule-origin rule) :protected-metadata)
           (pushnew name metadata :test #'equal)))))
    (make-instance 'netbsd-plan
                   :program                helper
                   :arguments              (append (list "--netbsd" (string-downcase network))
                                                   (loop for name in writable collect (concatenate 'string "w" name))
                                                   (loop for name in metadata collect (concatenate 'string "r" name))
                                                   (list "--" (uiop:native-namestring program)) arguments)
                   :metadata               metadata
                   :environment            environment
                   :environment-provided-p (or (not (null environment)) clear-environment-p)
                   :working-directory      cwd
                   :cleanup-paths          nil
                   :termination-scope      :process-group)))
