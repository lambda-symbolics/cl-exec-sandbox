(in-package #:cl-exec-sandbox)

;;;; -- Backend Capability Discovery --

(defun sandbox-capabilities ()
  "Return a portable plist describing the current host sandbox backend."
  (let* ((linux-p      (not (null (member :linux *features*))))
         (macos-p      (not (null (member :darwin *features*))))
         (bwrap        (and linux-p (linux--find-bwrap)))
         (seatbelt     (and macos-p (macos--find-sandbox-exec)))
         (appcontainer (and (member :win32 *features*) (windows--find-helper)))
         (openbsd      (and (member :openbsd *features*) (posix--find-process-group-helper)))
         (freebsd      (and (member :freebsd *features*) (freebsd--apply nil)
                            (posix--find-process-group-helper)))
         (netbsd       (and (netbsd--available-p) (posix--find-process-group-helper)))
         (rg           (and (or linux-p macos-p openbsd freebsd) (rules--find-rg)))
         (helper       (and linux-p (linux--find-helper)))
         (backend      (cond
                         (bwrap
                          :bubblewrap)
                         (seatbelt
                          :seatbelt)
                         (openbsd
                          :unveil)
                         (freebsd
                          :freebsd-mac)
                         (netbsd
                          :netbsd-kauth)
                         (appcontainer
                          :appcontainer)
                         (t
                          nil))))
    (list :platform                   (cond
                                        (linux-p
                                         :linux)
                                        (macos-p
                                         :macos)
                                        ((member :openbsd *features*)
                                         :openbsd)
                                        ((member :freebsd *features*)
                                         :freebsd)
                                        ((member :netbsd *features*)
                                         :netbsd)
                                        ((member :win32 *features*)
                                         :windows)
                                        (t
                                         :unknown))
          :backend                    backend
          :available-p                (not (null backend))
          :filesystem-read-write-deny (and (not (null backend)) (not netbsd))
          :filesystem-read-only-host  (and (not (null backend)) (not appcontainer))
          :explicit-filesystem-scopes (and (not (null backend)) (not netbsd))
          :filesystem-deny-globs      (and (not (null backend)) (not (null rg)))
          :nested-overrides           (and (not (null backend)) (not netbsd))
          :process-namespaces         (not (null bwrap))
          :network-enabled            (not (null (or bwrap seatbelt openbsd freebsd netbsd)))
          :network-isolated           (not (null (or (and bwrap helper) seatbelt openbsd freebsd netbsd appcontainer)))
          :network-proxy-only         (or (and (not (null bwrap)) (not (null helper)))
                                          (not (null seatbelt)))
          :seccomp                    (not (null helper)))))

(defun sandbox-supported-p (&optional (capability :available-p))
  "Return true when the host reports CAPABILITY in SANDBOX-CAPABILITIES."
  (not (null (getf (sandbox-capabilities) capability))))

(defstruct (sandbox-capability (:constructor backend--make-capability) (:copier nil))
  "The discovered backend and limits for a filtered run, not a native launch proof."
  (backend nil :type (member nil :bubblewrap :seatbelt :unveil :freebsd-mac :netbsd-kauth :appcontainer) :read-only t)
  (available-p nil :type boolean :read-only t)
  (reason ':unsupported-host :type keyword :read-only t)
  (filesystem-scope nil :type (member nil :policy-rules :workspace-write :explicit-local-paths) :read-only t)
  (network-scope nil :type (member nil :enabled :isolated :proxy-only) :read-only t)
  (process-namespace-p nil :type boolean :read-only t)
  (deny-globs-p nil :type boolean :read-only t))

(defun backend--filtered-diagnostics
    (platform network &key launcher helper glob-scanner compatibility-libraries-p policy)
  "Describe static prerequisites and scope from already discovered host inputs."
  (let* ((backend (case platform
                    (:linux
                     :bubblewrap)
                    (:macos
                     :seatbelt)
                    (:openbsd
                     :unveil)
                    (:freebsd
                     :freebsd-mac)
                    (:netbsd
                     :netbsd-kauth)
                    (:windows
                     :appcontainer)))
         (reason  (cond
                    ((null backend)
                     :unsupported-host)
                    ((and policy (not (eq (sandbox-policy-filesystem-kind policy) ':restricted)))
                     :not-filtered)
                    ((and policy (eq platform :netbsd) (not (netbsd--workspace-p policy)))
                     :unsupported-policy)
                    ((and (member platform '(:openbsd :freebsd :netbsd)) (eq network ':proxy-only))
                     :unsupported-network)
                    ((and (eq platform ':windows) (not (eq network ':isolated)))
                     :unsupported-network)
                    ((and policy (eq platform ':windows))
                     (handler-case (progn (windows--validate-policy policy) nil)
                       (sandbox-unavailable (condition)
                         (sandbox-unavailable-capability condition)))))))
    (setf reason
          (or reason
              (cond
                ((not launcher)
                 (ecase platform
                   (:linux
                    :missing-bubblewrap)
                   (:macos
                    :missing-seatbelt)
                   ((:openbsd :freebsd :netbsd)
                    :missing-native-helper)
                   (:windows
                    :missing-windows-helper)))
                ((and (eq platform ':linux) (not (eq network ':enabled)) (not helper))
                 :missing-native-helper)
                ((and (eq platform ':netbsd) (not helper))
                 :missing-netbsd-kauth)
                ((and (eq platform ':freebsd) (not helper))
                 :missing-freebsd-mac)
                ((and (eq platform ':windows) (not compatibility-libraries-p))
                 :missing-windows-compatibility-libraries)
                ((and policy (not glob-scanner)
                      (find ':glob (sandbox-policy-filesystem-rules policy) :key #'filesystem-rule-kind))
                 :missing-glob-scanner)
                (t
                 :available))))
    (let ((available-p (eq reason ':available)))
      (backend--make-capability
       :backend             (unless (eq reason ':not-filtered) backend)
       :available-p         available-p
       :reason              reason
       :filesystem-scope    (when available-p
                              (case platform
                                (:windows
                                 :explicit-local-paths)
                                (:netbsd
                                 :workspace-write)
                                (otherwise
                                 :policy-rules)))
       :network-scope       (when available-p network)
       :process-namespace-p (and available-p (eq platform ':linux))
       :deny-globs-p        (and available-p (not (null glob-scanner)))))))

(defun sandbox-filtered-capability (&key (network :isolated network-p) policy)
  "Describe filtered backend discovery for NETWORK or the supplied POLICY.
Availability means the required host programs and companion libraries were found
and the requested network mode is supported. The process and glob flags describe backend support,
not the settings of an individual run. Scopes are reported only when available.
Policy paths are not resolved or authorized, and no native launch is attempted."
  (when policy (check-type policy sandbox-policy))
  (when (and policy network-p (not (eq network (sandbox-policy-network policy))))
    (error 'sandbox-policy-error :message "NETWORK disagrees with the supplied POLICY."))
  (when policy (setf network (sandbox-policy-network policy)))
  (check-type network (member :enabled :isolated :proxy-only))
  (cond ((member ':linux *features*)
         (backend--filtered-diagnostics ':linux network
                                        :launcher     (linux--find-bwrap)
                                        :helper       (unless (eq network ':enabled) (linux--find-helper))
                                        :glob-scanner (rules--find-rg)
                                        :policy       policy))
        ((member ':darwin *features*)
         (backend--filtered-diagnostics ':macos network
                                        :launcher     (macos--find-sandbox-exec)
                                        :glob-scanner (rules--find-rg)
                                        :policy       policy))
        ((member ':openbsd *features*)
         (backend--filtered-diagnostics ':openbsd network
                                        :launcher     (posix--find-process-group-helper)
                                        :glob-scanner (rules--find-rg)
                                        :policy       policy))
        ((member ':freebsd *features*)
         (backend--filtered-diagnostics ':freebsd network
                                        :launcher     (posix--find-process-group-helper)
                                        :helper       (freebsd--apply nil)
                                        :glob-scanner (rules--find-rg)
                                        :policy       policy))
        ((member ':netbsd *features*)
         (backend--filtered-diagnostics ':netbsd network
                                        :launcher (posix--find-process-group-helper)
                                        :helper   (netbsd--available-p)
                                        :policy   policy))
        ((member ':win32 *features*)
         (let ((helper (windows--find-helper)))
           (backend--filtered-diagnostics ':windows network
                                          :launcher                  helper
                                          :compatibility-libraries-p (and helper (every #'uiop:file-exists-p
                                                                                       (windows--compatibility-libraries helper)))
                                          :policy                    policy)))
        (t
         (backend--filtered-diagnostics ':unknown network :policy policy))))


;;;; -- Plan Dispatch --

(defun backend--direct-plan
    (program arguments &key cwd environment clear-environment-p)
  "Return a direct plan with process-group supervision on supported hosts."
  (if (posix--process-group-supported-p)
      (posix--process-group-plan program arguments
                                 :cwd                 cwd
                                 :environment         environment
                                 :clear-environment-p clear-environment-p)
      (make-instance 'sandbox-plan
                     :program                program
                     :arguments              arguments
                     :environment            environment
                     :environment-provided-p (or (not (null environment))
                                                 clear-environment-p)
                     :working-directory      cwd
                     :cleanup-paths          nil)))

(defun sandbox-build-plan
    (program arguments
     &key policy working-directory environment clear-environment-p)
  "Build a validated native launch plan for PROGRAM and ARGUMENTS."
  (unless (typep policy 'sandbox-policy)
    (error 'sandbox-policy-error
           :message "SANDBOX-BUILD-PLAN requires a SANDBOX-POLICY."))
  (unless (and (listp arguments) (every #'stringp arguments))
    (error 'sandbox-policy-error
           :message "Command arguments must be a list of strings."))
  (let* ((cwd (policy--absolute-directory
               (or working-directory (uiop:getcwd))
               "The command working directory"))
         (program-path
           (let ((pathname (pathname program)))
             (if (uiop:absolute-pathname-p pathname)
                 pathname
                 (or (loop for directory in (path--directories)
                           for candidate = (find-if #'path--executable-file-p
                                                    (path--executable-candidates
                                                     pathname directory))
                           when candidate
                             return (truename candidate))
                     (error 'sandbox-execution-error
                            :message (format nil "Could not find executable ~A." program)
                            :command (cons program arguments)))))))
    (cond
      ((eq (sandbox-policy-filesystem-kind policy) :external)
       (backend--direct-plan program-path arguments
                             :cwd                 cwd
                             :environment         environment
                             :clear-environment-p clear-environment-p))
      ((and (eq (sandbox-policy-filesystem-kind policy) :unrestricted)
            (eq (sandbox-policy-network policy) :enabled))
       (backend--direct-plan program-path arguments
                             :cwd                 cwd
                             :environment         environment
                             :clear-environment-p clear-environment-p))
      #+(or linux darwin openbsd)
      ((workspace-policy-launcher policy)
       (workspace--plan policy program-path arguments :directory cwd
                                                     :environment environment
                                                     :clear-environment-p clear-environment-p))
      ((member :linux *features*)
       (linux--bubblewrap-plan program-path arguments
                               :policy              policy
                               :cwd                 cwd
                               :environment         environment
                               :clear-environment-p clear-environment-p))
      ((member :darwin *features*)
       (macos--seatbelt-plan program-path arguments
                             :policy              policy
                             :cwd                 cwd
                             :environment         environment
                             :clear-environment-p clear-environment-p))
      ((member :openbsd *features*)
       (posix--openbsd-plan program-path arguments :policy policy :cwd cwd
                            :environment environment :clear-environment-p clear-environment-p))
      ((member :freebsd *features*)
       (freebsd--plan program-path arguments :policy policy :cwd cwd
                      :environment environment :clear-environment-p clear-environment-p))
      ((member :netbsd *features*)
       (netbsd--plan program-path arguments :policy policy :cwd cwd
                     :environment environment :clear-environment-p clear-environment-p))
      ((member :win32 *features*)
       (windows--appcontainer-plan program-path arguments
                                   :policy              policy
                                   :cwd                 cwd
                                   :environment         environment
                                   :clear-environment-p clear-environment-p))
      (t
       (error 'sandbox-unavailable
              :message    "No sandbox backend is available for this operating system."
              :capability :platform-backend)))))
