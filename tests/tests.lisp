(in-package #:cl-exec-sandbox/tests)

(defvar *test-count* 0
  "The number of assertions completed by the current test run.")

(defun test-assert (condition description)
  "Require CONDITION and count it as DESCRIPTION."
  (unless condition
    (error "Test failed: ~A" description))
  (incf *test-count*)
  t)

(defun tests--temporary-root ()
  "Create and return a fresh temporary test directory."
  (let ((root
          (merge-pathnames
           (format nil "cl-exec-sandbox-test-~36R-~36R/"
                   (get-universal-time) (random most-positive-fixnum))
           (uiop:temporary-directory))))
    (ensure-directories-exist root)
    root))

(defun tests--write (path text)
  "Write TEXT to PATH and return PATH."
  (ensure-directories-exist path)
  (with-open-file (stream path
                          :direction         :output
                          :if-does-not-exist :create
                          :if-exists         :supersede)
    (write-string text stream))
  path)

(defun test-executable-file-detection ()
  "Test executable regular files, symlinks and rejected filesystem objects."
  (let* ((root       (tests--temporary-root))
         (executable (merge-pathnames "executable" root))
         (plain      (merge-pathnames "plain" root))
         (link       (merge-pathnames "executable-link" root))
         (dangling   (merge-pathnames "dangling-link" root))
         (missing    (merge-pathnames "missing" root))
         (fifo       (merge-pathnames "fifo" root)))
    (unwind-protect
         (progn
           (tests--write executable "fixture")
           (tests--write plain "fixture")
           (sb-posix:chmod (uiop:native-namestring executable) #o700)
           (sb-posix:chmod (uiop:native-namestring plain) #o600)
           (sb-posix:symlink (uiop:native-namestring executable)
                             (uiop:native-namestring link))
           (sb-posix:symlink (uiop:native-namestring missing)
                             (uiop:native-namestring dangling))
           (sb-posix:mkfifo (uiop:native-namestring fifo) #o700)
           (dolist (case (list (cons executable t)
                              (cons link t)
                              (cons plain nil)
                              (cons root nil)
                              (cons fifo nil)
                              (cons missing nil)
                              (cons dangling nil)))
             (test-assert
              (eq (cl-exec-sandbox::path--executable-file-p (first case))
                  (rest case))
              (format nil "executable file detection for ~A" (first case)))))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist ':ignore)))
  nil)

(defun test-policy-validation ()
  "Test policy presets, malformed rules, and capability discovery."
  (let ((policy
          (workspace-write-sandbox-policy
           :workspace-roots (list (uiop:getcwd)))))
    (test-assert (eq (sandbox-policy-network policy) :isolated)
                 "workspace-write defaults to isolated networking")
    (test-assert (cl-exec-sandbox:sandbox-policy-mount-proc-p policy)
                 "workspace-write defaults to a private procfs")
    (test-assert (= (length (sandbox-policy-filesystem-rules policy)) 4)
                 "workspace-write grants root read, project write, and temp writes")
    (test-assert
     (handler-case
         (progn
           (make-filesystem-rule :kind :glob :path "*.key" :access :read)
           nil)
       (sandbox-policy-error ()
         t))
     "glob rules reject positive access")
    #+linux
    (test-assert (getf (sandbox-capabilities) :filesystem-read-write-deny)
                 "Linux capability discovery finds bubblewrap"))
  nil)

(defun test-bwrap-override ()
  "Test an explicit absolute Bubblewrap path supports packaged installations."
  (let* ((expected (or (probe-file #P"/usr/bin/bwrap")
                       (probe-file #P"/bin/bwrap")))
         (previous (uiop:getenv "CL_EXEC_SANDBOX_BWRAP")))
    (when expected
      (unwind-protect
           (progn
             (sb-posix:setenv "CL_EXEC_SANDBOX_BWRAP"
                              (uiop:native-namestring expected)
                              1)
             (test-assert
              (equal (truename expected)
                     (cl-exec-sandbox::linux--find-bwrap))
              "an explicit absolute Bubblewrap path is honored"))
        (if previous
            (sb-posix:setenv "CL_EXEC_SANDBOX_BWRAP" previous 1)
            (sb-posix:unsetenv "CL_EXEC_SANDBOX_BWRAP")))))
  nil)

(defun test-seatbelt-override ()
  "Test an explicit absolute Seatbelt path supports packaged installations."
  (let* ((expected (or (probe-file #P"/usr/bin/sandbox-exec")
                       (probe-file #P"/bin/sh")))
         (previous (uiop:getenv "CL_EXEC_SANDBOX_SEATBELT")))
    (when expected
      (unwind-protect
           (progn
             (sb-posix:setenv "CL_EXEC_SANDBOX_SEATBELT"
                              (uiop:native-namestring expected)
                              1)
             (test-assert
              (equal (truename expected)
                     (cl-exec-sandbox::macos--find-sandbox-exec))
              "an explicit absolute Seatbelt path is honored"))
        (if previous
            (sb-posix:setenv "CL_EXEC_SANDBOX_SEATBELT" previous 1)
            (sb-posix:unsetenv "CL_EXEC_SANDBOX_SEATBELT")))))
  nil)

(defun tests--seatbelt-profile (policy)
  "Return POLICY translated into a Seatbelt profile for the current directory."
  (cl-exec-sandbox::macos--seatbelt-profile policy (uiop:getcwd)))

(defun tests--before-p (profile earlier later)
  "Return true when EARLIER appears in PROFILE strictly before LATER."
  (let ((earlier-position (search earlier profile))
        (later-position   (search later profile)))
    (and earlier-position
         later-position
         (< earlier-position later-position))))

(defun test-seatbelt-profile-translation ()
  "Test Seatbelt profile translation, rule ordering, and unsupported policies.

Profile text is a pure function of a policy, so these assertions run on any
host. They do not verify that macOS enforces the profile."
  (let ((profile (tests--seatbelt-profile (read-only-sandbox-policy))))
    (test-assert (tests--before-p profile "(version 1)" "(deny default)")
                 "a profile opens by denying every operation")
    (test-assert (search "(allow process*)" profile)
                 "a profile grants the operations a command needs to start")
    (test-assert (search "(allow file-read* (subpath \"/\"))" profile)
                 "a read-only root policy allows reads everywhere")
    (test-assert (search "(deny file-write* (subpath \"/\"))" profile)
                 "a read-only root policy denies writes everywhere")
    (test-assert (tests--before-p profile
                                 "(deny file-write* (subpath \"/\"))"
                                 "(allow file-read* file-write* (subpath \"/dev\"))")
                 "device access survives a read-only root")
    (test-assert (search "(deny network*)" profile)
                 "an isolated policy denies networking"))
  (test-assert (search "(allow network*)"
                       (tests--seatbelt-profile
                        (read-only-sandbox-policy :network :enabled)))
               "an enabled policy allows networking")
  (let ((proxy-profile
          (cl-exec-sandbox::macos--seatbelt-profile
           (read-only-sandbox-policy :network :proxy-only)
           (uiop:getcwd)
           :environment '("HTTP_PROXY=http://127.0.0.1:8080"
                          "HTTPS_PROXY=http://localhost:8443"
                          "ALL_PROXY=http://example.com:9999"))))
    (test-assert (search "(deny network*)" proxy-profile)
                 "a proxy-only Seatbelt profile denies general networking")
    (test-assert (search "(allow network-outbound (remote ip \"localhost:8080\"))" proxy-profile)
                 "a proxy-only Seatbelt profile allows the configured IPv4 loopback proxy port")
    (test-assert (search "(allow network-outbound (remote ip \"localhost:8443\"))" proxy-profile)
                 "a proxy-only Seatbelt profile allows the configured localhost proxy port")
    (test-assert (not (search "9999" proxy-profile))
                 "a proxy-only Seatbelt profile ignores non-loopback proxy ports"))
  (test-assert (search "(allow file-read* file-write* (subpath \"/\"))"
                       (tests--seatbelt-profile
                        (unrestricted-sandbox-policy :network :isolated)))
               "an unrestricted policy allows writes everywhere")
  (let* ((root     (tests--temporary-root))
         (metadata (string-right-trim
                    "/"
                    (uiop:native-namestring (merge-pathnames ".git/" root)))))
    (unwind-protect
         (let ((profile
                 (tests--seatbelt-profile
                  (workspace-write-sandbox-policy
                   :workspace-roots          (list root)
                   :protected-metadata-names '(".git")))))
           (test-assert
            (search (format nil "(allow file-read* file-write* (subpath ~S))"
                            (string-right-trim "/" (uiop:native-namestring root)))
                    profile)
            "a workspace root becomes writable")
           (test-assert (search (format nil "(deny file-write* (subpath ~S))"
                                        metadata)
                                profile)
                        "protected metadata denies writes")
           (test-assert
            (tests--before-p
             profile
             (format nil "(allow file-read* file-write* (subpath ~S))"
                     (string-right-trim "/" (uiop:native-namestring root)))
             (format nil "(deny file-write* (subpath ~S))" metadata))
            "protected metadata is denied after its writable root")
           (test-assert (search "(allow file-read* file-write* (subpath \"/tmp\"))"
                                profile)
                        "a workspace-write policy keeps /tmp writable"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  (let* ((root (tests--temporary-root))
         (file (tests--write (merge-pathnames "token.key" root) "secret")))
    (unwind-protect
         (let ((profile
                 (tests--seatbelt-profile
                  (make-sandbox-policy
                   :workspace-roots (list root)
                   :filesystem-rules
                   (list (make-filesystem-rule :kind   :special
                                               :path   :root
                                               :access :read)
                         (make-filesystem-rule :kind   :path
                                               :path   file
                                               :access :deny))))))
           (test-assert
            (search (format nil "(deny file-read* file-write* (literal ~S))"
                            (uiop:native-namestring file))
                    profile)
            "a rule naming one file uses a literal filter")
           (test-assert
            (not (search (format nil "(subpath ~S)"
                                 (uiop:native-namestring file))
                         profile))
            "a rule naming one file does not widen to a subpath"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  (test-assert (string= (cl-exec-sandbox::macos--quoted-string "a\"b\\c")
                        "\"a\\\"b\\\\c\"")
               "profile strings escape quotes and backslashes")
  nil)

(defun test-read-only-enforcement ()
  "Test a read-only policy permits reads and rejects host writes."
  (let* ((root   (tests--temporary-root))
         (file   (tests--write (merge-pathnames "value.txt" root) "before"))
         (policy (read-only-sandbox-policy)))
    (unwind-protect
         (let ((result
                 (run-sandboxed
                  "/bin/sh"
                  (list "-c"
                        (format nil "cat ~A; printf after > ~A"
                                (uiop:escape-shell-token
                                 (uiop:native-namestring file))
                                (uiop:escape-shell-token
                                 (uiop:native-namestring file))))
                  :policy            policy
                  :working-directory root)))
           (test-assert (not (zerop (sandbox-result-exit-code result)))
                        "read-only execution rejects a write")
           (test-assert (search "before" (sandbox-result-output result))
                        "read-only execution still permits a read")
           (test-assert (string= (uiop:read-file-string file) "before")
                        "the rejected write leaves the host file unchanged"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-workspace-write-enforcement ()
  "Test workspace writes, outside rejection, and protected metadata carve-outs."
  (let* ((root           (tests--temporary-root))
         (outside        (tests--temporary-root))
         (git-directory  (merge-pathnames ".git/" root))
         (git-file       (tests--write (merge-pathnames "config" git-directory) "safe"))
         (workspace-file (merge-pathnames "created.txt" root))
         (outside-file   (merge-pathnames "blocked.txt" outside))
         (policy
           (workspace-write-sandbox-policy :workspace-roots   (list root)
                                           :mount-proc-p      nil
                                           :write-tmpdir-p    nil
                                           :write-slash-tmp-p nil)))
    (unwind-protect
         (let ((result
                 (run-sandboxed
                  "/bin/sh"
                  (list
                   "-c"
                   (format nil
                           "printf yes > ~A; printf no > ~A; printf bad > ~A"
                           (uiop:escape-shell-token
                            (uiop:native-namestring workspace-file))
                           (uiop:escape-shell-token
                            (uiop:native-namestring outside-file))
                           (uiop:escape-shell-token
                            (uiop:native-namestring git-file))))
                  :policy            policy
                  :working-directory root)))
           #+linux
           (let ((plan (cl-exec-sandbox:sandbox-build-plan
                        "/bin/sh" nil :policy policy :working-directory root)))
             (unwind-protect
                  (let ((arguments (cl-exec-sandbox:sandbox-plan-arguments plan)))
                    (test-assert (and (member "--unshare-pid" arguments :test #'string=)
                                      (not (member "--proc" arguments :test #'string=)))
                                 "inheriting procfs only skips the private mount"))
               (cl-exec-sandbox:sandbox-plan-cleanup plan)))
           (test-assert (probe-file workspace-file)
                        "workspace-write publishes a file below the project root")
           (test-assert (not (probe-file outside-file))
                        "workspace-write rejects a file outside the project root")
           (test-assert (string= (uiop:read-file-string git-file) "safe")
                        "protected metadata remains read-only")
           (test-assert (not (zerop (sandbox-result-exit-code result)))
                        "a rejected write is visible in the command status"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)
      (uiop:delete-directory-tree outside :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-missing-protected-metadata ()
  "Test a missing protected metadata path cannot be created or left behind."
  (let* ((root     (tests--temporary-root))
         (metadata (merge-pathnames ".agents/" root))
         (policy
           (workspace-write-sandbox-policy :workspace-roots   (list root)
                                           :write-tmpdir-p    nil
                                           :write-slash-tmp-p nil)))
    (unwind-protect
         (let ((result
                 (run-sandboxed "/bin/sh" '("-c" "mkdir .agents")
                                :policy            policy
                                :working-directory root)))
           (test-assert (not (zerop (sandbox-result-exit-code result)))
                        "missing protected metadata rejects creation")
           (test-assert (not (probe-file metadata))
                        "synthetic metadata target is removed after execution"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-deny-and-nested-override ()
  "Test deny masks and a more-specific writable child below a denied parent."
  (let* ((root    (tests--temporary-root))
         (blocked (merge-pathnames "blocked/" root))
         (allowed (merge-pathnames "allowed/" blocked))
         (secret  (tests--write (merge-pathnames "secret.txt" blocked) "secret"))
         (output  (merge-pathnames "new.txt" allowed)))
    (ensure-directories-exist output)
    (let ((policy
            (make-sandbox-policy
             :workspace-roots (list root)
             :filesystem-rules
             (list
              (make-filesystem-rule :kind :special :path :root :access :read)
              (make-filesystem-rule :kind :path :path root :access :write)
              (make-filesystem-rule :kind :path :path blocked :access :deny)
              (make-filesystem-rule :kind :path :path allowed :access :write)))))
      (unwind-protect
           (let ((result
                   (run-sandboxed
                    "/bin/sh"
                    (list "-c"
                          (format nil "cat ~A 2>/dev/null || true; printf ok > ~A"
                                  (uiop:escape-shell-token
                                   (uiop:native-namestring secret))
                                  (uiop:escape-shell-token
                                   (uiop:native-namestring output))))
                    :policy            policy
                    :working-directory root)))
             (test-assert (not (search "secret" (sandbox-result-output result)))
                          "an exact deny masks readable content")
             (test-assert (string= (uiop:read-file-string output) "ok")
                          "a narrower write rule reopens a denied parent"))
        (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore))))
  nil)

(defun test-deny-glob ()
  "Test a deny glob masks matching files without masking other project files."
  (let* ((root   (tests--temporary-root))
         (secret (tests--write (merge-pathnames "private.key" root) "secret"))
         (public (tests--write (merge-pathnames "public.txt" root) "public"))
         (policy
           (make-sandbox-policy
            :workspace-roots (list root)
            :filesystem-rules
            (list
             (make-filesystem-rule :kind :special :path :root :access :read)
             (make-filesystem-rule :kind :path :path root :access :write)
             (make-filesystem-rule :kind :glob :path "*.key" :access :deny)))))
    (unwind-protect
         (let ((result
                 (run-sandboxed
                  "/bin/sh"
                  (list "-c"
                        (format nil "cat ~A 2>/dev/null || true; cat ~A"
                                (uiop:escape-shell-token
                                 (uiop:native-namestring secret))
                                (uiop:escape-shell-token
                                 (uiop:native-namestring public))))
                  :policy            policy
                  :working-directory root)))
           (test-assert (string= (sandbox-result-output result) "public")
                        "deny glob hides only matching content"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-unrestricted-filesystem-with-isolated-network ()
  "Test network isolation does not accidentally narrow an unrestricted filesystem."
  (let* ((root   (tests--temporary-root))
         (output (merge-pathnames "created.txt" root))
         (result
           (run-sandboxed
            "/bin/sh"
            (list "-c"
                  (format nil "printf ok > ~A"
                          (uiop:escape-shell-token
                           (uiop:native-namestring output))))
            :policy (unrestricted-sandbox-policy :network :isolated))))
    (unwind-protect
         (progn
           (test-assert (zerop (sandbox-result-exit-code result))
                        "unrestricted filesystem command succeeds")
           (test-assert (string= (uiop:read-file-string output) "ok")
                        "unrestricted filesystem stays writable"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-external-execution-context ()
  "Test direct execution honors its working directory and explicit environment."
  (let* ((root (tests--temporary-root))
         (result
           (run-sandboxed
            "/bin/sh" '("-c" "printf '%s|%s|%s' \"$PWD\" \"$VALUE\" \"$Value\"")
            :policy            (external-sandbox-policy)
            :working-directory root
            :environment       '("VALUE=present" "Value=case=sensitive"))))
    (unwind-protect
         (test-assert
          (string= (sandbox-result-output result)
                   (format nil "~A|present|case=sensitive"
                           (string-right-trim
                            "/"
                            (uiop:native-namestring root))))
          "direct execution applies working directory and environment")
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-external-execution-without-process-group-helper ()
  "Test full-access execution falls back when process-group supervision is absent."
  (let ((previous (uiop:getenv "CL_EXEC_SANDBOX_PROCESS_GROUP_HELPER")))
    (unwind-protect
         (progn
           (sb-posix:setenv "CL_EXEC_SANDBOX_PROCESS_GROUP_HELPER"
                            "/nonexistent/cl-exec-sandbox-process-group"
                            1)
           (let ((result
                   (run-sandboxed "/bin/sh" '("-c" "printf fallback")
                                  :policy (external-sandbox-policy))))
             (test-assert (zerop (sandbox-result-exit-code result))
                          "full-access execution succeeds without the helper")
             (test-assert (string= (sandbox-result-output result) "fallback")
                          "full-access execution captures output without the helper")))
      (if previous
          (sb-posix:setenv "CL_EXEC_SANDBOX_PROCESS_GROUP_HELPER" previous 1)
          (sb-posix:unsetenv "CL_EXEC_SANDBOX_PROCESS_GROUP_HELPER"))))
  nil)

(defun test-process-group-platform-support ()
  "Test direct supervision covers every supported POSIX release target."
  (dolist (feature '(:linux :darwin :freebsd :netbsd :openbsd))
    (let ((*features* (list feature)))
      (test-assert
       (cl-exec-sandbox::posix--process-group-supported-p)
       (format nil "~A enables process-group supervision" feature))))
  (let ((*features* '(:windows)))
    (test-assert
     (not (cl-exec-sandbox::posix--process-group-supported-p))
     "Windows does not claim POSIX process-group supervision"))
  nil)

(defun test-native-cleanup-condition-contract ()
  "Test deadline expiry reports the native cleanup owner without false success."
  (let ((condition nil))
    (handler-case
        (run-sandboxed "/bin/sh" '("-c" "sleep 2")
                       :policy              (read-only-sandbox-policy)
                       :timeout             0.01
                       :termination-timeout 0.001)
      (sandbox-process-cleanup-error (caught)
        (setf condition caught)))
    (test-assert condition "cleanup deadline signals a typed condition")
    (when condition
      (test-assert (sandbox-process-cleanup-error-process condition)
                   "cleanup condition exposes the native process")
      (test-assert (sandbox-process-cleanup-error-alive-p condition)
                   "cleanup condition does not claim an unobserved stop")
      (test-assert (plusp (sandbox-process-cleanup-error-termination-timeout condition))
                   "cleanup condition exposes a positive configured deadline")
      (let ((thread (sandbox-process-cleanup-error-cleanup-thread condition)))
        (test-assert thread "cleanup condition exposes its cleanup owner")
        (when thread
          (sb-thread:join-thread thread :timeout 3 :default nil)))))
  nil)

(defun test-timeout ()
  "Test deadline supervision terminates a sandbox process."
  (let ((result
          (run-sandboxed "/bin/sh" '("-c" "sleep 5")
                         :policy  (read-only-sandbox-policy)
                         :timeout 0.05)))
    (test-assert (sandbox-result-timed-out-p result)
                 "a command exceeding its deadline is marked timed out")
    (test-assert (< (sandbox-result-real-seconds result) 2)
                 "deadline supervision returns promptly"))
  nil)

(defun test-direct-timeout-descendant-cleanup ()
  "Test direct timeout kills a background descendant process."
  (let* ((root     (tests--temporary-root))
         (finished (merge-pathnames "finished" root))
         (result
           (run-sandboxed
            "/bin/sh"
            (list
             "-c"
             (format nil
                     "(sleep 0.3; printf finished > ~A) & wait"
                     (uiop:escape-shell-token
                      (uiop:native-namestring finished))))
            :policy  (unrestricted-sandbox-policy)
            :timeout 0.05)))
    (unwind-protect
         (progn
           (sleep 0.5)
           (test-assert (sandbox-result-timed-out-p result)
                        "a direct command exceeding its deadline is marked timed out")
           (test-assert (not (probe-file finished))
                        "a background descendant cannot survive direct timeout"))
      (uiop:delete-directory-tree root :validate          t
                                       :if-does-not-exist :ignore)))
  nil)

(defun test-interrupted-execution-cleanup ()
  "Test a nonlocal exit terminates and reaps the launched process."
  (let* ((root          (tests--temporary-root))
         (started       (merge-pathnames "started" root))
         (finished      (merge-pathnames "finished" root))
         (thread        nil)
         (interrupted-p nil))
    (unwind-protect
         (progn
           (setf thread
                 (sb-thread:make-thread
                  (lambda ()
                    (handler-case
                        (run-sandboxed
                         "/bin/sh"
                         (list
                          "-c"
                          (format nil
                                  "printf started > ~A; (sleep 1; printf finished > ~A) & wait"
                                  (uiop:escape-shell-token
                                   (uiop:native-namestring started))
                                  (uiop:escape-shell-token
                                   (uiop:native-namestring finished))))
                         :policy (unrestricted-sandbox-policy))
                      (serious-condition ()
                        (setf interrupted-p t))))
                  :name "cl-exec-sandbox interruption test"))
           (test-assert
            (loop repeat 200
                  when (probe-file started)
                    return t
                  do (sleep 0.01)
                  finally (return nil))
            "the interrupted command starts before cancellation")
           (sb-thread:interrupt-thread
            thread
            (lambda ()
              (error "Interrupt sandbox execution for cleanup testing.")))
           (sb-thread:join-thread thread)
           (setf thread nil)
           (test-assert interrupted-p
                        "the caller observes its nonlocal execution exit")
           (sleep 1.2)
           (test-assert (not (probe-file finished))
                        "the interrupted command cannot continue after cleanup"))
      (when (and thread (sb-thread:thread-alive-p thread))
        (ignore-errors
          (sb-thread:interrupt-thread
           thread
           (lambda ()
             (error "Stop interrupted execution test cleanup."))))
        (ignore-errors (sb-thread:join-thread thread :default nil)))
      (uiop:delete-directory-tree root :validate          t
                                       :if-does-not-exist :ignore)))
  nil)

(defun test-interrupted-launch-ownership ()
  "Test cancellation cannot outrun ownership of a newly launched process."
  (let* ((root           (tests--temporary-root))
         (finished       (merge-pathnames "finished" root))
         (launch-entered (sb-thread:make-semaphore))
         (launch-release (sb-thread:make-semaphore))
         (launch-function
           (symbol-function 'cl-exec-sandbox::execute--launch-plan))
         (thread         nil)
         (interrupted-p  nil))
    (unwind-protect
         (progn
           (setf (symbol-function 'cl-exec-sandbox::execute--launch-plan)
                 (lambda (&rest arguments)
                   (let ((process (apply launch-function arguments)))
                     (sb-thread:signal-semaphore launch-entered)
                     (sb-thread:wait-on-semaphore launch-release)
                     process)))
           (setf thread
                 (sb-thread:make-thread
                  (lambda ()
                    (handler-case
                        (run-sandboxed
                         "/bin/sh"
                         (list
                          "-c"
                          (format nil
                                  "sleep 0.2; printf finished > ~A"
                                  (uiop:escape-shell-token
                                   (uiop:native-namestring finished))))
                         :policy (external-sandbox-policy))
                      (serious-condition ()
                        (setf interrupted-p t))))
                  :name "cl-exec-sandbox launch ownership test"))
           (test-assert
            (sb-thread:wait-on-semaphore launch-entered :timeout 2)
            "the ownership test pauses after the process launch")
           (sb-thread:interrupt-thread
            thread
            (lambda ()
              (error "Interrupt the process ownership handoff.")))
           (sb-thread:signal-semaphore launch-release)
           (sb-thread:join-thread thread)
           (setf thread nil)
           (test-assert interrupted-p
                        "the launch ownership interruption reaches its caller")
           (sleep 0.4)
           (test-assert
            (not (probe-file finished))
            "an interrupted ownership handoff still terminates the process"))
      (setf (symbol-function 'cl-exec-sandbox::execute--launch-plan)
            launch-function)
      (sb-thread:signal-semaphore launch-release)
      (when (and thread (sb-thread:thread-alive-p thread))
        (ignore-errors
          (sb-thread:interrupt-thread
           thread
           (lambda ()
             (error "Stop launch ownership test cleanup."))))
        (ignore-errors (sb-thread:join-thread thread :default nil)))
      (uiop:delete-directory-tree root :validate          t
                                       :if-does-not-exist :ignore)))
  nil)

(defun test-merged-output ()
  "Test callers can retain the original ordering of standard output and error."
  (let ((result
          (run-sandboxed
           "/bin/sh"
           '("-c" "printf one; printf two >&2; printf three")
           :policy         (read-only-sandbox-policy)
           :merge-output-p t)))
    (test-assert (string= (sandbox-result-output result) "onetwothree")
                 "merged command output preserves stream write order")
    (test-assert (string= (sandbox-result-error-output result) "")
                 "merged command output leaves no duplicate error stream"))
  nil)

(defun test-output-capture-limits ()
  "Test bounded output capture and explicit truncation metadata."
  (let ((exact
          (run-sandboxed "/bin/sh" '("-c" "printf 12345; printf abc >&2")
                         :policy             (read-only-sandbox-policy)
                         :output-limit       5
                         :error-output-limit 3))
        (truncated
          (run-sandboxed "/bin/sh" '("-c" "printf 123456; printf abcd >&2")
                         :policy             (read-only-sandbox-policy)
                         :output-limit       5
                         :error-output-limit 3))
        (merged
          (run-sandboxed "/bin/sh" '("-c" "printf one; printf two >&2")
                         :policy             (read-only-sandbox-policy)
                         :merge-output-p     t
                         :output-limit       4
                         :error-output-limit 4))
        (zero
          (run-sandboxed "/bin/sh" '("-c" "printf x")
                         :policy       (read-only-sandbox-policy)
                         :output-limit 0))
        (large
          (run-sandboxed
           "/bin/sh"
           '("-c" "head -c 16777216 /dev/zero | tr '\\000' x")
           :policy       (read-only-sandbox-policy)
           :output-limit 1024)))
    (test-assert (string= (sandbox-result-output exact) "12345")
                 "an exactly full standard output is retained")
    (test-assert (not (sandbox-result-output-truncated-p exact))
                 "an exactly full standard output is not marked truncated")
    (test-assert (string= (sandbox-result-error-output exact) "abc")
                 "an exactly full standard error is retained")
    (test-assert (not (sandbox-result-error-output-truncated-p exact))
                 "an exactly full standard error is not marked truncated")
    (test-assert (string= (sandbox-result-output truncated) "12345")
                 "standard output is capped at its configured limit")
    (test-assert (sandbox-result-output-truncated-p truncated)
                 "capped standard output is marked truncated")
    (test-assert (string= (sandbox-result-error-output truncated) "abc")
                 "standard error is capped independently")
    (test-assert (sandbox-result-error-output-truncated-p truncated)
                 "capped standard error is marked truncated")
    (test-assert (string= (sandbox-result-output merged) "onet")
                 "merged output uses the standard output limit")
    (test-assert (sandbox-result-output-truncated-p merged)
                 "capped merged output is marked truncated")
    (test-assert (string= (sandbox-result-error-output merged) "")
                 "merged output leaves standard error empty")
    (test-assert (not (sandbox-result-error-output-truncated-p merged))
                 "empty merged standard error is not marked truncated")
    (test-assert (string= (sandbox-result-output zero) "")
                 "a zero output limit captures no characters")
    (test-assert (sandbox-result-output-truncated-p zero)
                 "a zero output limit detects available output")
    (test-assert (= (length (sandbox-result-output large)) 1024)
                 "large command output remains bounded")
    (test-assert (sandbox-result-output-truncated-p large)
                 "large command output reports truncation")
    (test-assert
     (handler-case
         (progn
           (run-sandboxed "/bin/true" nil
                          :policy       (read-only-sandbox-policy)
                          :output-limit -1)
           nil)
       (sandbox-policy-error ()
         t))
     "negative output limits are rejected"))
  nil)

#+freebsd
(defun test-freebsd-network ()
  "Test that an enabled inner launch cannot reopen isolated TCP or Unix sockets."
  (let* ((root   (tests--temporary-root))
         (name   (uiop:native-namestring (merge-pathnames "socket" root)))
         (inet   (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
         (local  (make-instance 'sb-bsd-sockets:local-socket :type :stream))
         (helper (cl-exec-sandbox::posix--find-process-group-helper)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-bind inet #(127 0 0 1) 0)
           (sb-bsd-sockets:socket-bind local name)
           (dolist (listener (list inet local))
             (sb-bsd-sockets:socket-listen listener 1)
             (setf (sb-bsd-sockets:non-blocking-mode listener) t)
             (let ((args (if (eq listener local)
                             (list "-U" name)
                             (list "-n" "127.0.0.1" (write-to-string (nth-value 1 (sb-bsd-sockets:socket-name inet)))))))
               (dolist (mode '(:isolated :enabled))
                 (let* ((policy (workspace-write-sandbox-policy :workspace-roots (list root) :network mode))
                        (result (run-sandboxed helper
                                               (append '("--freebsd" "enabled" "w/" "--" "/usr/bin/nc" "-z") args)
                                               :policy policy))
                        ;; FreeBSD nc exits with 1 even after a successful Unix connection.
                        (client (sb-bsd-sockets:socket-accept listener)))
                   (when client (sb-bsd-sockets:socket-close client))
                   (test-assert (and (member (sandbox-result-exit-code result) '(0 1))
                                     (eq (not (null client)) (eq mode :enabled)))
                                (format nil "~A network access after exec: ~S" mode args)))))))
      (sb-bsd-sockets:socket-close local)
      (sb-bsd-sockets:socket-close inet)
      (uiop:delete-directory-tree root :validate t :if-does-not-exist :ignore)))
  nil)

(defun test-isolated-network-seccomp ()
  "Test restricted networking denies Internet socket creation with seccomp."
  (let ((result
          (run-sandboxed
           "/bin/bash"
           '("-c" "export LC_ALL=C; exec 3<>/dev/tcp/127.0.0.1/1")
           :policy (read-only-sandbox-policy))))
    (test-assert (not (zerop (sandbox-result-exit-code result)))
                 "isolated networking rejects an Internet socket")
    (test-assert (search "Operation not permitted"
                         (sandbox-result-error-output result)
                         :test #'char-equal)
                 "isolated networking reports a seccomp denial"))
  nil)

(defun tests--start-proxy-server ()
  "Return a one-shot loopback proxy test socket, thread, and allocated port."
  (let ((listener
          (make-instance 'sb-bsd-sockets:inet-socket
                         :type     :stream
                         :protocol :tcp)))
    (sb-bsd-sockets:socket-bind listener #(127 0 0 1) 0)
    (sb-bsd-sockets:socket-listen listener 1)
    (let ((port (nth-value 1 (sb-bsd-sockets:socket-name listener))))
      (values
       listener
       (sb-thread:make-thread
        (lambda ()
          (let* ((client (sb-bsd-sockets:socket-accept listener))
                 (stream
                   (sb-bsd-sockets:socket-make-stream
                    client
                    :input           t
                    :output          t
                    :element-type    'character
                    :external-format :utf-8
                    :buffering       :none)))
            (unwind-protect
                 (progn
                   (write-string "pong" stream)
                   (finish-output stream))
              (close stream))))
        :name "cl-exec-sandbox proxy test server")
       port))))

(defun test-managed-proxy-network ()
  "Test proxy-only networking reaches a loopback proxy and rewrites its URL."
  (multiple-value-bind (server thread port)
      (tests--start-proxy-server)
    (unwind-protect
         (let ((result
                 (run-sandboxed
                  "/bin/bash"
                  '("-c"
                    "port=${HTTP_PROXY##*:}; exec 3<>/dev/tcp/127.0.0.1/$port; IFS= read -r -n 4 reply <&3; printf %s \"$reply\"")
                  :policy  (read-only-sandbox-policy :network :proxy-only)
                  :environment
                  (list (format nil "HTTP_PROXY=http://127.0.0.1:~D" port))
                  :timeout 3)))
           (test-assert (zerop (sandbox-result-exit-code result))
                        (format nil "proxy-only command completes through the managed bridge: ~D; ~A"
                                (sandbox-result-exit-code result)
                                (sandbox-result-error-output result)))
           (test-assert (string= (sandbox-result-output result) "pong")
                        "managed proxy bridge carries bidirectional bytes"))
         (multiple-value-bind (other-server other-thread other-port)
             (tests--start-proxy-server)
           (unwind-protect
                (let ((denied
                        (run-sandboxed
                         "/bin/bash"
                         (list "-c"
                               (format nil "exec 3<>/dev/tcp/127.0.0.1/~D" other-port))
                         :policy      (read-only-sandbox-policy :network :proxy-only)
                         :environment (list (format nil "HTTP_PROXY=http://127.0.0.1:~D" port))
                         :timeout     3)))
                  (test-assert (not (zerop (sandbox-result-exit-code denied)))
                               "proxy-only blocks connections to ungranted loopback ports"))
             (sb-bsd-sockets:socket-close other-server)
             (when (sb-thread:thread-alive-p other-thread)
               (sb-thread:terminate-thread other-thread))
             (sb-thread:join-thread other-thread :default nil)))
      (sb-bsd-sockets:socket-close server)
      (when (sb-thread:thread-alive-p thread)
        (sb-thread:terminate-thread thread))
      (sb-thread:join-thread thread :default nil)))
  nil)

(defun test-windows-local-paths ()
  "Accept extended local drive paths without admitting device or UNC namespaces."
  (dolist (text '("C:\\work\\project\\" "\\\\?\\C:\\work\\project\\"))
    (test-assert
     (string= "C:\\work\\project\\"
              (cl-exec-sandbox::windows--validate-path
               (uiop:parse-native-namestring text)))
     "local drive spellings yield the same helper path"))
  (dolist (text '("C:\\" "\\\\?\\UNC\\server\\share\\"
                  "\\\\?\\GLOBALROOT\\Device\\Null" "\\\\.\\C:\\work\\"
                  "C:\\work\\file:stream"))
    (test-assert
     (handler-case
         (progn
           (cl-exec-sandbox::windows--validate-path (uiop:parse-native-namestring text))
           nil)
       (sandbox-unavailable () t))
     "non-local or aliased paths are rejected")))

(defun test-cleanup-thread-creation-fallback ()
  "Retain retryable native ownership when worker creation or capture cleanup fails."
  (dolist (failure '(nil :finish :render :callback))
    (let* ((start-name     'cl-exec-sandbox::execute--cleanup-process-in-background)
           (cleanup-name   'cl-exec-sandbox::execute--cleanup-process)
           (finish-name    'cl-exec-sandbox::capture--finish)
           (render-name    'cl-exec-sandbox::execute--render-capture)
           (originals      (mapcar (lambda (name) (cons name (symbol-function name)))
                                   (list start-name cleanup-name finish-name render-name)))
           (cleanup-calls  0)
           (callback-calls 0)
           (result         nil)
           (condition      nil))
      (unwind-protect
           (progn
             (unwind-protect
                  (progn
                    (setf (symbol-function start-name)
                          (lambda (&rest arguments)
                            (declare (ignore arguments))
                            (error "Synthetic cleanup worker creation failure."))
                          (symbol-function cleanup-name)
                          (lambda (&rest arguments)
                            (declare (ignore arguments))
                            (incf cleanup-calls)
                            (error "Native cleanup must not run on the caller.")))
                    (when (member failure '(:finish :render))
                      (setf (symbol-function (if (eq failure ':finish) finish-name render-name))
                            (lambda (&rest arguments)
                              (declare (ignore arguments))
                              (error "Synthetic capture cleanup failure."))))
                    (handler-case
                        (run-sandboxed "/bin/sh" '("-c" "sleep 1")
                                       :policy              (read-only-sandbox-policy)
                                       :timeout             0.01
                                       :termination-timeout 0.01
                                       :capture-function
                                       (lambda (metadata)
                                         (setf result metadata)
                                         (incf callback-calls)
                                         (when (eq failure ':callback)
                                           (error "Synthetic capture callback failure."))))
                      (sandbox-process-cleanup-error (caught) (setf condition caught))))
               (dolist (original originals)
                 (setf (symbol-function (first original)) (rest original))))
             (test-assert condition "worker creation failure returns explicit native ownership")
             (test-assert (zerop cleanup-calls) "the caller never enters native cleanup")
             (test-assert (= 1 callback-calls) "independent capture finalization invokes its callback once")
             (test-assert (sandbox-result-timed-out-p result) "capture metadata records the timeout")
             (test-assert (eq result (sandbox-execution-error-result condition))
                          "cleanup ownership includes final capture metadata")
             (test-assert (= (case failure ((:finish :render)
                                            2)
                                           (:callback
                                            1)
                                           (otherwise
                                            0))
                             (length (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-errors condition)))
                          "secondary cleanup failures do not replace native ownership")
             (dolist (capture (list (sandbox-result-output-capture result)
                                    (sandbox-result-error-capture result)))
               (test-assert (not (probe-file (sandbox-capture-path capture)))
                            "transient captures are deleted despite cleanup failures"))
             (unless failure
               (let ((original-start (symbol-function start-name))
                     (starts         0)
                     (interrupted    nil)
                     (target         sb-thread:*current-thread*)
                     (queued         (sb-thread:make-semaphore :count 0)))
                 (unwind-protect
                      (progn
                        (setf (symbol-function start-name)
                              (lambda (&rest arguments)
                                (incf starts)
                                (let* ((owner (apply original-start arguments))
                                       (interrupter
                                         (sb-thread:make-thread
                                          (lambda ()
                                            (sb-thread:interrupt-thread
                                             target (lambda () (error "Synthetic retry interruption.")))
                                            (sb-thread:signal-semaphore queued)))))
                                  (sb-thread:wait-on-semaphore queued)
                                  (sb-thread:join-thread interrupter :timeout 1 :default nil)
                                  owner)))
                        (handler-case
                            (funcall (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-retry condition))
                          (error () (setf interrupted t)))
                        (test-assert interrupted "retry publication defers asynchronous interruption")
                        (funcall (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-retry condition))
                        (test-assert (= 1 starts) "an interrupted retry does not create another owner"))
                   (setf (symbol-function start-name) original-start))))
             (let* ((retry (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-retry condition))
                    (owner (funcall retry)))
               (test-assert (eq owner (funcall retry)) "cleanup retries reuse one owner")
               (test-assert (eq owner (sandbox-process-cleanup-error-cleanup-thread condition))
                            "the cleanup condition exposes the retry owner")
               (test-assert (sb-thread:join-thread owner :timeout 5 :default nil)
                            "the retry owner completes native reaping")))
        (when condition
          (let ((owner (funcall (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-retry condition))))
            (sb-thread:join-thread owner :timeout 5 :default nil))))))
  nil)

(defun test-cleanup-probe-failure ()
  "A filesystem probe error cannot replace transferred cleanup ownership."
  (let ((original (symbol-function 'probe-file)))
    (sb-ext:without-package-locks
      (unwind-protect
           (progn
             (setf (symbol-function 'probe-file)
                   (lambda (path) (error 'file-error :pathname path)))
             (test-assert (null (cl-exec-sandbox::execute--safe-delete #P"absent-capture"))
                          "transient deletion contains filesystem observation failure"))
        (setf (symbol-function 'probe-file) original))))
  nil)

(defun test-unfinished-capture-ownership ()
  "Transfer surviving reader threads and captures even after normal process exit."
  (let ((original    (symbol-function 'cl-exec-sandbox::capture--drain))
        (gate        (sb-thread:make-semaphore :count 0))
        (reader-lock (sb-thread:make-mutex :name "capture ownership test"))
        (readers     nil)
        (streams     nil)
        (condition   nil))
    (unwind-protect
         (progn
           (setf (symbol-function 'cl-exec-sandbox::capture--drain)
                 (lambda (stream capture limit)
                   (unwind-protect
                        (progn
                          (sb-sys:without-interrupts
                            (sb-thread:with-mutex (reader-lock)
                              (push sb-thread:*current-thread* readers)
                              (push stream streams))
                            (sb-thread:wait-on-semaphore gate))
                          (funcall original stream capture limit))
                     (close stream))))
           (handler-case
               (run-sandboxed "/bin/sh" '("-c" "printf ready")
                              :policy (read-only-sandbox-policy))
             (sandbox-process-cleanup-error (caught) (setf condition caught)))
           (test-assert condition "normal exit reports surviving capture ownership")
           (test-assert (not (sandbox-process-cleanup-error-alive-p condition))
                        "capture ownership does not report an unreaped native process")
           (test-assert (= 2 (length (cl-exec-sandbox:sandbox-process-cleanup-error-cleanup-readers condition)))
                        "both surviving reader threads are inspectable")
           (test-assert (every #'open-stream-p streams)
                        "live reader owners retain their native pipes")
           (let ((result (sandbox-execution-error-result condition)))
             (test-assert (eq ':exited (sandbox-result-status result))
                          "capture cleanup failure preserves process completion")
             (dolist (capture (list (sandbox-result-output-capture result)
                                    (sandbox-result-error-capture result)))
               (test-assert (and (sandbox-capture-retained-p capture)
                                 (probe-file (sandbox-capture-path capture)))
                            "unfinished readers transfer capture file ownership")
               (test-assert (not (sandbox-capture-complete-p capture))
                            "a live capture is not marked complete"))))
      (setf (symbol-function 'cl-exec-sandbox::capture--drain) original)
      (sb-thread:signal-semaphore gate 2)
      (dolist (reader readers)
        (sb-thread:join-thread reader :timeout 5 :default nil))
      (when condition
        (test-assert (eq ':settled
                         (cl-exec-sandbox:sandbox-cleanup-wait
                          (cl-exec-sandbox:sandbox-process-cleanup-error-owner condition) :timeout 5))
                     "released native pipe drains provide positive settlement"))
      (when condition
        (let ((result (sandbox-execution-error-result condition)))
          (dolist (capture (list (sandbox-result-output-capture result)
                                 (sandbox-result-error-capture result)))
            (delete-file (sandbox-capture-path capture)))))))
  nil)

(defun test-filtered-capability-diagnostics ()
  "Classify host prerequisites and scopes without launching platform backends."
  (dolist (row '((:linux :isolated nil nil nil :bubblewrap :missing-bubblewrap nil)
                 (:linux :isolated t nil nil :bubblewrap :missing-native-helper nil)
                 (:linux :isolated t t nil :bubblewrap :available :policy-rules)
                 (:linux :proxy-only t nil nil :bubblewrap :missing-native-helper nil)
                 (:linux :enabled t nil nil :bubblewrap :available :policy-rules)
                 (:macos :isolated nil nil nil :seatbelt :missing-seatbelt nil)
                 (:macos :isolated t nil nil :seatbelt :available :policy-rules)
                 (:macos :proxy-only t nil nil :seatbelt :available :policy-rules)
                 (:freebsd :isolated nil nil nil :freebsd-mac :missing-native-helper nil)
                 (:freebsd :isolated t nil nil :freebsd-mac :missing-freebsd-mac nil)
                 (:freebsd :isolated t t nil :freebsd-mac :available :policy-rules)
                 (:freebsd :enabled t t nil :freebsd-mac :available :policy-rules)
                 (:freebsd :proxy-only t t nil :freebsd-mac :unsupported-network nil)
                 (:windows :isolated nil nil nil :appcontainer :missing-windows-helper nil)
                 (:windows :isolated t nil nil :appcontainer :missing-windows-compatibility-libraries nil)
                 (:windows :isolated t nil t :appcontainer :available :explicit-local-paths)
                 (:windows :enabled t nil t :appcontainer :unsupported-network nil)
                 (:unknown :isolated nil nil nil nil :unsupported-host nil)))
    (destructuring-bind (platform network launcher helper libraries-p backend reason filesystem) row
      (let ((report (cl-exec-sandbox::backend--filtered-diagnostics platform network
                                                                   :launcher                  launcher
                                                                   :helper                    helper
                                                                   :compatibility-libraries-p libraries-p)))
        (test-assert (and (typep report 'cl-exec-sandbox:sandbox-capability)
                          (eq backend (cl-exec-sandbox:sandbox-capability-backend report))
                          (eq reason (cl-exec-sandbox:sandbox-capability-reason report))
                          (eq filesystem (cl-exec-sandbox:sandbox-capability-filesystem-scope report))
                          (eq (not (null filesystem)) (cl-exec-sandbox:sandbox-capability-available-p report))
                          (eq (and filesystem network) (cl-exec-sandbox:sandbox-capability-network-scope report))
                          (eq (and filesystem (eq platform ':linux))
                              (cl-exec-sandbox:sandbox-capability-process-namespace-p report)))
                     "typed capability reports distinguish missing prerequisites and scope"))))
  (let* ((glob    (cl-exec-sandbox:make-filesystem-rule :kind ':glob :path "*.secret" :access ':deny))
         (policy  (cl-exec-sandbox:make-sandbox-policy
                   :network             ':isolated
                   :mount-proc-p        nil
                   :isolate-processes-p nil
                   :filesystem-rules    (list glob)))
         (windows (cl-exec-sandbox::backend--filtered-diagnostics ':windows ':isolated
                                                                  :launcher t :policy policy))
         (linux   (cl-exec-sandbox::backend--filtered-diagnostics ':linux ':isolated
                                                                  :launcher t :helper t :policy policy))
         (scanned (cl-exec-sandbox::backend--filtered-diagnostics ':linux ':isolated
                                                                  :launcher t :helper t :glob-scanner t :policy policy)))
    (test-assert (eq ':filesystem-deny-globs (cl-exec-sandbox:sandbox-capability-reason windows))
                 "Windows reports an unsupported resource independently of helper availability")
    (test-assert (eq ':missing-glob-scanner (cl-exec-sandbox:sandbox-capability-reason linux))
                 "Linux reports the missing scanner when a policy requests deny globs")
    (test-assert (and (cl-exec-sandbox:sandbox-capability-available-p scanned)
                      (cl-exec-sandbox:sandbox-capability-deny-globs-p scanned))
                 "A discovered glob scanner provides deny-glob support"))
  (test-assert (typep (cl-exec-sandbox:sandbox-filtered-capability) 'cl-exec-sandbox:sandbox-capability)
               "public host discovery returns the typed capability")
  nil)

(defun test-cleanup-owner-proofs ()
  "Retry an unsuccessful native worker and require explicit reader acknowledgment."
  (let* ((starts 0)
         (reader (sb-thread:make-thread (constantly nil)))
         (drain  (cl-exec-sandbox::cleanup--make-reader
                  :thread reader :finished (sb-thread:make-semaphore)))
         (owner  (cl-exec-sandbox::cleanup--make-owner
                  :readers (list drain)
                  :starter (lambda ()
                             (let ((attempt (incf starts)))
                               (sb-thread:make-thread (lambda () (= attempt 2))))))))
    (sb-thread:join-thread reader)
    (test-assert (eq ':pending (getf (cl-exec-sandbox:sandbox-cleanup-status owner) :state))
                 "status observes pending without starting cleanup")
    (test-assert (zerop starts) "status started no worker")
    (test-assert (eq ':pending (cl-exec-sandbox:sandbox-cleanup-wait owner :timeout 0.2))
                 "a stopped reader without drain proof prevents settlement")
    (let ((status (cl-exec-sandbox:sandbox-cleanup-status owner)))
      (test-assert (and (= 2 starts) (getf status :reaped-p))
                   "a first worker that returns no proof is replaced once")
      (test-assert (and (zerop (getf status :cleanup-readers-alive))
                        (not (getf (first (getf status :cleanup-readers)) :finished-p)))
                   "worker liveness and reader completion are separate facts"))
    (sb-thread:signal-semaphore (cl-exec-sandbox::cleanup-reader-finished drain))
    (test-assert (eq ':settled (cl-exec-sandbox:sandbox-cleanup-poll owner))
                 "positive reaping and reader proof settle the same owner"))
  nil)

(defun run-tests ()
  "Run portable cases and host-supported enforcement cases, reporting skips."
  (setf *test-count* 0)
  (test-executable-file-detection)
  (test-policy-validation)
  (test-filtered-capability-diagnostics)
  (test-windows-local-paths)
  (test-seatbelt-profile-translation)
  (test-external-execution-context)
  (test-external-execution-without-process-group-helper)
  (test-process-group-platform-support)
  (test-direct-timeout-descendant-cleanup)
  (test-native-cleanup-condition-contract)
  (test-cleanup-thread-creation-fallback)
  (test-cleanup-owner-proofs)
  (test-cleanup-probe-failure)
  (test-unfinished-capture-ownership)
  (test-interrupted-execution-cleanup)
  (test-interrupted-launch-ownership)
  (run-capture-tests)
  #+(or linux openbsd freebsd)
  (progn
    #+linux
    (test-bwrap-override)
    (test-read-only-enforcement)
    (test-workspace-write-enforcement)
    (test-missing-protected-metadata)
    (test-deny-and-nested-override)
    (test-deny-glob)
    (test-unrestricted-filesystem-with-isolated-network)
    (test-timeout)
    (test-merged-output)
    (test-output-capture-limits)
    #+freebsd
    (test-freebsd-network)
    #+linux
    (test-isolated-network-seccomp)
    #+linux
    (test-managed-proxy-network))
  #+darwin
  (progn
    (test-seatbelt-override)
    (test-managed-proxy-network))
  #-linux (format t "~&Skipped Linux-specific enforcement cases on ~A.~%" (software-type))
  (format t "~&~D cl-exec-sandbox tests passed.~%" *test-count*)
  t)
