(in-package #:cl-exec-sandbox)

;;;; -- Seatbelt Discovery --

(defun macos--find-sandbox-exec ()
  "Return the configured or trusted system Seatbelt launcher pathname."
  (let ((override (uiop:getenv "CL_EXEC_SANDBOX_SEATBELT"))
        (system   #P"/usr/bin/sandbox-exec"))
    (or (when (and override
                   (uiop:absolute-pathname-p (pathname override))
                   (path--executable-file-p (pathname override)))
          (truename override))
        (when (path--executable-file-p system)
          (truename system)))))


;;;; -- Profile Filters --

(defparameter +macos-baseline-operations+
  '("(allow process*)"
    "(allow signal)"
    "(allow sysctl-read)"
    "(allow mach-lookup)")
  "Non-filesystem operations every profile grants so a command can start.

Denying a process launch, a signal, a sysctl read, or a Mach lookup stops even
a trivial command from running on macOS.")

(defparameter +macos-device-operation+
  "(allow file-read* file-write* (subpath \"/dev\"))"
  "Device access granted after whole-root rules and before narrower rules.

This mirrors where the Linux backend mounts /dev: after the root bind, so a
read-only root cannot revoke it, and before deeper rules, so a policy that
names a device path explicitly still wins.")

(defun macos--quoted-string (text)
  "Return TEXT quoted and escaped for a Seatbelt profile string literal."
  (with-output-to-string (stream)
    (write-char #\" stream)
    (loop for character across text
          do (when (or (char= character #\\)
                       (char= character #\"))
               (write-char #\\ stream))
             (write-char character stream))
    (write-char #\" stream)))

(defun macos--path-string (path)
  "Return PATH as a Seatbelt path string without a trailing slash."
  (let ((namestring (uiop:native-namestring path)))
    (if (string= namestring "/")
        namestring
        (string-right-trim '(#\/) namestring))))

(defun macos--directory-path-p (path)
  "Return true when PATH names a directory subtree rather than a single file."
  (let ((probed (probe-file path)))
    (not (null (or (uiop:directory-pathname-p path)
                   (and probed (uiop:directory-pathname-p probed)))))))

(defun macos--path-filter (path)
  "Return the Seatbelt filter selecting PATH.

A directory becomes a subpath filter covering its whole subtree. Any other path
becomes a literal filter naming exactly one file, so a rule on a file cannot
silently widen to its parent directory."
  (format nil "(~A ~A)"
          (if (macos--directory-path-p path)
              "subpath"
              "literal")
          (macos--quoted-string (macos--path-string path))))

(defun macos--root-rule-p (rule)
  "Return true when RULE applies to the whole filesystem root."
  (string= (macos--path-string (resolved-filesystem-rule-path rule)) "/"))

(defun macos--rule-operations (rule)
  "Return the Seatbelt operations enforcing one resolved RULE.

Seatbelt resolves overlapping rules by last match, and resolved rules arrive
broadest first, so a narrower rule must restate every operation it changes. A
read rule therefore denies writes explicitly: without that it would inherit the
write allowance of the writable root it is nested inside, which is exactly the
case for protected metadata directories."
  (let ((filter (macos--path-filter (resolved-filesystem-rule-path rule))))
    (ecase (resolved-filesystem-rule-access rule)
      (:read
       (list (format nil "(allow file-read* ~A)" filter)
             (format nil "(deny file-write* ~A)" filter)))
      (:write
       (list (format nil "(allow file-read* file-write* ~A)" filter)))
      (:deny
       (list (format nil "(deny file-read* file-write* ~A)" filter))))))


;;;; -- Proxy Ports --

(defparameter +macos-proxy-environment-keys+
  '("HTTP_PROXY" "HTTPS_PROXY" "ALL_PROXY" "FTP_PROXY"
    "YARN_HTTP_PROXY" "YARN_HTTPS_PROXY" "NPM_CONFIG_HTTP_PROXY"
    "NPM_CONFIG_HTTPS_PROXY" "NPM_CONFIG_PROXY" "BUNDLE_HTTP_PROXY"
    "BUNDLE_HTTPS_PROXY" "PIP_PROXY" "DOCKER_HTTP_PROXY"
    "DOCKER_HTTPS_PROXY" "http_proxy" "https_proxy" "all_proxy"
    "ftp_proxy" "yarn_http_proxy" "yarn_https_proxy"
    "npm_config_http_proxy" "npm_config_https_proxy" "npm_config_proxy"
    "bundle_http_proxy" "bundle_https_proxy" "pip_proxy"
    "docker_http_proxy" "docker_https_proxy")
  "Environment variable names inspected for loopback proxy URLs.")

(defun macos--parse-loopback-proxy-port (value)
  "Return the integer port from loopback proxy URL VALUE, or NIL."
  (when (and (stringp value) (plusp (length value)))
    (let* ((scheme-end (search "://" value))
           (authority  (if scheme-end
                           (subseq value (+ scheme-end 3))
                           value))
           (path-start (position-if (lambda (ch) (member ch '(#\/ #\? #\#))) authority))
           (authority  (if path-start (subseq authority 0 path-start) authority))
           (at-pos     (position #\@ authority :from-end t))
           (host-port  (if at-pos (subseq authority (1+ at-pos)) authority)))
      (when (plusp (length host-port))
        (multiple-value-bind (host port-text)
            (if (char= (char host-port 0) #\[)
                (let ((close-pos (position #\] host-port)))
                  (when (and close-pos
                             (< (1+ close-pos) (length host-port))
                             (char= (char host-port (1+ close-pos)) #\:))
                    (values (subseq host-port 0 (1+ close-pos))
                            (subseq host-port (+ close-pos 2)))))
                (let ((colon-pos (position #\: host-port :from-end t)))
                  (when colon-pos
                    (values (subseq host-port 0 colon-pos)
                            (subseq host-port (1+ colon-pos))))))
          (when (and host port-text (plusp (length port-text))
                     (every #'digit-char-p port-text)
                     (or (string= host "127.0.0.1")
                         (string-equal host "localhost")
                         (string= host "[::1]")))
            (let ((port (parse-integer port-text)))
              (when (<= 1 port 65535)
                port))))))))

(defun macos--proxy-ports (environment clear-environment-p)
  "Return sorted unique loopback proxy ports declared in the effective environment."
  (let ((ports nil))
    (if (or environment clear-environment-p)
        (dolist (entry environment)
          (let ((separator (position #\= entry)))
            (when separator
              (let ((key (subseq entry 0 separator)))
                (when (member key +macos-proxy-environment-keys+ :test #'string=)
                  (let ((port (macos--parse-loopback-proxy-port
                               (subseq entry (1+ separator)))))
                    (when port (pushnew port ports))))))))
        (dolist (key +macos-proxy-environment-keys+)
          (let ((port (macos--parse-loopback-proxy-port (uiop:getenv key))))
            (when port (pushnew port ports)))))
    (sort ports #'<)))


;;;; -- Seatbelt Profile --

(defun macos--seatbelt-profile (policy cwd &key environment clear-environment-p)
  "Translate POLICY into a macOS Seatbelt profile for a command run in CWD.

The profile denies every operation by default, grants the operations a command
needs to start, then applies POLICY's resolved filesystem rules from the
broadest to the most specific so that Seatbelt's last-match-wins resolution
reproduces the policy. Whole-root rules are emitted before device access so a
read-only root cannot revoke it.

For :PROXY-ONLY networking, Seatbelt denies all network operations and allows
outbound loopback connections only to the proxy ports declared in ENVIRONMENT.

Seatbelt provides no user, process, IPC, UTS, or PID namespace, so
SANDBOX-POLICY-ISOLATE-PROCESSES-P and SANDBOX-POLICY-MOUNT-PROC-P are not
enforced by this backend. SANDBOX-CAPABILITIES reports that absence, and a
policy requesting them is translated without them rather than rejected."
  (let ((rules (rules--resolve-rules policy cwd)))
    (with-output-to-string (stream)
      (format stream "(version 1)~%(deny default)~%")
      (dolist (operation +macos-baseline-operations+)
        (format stream "~A~%" operation))
      (dolist (rule (remove-if-not #'macos--root-rule-p rules))
        (dolist (operation (macos--rule-operations rule))
          (format stream "~A~%" operation)))
      (format stream "~A~%" +macos-device-operation+)
      (dolist (rule (remove-if #'macos--root-rule-p rules))
        (dolist (operation (macos--rule-operations rule))
          (format stream "~A~%" operation)))
      (ecase (sandbox-policy-network policy)
        (:enabled
         (format stream "(allow network*)~%"))
        (:isolated
         (format stream "(deny network*)~%"))
        (:proxy-only
         (format stream "(deny network*)~%")
         (dolist (port (macos--proxy-ports environment clear-environment-p))
           (format stream "(allow network-outbound (remote ip \"localhost:~D\"))~%" port)))))))


;;;; -- Seatbelt Plan --

(defun macos--seatbelt-plan
    (program arguments &key policy cwd environment clear-environment-p)
  "Return a Seatbelt launch plan for PROGRAM and ARGUMENTS under POLICY.

The profile is passed on the command line, so no temporary profile file is
created and the plan carries no cleanup obligations."
  (let ((sandbox-exec (macos--find-sandbox-exec)))
    (unless sandbox-exec
      (error 'sandbox-unavailable
             :message    "A restricted macOS sandbox requires the Seatbelt launcher."
             :capability :seatbelt))
    (make-instance 'sandbox-plan
                   :program           sandbox-exec
                   :arguments         (append (list "-p"
                                                    (macos--seatbelt-profile
                                                     policy cwd
                                                     :environment         environment
                                                     :clear-environment-p clear-environment-p)
                                                    (uiop:native-namestring program))
                                              arguments)
                   :environment       environment
                   :environment-provided-p
                   (not (null (or environment clear-environment-p)))
                   :working-directory cwd
                   :cleanup-paths     nil)))
