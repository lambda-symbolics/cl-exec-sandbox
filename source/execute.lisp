(in-package #:cl-exec-sandbox)

;;;; -- Results --

(defclass sandbox-result ()
  ((status :initarg :status :initform ':exited :reader sandbox-result-status
           :documentation "Exited, timeout, cancelled, launch-failed, or interrupted.")
   (output-capture :initarg :output-capture :initform nil
                   :reader        sandbox-result-output-capture
                   :documentation "Raw output capture metadata.")
   (error-capture :initarg :error-capture :initform nil
                  :reader        sandbox-result-error-capture
                  :documentation "Raw error capture metadata, NIL for merged output.")
   (cancelled-p :initarg :cancelled-p :initform nil
                :reader        sandbox-result-cancelled-p
                :documentation "Whether cancellation was requested.")
   (exit-code :initarg :exit-code :reader sandbox-result-exit-code
              :type          (or null integer)
              :documentation "Process exit status, or NIL when launch failed.")
   (output
    :initarg       :output
    :reader        sandbox-result-output
    :type          string
    :documentation "Captured standard output.")
   (output-truncated-p
    :initarg       :output-truncated-p
    :reader        sandbox-result-output-truncated-p
    :type          boolean
    :documentation "Whether standard output exceeded its capture limit.")
   (error-output
    :initarg       :error-output
    :reader        sandbox-result-error-output
    :type          string
    :documentation "Captured standard error.")
   (error-output-truncated-p
    :initarg       :error-output-truncated-p
    :reader        sandbox-result-error-output-truncated-p
    :type          boolean
    :documentation "Whether standard error exceeded its capture limit.")
   (timed-out-p
    :initarg       :timed-out-p
    :reader        sandbox-result-timed-out-p
    :type          boolean
    :documentation "Whether supervision terminated the process after its deadline.")
   (real-seconds
    :initarg       :real-seconds
    :reader        sandbox-result-real-seconds
    :type          real
    :documentation "Elapsed monotonic wall-clock seconds."))
  (:documentation "The captured outcome of one sandboxed command."))

(defun execute--validate-output-limit (limit name)
  "Require LIMIT named by NAME to be NIL or a supported character count."
  (unless (or (null limit)
              (and (integerp limit)
                   (<= 0 limit)
                   (< limit array-dimension-limit)))
    (error 'sandbox-policy-error
           :message (format nil
                            "~A must be NIL or a non-negative integer below ~D."
                            name array-dimension-limit)))
  limit)

(defun execute--safe-delete (path)
  "Remove transient PATH, allowing only empty directories to be removed."
  (handler-case
      (let ((existing (probe-file path)))
        (when existing
          (if (uiop:directory-pathname-p existing)
              (uiop:delete-empty-directory path)
              (delete-file path))))
    (error () nil))
  nil)

(defun execute--launch-plan
    (plan &key input output-path error-path merge-output-p ownership-function)
  "Launch PLAN and publish its process through OWNERSHIP-FUNCTION."
  (let ((arguments
          (list :input               input
                :output              output-path
                :error-output        (if merge-output-p :output error-path)
                :directory           (sandbox-plan-working-directory plan)
                :element-type        '(unsigned-byte 8)
                :ignore-error-status t)))
    (when (sandbox-plan-environment-provided-p plan)
      ;; SBCL's :ENV requires keyword keys. :ENVIRONMENT accepts the plan's
      ;; KEY=VALUE strings directly, including case-sensitive POSIX names.
      (let ((environment (sandbox-plan-environment plan)))
        (dolist (entry environment)
          (unless (position #\= entry)
            (error 'sandbox-policy-error
                   :message (format nil "Malformed environment entry: ~S" entry))))
        (setf arguments (list* :environment environment arguments))))
    (flet ((launch ()
             #+(or linux darwin openbsd)
             (when (typep plan 'workspace-plan)
               (return-from launch (workspace--launch-client plan arguments)))
             #+netbsd
             (when (typep plan 'netbsd-plan)
               (netbsd--reserve plan))
             (apply #'uiop:launch-program
                    (cons (uiop:native-namestring (sandbox-plan-program plan))
                          (sandbox-plan-arguments plan))
                    arguments)))
      #+sbcl
      (sb-sys:without-interrupts
        (funcall ownership-function (launch)))
      #-sbcl
      (funcall ownership-function (launch)))))

(defun execute--monotonic-seconds ()
  "Return monotonic wall-clock seconds suitable for cleanup deadlines."
  (/ (get-internal-real-time)
     (coerce internal-time-units-per-second 'double-float)))

(defun execute--wait-process (process)
  "Wait for PROCESS and return its native exit status.

This operation is used only after the process has completed cleanup; callers
that need a deadline use the cleanup worker instead of blocking here."
  (uiop:wait-process process))

(defun execute--process-state (process)
  "Return :ALIVE, :DEAD, or :UNKNOWN for PROCESS.

Unknown is deliberately retained as a live cleanup state: an observation error
must never be turned into a claim that native cleanup completed."
  (handler-case
      (if (uiop:process-alive-p process) ':alive ':dead)
    (error () ':unknown)))

(defun execute--cleanup-process (plan process)
  "Terminate PROCESS and retain ownership until native reaping succeeds."
  (loop
    (when (eq (execute--process-state process) ':dead)
      (handler-case
          (return (values t (uiop:wait-process process)))
        (error () nil)))
    (handler-case
        (ecase (sandbox-plan-termination-scope plan)
          (:process
           (uiop:terminate-process process :urgent t))
          (:process-group
           (posix--terminate-process-group process)))
      (error () nil))
    (sleep 0.01)))

(defun execute--cleanup-process-in-background (plan process)
  "Start a thread retaining PROCESS cleanup ownership until it is reaped."
  (sb-thread:make-thread
   (lambda () (execute--cleanup-process plan process))
   :name "sandbox native process cleanup"))

(defstruct (cleanup-reader (:constructor cleanup--make-reader))
  "A pipe reader and its explicit completion acknowledgment."
  thread finished)

(defun cleanup--start-reader (stream capture limit)
  "Start a reader whose unwind acknowledges that capture writes ended and its pipe closed."
  (let ((finished (sb-thread:make-semaphore)))
    (cleanup--make-reader
     :finished finished
     :thread   (sb-thread:make-thread
                (lambda ()
                  (unwind-protect (capture--drain stream capture limit)
                    (handler-case
                        (progn
                          (when (open-stream-p stream) (close stream))
                          (unless (open-stream-p stream) (sb-thread:signal-semaphore finished)))
                      (error () nil))))
                :name "sandbox capture drain"))))

(defun cleanup--reader-thread (reader)
  "Return the thread from a reader acknowledgment or a legacy construction input."
  (if (cleanup-reader-p reader) (cleanup-reader-thread reader) reader))

(defun cleanup--joined (thread &key (timeout 0))
  "Return a worker's values only on positive join completion."
  (handler-case (sb-thread:join-thread thread :timeout timeout :default nil)
    (error () nil)))

(defun cleanup--reader-finished-p (reader)
  "Observe an explicit drain acknowledgment, never mere thread death."
  (if (cleanup-reader-p reader)
      (plusp (sb-thread:semaphore-count (cleanup-reader-finished reader)))
      (and (not (sb-thread:thread-alive-p reader)) (eq t (cleanup--joined reader)))))

(defun cleanup--collect-native (owner thread &key (timeout 0))
  "Record positive native wait proof and retire a failed worker under OWNER's lock."
  (multiple-value-bind (reaped-p exit-code) (cleanup--joined thread :timeout timeout)
    (cond ((eq reaped-p t)
           (setf (cleanup--owner-reaped-p owner) t
                 (cleanup--owner-exit-code owner) exit-code))
          ((not (sb-thread:thread-alive-p thread))
           ;; The worker could have ended between the timed join and liveness check.
           (multiple-value-bind (proof status) (cleanup--joined thread)
             (if (eq proof t)
                 (setf (cleanup--owner-reaped-p owner) t
                       (cleanup--owner-exit-code owner) status)
                 (setf (cleanup--owner-thread owner) nil)))))))

(defun cleanup--start-native (owner)
  "Start or fetch the single native worker while holding the owner's lock."
  (or (cleanup--owner-thread owner)
      (when (and (not (cleanup--owner-reaped-p owner)) (cleanup--owner-starter owner))
        (setf (cleanup--owner-thread owner) (funcall (cleanup--owner-starter owner))))))

(defun cleanup--state (owner)
  "Read the combined native and capture acknowledgment under the owner's lock."
  (if (and (cleanup--owner-reaped-p owner)
           (every #'cleanup--reader-finished-p (cleanup--owner-readers owner)))
      ':settled ':pending))

(defun sandbox-cleanup-poll (owner)
  "Advance OWNER once without waiting for a live worker. Return :PENDING or :SETTLED."
  (sb-sys:without-interrupts
    (sb-thread:with-mutex ((cleanup--owner-lock owner))
      (let ((thread (cleanup--owner-thread owner)))
        (when (and thread (not (cleanup--owner-reaped-p owner))
                   (not (sb-thread:thread-alive-p thread)))
          (cleanup--collect-native owner thread)))
      (handler-case (cleanup--start-native owner)
        (error () nil))
      (cleanup--state owner))))

(defun sandbox-cleanup-wait (owner &key timeout)
  "Wait for positive cleanup proof, returning :PENDING if TIMEOUT seconds expire."
  (check-type timeout (or null (real 0)))
  (let ((deadline (when timeout (+ (execute--monotonic-seconds) timeout))))
    (loop (when (eq (sandbox-cleanup-poll owner) ':settled) (return ':settled))
          (let ((remaining (and deadline (- deadline (execute--monotonic-seconds)))))
            (when (and remaining (not (plusp remaining))) (return ':pending))
            (sleep (if remaining (min 0.01 remaining) 0.01))))))

(defun sandbox-cleanup-status (owner)
  "Return a portable observation of OWNER without starting or waiting for workers."
  (sb-thread:with-mutex ((cleanup--owner-lock owner))
    (let* ((thread  (cleanup--owner-thread owner))
           (readers (loop for reader in (cleanup--owner-readers owner)
                          for worker = (cleanup--reader-thread reader)
                          collect (list :name       (sb-thread:thread-name worker)
                                        :alive-p    (not (null (sb-thread:thread-alive-p worker)))
                                        :finished-p (cleanup--reader-finished-p reader)))))
      (list :state                  (cleanup--state owner)
            :reaped-p               (cleanup--owner-reaped-p owner)
            :cleanup-thread         (when thread (sb-thread:thread-name thread))
            :cleanup-thread-alive-p (not (null (and thread (sb-thread:thread-alive-p thread))))
            :cleanup-retry-p        (not (null (cleanup--owner-starter owner)))
            :cleanup-readers-alive  (count-if (lambda (reader) (getf reader :alive-p)) readers)
            :cleanup-readers        readers))))

(defun sandbox-process-cleanup-error-cleanup-thread (condition)
  "Return the legacy native worker view; use SANDBOX-CLEANUP-STATUS for new callers."
  (let ((owner (sandbox-process-cleanup-error-owner condition)))
    (sb-thread:with-mutex ((cleanup--owner-lock owner))
      (cleanup--owner-thread owner))))

(defun sandbox-process-cleanup-error-cleanup-retry (condition)
  "Return a compatibility worker starter; use SANDBOX-CLEANUP-POLL for new callers."
  (let ((owner (sandbox-process-cleanup-error-owner condition)))
    (when (cleanup--owner-starter owner)
      (lambda ()
        (sb-sys:without-interrupts
          (sb-thread:with-mutex ((cleanup--owner-lock owner))
            (cleanup--start-native owner)))))))

(defun sandbox-process-cleanup-error-cleanup-readers (condition)
  "Return the legacy reader thread view of transferred capture drains."
  (let ((owner (sandbox-process-cleanup-error-owner condition)))
    (sb-thread:with-mutex ((cleanup--owner-lock owner))
      (mapcar #'cleanup--reader-thread (cleanup--owner-readers owner)))))

(defun execute--terminate-process (owner termination-timeout)
  "Give native cleanup one deadline, returning a diagnostic on timeout or launch failure."
  (let ((deadline (+ (execute--monotonic-seconds) termination-timeout)))
    (sb-thread:with-mutex ((cleanup--owner-lock owner))
      (handler-case
          (let ((thread (cleanup--start-native owner)))
            (cleanup--collect-native owner thread
                                     :timeout (max 0 (- deadline (execute--monotonic-seconds))))
            (unless (cleanup--owner-reaped-p owner)
              "Native process cleanup exceeded its deadline."))
        (error (condition)
          (format nil "Could not start native process cleanup: ~A" condition))))))

(defun execute--join-reader (thread capture)
  "Allow bounded reader grace, then interrupt the reader so it can release the pipe."
  (unless (cleanup--joined thread :timeout 0.5)
    (when (sb-thread:thread-alive-p thread)
      (handler-case (sb-thread:terminate-thread thread)
        (error () nil))
      (cleanup--joined thread :timeout 0.5))
    (unless (member (sandbox-capture-status capture) '(:limit :write-error))
      (setf (sandbox-capture-status capture) ':interrupted))))

(defun execute--render-capture (result capture limit &key output-slot truncated-slot)
  "Render a legacy prefix without hiding capture failures from the callback."
  (when capture
    (handler-case
        (multiple-value-bind (text truncated-p) (capture--read-prefix capture limit)
          (setf (slot-value result output-slot) text
                (slot-value result truncated-slot)
                (or truncated-p (sandbox-capture-truncated-p capture))))
      (error ()
        (setf (slot-value result truncated-slot) t)))))

(defun execute--capture-result
    (started &key output-capture error-capture (status ':interrupted) exit-code)
  "Construct execution metadata shared by creation and final callbacks."
  (make-instance 'sandbox-result
                 :exit-code exit-code :status status
                 :output-capture output-capture :error-capture error-capture
                 :timed-out-p  (eq status ':timeout)
                 :cancelled-p  (eq status ':cancelled)
                 :output "" :output-truncated-p nil
                 :error-output "" :error-output-truncated-p nil
                 :real-seconds (/ (- (get-internal-real-time) started)
                                  (coerce internal-time-units-per-second 'double-float))))

(defun execute--finish-captures
    (result output-capture error-capture
     &key status output-limit error-output-limit capture-function retain-output-p capture-directory)
  "Finalize both captures independently and return secondary cleanup failures."
  (let ((failures nil))
    (flet ((attempt (function)
             (handler-case (funcall function)
               (error (condition) (push condition failures)))))
      (attempt (lambda () (capture--finish output-capture status)))
      (attempt (lambda () (capture--finish error-capture status)))
      (unwind-protect
           (progn
             (attempt (lambda ()
                        (execute--render-capture result output-capture output-limit
                                                 :output-slot    'output
                                                 :truncated-slot 'output-truncated-p)))
             (attempt (lambda ()
                        (execute--render-capture result error-capture error-output-limit
                                                 :output-slot    'error-output
                                                 :truncated-slot 'error-output-truncated-p)))
             (when capture-function
               (attempt (lambda () (funcall capture-function result)))))
        (unless (or retain-output-p capture-directory)
          (when output-capture
            (execute--safe-delete (sandbox-capture-path output-capture)))
          (when error-capture
            (execute--safe-delete (sandbox-capture-path error-capture))))))
    (nreverse failures)))

(defun execute--run-plan
    (plan &key input timeout (termination-timeout 1.0) merge-output-p output-limit error-output-limit
          capture-directory retain-output-p (capture-byte-limit 67108864)
          cancel-function capture-created-function capture-function)
  "Run PLAN with bounded raw pipes and unwind-safe capture ownership."
    (let* ((started            (get-internal-real-time))
           (output-capture     nil)
           (error-capture      nil)
           (process            nil)
           (readers            nil)
           (unfinished-readers nil)
           (status             ':interrupted)
           (exit-code          nil)
           (launch-error       nil)
           (cleanup-owner      nil)
           (cleanup-message    nil)
           (secondary-errors   nil)
           (result             nil))
      (unwind-protect
         (progn
           (handler-case
               (progn
                 (sb-sys:without-interrupts
                   (setf output-capture
                         (capture--allocate capture-directory
                                            :retained-p (not (null (or retain-output-p capture-directory)))))
                   (unless merge-output-p
                     (setf error-capture
                           (capture--allocate capture-directory
                                              :retained-p (not (null (or retain-output-p capture-directory)))))))
                 (when capture-created-function
                   (funcall capture-created-function
                            (execute--capture-result started
                                                     :output-capture output-capture
                                                     :error-capture  error-capture)))
                 (execute--launch-plan
                  plan
                  :input              input
                  :output-path        ':stream
                  :error-path         ':stream
                  :merge-output-p     merge-output-p
                  :ownership-function (lambda (launched-process)
                                        (setf process launched-process))))
             (error (condition)
               (setf launch-error condition status ':launch-failed)))
           (when process
             ;; Publish each reader before interrupts can leave its stream unowned.
              (sb-sys:without-interrupts
                (push (cons (cleanup--start-reader (uiop:process-info-output process)
                                                   output-capture capture-byte-limit)
                            output-capture)
                      readers)
                (when error-capture
                  (push (cons (cleanup--start-reader (uiop:process-info-error-output process)
                                                     error-capture capture-byte-limit)
                              error-capture)
                        readers)))
             (unless launch-error
               (loop while (uiop:process-alive-p process)
                     do (cond
                          ((and cancel-function (funcall cancel-function))
                           (setf status ':cancelled)
                           (return))
                          ((and timeout
                                (>= (/ (- (get-internal-real-time) started)
                                       internal-time-units-per-second)
                                    timeout))
                           (setf status ':timeout)
                           (return)))
                        (sleep 0.01))
               (when (eq status ':interrupted) (setf status ':exited)))))
        ;; Defer repeated asynchronous cancellation until native ownership, files,
        ;; metadata callbacks and transient cleanup have all been discharged.
        (sb-sys:without-interrupts
          (when process
            (setf cleanup-owner
                  (cleanup--make-owner
                   :starter (lambda () (execute--cleanup-process-in-background plan process))))
            (when (eq status ':exited)
              (handler-case
                  (setf (cleanup--owner-exit-code cleanup-owner) (execute--wait-process process)
                        (cleanup--owner-reaped-p cleanup-owner) t)
                (error () nil)))
            (unless (cleanup--owner-reaped-p cleanup-owner)
              (setf cleanup-message (execute--terminate-process cleanup-owner termination-timeout)))
            (setf exit-code (cleanup--owner-exit-code cleanup-owner)))
          (dolist (entry readers)
            (let ((reader (first entry)))
              (execute--join-reader (cleanup--reader-thread reader) (rest entry))
              (unless (cleanup--reader-finished-p reader)
                (push reader unfinished-readers))))
          (when process
            (unless (find output-capture readers :key #'rest :test #'eq)
              (handler-case (close (uiop:process-info-output process))
                (error () nil)))
            (unless (or merge-output-p (find error-capture readers :key #'rest :test #'eq))
              (handler-case (close (uiop:process-info-error-output process))
                (error () nil))))
          (when unfinished-readers
            (setf (cleanup--owner-readers cleanup-owner) unfinished-readers
                  cleanup-message (or cleanup-message "Capture readers exceeded their cleanup grace."))
            (dolist (capture (list output-capture error-capture))
              (when capture
                (setf (slot-value capture 'retained-p) t
                      (sandbox-capture-status capture) ':interrupted
                      (sandbox-capture-complete-p capture) nil))))
          (setf result (execute--capture-result started
                                                :output-capture output-capture
                                                :error-capture  error-capture
                                                :status status :exit-code exit-code)
                secondary-errors
                (execute--finish-captures result output-capture error-capture
                                          :status             status
                                          :output-limit       output-limit
                                          :error-output-limit error-output-limit
                                          :capture-function   capture-function
                                          :retain-output-p    (or retain-output-p unfinished-readers)
                                          :capture-directory  capture-directory)))
        (when cleanup-message
          (error 'sandbox-process-cleanup-error
                 :message             cleanup-message
                 :command             (cons (uiop:native-namestring (sandbox-plan-program plan))
                                            (sandbox-plan-arguments plan))
                 :process             process
                 :alive-p             (not (cleanup--owner-reaped-p cleanup-owner))
                 :termination-timeout termination-timeout
                 :owner               cleanup-owner
                 :cleanup-errors      secondary-errors
                 :result              result))
        (when secondary-errors
          (error (first secondary-errors))))
     (when launch-error
       (error 'sandbox-execution-error
              :message (format nil "Could not launch sandbox: ~A" launch-error)
              :command (cons (uiop:native-namestring (sandbox-plan-program plan))
                             (sandbox-plan-arguments plan))
              :result  result))
     result))

(defun run-sandboxed
    (program arguments
     &key policy working-directory environment clear-environment-p input timeout
       (termination-timeout 1.0)
       merge-output-p (output-limit nil output-limit-provided-p)
       (error-output-limit nil error-output-limit-provided-p) capture-directory
       retain-output-p (capture-byte-limit 67108864) cancel-function
       capture-created-function capture-function)
  "Run PROGRAM with bounded raw capture. DIRECTORY or RETAIN-OUTPUT-P transfers
capture file ownership to the caller. CAPTURE-FUNCTION receives final metadata
on every unwind after launch setup, including interruptions and launch failure.
CAPTURE-BYTE-LIMIT is a finite per-stream disk maximum; excess bytes are drained.
CANCEL-FUNCTION is polled while the child runs. Legacy limits count characters.
CAPTURE-CREATED-FUNCTION receives initial incomplete metadata before launch;
an error in that callback prevents launch and invokes final CAPTURE-FUNCTION.
A cleanup error transfers an opaque owner and unfinished capture files to the
caller. Wait for SANDBOX-CLEANUP-WAIT to settle before removing those captures."
  (unless (and (realp termination-timeout) (plusp termination-timeout))
    (error 'sandbox-policy-error
           :message "TERMINATION-TIMEOUT must be a positive number of seconds."))
  (unless (or (null timeout) (and (realp timeout) (plusp timeout)))
    (error 'sandbox-policy-error
           :message "TIMEOUT must be NIL or a positive number of seconds."))
  (when (or retain-output-p capture-directory)
    (unless output-limit-provided-p (setf output-limit 0))
    (unless error-output-limit-provided-p (setf error-output-limit 0)))
  (execute--validate-output-limit output-limit "OUTPUT-LIMIT")
  (execute--validate-output-limit error-output-limit "ERROR-OUTPUT-LIMIT")
  (unless (and (integerp capture-byte-limit) (<= 0 capture-byte-limit))
    (error 'sandbox-policy-error
           :message "CAPTURE-BYTE-LIMIT must be a non-negative integer."))
  (when capture-directory
    (setf capture-directory (uiop:ensure-directory-pathname capture-directory))
    (unless (uiop:directory-exists-p capture-directory)
      (error 'sandbox-policy-error :message "CAPTURE-DIRECTORY must already exist.")))
  (let ((plan (sandbox-build-plan program arguments
                                  :policy policy :working-directory working-directory
                                  :environment         environment
                                  :clear-environment-p clear-environment-p)))
    (unwind-protect
         (execute--run-plan plan
                            :input                    input
                            :timeout                  timeout
                            :termination-timeout      termination-timeout
                            :merge-output-p           merge-output-p
                            :output-limit             output-limit
                            :error-output-limit       error-output-limit
                            :capture-directory        capture-directory
                            :retain-output-p          retain-output-p
                            :capture-byte-limit       capture-byte-limit
                            :cancel-function          cancel-function
                            :capture-created-function capture-created-function
                            :capture-function         capture-function)
      (sb-sys:without-interrupts
        (unwind-protect
             (sandbox-plan-cleanup plan)
          (dolist (path (reverse (sandbox-plan-cleanup-paths plan)))
            (execute--safe-delete path)))))))
