(in-package #:cl-exec-sandbox)

(define-condition sandbox-error (error)
  ((message
    :initarg       :message
    :reader        sandbox-error-message
    :type          string
    :documentation "A concise description of the sandbox failure."))
  (:report (lambda (condition stream)
             (write-string (sandbox-error-message condition) stream)))
  (:documentation "The base condition for sandbox policy and execution failures."))

(define-condition sandbox-policy-error (sandbox-error)
  ()
  (:documentation "A malformed, contradictory, or unsupported policy was supplied."))

(define-condition sandbox-unavailable (sandbox-error)
  ((capability
    :initarg       :capability
    :reader        sandbox-unavailable-capability
    :type          keyword
    :documentation "The unavailable backend capability."))
  (:documentation "The host cannot enforce one required sandbox capability."))

(define-condition sandbox-execution-error (sandbox-error)
  ((command
    :initarg       :command
    :reader        sandbox-execution-error-command
    :type          list
    :documentation "The command that could not be started or supervised.")
   (result :initarg :result :initform nil
           :reader        sandbox-execution-error-result
           :documentation "Final capture metadata when execution had begun."))
  (:documentation "A sandboxed process could not be launched or supervised."))

(defstruct (sandbox-cleanup-owner (:constructor cleanup--make-owner)
                                (:conc-name cleanup--owner-)
                                (:copier nil))
  "Opaque ownership of native reaping and outstanding capture drains."
  (lock (sb-thread:make-mutex :name "sandbox cleanup ownership") :read-only t)
  starter thread reaped-p exit-code readers)

(define-condition sandbox-process-cleanup-error (sandbox-execution-error)
  ((process
    :initarg       :process
    :reader        sandbox-process-cleanup-error-process
    :documentation "The native process whose cleanup remains owned by the sandbox.")
   (alive-p
    :initarg       :alive-p
    :reader        sandbox-process-cleanup-error-alive-p
    :type          boolean
    :documentation "Whether the process was still alive when cleanup expired.")
   (termination-timeout
    :initarg       :termination-timeout
    :reader        sandbox-process-cleanup-error-termination-timeout
    :type          real
    :documentation "The overall native termination and reaping deadline.")
   (owner :initarg :owner :initform nil
          :documentation "The owner of positive native reaping and capture drain completion.")
   (cleanup-thread :initarg :cleanup-thread :initform nil
                   :documentation "Legacy condition construction input for the native worker.")
   (cleanup-retry :initarg :cleanup-retry :initform nil
                  :documentation "Legacy condition construction input for a worker starter.")
   (cleanup-readers :initarg :cleanup-readers :initform nil
                    :documentation "Legacy condition construction input for reader threads.")
   (cleanup-errors
    :initarg       :cleanup-errors
    :reader        sandbox-process-cleanup-error-cleanup-errors
    :initform      nil
    :documentation "Secondary capture finalization, rendering or callback failures."))
  (:documentation "Native process cleanup could not finish within its deadline."))

(defvar *cleanup-adoption-lock* (sb-thread:make-mutex :name "sandbox condition owner adoption")
  "Serialize conversion of conditions constructed with the former initargs.")

(defun sandbox-process-cleanup-error-owner (condition)
  "Return the condition's one opaque owner, adapting legacy inputs only once."
  (or (slot-value condition 'owner)
      (sb-sys:without-interrupts
        (sb-thread:with-mutex (*cleanup-adoption-lock*)
          (or (slot-value condition 'owner)
              (setf (slot-value condition 'owner)
                    (cleanup--make-owner
                     :starter  (slot-value condition 'cleanup-retry)
                     :thread   (slot-value condition 'cleanup-thread)
                     :readers  (slot-value condition 'cleanup-readers)
                     :reaped-p (and (null (slot-value condition 'cleanup-thread))
                                    (null (sandbox-process-cleanup-error-process condition))
                                    (not (sandbox-process-cleanup-error-alive-p condition))))))))))
