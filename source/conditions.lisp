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
   (cleanup-thread
    :initarg       :cleanup-thread
    :initform      nil
    :reader        sandbox-process-cleanup-error-cleanup-thread
    :documentation "The thread retaining native cleanup ownership, when available.")
   (cleanup-retry
    :initarg       :cleanup-retry
    :reader        sandbox-process-cleanup-error-cleanup-retry
    :documentation "A function returning the existing cleanup owner or starting one when resources permit.")
   (cleanup-readers
    :initarg       :cleanup-readers
    :reader        sandbox-process-cleanup-error-cleanup-readers
    :initform      nil
    :documentation "Capture reader threads that remained unfinished.")
   (cleanup-errors
    :initarg       :cleanup-errors
    :reader        sandbox-process-cleanup-error-cleanup-errors
    :initform      nil
    :documentation "Secondary capture finalization, rendering or callback failures."))
  (:documentation "Native process cleanup could not finish within its deadline."))
