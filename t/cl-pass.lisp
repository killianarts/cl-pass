(in-package :cl-user)
(defpackage cl-pass-test
  (:use :cl :cl-pass :fiveam)
  (:export :run-tests))
(in-package :cl-pass-test)

(def-suite cl-pass)
(in-suite cl-pass)

(test passwords
  (let ((hash (cl-pass:hash "test")))
    (is-true (check-password "test" hash))
    (is-false (check-password "nope" hash))))

(test every-digest
  (dolist (type '(:pbkdf2-sha1 :pbkdf2-sha256 :pbkdf2-sha512))
    (let ((hash (cl-pass:hash "test" :type type :iterations 10)))
      (is-true (check-password "test" hash))
      (is-false (check-password "nope" hash)))))

(test salts-differ
  (is (= 100 (length (remove-duplicates (loop repeat 100 collect (salt))
                                        :test #'equalp)))))

(test malformed-hashes-match-nothing
  (dolist (hash '("" "!" "$" "$$$" "garbage"
                  "PBKDF2$NOSUCHDIGEST:1$00$00"
                  "PBKDF2$sha256$00$00"
                  "PBKDF2$sha256:x$00$00"
                  "PBKDF2$sha256:0$00$00"
                  "PBKDF2$sha256:1$zz$00"
                  "PBKDF2$sha256:1$00"
                  "PBKDF2$sha256:1abc$00$00"
                  "PBKDF2$sha256:1$$"
                  "PBKDF2$sha256:1$$00"
                  "PBKDF2$sha256:1$00$"))
    (is-false (cl-pass::parse-password-hash hash))
    (is-false (check-password "test" hash)))
  (is-false (find-symbol "PBKDF2-NOSUCHDIGEST" :keyword)))

(defun run-tests ()
  (run! 'cl-pass))
