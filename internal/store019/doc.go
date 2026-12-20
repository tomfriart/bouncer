// Package store019 is bouncer 0.19.1's store package, copied unchanged but
// for its name. Only tests use it: they open a database the current version
// wrote with it, so a rollback to 0.19.1 keeps working (store/rollback_test.go).
// If it stops compiling, check that a rollback still works before changing it.
package store019
