//go:build race

package store

// raceOn: the race detector makes everything ~10x slower; timing checks wait.
const raceOn = true
