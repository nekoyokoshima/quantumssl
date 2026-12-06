//go:build !race

package certs

// raceSlowdown: see race_on_test.go.
const raceSlowdown = 1
