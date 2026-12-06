//go:build race

package server

// raceSlowdown scales the wall-clock limits of the review 5 timing tests: race builds (CI runs
// them with coverage too) run this code about ten times slower, while the quadratic inputs those
// tests guard against cost tens of seconds at 1 MiB even without the race detector.
const raceSlowdown = 10
