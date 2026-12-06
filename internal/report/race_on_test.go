//go:build race

package report_test

// raceSlowdown marks race builds for the review 6 timing test (R6-L1): there it checks how the
// cost grows instead of a wall-clock limit, since race builds (CI runs them with coverage too) run
// SourceLists' Clean calls at a speed that varies by machine.
const raceSlowdown = 10
