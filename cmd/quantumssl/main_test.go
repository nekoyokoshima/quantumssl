package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRealMain(t *testing.T) {
	var out, errb bytes.Buffer
	code := realMain([]string{"version"}, &out, &errb, func() bool { return false })
	assert.Equal(t, 0, code)
	assert.Contains(t, out.String(), "QuantumSSL")
	assert.Equal(t, 3, realMain([]string{"nope"}, &out, &errb, func() bool { return false }))
	assert.False(t, stdoutIsTerminal(), "go test's stdout is not a terminal")
}
