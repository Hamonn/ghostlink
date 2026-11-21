package transport

import (
	"testing"

	"go.uber.org/goleak"
)

// Every goroutine started by a Transport must stop on Close (CLAUDE.md #5).
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
