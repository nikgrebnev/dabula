package udp

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtectSocket(t *testing.T) {
	// ProtectSocket should always return false on non-Android or when unset.
	assert.False(t, ProtectSocket(123))
}
