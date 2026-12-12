package keyprovider

import (
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
)

// TestMain runs the tests with the home directory pointed at an empty guard
// (never the real home) and fails if a test wrote there without testhome.Set.
func TestMain(m *testing.M) { testhome.Main(m) }
