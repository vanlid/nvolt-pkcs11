package mobile

import (
	"testing"

	"github.com/iluxav/nvolt/internal/mobiletest"
	"github.com/iluxav/nvolt/internal/testhome"
)

// TestMain runs the tests with the home directory pointed at an empty guard
// (never the real home) and fails if a test wrote there without testhome.Set.
// The tests' remotes are local file:// repos, which AddRepo refuses unless
// mobiletest allows them (the apps cannot: see checkRepoURL).
func TestMain(m *testing.M) {
	mobiletest.AllowLocalRepos(true)
	testhome.Main(m)
}
