package mobile

import (
	"runtime"
	"testing"
)

// skipFileRemotesOnWindows skips tests that need a local file:// remote on
// Windows: "file://" + `C:\...` does not parse ("invalid port"), and go-git's
// in-process file server (transport.go) cannot open file:///C:/... either
// ("repository not found": it resolves the URL path /C:/... under the root).
// pkg/mobile ships only in the iOS and Android apps.
func skipFileRemotesOnWindows(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file:// test remotes are not supported by go-git on Windows (pkg/mobile is iOS/Android only)")
	}
}
