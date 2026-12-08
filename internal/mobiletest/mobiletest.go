// Package mobiletest lets host-side Go tests and fixture tools register local
// file:// repos through pkg/mobile's Client.AddRepo, which otherwise accepts
// only https://github.com/<owner>/<repo> (the apps' rc2 rule: the single
// GitHub token cannot reach other hosts).
//
// It is not a bypass the apps can reach: gomobile binds only the exported API
// of pkg/mobile itself, never of the packages it imports, and this package is
// internal to the module. Only Go code in this module (tests,
// internal/tools/iosfixture) can call AllowLocalRepos. The apps' own
// on-device tests open repos the fixture tool cloned on the host.
package mobiletest

import "sync/atomic"

var allowLocal atomic.Bool

// AllowLocalRepos sets whether AddRepo accepts file:// URLs in this process
// (default false). Call it only from tests and host-side fixture tools.
func AllowLocalRepos(allow bool) { allowLocal.Store(allow) }

// LocalReposAllowed reports whether AllowLocalRepos was called.
func LocalReposAllowed() bool { return allowLocal.Load() }
