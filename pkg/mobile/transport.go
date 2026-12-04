package mobile

import (
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	"github.com/go-git/go-git/v5/plumbing/transport/server"
)

// go-git's default file:// transport runs the git-upload-pack /
// git-receive-pack binaries, which do not exist on a phone (an iOS process
// cannot spawn anything). Serve file:// in-process instead, so AddRepo, Sync
// and Push work on local repos everywhere (the apps' on-device tests use
// file:// fixtures; real vaults use https://).
func init() {
	client.InstallProtocol("file", server.DefaultServer)
}
