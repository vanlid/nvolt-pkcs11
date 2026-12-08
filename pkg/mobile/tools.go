//go:build tools

// Keeps golang.org/x/mobile in go.mod: `gomobile bind` needs
// golang.org/x/mobile/bind resolvable from this module.
package mobile

import _ "golang.org/x/mobile/bind"
