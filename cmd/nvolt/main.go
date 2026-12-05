// Command nvolt is the pqvolt CLI under its old name (compatibility alias;
// cmd/pqvolt is the primary entry point and builds the identical program).
package main

import (
	"fmt"
	"os"

	"github.com/iluxav/nvolt/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
