// Command pqvolt is the CLI. cmd/nvolt builds the same program under the old
// name, so `go install .../cmd/nvolt` keeps working.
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
