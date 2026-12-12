package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/sigvectors"
)

// RunSignedVectors checks the signed-vault golden vectors
// (testdata/vectors/signed, schema pqvolt-signed-vector/1) through the same
// core code the app uses and returns "ok <n>". dirOrJSON takes the same
// forms as RunVectors: a directory of vector files, or the JSON of one
// vector object or an array of them. RunVectors is unchanged: it never
// reads the signed/ subdirectory.
func (c *Client) RunSignedVectors(dirOrJSON string) (string, error) {
	var raws []json.RawMessage
	s := strings.TrimSpace(dirOrJSON)
	switch {
	case strings.HasPrefix(s, "["):
		if err := json.Unmarshal([]byte(s), &raws); err != nil {
			return "", fmt.Errorf("signed vectors: %w", err)
		}
	case strings.HasPrefix(s, "{"):
		raws = []json.RawMessage{json.RawMessage(s)}
	default:
		files, err := filepath.Glob(filepath.Join(dirOrJSON, "*.json"))
		if err != nil {
			return "", err
		}
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			raws = append(raws, b)
		}
	}
	if len(raws) == 0 {
		return "", errors.New("signed vectors: none found")
	}
	for i, raw := range raws {
		if err := sigvectors.Check(raw); err != nil {
			return "", fmt.Errorf("signed vector %d: %w", i, err)
		}
	}
	return "ok " + strconv.Itoa(len(raws)), nil
}
