package selfupdate

import (
	"context"
	"net/http"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

// NewSigstore is the verifier for pqvolt's releases: the GitHub attestations
// API and the Sigstore public-good trusted root, fetched and checked through
// TUF (sigstore-go's embedded root of trust) and cached in cacheDir.
func NewSigstore(cacheDir string) *Sigstore {
	return &Sigstore{
		API:    "https://api.github.com",
		Repo:   Repo,
		Client: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: httpsOnlyRedirect},
		Trusted: func(ctx context.Context) (root.TrustedMaterial, error) {
			return root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithCachePath(cacheDir).WithContext(ctx))
		},
	}
}
