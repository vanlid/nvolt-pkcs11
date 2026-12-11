package selfupdate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Want is what a file's build-provenance attestation must say: made by this
// repo's release workflow (ReleaseWorkflow) running for Ref at Commit.
//
// Build once, promote: a CLI binary is attested by the develop run that built
// it (Ref refs/heads/develop); a release.json by the run that published it
// (refs/tags/<tag>, or develop for the dev release). Both at the release's
// commit.
type Want struct {
	Ref    string // refs/heads/develop or refs/tags/<tag>
	Commit string // full 40-hex commit
}

// DevelopRef is the ref every promoted binary was built from.
const DevelopRef = "refs/heads/develop"

// ManifestWant is what release.json's attestation must say.
func ManifestWant(m *Manifest) Want {
	if m.Channel == Dev {
		return Want{Ref: DevelopRef, Commit: m.Build.Commit}
	}
	return Want{Ref: "refs/tags/" + m.Release, Commit: m.Build.Commit}
}

// BinaryWant is what a CLI binary's attestation must say.
func BinaryWant(m *Manifest) Want {
	return Want{Ref: DevelopRef, Commit: m.Build.Commit}
}

// Verifier checks that a file (by its sha256) has a valid build-provenance
// attestation for want. Fail closed: any doubt is an error.
type Verifier interface {
	Verify(ctx context.Context, sha256Hex string, want Want) error
}

// ErrNotAttested: no attestation of the file verified for what was wanted.
var ErrNotAttested = errors.New("no valid build attestation")

// Attestation identity (GitHub Actions OIDC through Sigstore public good).
const (
	ReleaseWorkflow = ".github/workflows/release.yml"
	actionsIssuer   = "https://token.actions.githubusercontent.com"
	slsaProvenance  = "https://slsa.dev/provenance/v1"
	maxAttestations = 8 << 20
)

// Sigstore verifies GitHub artifact attestations in-process: it reads the
// bundles from the GitHub attestations API (public, no auth) and verifies
// each with sigstore-go against the Sigstore public-good trusted root
// (Fulcio certificate chain, signed certificate timestamp, Rekor
// transparency-log entry), the artifact digest, the SLSA provenance
// predicate, and the certificate identity: SAN
// https://github.com/<Repo>/<ReleaseWorkflow>@<Ref>, issuer GitHub Actions,
// source repository <Repo> at Commit and Ref.
type Sigstore struct {
	API    string // https://api.github.com
	Repo   string // owner/name
	Client *http.Client
	// Trusted returns the trusted root (TUF in production, a recorded file in
	// tests).
	Trusted func(ctx context.Context) (root.TrustedMaterial, error)
}

type attestationsJSON struct {
	Attestations []struct {
		Bundle json.RawMessage `json:"bundle"`
	} `json:"attestations"`
}

// Verify implements Verifier.
func (s *Sigstore) Verify(ctx context.Context, digest string, want Want) error {
	if !sha256RE.MatchString(digest) || !fullSHARE.MatchString(want.Commit) || !strings.HasPrefix(want.Ref, "refs/") {
		return fmt.Errorf("%w: bad request (digest %q, commit %q, ref %q)", ErrNotAttested, digest, want.Commit, want.Ref)
	}
	bundles, err := s.fetch(ctx, digest)
	if err != nil {
		return err
	}
	if len(bundles) == 0 {
		return fmt.Errorf("%w for sha256:%s in %s", ErrNotAttested, digest, s.Repo)
	}
	tm, err := s.Trusted(ctx)
	if err != nil {
		return fmt.Errorf("loading the Sigstore trusted root: %w", err)
	}
	var errs []string
	for _, raw := range bundles {
		err := VerifyBundle(tm, raw, digest, s.Repo, want)
		if err == nil {
			return nil
		}
		errs = append(errs, err.Error())
	}
	return fmt.Errorf("%w for sha256:%s (%s@%s, commit %s): %s", ErrNotAttested, digest, ReleaseWorkflow, want.Ref, want.Commit, strings.Join(errs, "; "))
}

func (s *Sigstore) fetch(ctx context.Context, digest string) ([]json.RawMessage, error) {
	url := strings.TrimSuffix(s.API, "/") + "/repos/" + s.Repo + "/attestations/sha256:" + digest + "?per_page=30"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	c := s.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reading the attestations of sha256:%s: %w", digest, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("reading the attestations of sha256:%s: HTTP %d (GitHub API rate limit for unauthenticated requests; try again later)", digest, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("reading the attestations of sha256:%s: HTTP %d", digest, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestations+1))
	if err != nil {
		return nil, fmt.Errorf("reading the attestations of sha256:%s: %w", digest, err)
	}
	if len(b) > maxAttestations {
		return nil, fmt.Errorf("reading the attestations of sha256:%s: response larger than %d bytes", digest, maxAttestations)
	}
	var j attestationsJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("reading the attestations of sha256:%s: %w", digest, err)
	}
	var out []json.RawMessage
	for _, a := range j.Attestations {
		// Only inline bundles: GitHub also offers a compressed bundle_url,
		// which this client does not read (fail closed: no bundle, no trust).
		if len(a.Bundle) > 0 && string(a.Bundle) != "null" {
			out = append(out, a.Bundle)
		}
	}
	return out, nil
}

// VerifyBundle verifies one Sigstore bundle (JSON) for the file with that
// sha256: see Sigstore.
func VerifyBundle(tm root.TrustedMaterial, raw []byte, digest, repo string, want Want) error {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	v, err := verify.NewVerifier(tm,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	repoURL := "https://github.com/" + repo
	san, err := verify.NewSANMatcher(repoURL+"/"+ReleaseWorkflow+"@"+want.Ref, "")
	if err != nil {
		return err
	}
	iss, err := verify.NewIssuerMatcher(actionsIssuer, "")
	if err != nil {
		return err
	}
	id, err := verify.NewCertificateIdentity(san, iss, certificate.Extensions{
		SourceRepositoryURI:    repoURL,
		SourceRepositoryDigest: want.Commit,
		SourceRepositoryRef:    want.Ref,
	})
	if err != nil {
		return err
	}
	d, err := hex.DecodeString(digest)
	if err != nil {
		return err
	}
	res, err := v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", d), verify.WithCertificateIdentity(id)))
	if err != nil {
		return err
	}
	if res.Statement == nil || res.Statement.PredicateType != slsaProvenance {
		return fmt.Errorf("not a SLSA build provenance attestation")
	}
	return nil
}
