package selfupdate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// A real attestation, recorded (testdata/attest/README.md): pqvolt-linux-amd64
// of v1.0.25.2-p11, built by release.yml@refs/tags/v1.0.25.2-p11.
const (
	recDigest = "594c68eb56a6f234faf159d988567260a99941656df3f47de147c6cb5f98bd0c"
	recCommit = "a6e3fe5892ec631096c3614044d92bdb8ddd169c"
	recRef    = "refs/tags/v1.0.25.2-p11"
)

func recorded(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "attest", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sigstoreFor serves body for every attestations request (status code) and
// verifies against the recorded trusted root.
func sigstoreFor(t *testing.T, status int, body []byte) (*Sigstore, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	tr := recorded(t, "trusted_root.json")
	return &Sigstore{
		API:    srv.URL,
		Repo:   Repo,
		Client: srv.Client(),
		Trusted: func(context.Context) (root.TrustedMaterial, error) {
			return root.NewTrustedRootFromJSON(tr)
		},
	}, &paths
}

func TestSigstoreVerifiesARealAttestation(t *testing.T) {
	s, paths := sigstoreFor(t, http.StatusOK, recorded(t, "v1.0.25.2-p11-pqvolt-linux-amd64.json"))
	if err := s.Verify(context.Background(), recDigest, Want{Ref: recRef, Commit: recCommit}); err != nil {
		t.Fatal(err)
	}
	if len(*paths) != 1 || (*paths)[0] != "/repos/pqvolt/pqvolt/attestations/sha256:"+recDigest {
		t.Fatalf("requests %v", *paths)
	}
}

// Every part of the identity and the digest is checked: the same real bundle
// fails for another ref (a develop build), commit, file or repository.
func TestSigstoreRefusesAnotherIdentity(t *testing.T) {
	body := recorded(t, "v1.0.25.2-p11-pqvolt-linux-amd64.json")
	other := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name   string
		repo   string
		digest string
		want   Want
	}{
		{"develop ref", Repo, recDigest, Want{Ref: DevelopRef, Commit: recCommit}},
		{"another tag", Repo, recDigest, Want{Ref: "refs/tags/v1.0.25.3-rc1", Commit: recCommit}},
		{"another commit", Repo, recDigest, Want{Ref: recRef, Commit: strings.Repeat("1", 40)}},
		{"another file", Repo, other, Want{Ref: recRef, Commit: recCommit}},
		{"another repo", "someone/pqvolt", recDigest, Want{Ref: recRef, Commit: recCommit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := sigstoreFor(t, http.StatusOK, body)
			s.Repo = tc.repo
			err := s.Verify(context.Background(), tc.digest, tc.want)
			if !errors.Is(err, ErrNotAttested) {
				t.Fatalf("err = %v, want ErrNotAttested", err)
			}
		})
	}
}

func TestSigstoreFailsClosed(t *testing.T) {
	want := Want{Ref: recRef, Commit: recCommit}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		is     error
	}{
		{"no attestation (404)", http.StatusNotFound, `{"message":"Not Found"}`, ErrNotAttested},
		{"empty list", http.StatusOK, `{"attestations":[]}`, ErrNotAttested},
		{"bundle only by URL", http.StatusOK, `{"attestations":[{"bundle":null,"bundle_url":"https://example/x.json.sn"}]}`, ErrNotAttested},
		{"garbage bundle", http.StatusOK, `{"attestations":[{"bundle":{"mediaType":"x"}}]}`, ErrNotAttested},
		{"rate limit", http.StatusForbidden, `{}`, nil},
		{"server error", http.StatusInternalServerError, `{}`, nil},
		{"not JSON", http.StatusOK, `<html>`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := sigstoreFor(t, tc.status, []byte(tc.body))
			err := s.Verify(context.Background(), recDigest, want)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	// Bad requests never reach the network.
	s, paths := sigstoreFor(t, http.StatusOK, recorded(t, "v1.0.25.2-p11-pqvolt-linux-amd64.json"))
	for _, w := range []Want{{Ref: recRef, Commit: "a6e3fe5"}, {Ref: "v1.0.25.2-p11", Commit: recCommit}} {
		if err := s.Verify(context.Background(), recDigest, w); !errors.Is(err, ErrNotAttested) {
			t.Fatalf("want %+v: err = %v", w, err)
		}
	}
	if err := s.Verify(context.Background(), "../x", want); !errors.Is(err, ErrNotAttested) {
		t.Fatalf("bad digest: err = %v", err)
	}
	if len(*paths) != 0 {
		t.Fatalf("requests %v", *paths)
	}
}

func TestWants(t *testing.T) {
	c := strings.Repeat("c", 40)
	b := Build{Base: "1.0.25.3", N: 9, Commit: c}
	for _, tc := range []struct {
		m        Manifest
		manifest string
	}{
		{Manifest{Release: "dev", Channel: Dev, Build: b}, DevelopRef},
		{Manifest{Release: "v1.0.25.3-rc1", Channel: RC, Build: b}, "refs/tags/v1.0.25.3-rc1"},
		{Manifest{Release: "v1.0.25.3", Channel: Stable, Build: b}, "refs/tags/v1.0.25.3"},
	} {
		if w := ManifestWant(&tc.m); w.Ref != tc.manifest || w.Commit != c {
			t.Errorf("%s: ManifestWant = %+v", tc.m.Release, w)
		}
		// Build once: every binary comes from develop, whatever the release.
		if w := BinaryWant(&tc.m); w.Ref != DevelopRef || w.Commit != c {
			t.Errorf("%s: BinaryWant = %+v", tc.m.Release, w)
		}
	}
}
