package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// rc2 item 25 B: under policy hybrid a v1 wrap is refused by pull/run (the
// error names the machine and the fix) and `machine upgrade` is the way out:
// it still opens the machine's own v1 wraps and rewrites them as hybrid.
func TestPullRefusesV1WrapUnderHybridPolicyUntilUpgrade(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if err := model.SavePolicy(policyDir(f), model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if !errors.Is(err, vaultops.ErrNonHybridWrap) {
		t.Fatalf("pull of a v1 wrap under hybrid policy: %v\n%s", err, out)
	}
	for _, want := range []string{"machine " + f.self.ID, "pqvolt machine upgrade"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(out, "bar-prod") {
		t.Fatalf("secret printed despite the refusal:\n%s", out)
	}
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	out, err = captureStdout(func() error { return runPull("prod", nil, false) })
	if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull after upgrade: %v\n%s", err, out)
	}
}

// rc2 item 25 F: a declined (or unanswered) grant confirmation is an error
// (non-zero exit), not a silent success; nothing is written.
func TestGrantDeclinedIsAnError(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	before := snapshot(t, f.vaultPath)
	for _, answer := range []string{"n\n", ""} {
		_, err := withStdin(t, answer, func() error { return runMachineGrant(idle.info.ID, "prod", "") })
		if !errors.Is(err, ErrAborted) {
			t.Fatalf("answer %q: want ErrAborted, got %v", answer, err)
		}
	}
	assertUnchanged(t, "declined grant", before, snapshot(t, f.vaultPath))
}
