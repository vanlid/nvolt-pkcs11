package mobile

import (
	"strings"
	"testing"

	git "github.com/go-git/go-git/v5"
)

// The 25.3 app operations without a signed variant yet (S5 follow-up:
// CreateEnvironment, Rotate, RemoveMachine, .env import/export) refuse a
// signed vault with a clear error naming the CLI command, before writing
// anything.
func TestGapsOperationsRefuseSignedVaults(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutFlat} {
		t.Run(layout, func(t *testing.T) {
			e := setupSigned(t, layout)
			li := e.lapI
			want := "not available for signed vaults in the app yet"
			check := func(name string, err error, cli string) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), cli) {
					t.Errorf("%s: %v", name, err)
				}
			}
			check("CreateEnvironment", e.lap.CreateEnvironment(e.lapID, e.project, "staging", li.id, li.ck, li.s, li.blob), "pqvolt push -e staging")
			check("Rotate", e.lap.Rotate(e.lapID, e.project, "default"), "pqvolt rotate -e default")
			_, err := e.lap.RemoveMachinePlan(e.lapID, "other", li.id)
			check("RemoveMachinePlan", err, "pqvolt machine rm other")
			check("RemoveMachine", e.lap.RemoveMachine(e.lapID, "other", li.id, false, li.ck, li.s, li.blob), "pqvolt machine rm other")
			_, err = e.lap.PreviewDotEnv(e.lapID, e.project, "default", "A=1")
			check("PreviewDotEnv", err, "pqvolt push -f .env -e default")
			check("ImportDotEnv", e.lap.ImportDotEnv(e.lapID, e.project, "default", "A=1"), "pqvolt push -f .env -e default")
			_, err = e.lap.ExportDotEnv(e.lapID, e.project, "default")
			check("ExportDotEnv", err, "pqvolt pull -e default")
			r, err := git.PlainOpen(e.lap.repoDir(e.lapID))
			if err != nil {
				t.Fatal(err)
			}
			wt, _ := r.Worktree()
			if st, err := wt.Status(); err != nil || !st.IsClean() {
				t.Errorf("a refused operation changed the clone: %v %v", st, err)
			}
		})
	}
}
