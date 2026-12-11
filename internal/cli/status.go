package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/lipgloss"
	"github.com/iluxav/nvolt/internal/config"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/spf13/cobra"
)

var (
	statusProject     string
	statusEnvironment string
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show vault status and configuration overview",
	Long: `Display a tree view of your vault structure including:
- Mode (local or global)
- Organizations and projects
- Environments and secrets
- Registered machines, with short protection tags ([sw], [tpm], [tpm, sw-pin],
  [hw], [p11], pq:<sealer>; README "Protection tags")

The current project and environment are highlighted.

Examples:
  pqvolt status
  pqvolt status -p myproject
  pqvolt status -e production
  pqvolt status -p myproject -e staging`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runStatus()
	},
}

// Styles for the status display
var (
	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("220")). // Gold
			MarginTop(1).
			MarginBottom(1)

	labelStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("14")) // Cyan

	valueStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("252")) // Light gray
)

func runStatus() error {
	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		fmt.Println(ui.Gray("No vault initialized"))
		fmt.Println("\nRun 'pqvolt init' to get started")
		return nil
	}

	mode := vault.GetVaultMode(vaultPath)
	isGlobal := mode == vault.ModeGlobal
	if err := checkDowngrade(vaultPath); err != nil {
		return err
	}

	// Get current machine info
	currentMachine, err := vault.LoadMachineInfo()
	machineID := "(unknown)"
	if err == nil {
		machineID = currentMachine.ID
	}

	// Print header
	fmt.Println()
	fmt.Println(headerStyle.Render("📊 Vault Status"))

	// Display store and machine info
	modeStr := "Local"
	if isGlobal {
		modeStr = "Global"
	}
	fmt.Printf("%s %s (%s)\n", labelStyle.Render("Store:"), valueStyle.Render(modeStr), valueStyle.Render(vaultPath))
	// The current machine's tags: from its token when it can be read (the
	// level behind the Protection sentence), else from its record.
	var currentTags string
	var protection string
	if currentMachine != nil {
		var level keyprovider.ProtectionLevel
		protection, level = machineKeyProtection(currentMachine.KeySource)
		currentTags = keyprovider.FormatTags(keyprovider.MachineTags(currentMachine, level))
	}
	machineLine := valueStyle.Render(machineID)
	if currentTags != "" {
		machineLine += " " + valueStyle.Render(currentTags)
	}
	fmt.Printf("%s %s\n", labelStyle.Render("Machine:"), machineLine)
	if currentMachine != nil {
		if protection != "" {
			fmt.Printf("%s %s\n", labelStyle.Render("Protection:"), valueStyle.Render(protection))
		}
		if f := fido2PINStatus(currentMachine.KeySource); f != "" {
			fmt.Printf("%s %s\n", labelStyle.Render("FIDO2 PIN:"), valueStyle.Render(f))
		}
	}
	printPolicyStatus(vaultPath, isGlobal)
	printRotationPending(vaultPath, isGlobal)
	fmt.Println()

	if isGlobal {
		return displayGlobalStatus(vaultPath, currentTags)
	}
	return displayLocalStatus(vaultPath, currentTags)
}

func displayLocalStatus(vaultPath, currentTags string) error {
	paths := vault.GetVaultPaths(vaultPath, "")

	// Get project name
	cwd, _ := os.Getwd()
	projectName, _, err := config.GetProjectName(cwd, "")
	if err != nil {
		projectName = "local"
	}

	// Determine the git repo path (for local mode, it's the current directory)
	repoPath := cwd

	// List environments
	envDirs, err := vault.ListDirs(paths.Secrets)
	if err != nil || len(envDirs) == 0 {
		fmt.Println(valueStyle.Render("No environments found"))
		return nil
	}

	sort.Strings(envDirs)

	// Build flat table data
	var rows [][]string

	for _, envDir := range envDirs {
		envName := vault.GetDirName(envDir)

		// Filter by environment if specified
		if statusEnvironment != "" && envName != statusEnvironment {
			continue
		}

		secretFiles, err := vault.ListFiles(envDir)
		if err != nil {
			continue
		}

		if len(secretFiles) == 0 {
			// Show environment even if no secrets
			rows = append(rows, []string{projectName, envName, valueStyle.Render("(no secrets)"), "-", "-"})
		} else {
			// Add a row for each secret
			for _, secretFile := range secretFiles {
				secretKey := vault.GetSecretKeyFromFilename(secretFile)

				// Get git history for this file
				relPath, _ := filepath.Rel(repoPath, secretFile)
				history, _ := git.GetFileHistory(repoPath, relPath)

				lastModified := "-"
				modifiedBy := "-"
				if history.LastModified != "" {
					lastModified = history.LastModified
				}
				if history.ModifiedBy != "" {
					modifiedBy = history.ModifiedBy
				}

				rows = append(rows, []string{projectName, envName, secretKey, lastModified, modifiedBy})
			}
		}
	}

	// Render table
	fmt.Println(headerStyle.Render("Secrets"))
	if len(rows) == 0 {
		fmt.Println(valueStyle.Render("No secrets found matching the filter criteria"))
	} else {
		fmt.Println(renderTable([]string{"Project Name", "Environment", "Env Var", "Last Modified", "Modified By"}, rows))
	}
	fmt.Println()

	// Display machine access
	if err := displayMachineAccess(paths, projectName); err != nil {
		return err
	}

	return displayMachines(paths, currentTags)
}

func displayGlobalStatus(vaultPath, currentTags string) error {
	// List all projects in the global vault
	entries, err := os.ReadDir(vaultPath)
	if err != nil {
		return fmt.Errorf("failed to read vault directory: %w", err)
	}

	var projects []string
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != "machines" && !strings.HasPrefix(entry.Name(), ".") {
			projects = append(projects, entry.Name())
		}
	}

	if len(projects) == 0 {
		fmt.Println(valueStyle.Render("No projects found"))
		return nil
	}

	sort.Strings(projects)

	// For global mode, the repo path is the vault path itself
	repoPath := vaultPath

	// Build flat table data for all projects
	var rows [][]string
	for _, project := range projects {
		// Filter by project if specified
		if statusProject != "" && project != statusProject {
			continue
		}

		paths := vault.GetVaultPaths(vaultPath, project)
		envDirs, err := vault.ListDirs(paths.Secrets)
		if err != nil {
			continue
		}

		sort.Strings(envDirs)

		for _, envDir := range envDirs {
			envName := vault.GetDirName(envDir)

			// Filter by environment if specified
			if statusEnvironment != "" && envName != statusEnvironment {
				continue
			}

			secretFiles, err := vault.ListFiles(envDir)
			if err != nil {
				continue
			}

			if len(secretFiles) == 0 {
				// Show environment even if no secrets
				rows = append(rows, []string{project, envName, valueStyle.Render("(no secrets)"), "-", "-"})
			} else {
				// Add a row for each secret
				for _, secretFile := range secretFiles {
					key := vault.GetSecretKeyFromFilename(secretFile)

					// Get git history for this file
					relPath, _ := filepath.Rel(repoPath, secretFile)
					history, _ := git.GetFileHistory(repoPath, relPath)

					lastModified := "-"
					modifiedBy := "-"
					if history.LastModified != "" {
						lastModified = history.LastModified
					}
					if history.ModifiedBy != "" {
						modifiedBy = history.ModifiedBy
					}

					rows = append(rows, []string{project, envName, key, lastModified, modifiedBy})
				}
			}
		}
	}

	// Render table
	fmt.Println(headerStyle.Render("Secrets"))
	if len(rows) == 0 {
		fmt.Println(valueStyle.Render("No secrets found matching the filter criteria"))
	} else {
		fmt.Println(renderTable([]string{"Project Name", "Environment", "Env Var", "Last Modified", "Modified By"}, rows))
	}
	fmt.Println()

	// Display machine access for all projects
	if err := displayGlobalMachineAccess(vaultPath, projects); err != nil {
		return err
	}

	// Show machines using the root-level machines directory
	paths := vault.GetVaultPaths(vaultPath, "")
	return displayMachines(paths, currentTags)
}

func displayMachineAccess(paths *vault.Paths, projectName string) error {
	// Get all machines
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return err
	}

	if len(machines) == 0 {
		return nil
	}

	// Get all environments to check for wrapped keys
	envDirs, err := vault.ListDirs(paths.Secrets)
	if err != nil {
		return err
	}
	envs := statusEnvNames(envDirs)
	pv := loadProjectWraps(paths, envs)

	var rows [][]string
	for _, machine := range machines {
		if row, ok := pv.accessRow(machine.ID, projectName, envs); ok {
			rows = append(rows, row)
		}
	}
	printAccessTable(rows, envs)
	return nil
}

func displayGlobalMachineAccess(vaultPath string, projects []string) error {
	// Get all machines from root machines directory
	rootPaths := vault.GetVaultPaths(vaultPath, "")
	machines, err := vault.ListMachines(rootPaths)
	if err != nil {
		return err
	}

	if len(machines) == 0 {
		return nil
	}

	// One column per environment name found in any shown project.
	var shown []string
	byProject := map[string]projectWraps{}
	envSet := map[string]bool{}
	for _, project := range projects {
		// Filter by project if specified
		if statusProject != "" && project != statusProject {
			continue
		}
		paths := vault.GetVaultPaths(vaultPath, project)
		envDirs, err := vault.ListDirs(paths.Secrets)
		if err != nil {
			continue
		}
		envs := statusEnvNames(envDirs)
		shown = append(shown, project)
		byProject[project] = loadProjectWraps(paths, envs)
		for _, e := range envs {
			envSet[e] = true
		}
	}
	var allEnvs []string
	for e := range envSet {
		allEnvs = append(allEnvs, e)
	}
	sort.Strings(allEnvs)

	var rows [][]string
	for _, machine := range machines {
		for _, project := range shown {
			if row, ok := byProject[project].accessRow(machine.ID, project, allEnvs); ok {
				rows = append(rows, row)
			}
		}
	}
	printAccessTable(rows, allEnvs)
	return nil
}

// statusEnvNames returns the sorted environment names of envDirs that pass
// the -e filter.
func statusEnvNames(envDirs []string) []string {
	var out []string
	for _, d := range envDirs {
		name := vault.GetDirName(d)
		if statusEnvironment != "" && name != statusEnvironment {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// projectWraps holds the wrap schemes of one project: env -> machine ->
// vaultops.WrapSchemeV1|Hybrid|Classical.
// An env whose wrap files could not all be parsed is in unreadable; its
// cells fall back to "?" for every machine that has a wrap file there.
type projectWraps struct {
	paths      *vault.Paths
	versions   map[string]map[string]string
	unreadable map[string]bool
}

func loadProjectWraps(paths *vault.Paths, envs []string) projectWraps {
	pw := projectWraps{paths: paths, versions: map[string]map[string]string{}, unreadable: map[string]bool{}}
	cv := vault.CoreVault(paths)
	signed := vaultops.IsSigned(cv)
	for _, env := range envs {
		if signed {
			pw.versions[env] = signedWrapCells(paths, env)
			continue
		}
		vers, err := cv.WrapSchemes(env)
		if err != nil {
			pw.unreadable[env] = true
			continue
		}
		pw.versions[env] = vers
	}
	return pw
}

// cell is the access cell of machineID in env: "v1", "v2" (hybrid),
// "classical" (classical-v1, no ML-KEM; rc2 item 25 F: it showed as "v2"),
// "?" (wrap file present but unreadable) or "-" (no access).
func (pw projectWraps) cell(env, machineID string) string {
	if pw.unreadable[env] {
		if vault.FileExists(pw.paths.GetWrappedKeyPath(env, machineID)) {
			return "?"
		}
		return "-"
	}
	switch pw.versions[env][machineID] {
	case vaultops.WrapSchemeV1:
		return "v1"
	case vaultops.WrapSchemeHybrid:
		return "v2"
	case vaultops.WrapSchemeClassical:
		return "classical"
	case wrapSchemeSigned:
		return "v3"
	case wrapSchemeOther:
		return "?"
	}
	return "-"
}

// Signed vaults (release 1.0.25.3): their wraps are version 3, shown as
// "v3" (signatures are checked by pull and vault verify, not here).
const (
	wrapSchemeSigned = "signed-v3"
	wrapSchemeOther  = "other"
)

// signedWrapCells maps each wrap file of env to wrapSchemeSigned (version 3)
// or wrapSchemeOther.
func signedWrapCells(paths *vault.Paths, env string) map[string]string {
	out := map[string]string{}
	ents, _ := os.ReadDir(paths.GetWrappedKeysEnvPath(env))
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || id == "" {
			continue
		}
		var head struct {
			Version int `json:"version"`
		}
		b, err := os.ReadFile(filepath.Join(paths.GetWrappedKeysEnvPath(env), e.Name()))
		if err == nil && json.Unmarshal(b, &head) == nil && head.Version == 3 {
			out[id] = wrapSchemeSigned
		} else {
			out[id] = wrapSchemeOther
		}
	}
	return out
}

// accessRow is machineID's row (machine, project, one cell per env); ok is
// false when the machine has access to none of envs.
func (pw projectWraps) accessRow(machineID, project string, envs []string) ([]string, bool) {
	if pw.paths == nil {
		return nil, false
	}
	row := []string{machineID, project}
	has := false
	for _, env := range envs {
		c := pw.cell(env, machineID)
		has = has || c != "-"
		row = append(row, c)
	}
	return row, has
}

func printAccessTable(rows [][]string, envs []string) {
	if len(rows) == 0 {
		return
	}
	fmt.Println(headerStyle.Render("Machine Access"))
	fmt.Println(renderTable(append([]string{"Machine ID", "Project"}, envs...), rows))
	fmt.Println()
}

// printPolicyStatus prints the vault policy and, under policy hybrid, how
// many non-hybrid wraps (v1, and classical-v1 since rc2 item 25 F) remain
// anywhere in the vault (all projects and envs, regardless of -p/-e: the
// warning is about the vault, not the view). Such wraps are refused when
// read under policy hybrid.
func printPolicyStatus(vaultPath string, isGlobal bool) {
	machines := vault.GetVaultPaths(vaultPath, "").Machines
	pol, err := model.LoadPolicy(filepath.Dir(machines))
	if err != nil {
		fmt.Printf("%s %s\n", labelStyle.Render("Policy:"), ui.Red(err.Error()))
		return
	}
	if isSignedVault(vaultPath) {
		// Signed vaults keep min_scheme hybrid; their version-3 wraps are
		// all hybrid (checked by pull and vault verify).
		fmt.Printf("%s %s\n", labelStyle.Render("Policy:"), valueStyle.Render("min_scheme "+pol.MinScheme+", signed"))
		return
	}
	fmt.Printf("%s %s\n", labelStyle.Render("Policy:"), valueStyle.Render("min_scheme "+pol.MinScheme))
	if pol.MinScheme != "hybrid" {
		return
	}
	projects := []string{""}
	if isGlobal {
		projects = orgProjects(vaultPath)
	}
	n, nc, bad := 0, 0, 0
	for _, project := range projects {
		paths := vault.GetVaultPaths(vaultPath, project)
		envDirs, _ := vault.ListDirs(paths.WrappedKeys)
		for _, d := range envDirs {
			vers, err := vault.CoreVault(paths).WrapSchemes(vault.GetDirName(d))
			if err != nil {
				bad++
				continue
			}
			for _, v := range vers {
				switch v {
				case vaultops.WrapSchemeV1:
					n++
				case vaultops.WrapSchemeClassical:
					nc++
				}
			}
		}
	}
	if n > 0 {
		fmt.Println(ui.Yellow(fmt.Sprintf("⚠ %d v1 wraps remain (policy hybrid)", n)))
	}
	if nc > 0 {
		fmt.Println(ui.Yellow(fmt.Sprintf("⚠ %d classical-v1 wraps remain (policy hybrid)", nc)))
	}
	if bad > 0 {
		fmt.Println(ui.Yellow(fmt.Sprintf("⚠ %d environment(s) have wrap files that do not parse (policy hybrid not checked there)", bad)))
	}
}

// printRotationPending lists environments where machines were removed
// without a key rotation (all projects and envs, regardless of -p/-e).
func printRotationPending(vaultPath string, isGlobal bool) {
	projects := []string{""}
	if isGlobal {
		projects = orgProjects(vaultPath)
	}
	if isSignedVault(vaultPath) {
		printSignedRotationPending(vaultPath, projects)
		return
	}
	for _, project := range projects {
		pend, err := vault.CoreVault(vault.GetVaultPaths(vaultPath, project)).RotationPending()
		if err != nil {
			fmt.Printf("%s %s\n", labelStyle.Render("Rotation pending:"), ui.Red(err.Error()))
			continue
		}
		envs := make([]string, 0, len(pend))
		for env := range pend {
			envs = append(envs, env)
		}
		sort.Strings(envs)
		for _, env := range envs {
			var who []string
			for _, r := range pend[env] {
				who = append(who, fmt.Sprintf("%s (%s by %s)", r.MachineID, r.RemovedAt.Format("2006-01-02"), r.RemovedBy))
			}
			label, flag := env, "-e "+env
			if project != "" {
				label, flag = project+"/"+env, "-p "+project+" -e "+env
			}
			fmt.Println(ui.Yellow(fmt.Sprintf("⚠ Rotation pending: %s: removed %s can still decrypt with the old key; run `pqvolt rotate %s`",
				label, strings.Join(who, ", "), flag)))
		}
	}
}

// printSignedRotationPending is printRotationPending for a signed vault:
// the verified rotation-pending/<env>.json of every environment.
func printSignedRotationPending(vaultPath string, projects []string) {
	for _, project := range projects {
		sc, err := openSigned(vaultPath, project)
		if err != nil || sc == nil {
			if err != nil {
				fmt.Printf("%s %s\n", labelStyle.Render("Rotation pending:"), ui.Red(err.Error()))
			}
			continue
		}
		dir := filepath.Join(filepath.Dir(sc.sv.SecretsDir), model.PendingDir)
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			env, ok := strings.CutSuffix(e.Name(), ".json")
			if !ok || e.IsDir() {
				continue
			}
			pend, err := sc.sv.RotationPending(env)
			label, flag := env, "-e "+env
			if project != "" {
				label, flag = project+"/"+env, "-p "+project+" -e "+env
			}
			if err != nil {
				fmt.Printf("%s %s: %s\n", labelStyle.Render("Rotation pending:"), label, ui.Red(err.Error()))
				continue
			}
			var who []string
			for _, r := range pend {
				who = append(who, fmt.Sprintf("%s (%s by %s)", r.MachineID, r.RemovedAt.Format("2006-01-02"), r.RemovedBy))
			}
			if len(who) > 0 {
				fmt.Println(ui.Yellow(fmt.Sprintf("⚠ Rotation pending: %s: removed %s can still decrypt with the old key; run `pqvolt rotate %s`",
					label, strings.Join(who, ", "), flag)))
			}
		}
		sc.close()
	}
}

// displayMachines prints the Registered Machines table with each machine's
// protection tags (the current machine's are currentTags, read from its
// token when possible; the others' come from their vault records).
func displayMachines(paths *vault.Paths, currentTags string) error {
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return err
	}

	currentMachine, err := vault.LoadMachineInfo()
	var currentID string
	if err == nil {
		currentID = currentMachine.ID
	}

	if len(machines) == 0 {
		fmt.Println(valueStyle.Render("No machines registered"))
		return nil
	}

	// Sort machines, put current first
	sort.Slice(machines, func(i, j int) bool {
		if machines[i].ID == currentID {
			return true
		}
		if machines[j].ID == currentID {
			return false
		}
		return machines[i].ID < machines[j].ID
	})

	// Build machines table
	var rows [][]string
	for _, m := range machines {
		isCurrent := m.ID == currentID

		machineDisplay := m.ID
		statusDisplay := "registered"
		tags := keyprovider.FormatTags(keyprovider.MachineTags(m, ""))

		if isCurrent {
			statusDisplay = "current"
			if currentTags != "" {
				tags = currentTags
			}
		}

		rows = append(rows, []string{machineDisplay, statusDisplay, tags})
	}

	// Render table
	fmt.Println(headerStyle.Render("Registered Machines"))
	fmt.Println(renderTable([]string{"Machine ID", "Status", "Protection"}, rows))

	return nil
}

// Helper to strip ANSI codes for accurate length calculation
func stripAnsiCodes(s string) string {
	// Remove ANSI escape sequences
	result := ""
	inEscape := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			inEscape = true
			i++
			continue
		}
		if inEscape {
			if (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') {
				inEscape = false
			}
			continue
		}
		result += string(s[i])
	}
	return result
}

// renderTable renders a proper table with borders using bubbles/table
func renderTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return ""
	}

	// Create table columns
	columns := make([]table.Column, len(headers))
	for i, header := range headers {
		// Calculate column width based on actual content (stripping ANSI codes)
		width := len(header)
		for _, row := range rows {
			if i < len(row) {
				// Strip ANSI codes to get actual text length
				plainText := stripAnsiCodes(row[i])
				if len(plainText) > width {
					width = len(plainText)
				}
			}
		}
		columns[i] = table.Column{
			Title: header,
			Width: width + 2,
		}
	}

	// Convert rows to table.Row
	tableRows := make([]table.Row, len(rows))
	for i, row := range rows {
		tableRows[i] = table.Row(row)
	}

	// Create table style
	s := table.DefaultStyles()
	s.Header = s.Header.
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color("240")).
		BorderBottom(true).
		Bold(true).
		Foreground(lipgloss.Color("220")) // Gold
	s.Selected = s.Selected.
		Foreground(lipgloss.Color("252")).
		Background(lipgloss.Color("0")).
		Bold(false)

	// Create and configure table
	t := table.New(
		table.WithColumns(columns),
		table.WithRows(tableRows),
		table.WithFocused(false),
		table.WithStyles(s),
	)

	// Set height after creation to fit content
	// Need extra row for proper display (accounts for header rendering)
	t.SetHeight(len(tableRows) + 2)

	return t.View()
}

func init() {
	rootCmd.AddCommand(statusCmd)
	statusCmd.Flags().StringVarP(&statusProject, "project", "p", "", "Filter by project name")
	statusCmd.Flags().StringVarP(&statusEnvironment, "environment", "e", "", "Filter by environment name")
}
