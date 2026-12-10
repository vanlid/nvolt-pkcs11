package mobile

import (
	"encoding/json"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/machineid"
)

// Machine naming and onboarding links: the same rules as the CLI
// (pkg/core/machineid, pkg/core/link), so the apps never re-implement them.
//
// Join flow for the apps:
//
//	name := SuggestMachineName(client.ListMachines(repoID), deviceName) // prefill, user may edit
//	ValidateMachineName(name)                                           // on every edit
//	id := MachineID(name, Fingerprint(ck.PublicDER()))
//	client.Join(repoID, id, hostname, ck, sealer)                       // id used unchanged

// Fingerprint returns the fingerprint the vault records for a public key:
// "SHA256:" + base64(sha256(publicKeyDER)), publicKeyDER being PKIX/SPKI DER
// (ClassicalKey.PublicDER).
func Fingerprint(publicKeyDER []byte) string {
	return hybrid.Fingerprint(publicKeyDER)
}

// MachineID returns the machine ID for name and fingerprint, exactly as the
// CLI does (`nvolt machine init --name <name>`): "<name>-<suffix>", suffix
// being the first 7 characters of the fingerprint's base64 after "SHA256:"
// with '/', '\' and ':' replaced by '_'. An empty name gives "m-<suffix>".
// name is not validated here: call ValidateMachineName first.
func MachineID(name, fingerprint string) string {
	return machineid.Generate(name, "", fingerprint)
}

// ValidateMachineName returns an error if name contains '/', '\', '..' or a
// control character (the CLI's rule). Join applies the same rule to the
// machine ID.
func ValidateMachineName(name string) error {
	return machineid.Validate(name)
}

// SanitizeDeviceName turns a device display name ("Pixel 10") into a
// machine-name label ("pixel-10"): lowercase a-z, 0-9 and single '-', at
// most 32 characters, possibly "".
func SanitizeDeviceName(raw string) string {
	return machineid.SanitizeDevice(raw)
}

// machineIDs extracts IDs from either ListMachines JSON ([{"id":...}]) or a
// JSON array of strings. Anything else yields nil.
func machineIDs(machineIDsJSON string) []string {
	var strs []string
	if json.Unmarshal([]byte(machineIDsJSON), &strs) == nil {
		return strs
	}
	var objs []struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(machineIDsJSON), &objs) != nil {
		return nil
	}
	ids := make([]string, 0, len(objs))
	for _, o := range objs {
		ids = append(ids, o.ID)
	}
	return ids
}

// SuggestMachineIDPrefix returns the naming prefix the repo's machines share
// ("wvanl-"), or "". machineIDsJSON is Client.ListMachines output or a JSON
// array of ID strings; invalid JSON gives "". Rule (pkg/core/machineid
// SuggestPrefix): at least two distinct IDs whose first segment up to and
// including the first '-' is identical and not the CLI default "m-".
func SuggestMachineIDPrefix(machineIDsJSON string) string {
	return machineid.SuggestPrefix(machineIDs(machineIDsJSON))
}

// SuggestMachineName is the name to prefill on the Join screen:
// SuggestMachineIDPrefix + SanitizeDeviceName(deviceName) ("wvanl-pixel-10"),
// else "m-" + SanitizeDeviceName(deviceName) ("m-pixel-10"); an empty label
// becomes "device". Pass it (or the user's edit) to MachineID.
func SuggestMachineName(machineIDsJSON, deviceName string) string {
	return machineid.SuggestName(machineIDs(machineIDsJSON), deviceName)
}

// ParseLink strictly parses an onboarding link scanned from a QR code
// (`nvolt mobile link`): nvolt://add?repo=<https://github.com/owner/repo>
// [&vault=<vault ID>][&token=<token>]. It returns JSON
// {"repo":"https://github.com/owner/repo", "token":""|"<token>",
// "vault_id":""|"<pqv1-...>"} (repo canonical, without ".git"; vault_id is a
// signed vault's ID: pass it to AddRepoWithVault, which pins it). Anything else (other
// scheme or host, http, other git hosts, userinfo, port, path, fragment,
// unknown or repeated parameters, bad token charset) is an error; errors
// never contain the token.
//
// A reserved "vault" parameter (the signed-vault ID of 1.0.25.4) is accepted
// and returned as "vault" when present; the apps do not act on it yet.
func ParseLink(uri string) (string, error) {
	l, err := link.Parse(uri)
	if err != nil {
		return "", err
	}
	return jsonString(l)
}

// BuildLink returns the onboarding link the apps' "Show QR" encodes, built
// by the same function as `pqvolt mobile link` (link.Encode), so a QR from
// the CLI and from an app never differ: nvolt://add?repo=<repo>[&token=<token>].
// repoURL must be a GitHub repo (the link format is GitHub-only: an app never
// puts another host's repo or token in a QR); githubToken is "" for a
// repo-only link and otherwise the app's GitHub token, included only when
// the user turned "Include this device's token" on. Errors never contain
// the token.
func BuildLink(repoURL, githubToken string) (string, error) {
	return link.Encode(link.Link{Repo: repoURL, Token: githubToken})
}

// BuildLinkWithVault is BuildLink for a signed vault: the link also carries
// the vault ID (nvolt://add?repo=<repo>&vault=<vault ID>[&token=<token>]),
// so the device that scans it pins that ID (AddRepoWithVault) instead of
// asking. The apps pass the ID this device pinned (VaultStatus "vault_id"
// with "pinned"), never one read from repo content alone. vaultID "" is
// BuildLink. The same builder as `pqvolt mobile link` (link.Encode).
func BuildLinkWithVault(repoURL, vaultID, githubToken string) (string, error) {
	return link.Encode(link.Link{Repo: repoURL, VaultID: vaultID, Token: githubToken})
}
