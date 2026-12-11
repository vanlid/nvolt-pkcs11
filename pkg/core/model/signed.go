package model

import (
	"time"

	"github.com/iluxav/nvolt/pkg/types"
)

// Signed vaults (release 1.0.25.4) split the project's keyinfo.json and
// .rotation-pending.json into one file per environment, so a member with
// access to one environment can sign its own changes and parallel branches
// merge: <project>/keyinfo/<env>.json and <project>/rotation-pending/<env>.json.
const (
	KeyInfoDir = "keyinfo"
	PendingDir = "rotation-pending"
)

// EnvKeyRef names an earlier environment key: its master-key ID and its
// environment signing public key.
type EnvKeyRef struct {
	KeyID     string              `json:"key_id"`
	EnvPublic types.SigningPublic `json:"env_public"`
}

// EnvKeyInfo is keyinfo/<env>.json: the environment's current master-key ID
// and signing public key (derived from the master key), and every earlier
// key, oldest first (Prev is History's last entry). Signed by a member
// ("sig"), the environment key ("env_sig") and, after a rotation, the
// previous environment key ("prev_env_sig").
type EnvKeyInfo struct {
	V         int                 `json:"v"`
	Project   string              `json:"project"`
	Env       string              `json:"env"`
	KeyID     string              `json:"key_id"`
	EnvPublic types.SigningPublic `json:"env_public"`
	Prev      *EnvKeyRef          `json:"prev,omitempty"`
	History   []EnvKeyRef         `json:"history,omitempty"`
	RotatedBy string              `json:"rotated_by"`
	RotatedAt time.Time           `json:"rotated_at"`
}

// PendingEntry is one machine removed from an environment without a key
// rotation.
type PendingEntry struct {
	MachineID string    `json:"machine_id"`
	RemovedAt time.Time `json:"removed_at"`
	RemovedBy string    `json:"removed_by"`
}

// EnvPending is rotation-pending/<env>.json, signed by a member and the
// environment key.
type EnvPending struct {
	V       int            `json:"v"`
	Project string         `json:"project"`
	Env     string         `json:"env"`
	Removed []PendingEntry `json:"removed"`
}

// SecretV3 is a signed vault's secret file: AES-256-GCM under the master key
// whose ID is KeyID, with AAD binding project, environment, key name and key
// ID. Data is base64(ciphertext||tag), Nonce base64 (12 bytes). Signed by a
// member and the environment key.
type SecretV3 struct {
	Version int    `json:"version"`
	KeyID   string `json:"key_id"`
	Data    string `json:"data"`
	Nonce   string `json:"nonce"`
}
