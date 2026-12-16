// Package result defines the scan result: the versioned JSON document a scan writes, and the verdicts in it.
// The fields of Endpoint follow the endpoint_results table of the control plane.
package result

import "time"

// SchemaVersion changes with the JSON: the minor for added fields, the major for anything else.
const SchemaVersion = "1.1"

// Scan is the whole document.
type Scan struct {
	SchemaVersion string     `json:"schema_version"`
	Module        string     `json:"module"` // quantum
	Mode          string     `json:"mode"`   // linked, or offline
	Trust         string     `json:"trust"`  // reported: by a runner linked to a workspace; unverified: by any other
	RunnerVersion string     `json:"runner_version"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    time.Time  `json:"finished_at"`
	Scope         Scope      `json:"scope"`
	Endpoints     []Endpoint `json:"endpoints"`
}

// Scope says which scope the scan ran on: a file, or with an ID the signed scope of a workspace.
type Scope struct {
	ID           string `json:"id,omitempty"`
	Version      int    `json:"version,omitempty"`
	Name         string `json:"name"`
	SHA256       string `json:"sha256"`
	AuthorizedBy string `json:"authorized_by"`
	AuthorizedAt string `json:"authorized_at"`
}

// Status of one endpoint's measurement.
const (
	Measured    = "measured"
	Unreachable = "unreachable" // no TCP connection
	Failed      = "error"       // connected, but the measurement did not finish
)

// Verdict on "harvest now, decrypt later": can recorded traffic be decrypted once a large quantum computer exists?
// It covers the key exchange only, and only clients that support a post-quantum group.
const (
	Protected    = "protected"
	NotProtected = "not_protected"
	Unknown      = "unknown"
)

// What the scope may declare about a VPN around a target. It never changes the verdict: that is about the port.
const (
	VPNClassical   = "classical"
	VPNPostQuantum = "post_quantum"
)

// Endpoint is the result for one host:port on one address: a name with three addresses gives three results.
type Endpoint struct {
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Protocol    string    `json:"protocol"`
	ServerName  string    `json:"server_name,omitempty"` // SNI sent
	Address     string    `json:"address,omitempty"`     // the address that was measured
	VPN         string    `json:"vpn,omitempty"`         // declared in the scope, not measured
	MeasuredAt  time.Time `json:"measured_at"`
	Connections int       `json:"connections"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`

	Verdict       string  `json:"verdict"`
	VerdictReason string  `json:"verdict_reason"`
	Issues        []Issue `json:"issues"`

	Encrypted         *bool    `json:"encrypted,omitempty"` // false: the port speaks plaintext only
	TLSVersions       []string `json:"tls_versions,omitempty"`
	TLSGroupsAccepted []string `json:"tls_groups_accepted,omitempty"`
	PreferredGroup    string   `json:"preferred_group,omitempty"`  // what the server picks when offered everything
	GroupSelection    string   `json:"group_selection,omitempty"`  // "server": its own order; "client": it follows the client's
	NegotiatedGroup   string   `json:"negotiated_group,omitempty"` // what a current client ends up with
	TLSGroups         []Group  `json:"tls_groups,omitempty"`       // the evidence per group
	Ciphers           []string `json:"ciphers,omitempty"`
	DHBits            int      `json:"dh_bits,omitempty"` // smallest finite-field DH group seen

	CertKey       string        `json:"cert_key,omitempty"`
	CertSig       string        `json:"cert_sig,omitempty"`
	CertExpiresAt *time.Time    `json:"cert_expires_at,omitempty"`
	CertNameMatch *bool         `json:"cert_name_match,omitempty"`
	CertTrusted   *bool         `json:"cert_trusted,omitempty"` // by the CA store of the machine the runner is on
	CertChain     []Certificate `json:"cert_chain,omitempty"`

	SSHSoftware string   `json:"ssh_software,omitempty"`
	SSHKex      []string `json:"ssh_kex,omitempty"`
	SSHHostkeys []string `json:"ssh_hostkeys,omitempty"`
	SSHMACs     []string `json:"ssh_macs,omitempty"`
}

// Outcome of offering one group.
const (
	Accepted  = "accepted"
	Rejected  = "rejected"
	Undecided = "error" // no clear answer; never counted as rejected
)

// Group is the answer to a handshake that offered only this group, per TLS version the server speaks.
type Group struct {
	Name        string `json:"name"`
	PostQuantum bool   `json:"post_quantum"`
	TLS13       string `json:"tls13,omitempty"`
	TLS12       string `json:"tls12,omitempty"`
}

// Certificate is one certificate of the chain the server sent, leaf first.
type Certificate struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Key       string    `json:"key"`
	Signature string    `json:"signature"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SHA256    string    `json:"sha256"`
}

// Issue is a hygiene finding next to the verdict.
type Issue struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // high, medium, low, info
	Message  string `json:"message"`
	// NCSCLevel is the level in the NCSC TLS guidelines 2025-05, where they rate it: insufficient or to_be_phased_out.
	NCSCLevel string `json:"ncsc_level,omitempty"`
}
