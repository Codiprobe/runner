package result

import "time"

// WebSchemaVersion is the version of schema/surface-v1.schema.json.
const WebSchemaVersion = "1.1"

// WebScan is the document of `scan surface`: the same head as Scan, with other endpoints.
type WebScan struct {
	Scan
	Endpoints []Web `json:"endpoints"` // hides Scan.Endpoints, also in the JSON
	// Ports: only when the scope has check_ports.
	Ports []Ports `json:"ports,omitempty"`
}

// Ports is what a TCP connect to the common ports found on one address of a host. Nothing is sent over the connections.
type Ports struct {
	Host       string    `json:"host"`
	Address    string    `json:"address,omitempty"`
	MeasuredAt time.Time `json:"measured_at"`
	Status     string    `json:"status"` // measured or error; error: not every port was tried
	Error      string    `json:"error,omitempty"`
	Listed     []int     `json:"listed"`  // in the scope for this host
	Checked    []int     `json:"checked"` // the common ports that are not listed
	Open       []int     `json:"open"`    // of Checked
	Issues     []Issue   `json:"issues"`
}

// NotHTTP is the status of a TLS port that speaks something else than HTTP.
const NotHTTP = "not_http"

// Web is what one HTTPS endpoint answered on one address. It holds no page content, cookie values or secrets.
type Web struct {
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	ServerName string    `json:"server_name,omitempty"`
	Address    string    `json:"address,omitempty"`
	MeasuredAt time.Time `json:"measured_at"`
	Status     string    `json:"status"` // measured, unreachable, error or not_http
	Error      string    `json:"error,omitempty"`

	HTTPStatus int               `json:"http_status,omitempty"`
	RedirectTo string            `json:"redirect_to,omitempty"` // scheme and host of a redirect to elsewhere, not followed
	Headers    map[string]string `json:"headers,omitempty"`     // only those in web.Recorded
	Cookies    []Cookie          `json:"cookies,omitempty"`
	// FilesChecked: we asked for every file on the list. Without it, a missing finding says nothing.
	FilesChecked bool      `json:"files_checked,omitempty"`
	Exposed      []Exposed `json:"exposed,omitempty"`
	Issues       []Issue   `json:"issues"`
}

// Cookie is a cookie without its value.
type Cookie struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
}

// Exposed is a file or page that everyone can open and nobody should. Secrets in it are removed before it gets here.
type Exposed struct {
	Path       string     `json:"path"`
	Kind       string     `json:"kind"`
	Size       int64      `json:"size,omitempty"`
	ModifiedAt *time.Time `json:"modified_at,omitempty"`
	ServerPath string     `json:"server_path,omitempty"` // where it probably is on the server's disk, when the server tells
	Excerpt    []Line     `json:"excerpt,omitempty"`
	Secrets    []Secret   `json:"secrets,omitempty"`
}

// Line is a line of a file without its secrets.
type Line struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
}

// Secret says that a file holds one, never what it is.
type Secret struct {
	Name string `json:"name"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}
