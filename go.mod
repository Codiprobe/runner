module github.com/codiprobe/runner

go 1.27.5

godebug (
	// Measure certificates with small RSA keys too; Go would refuse the handshake.
	rsa1024min=0
	// Offer X25519 before P-384, like browsers do.
	tlsdemote256ecc=0
)

require gopkg.in/yaml.v3 v3.0.1
