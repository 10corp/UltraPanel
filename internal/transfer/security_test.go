package transfer

import (
	"testing"
)

func TestMTLSRequiresAllowedPeerIDs(t *testing.T) {
	dir := t.TempDir()
	cfg := MTLSConfig{
		CertFile: dir + "/cert.pem",
		KeyFile:  dir + "/key.pem",
		CAFile:   dir + "/ca.pem",
	}
	if _, err := ServerTLSConfig(cfg); err == nil {
		t.Fatal("expected ServerTLSConfig to fail closed when AllowedPeerIDs is empty")
	}
	if _, err := ClientTLSConfig(cfg); err == nil {
		t.Fatal("expected ClientTLSConfig to fail closed when AllowedPeerIDs is empty")
	}
}
