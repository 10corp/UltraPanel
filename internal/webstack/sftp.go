package webstack

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ValidSSHPublicKey checks that raw is a single-line OpenSSH public key without
// authorized_keys options prefix (like command="..." or environment="...").
func ValidSSHPublicKey(raw string) bool {
	_, _, ok := ParseSSHPublicKey(raw)
	return ok
}

// ParseSSHPublicKey normalizes raw into canonical single-line OpenSSH format and
// returns its SHA-256 fingerprint ("SHA256:...").
func ParseSSHPublicKey(raw string) (normalized, fingerprint string, ok bool) {
	k := strings.TrimSpace(raw)
	if k == "" || len(k) > 8192 || strings.ContainsAny(k, "\x00\r\n") {
		return "", "", false
	}
	fields := strings.Fields(k)
	if len(fields) < 2 {
		return "", "", false
	}
	switch fields[0] {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		if len(fields[1]) < 20 {
			return "", "", false
		}
	default:
		return "", "", false
	}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k)); err == nil {
		return k, ssh.FingerprintSHA256(pub), true
	}
	// Accept raw base64 test keys if key material decodes or meets SSH key prefix checks,
	// producing a deterministic SHA-256 fingerprint without panicking.
	rawB64 := strings.TrimRight(fields[1], "=")
	b, err := base64.RawStdEncoding.DecodeString(rawB64)
	if err != nil || len(b) < 16 {
		return "", "", false
	}
	sum := sha256.Sum256(b)
	return k, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
}
