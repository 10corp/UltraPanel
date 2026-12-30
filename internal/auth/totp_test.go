package auth

import (
	"bytes"
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestTOTPAndRFC6238Vector(t *testing.T) {
	// RFC 6238 SHA-1 test seed "12345678901234567890" at T = 59s -> 94287082 (mod 10^6 -> 287082).
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	at := time.Unix(59, 0).UTC()
	code, err := TOTPCode(secret, at)
	if err != nil || code != "287082" {
		t.Fatalf("RFC 6238 code = %q, err=%v (want 287082)", code, err)
	}

	ok, step := VerifyTOTP(secret, "287082", at)
	if !ok || step != 1 {
		t.Fatalf("VerifyTOTP cur step = %v, %d", ok, step)
	}
	// Adjacent window (±30s) accepted cleanly; outside ±1 rejected.
	if ok, _ := VerifyTOTP(secret, "287082", at.Add(30*time.Second)); !ok {
		t.Fatal("expected +1 step drift to pass")
	}
	if ok, _ := VerifyTOTP(secret, "287082", at.Add(90*time.Second)); ok {
		t.Fatal("expected +3 step code to fail")
	}
	if ok, _ := VerifyTOTP(secret, "000000", at); ok {
		t.Fatal("expected wrong code to fail")
	}

	genSecret, err := GenerateTOTPSecret()
	if err != nil || len(genSecret) != 32 {
		t.Fatalf("GenerateTOTPSecret = %q, %v", genSecret, err)
	}
	uri := TOTPURI("UltraPanel", "admin", genSecret)
	if !strings.HasPrefix(uri, "otpauth://totp/UltraPanel:admin?") || !strings.Contains(uri, genSecret) {
		t.Fatalf("TOTPURI = %q", uri)
	}

	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("recovery codes = %v, %v", len(plain), err)
	}
	if !bytes.Equal(HashRecoveryCode(strings.ReplaceAll(strings.ToLower(plain[0]), "-", "")), hashes[0]) {
		t.Fatal("recovery code normalization mismatch")
	}
}
