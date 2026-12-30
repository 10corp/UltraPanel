package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriod = 30
	totpDigits = 6
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret returns a random 160-bit Base32-encoded TOTP secret.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return b32.EncodeToString(buf), nil
}

// TOTPURI formats an otpauth://totp/ URI suitable for authenticator apps.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {"6"},
		"period":    {"30"},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode computes the 6-digit RFC 6238 code for a given Base32 secret and time.
func TOTPCode(secret string, at time.Time) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return "", fmt.Errorf("invalid TOTP secret")
	}
	step := uint64(at.Unix() / totpPeriod)
	return hotp(key, step), nil
}

func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f) << 24) |
		(uint32(sum[off+1]) << 16) |
		(uint32(sum[off+2]) << 8) |
		uint32(sum[off+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

// VerifyTOTP checks a 6-digit code against now ±1 time step (constant-time).
func VerifyTOTP(secret, code string, now time.Time) (bool, int64) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false, 0
	}
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return false, 0
	}
	cur := now.Unix() / totpPeriod
	for _, delta := range []int64{0, -1, 1} {
		step := cur + delta
		if step < 0 {
			continue
		}
		want := hotp(key, uint64(step))
		if subtle.ConstantTimeCompare([]byte(code), []byte(want)) == 1 {
			return true, step
		}
	}
	return false, 0
}

// GenerateRecoveryCodes returns n single-use recovery codes (XXXX-XXXX) and their SHA-256 hashes.
func GenerateRecoveryCodes(n int) (plain []string, hashes [][]byte, err error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	plain = make([]string, n)
	hashes = make([][]byte, n)
	raw := make([]byte, 8)
	for i := range n {
		if _, err = rand.Read(raw); err != nil {
			return nil, nil, err
		}
		var b [9]byte
		for j := range 8 {
			pos := j
			if j >= 4 {
				pos++
			}
			b[pos] = alphabet[int(raw[j])%len(alphabet)]
		}
		b[4] = '-'
		c := string(b[:])
		plain[i] = c
		hashes[i] = HashRecoveryCode(c)
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode canonicalizes user-entered recovery codes (uppercase, keeps alnum).
func NormalizeRecoveryCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HashRecoveryCode computes the SHA-256 digest of a normalized recovery code.
func HashRecoveryCode(code string) []byte {
	sum := sha256.Sum256([]byte("ultrapanel-recovery:" + NormalizeRecoveryCode(code)))
	return sum[:]
}
