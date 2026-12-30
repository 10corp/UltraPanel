package webstack

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCronToOnCalendarAndArgv(t *testing.T) {
	cal, err := CronToOnCalendar("*/15 2 * * 1,3,5")
	if err != nil {
		t.Fatalf("CronToOnCalendar valid: %v", err)
	}
	if cal != "Mon,Wed,Fri *-*-* 02:00/15:00" {
		t.Fatalf("got %q", cal)
	}
	if m, err := CronToOnCalendar("@daily"); err != nil || m != "daily" {
		t.Fatalf("@daily got %q err=%v", m, err)
	}
	for _, bad := range []string{"", "* * *", "61 * * * *", "* * * * mon;rm", "* * * * *\nid"} {
		if _, err := CronToOnCalendar(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}

	argv, err := ParseCronArgv("php public_html/wp-cron.php --quiet")
	if err != nil {
		t.Fatalf("ParseCronArgv valid: %v", err)
	}
	if len(argv) != 3 || argv[0] != "php" || argv[2] != "--quiet" {
		t.Fatalf("unexpected argv: %#v", argv)
	}
	for _, bad := range []string{"", "bash -c id", "php a.php; id", "php ../etc/passwd", "php $(id)", "public_html/../secret.sh"} {
		if _, err := ParseCronArgv(bad); err == nil {
			t.Errorf("expected ParseCronArgv error for %q", bad)
		}
	}
}

func TestParseSSHPublicKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " deploy@laptop"
	norm, fp, ok := ParseSSHPublicKey("  " + line + "  ")
	if !ok || norm != line || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("ParseSSHPublicKey real key failed: ok=%v norm=%q fp=%q", ok, norm, fp)
	}

	for _, bad := range []string{
		"",
		`command="/bin/sh" ` + line,
		line + "\nssh-ed25519 AAAA",
		"ssh-dss AAAAB3NzaC1kc3MAAACBAP12345678901234567890",
		"ssh-ed25519 !!!not-base64-at-all!!!",
		"ssh-ed25519 short",
	} {
		if ValidSSHPublicKey(bad) {
			t.Errorf("expected invalid SSH key for %q", bad)
		}
	}
}
