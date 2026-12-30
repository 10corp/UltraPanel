package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/cpbackup"
)

// TestImportHelperProcess stands in for "setpriv … tar" and "setpriv … mysql": it records
// what it was run with and what it read.
func TestImportHelperProcess(t *testing.T) {
	out := os.Getenv("IMPORT_HELPER")
	if out == "" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	what := args[slices.Index(args, "--")+1]
	if os.Getenv("IMPORT_FAIL") == what {
		io.WriteString(os.Stderr, "ERROR near '\xff\x00'")
		os.Exit(1)
	}
	b, _ := io.ReadAll(os.Stdin)
	if what == "tar" && !bytes.HasSuffix(b, make([]byte, 1024)) {
		io.WriteString(os.Stderr, "Unexpected EOF in archive")
		os.Exit(2)
	}
	name := what
	if os.Getenv("IMPORT_BY_UID") == "1" {
		for _, a := range args {
			if u, ok := strings.CutPrefix(a, "--reuid="); ok {
				name = what + "." + u
				break
			}
		}
	}
	os.WriteFile(filepath.Join(out, name+".args"), []byte(strings.Join(args, " ")+"\npw="+os.Getenv("MYSQL_PWD")), 0o600)
	os.WriteFile(filepath.Join(out, name+".in"), b, 0o600)
	os.Exit(0)
}

func TestImport(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range [][2]string{{"cp/shop", "DNS=shop.example"}, {"homedir/public_html/index.html", "hi"},
		{"mysql/shop_wp.sql", "USE `x`;\nSELECT 1;\n"}, {"mysql/shop_old.sql", "SELECT 2;\n"}} {
		w.WriteHeader(&tar.Header{Name: "cpmove-shop/" + f[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f[1]))})
		io.WriteString(w, f[1])
	}
	w.Close()
	os.WriteFile(filepath.Join(dir, "shop.tar"), b.Bytes(), 0o600)

	fail := ""
	m := &Importer{Root: "/srv/tenants", Dir: dir, MySQLSocket: "/run/m.sock", Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestImportHelperProcess", "--", name}, args...)...)
		c.Env = append(os.Environ(), "IMPORT_HELPER="+out, "IMPORT_FAIL="+fail)
		return c
	}}
	n := 0
	req := func(kind string, change func(*agentv1.RunJobRequest)) *agentv1.RunJobRequest {
		n++
		r := &agentv1.RunJobRequest{JobId: "0190a1b2-c3d4-7e5f-8a9b-0000000000" + string(rune('a'+n%6)) + string(rune('0'+n/6)), Kind: kind, UnixUid: 100001, Secret: []byte("pw-1"),
			Params: map[string]string{"file": "shop.tar", "docroots": "public_html", "databases": "shop_wp=t100001_wp", "db_user": "t100001_shop"}}
		if change != nil {
			change(r)
		}
		return r
	}
	run := func(kind string, change func(*agentv1.RunJobRequest)) *agentv1.JobProgress {
		t.Helper()
		r := req(kind, change)
		if err := m.Start(r); err != nil {
			t.Fatal(err)
		}
		for range 1000 {
			if j, _ := m.Get(r.JobId); j.GetState() != agentv1.JobProgress_RUNNING {
				return j
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("still running")
		return nil
	}

	j := run("import-inspect", nil)
	var s cpbackup.Summary
	if json.Unmarshal([]byte(j.GetResult()["summary"]), &s) != nil || len(s.Sites) != 1 || len(s.Databases) != 2 {
		t.Fatalf("inspect: %v", j)
	}
	if j := run("import-inspect", func(r *agentv1.RunJobRequest) { r.Params["file"] = "none.tar" }); !strings.Contains(j.GetMessage(), "there is no none.tar") {
		t.Fatalf("missing file: %v", j)
	}

	if j := run("import-run", nil); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal(j)
	}
	read := func(f string) string { b, _ := os.ReadFile(filepath.Join(out, f)); return string(b) }
	const priv = "setpriv --reuid=100001 --regid=100001 --clear-groups --no-new-privs -- "
	if got, want := read("mysql.args"), priv+"mysql --no-defaults --binary-mode --local-infile=0 --default-character-set=utf8mb4 --socket=/run/m.sock --user=t100001_shop t100001_wp\npw=pw-1"; got != want {
		t.Errorf("mysql ran as\n%s", got)
	}
	if got := read("mysql.in"); got != "SELECT 1;\n" { // the unticked database isn't loaded
		t.Errorf("loaded %q", got)
	}
	if got, want := read("tar.args"), priv+"tar --extract --file=- --directory=/srv/tenants/100001 --preserve-permissions --no-same-owner\npw="; got != want {
		t.Errorf("tar ran as\n%s", got)
	}
	if h, err := tar.NewReader(strings.NewReader(read("tar.in"))).Next(); err != nil || h.Name != "public_html/index.html" {
		t.Errorf("tar read %v %v", h, err)
	}

	if j := run("import-run", func(r *agentv1.RunJobRequest) { r.Params["databases"] = "shop_gone=t100001_gone" }); !strings.Contains(j.GetMessage(), "a database is missing") {
		t.Errorf("missing database: %v", j)
	}
	fail = "mysql"
	if j := run("import-run", nil); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "load the database shop_wp") || !strings.Contains(j.GetMessage(), "ERROR near '?'") {
		t.Errorf("mysql failed: %q", j.GetMessage())
	}
	fail = "tar"
	if j := run("import-run", nil); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "unpack the files") {
		t.Errorf("tar failed: %q", j.GetMessage())
	}

	for name, change := range map[string]func(*agentv1.RunJobRequest){
		"job id":        func(r *agentv1.RunJobRequest) { r.JobId = "x" },
		"uid":           func(r *agentv1.RunJobRequest) { r.UnixUid = 0 },
		"path":          func(r *agentv1.RunJobRequest) { r.Params["file"] = "../x.tar" },
		"kind":          func(r *agentv1.RunJobRequest) { r.Kind = "import-x" },
		"docroot":       func(r *agentv1.RunJobRequest) { r.Params["docroots"] = "../x" },
		"other db":      func(r *agentv1.RunJobRequest) { r.Params["databases"] = "a=t100002_x" },
		"old name":      func(r *agentv1.RunJobRequest) { r.Params["databases"] = "a/b=t100001_x" },
		"other user":    func(r *agentv1.RunJobRequest) { r.Params["db_user"] = "ultrapanel_agent" },
		"no password":   func(r *agentv1.RunJobRequest) { r.Secret = nil },
		"tenant's user": func(r *agentv1.RunJobRequest) { r.Params["db_user"] = "t100002_x" },
	} {
		if err := m.Start(req("import-run", change)); err == nil {
			t.Errorf("accepted a bad %s", name)
		}
	}
}

func TestImportMultiUID(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range [][2]string{
		{"cp/shop", "DNS=shop.example"},
		{"homedir/notes.txt", "acct-note"},
		{"homedir/public_html/index.php", "main-site"},
		{"homedir/public_html/addon/app.php", "addon-site"},
		{"mysql/shop_wp.sql", "SELECT 1;\n"},
	} {
		w.WriteHeader(&tar.Header{Name: "cpmove-shop/" + f[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f[1]))})
		io.WriteString(w, f[1])
	}
	w.Close()
	os.WriteFile(filepath.Join(dir, "shop.tar"), b.Bytes(), 0o600)

	m := &Importer{Root: "/srv/tenants", Dir: dir, MySQLSocket: "/run/m.sock", Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestImportHelperProcess", "--", name}, args...)...)
		c.Env = append(os.Environ(), "IMPORT_HELPER="+out, "IMPORT_BY_UID=1")
		return c
	}}

	// Invalid site_roots rejected.
	if err := m.Start(&agentv1.RunJobRequest{
		JobId: "0190a1b2-c3d4-7e5f-8a9b-0000000000f0", Kind: "import-run", UnixUid: 100001, Secret: []byte("pw"),
		Params: map[string]string{"file": "shop.tar", "site_roots": "999=public_html"},
	}); err == nil {
		t.Fatal("expected invalid site_roots rejection")
	}

	const jobID = "0190a1b2-c3d4-7e5f-8a9b-0000000000f1"
	if err := m.Start(&agentv1.RunJobRequest{
		JobId: jobID, Kind: "import-run", UnixUid: 100001, Secret: []byte("pw-1"),
		Params: map[string]string{
			"file":       "shop.tar",
			"docroots":   "public_html,public_html/addon",
			"site_roots": "100002=public_html,100003=public_html/addon",
			"databases":  "shop_wp=t100001_wp",
			"db_user":    "t100001_shop",
		},
	}); err != nil {
		t.Fatal(err)
	}
	var j *agentv1.JobProgress
	for range 1000 {
		if j, _ = m.Get(jobID); j.GetState() != agentv1.JobProgress_RUNNING {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatalf("multi-uid import failed: %v", j)
	}

	tarEntries := func(uid string) map[string]string {
		raw, err := os.ReadFile(filepath.Join(out, "tar."+uid+".in"))
		if err != nil {
			t.Fatalf("read tar.%s.in: %v", uid, err)
		}
		tr := tar.NewReader(bytes.NewReader(raw))
		got := map[string]string{}
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return got
			}
			if err != nil {
				t.Fatalf("tar.%s next: %v", uid, err)
			}
			body, _ := io.ReadAll(tr)
			got[h.Name] = string(body)
		}
	}
	if got := tarEntries("100001"); got["notes.txt"] != "acct-note" || len(got) != 1 {
		t.Fatalf("uid 100001 tar entries mismatch: %#v", got)
	}
	if got := tarEntries("100002"); got["public_html/index.php"] != "main-site" || len(got) != 1 {
		t.Fatalf("uid 100002 tar entries mismatch: %#v", got)
	}
	if got := tarEntries("100003"); got["public_html/addon/app.php"] != "addon-site" || len(got) != 1 {
		t.Fatalf("uid 100003 tar entries mismatch: %#v", got)
	}
}
