package perconamysql

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestStudioTenantIsolationGuards(t *testing.T) {
	s := &Store{socket: "/nonexistent.sock", user: "ultrapanel_agent"}
	ctx := context.Background()

	// Cross-tenant and system schemas are rejected before opening any SQL session.
	for _, tc := range []struct {
		uid uint32
		db  string
	}{
		{99999, "t99999_db"},
		{100001, "t100002_other"},
		{100001, "mysql"},
		{100001, "information_schema"},
		{100001, "t100001_bad;drop"},
	} {
		if _, err := s.ListTables(ctx, tc.uid, tc.db); !errors.Is(err, ErrInvalid) {
			t.Errorf("ListTables(%d, %q) = %v, want ErrInvalid", tc.uid, tc.db, err)
		}
		if _, err := s.RunQuery(ctx, tc.uid, tc.db, "SELECT 1", 10); !errors.Is(err, ErrInvalid) {
			t.Errorf("RunQuery(%d, %q) = %v, want ErrInvalid", tc.uid, tc.db, err)
		}
		if err := s.ImportSQL(ctx, tc.uid, tc.db, []byte("SELECT 1;")); !errors.Is(err, ErrInvalid) {
			t.Errorf("ImportSQL(%d, %q) = %v, want ErrInvalid", tc.uid, tc.db, err)
		}
		var buf bytes.Buffer
		if err := s.ExportSQL(ctx, tc.uid, tc.db, &buf); !errors.Is(err, ErrInvalid) {
			t.Errorf("ExportSQL(%d, %q) = %v, want ErrInvalid", tc.uid, tc.db, err)
		}
	}

	if _, err := s.RunQuery(ctx, 100001, "t100001_app", "   ", 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty SQL accepted: %v", err)
	}
	if err := s.ImportSQL(ctx, 100001, "t100001_app", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty SQL import accepted: %v", err)
	}
	tooBig := bytes.Repeat([]byte("A"), maxStudioImportBytes+1)
	if err := s.ImportSQL(ctx, 100001, "t100001_app", tooBig); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized SQL import accepted: %v", err)
	}
}
