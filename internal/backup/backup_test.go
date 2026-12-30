package backup

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestChunkedAESGCMRoundTripAndTruncationDetection(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	// Span 3 chunks (>2x chunkSize) to verify nonce increments and final sentinel bit.
	plain := bytes.Repeat([]byte("ultrapanel-tar-zst-stream-"), 15000)

	var enc bytes.Buffer
	if err := EncryptArchiveStream(&enc, bytes.NewReader(plain), key, 64<<10); err != nil {
		t.Fatalf("EncryptArchiveStream: %v", err)
	}

	var dec bytes.Buffer
	if err := DecryptArchiveStream(&dec, bytes.NewReader(enc.Bytes()), key); err != nil {
		t.Fatalf("DecryptArchiveStream: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("decrypted mismatch: got %d want %d bytes", dec.Len(), len(plain))
	}

	// Reject truncated stream and wrong key.
	truncated := enc.Bytes()[:enc.Len()-20]
	var bad bytes.Buffer
	if err := DecryptArchiveStream(&bad, bytes.NewReader(truncated), key); err == nil {
		t.Fatal("expected truncated encrypted stream rejection")
	}
	key[0] ^= 0xff
	if err := DecryptArchiveStream(&bad, bytes.NewReader(enc.Bytes()), key); err == nil {
		t.Fatal("expected wrong key rejection")
	}
}

func TestRetainSnapshots14Daily2Weekly(t *testing.T) {
	base := time.Date(2026, 6, 30, 3, 0, 0, 0, time.UTC)
	var snaps []SnapshotMeta
	for i := 0; i < 35; i++ {
		snaps = append(snaps, SnapshotMeta{
			Key:       fmt.Sprintf("snap-%02d.tar.zst.enc", i),
			CreatedAt: base.Add(-time.Duration(i) * 24 * time.Hour),
			SizeBytes: 1024,
		})
	}
	keep, prune := RetainSnapshots(snaps, DefaultKeepDaily, DefaultKeepWeek)
	if len(keep) != 14 { // newest 14 days already span the newest 2 ISO weeks (or up to 15 depending on weekday alignment)
		if len(keep) < 14 || len(keep) > 15 {
			t.Fatalf("unexpected kept count: %d (want 14..15)", len(keep))
		}
	}
	if len(keep)+len(prune) != 35 {
		t.Fatalf("partition mismatch: keep=%d prune=%d", len(keep), len(prune))
	}
	if keep[0].Key != "snap-00.tar.zst.enc" || prune[len(prune)-1].Key != "snap-34.tar.zst.enc" {
		t.Fatalf("unexpected order: newest=%s oldest=%s", keep[0].Key, prune[len(prune)-1].Key)
	}
}
