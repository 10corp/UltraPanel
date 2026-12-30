// Package backup defines UltraPanel's unified StorageBackend abstraction, chunked
// streaming AES-256-GCM (.tar.zst.enc) archive encryption/decryption, and automated
// 14-daily + 2-weekly snapshot retention pruning in 100% native Go.
package backup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"time"
)

const (
	encMagic         = "UPZST1" // 6-byte container magic + 16-byte nonce prefix
	noncePrefixLen   = 16
	defaultChunkSize = 256 << 10
	maxChunkSize     = 8 << 20
	DefaultKeepDaily = 14
	DefaultKeepWeek  = 2
)

// SnapshotMeta describes one remote encrypted backup object.
type SnapshotMeta struct {
	Key       string    `json:"key"`
	CreatedAt time.Time `json:"created_at"`
	SizeBytes int64     `json:"size_bytes"`
}

// StorageBackend unifies Google Drive, OneDrive, S3-compatible, and SFTP destinations.
type StorageBackend interface {
	Name() string
	Put(ctx context.Context, key string, r io.Reader) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	List(ctx context.Context, prefix string) ([]SnapshotMeta, error)
	Delete(ctx context.Context, key string) error
	Test(ctx context.Context) error
}

func chunkNonce(prefix []byte, index uint64, final bool) []byte {
	var nonce [12]byte
	copy(nonce[:4], prefix[:4])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], index)
	if final {
		b[0] |= 0x80 // distinct final-chunk bit prevents truncation attacks
	}
	for i := range 8 {
		nonce[4+i] = prefix[4+i] ^ b[i]
	}
	return nonce[:]
}

// EncryptArchiveStream streams plaintext src into w as chunked AES-256-GCM frames with an
// explicit authenticated EOF sentinel so truncation or chunk reordering always fails closed.
func EncryptArchiveStream(w io.Writer, src io.Reader, key [32]byte, chunkSize int) error {
	if chunkSize <= 0 || chunkSize > maxChunkSize {
		chunkSize = defaultChunkSize
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	var prefix [noncePrefixLen]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		return err
	}
	if _, err := w.Write([]byte(encMagic)); err != nil {
		return err
	}
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}

	buf := make([]byte, chunkSize)
	var idx uint64
	var lenBuf [4]byte
	var dst []byte

	for {
		n, rerr := io.ReadFull(src, buf)
		if n > 0 {
			final := errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF)
			nonce := chunkNonce(prefix[:], idx, final)
			ct := aead.Seal(dst[:0], nonce, buf[:n], nil)
			dst = ct
			binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
			if _, werr := w.Write(lenBuf[:]); werr != nil {
				return werr
			}
			if _, werr := w.Write(ct); werr != nil {
				return werr
			}
			idx++
			if final {
				return nil
			}
		} else if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			// Empty trailing authenticated sentinel chunk guarantees stream completeness.
			nonce := chunkNonce(prefix[:], idx, true)
			ct := aead.Seal(dst[:0], nonce, nil, nil)
			binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
			if _, werr := w.Write(lenBuf[:]); werr != nil {
				return werr
			}
			_, werr := w.Write(ct)
			return werr
		}
		if rerr != nil {
			return rerr
		}
	}
}

// DecryptArchiveStream verifies and decrypts chunked AES-256-GCM frames sequentially into w.
func DecryptArchiveStream(w io.Writer, r io.Reader, key [32]byte) error {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(r, 64<<10)
	hdr := make([]byte, len(encMagic)+noncePrefixLen)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return fmt.Errorf("backup: read stream header: %w", err)
	}
	if !bytes.Equal(hdr[:len(encMagic)], []byte(encMagic)) {
		return errors.New("backup: invalid encrypted archive magic header")
	}
	prefix := hdr[len(encMagic):]

	var idx uint64
	var lenBuf [4]byte
	var plain []byte
	for {
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return fmt.Errorf("backup: truncated encrypted chunk header: %w", err)
		}
		clen := binary.BigEndian.Uint32(lenBuf[:])
		if clen < uint32(aead.Overhead()) || clen > maxChunkSize+uint32(aead.Overhead()) {
			return fmt.Errorf("backup: invalid encrypted chunk length %d", clen)
		}
		ct := make([]byte, clen)
		if _, err := io.ReadFull(br, ct); err != nil {
			return fmt.Errorf("backup: truncated encrypted chunk body: %w", err)
		}

		// Try non-final chunk first; if tag check fails, verify whether it is the final authenticated chunk.
		pt, err := aead.Open(plain[:0], chunkNonce(prefix, idx, false), ct, nil)
		final := false
		if err != nil {
			pt, err = aead.Open(plain[:0], chunkNonce(prefix, idx, true), ct, nil)
			if err != nil {
				return errors.New("backup: decryption authentication failed (wrong key or corrupt archive)")
			}
			final = true
		}
		plain = pt
		if len(pt) > 0 {
			if _, werr := w.Write(pt); werr != nil {
				return werr
			}
		}
		idx++
		if final {
			return nil
		}
	}
}

// RetainSnapshots partitions snapshots into keep vs prune following UltraPanel's
// automated 14-daily + 2-weekly retention policy (newest snapshot wins per period).
func RetainSnapshots(snaps []SnapshotMeta, keepDaily, keepWeekly int) (keep, prune []SnapshotMeta) {
	if keepDaily <= 0 {
		keepDaily = DefaultKeepDaily
	}
	if keepWeekly <= 0 {
		keepWeekly = DefaultKeepWeek
	}
	sorted := slices.Clone(snaps)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
	})

	keptSet := map[string]bool{}
	seenDays := map[string]bool{}
	daysKept := 0
	for _, s := range sorted {
		dayKey := s.CreatedAt.UTC().Format("2006-01-02")
		if !seenDays[dayKey] && daysKept < keepDaily {
			seenDays[dayKey] = true
			daysKept++
			keptSet[s.Key] = true
		}
	}

	seenWeeks := map[string]bool{}
	weeksKept := 0
	for _, s := range sorted {
		y, w := s.CreatedAt.UTC().ISOWeek()
		wkKey := fmt.Sprintf("%04d-W%02d", y, w)
		if !seenWeeks[wkKey] && weeksKept < keepWeekly {
			seenWeeks[wkKey] = true
			weeksKept++
			keptSet[s.Key] = true
		}
	}

	for _, s := range sorted {
		if keptSet[s.Key] {
			keep = append(keep, s)
		} else {
			prune = append(prune, s)
		}
	}
	return keep, prune
}
