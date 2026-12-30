// Package pkgacct implements the native Go UltraPanel account exporter (pkgacct),
// producing portable streaming .tar.gz bundles with versioned manifest.json,
// kernel-confined home files, streaming per-tenant MySQL dumps, and checksums.json.
package pkgacct

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/mailcfg"
	"github.com/10corp/ultrapanel/internal/version"
	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	// CurrentFormatVersion is the latest portable pkgacct/restorepkg bundle schema.
	CurrentFormatVersion = 1
	ManifestFile         = "manifest.json"
	ChecksumsFile        = "checksums.json"

	maxManifestBytes       = 16 << 20
	inMemSQLSpillThreshold = 4 << 20
)

// Compression selects the archive stream container codec. Defaults to Zstandard (.tar.zst).
type Compression string

const (
	CompressionZstd Compression = "zstd"
	CompressionGzip Compression = "gzip"
	CompressionNone Compression = "none"
)

var (
	reSafeName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSafeSuffix = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)
	zstdMagic    = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// Manifest is entry #1 of every portable UltraPanel account archive (manifest.json).
// Optional fields default cleanly so exports remain portable across UltraPanel releases.
type Manifest struct {
	FormatVersion     int                `json:"format_version"`
	UltraPanelVersion string             `json:"ultrapanel_version"`
	ExportedAt        time.Time          `json:"exported_at"`
	Account           AccountSpec        `json:"account"`
	Sites             []SiteSpec         `json:"sites,omitempty"`
	Databases         []DatabaseSpec     `json:"databases,omitempty"`
	DatabaseUsers     []DatabaseUserSpec `json:"database_users,omitempty"`
	MailDomains       []MailDomainSpec   `json:"mail_domains,omitempty"`
	DNSZones          []DNSZoneSpec      `json:"dns_zones,omitempty"`
	CronJobs          []CronJobSpec      `json:"cron_jobs,omitempty"`
}

type AccountSpec struct {
	Username            string               `json:"username"`
	Email               string               `json:"email"`
	OriginUID           int                  `json:"origin_uid"`
	Status              string               `json:"status,omitempty"` // active | suspended
	PasswordHash        string               `json:"password_hash,omitempty"`
	PlanName            string               `json:"plan_name,omitempty"`
	WebServer           string               `json:"web_server,omitempty"`
	Vinyl               VinylSpec            `json:"vinyl,omitempty"`
	Valkey              ValkeySpec           `json:"valkey,omitempty"`
	PHPIni              webstack.PHPSettings `json:"php_ini,omitempty"`
	SFTPEnabled         bool                 `json:"sftp_enabled"`
	SSHKeys             []SSHKeySpec         `json:"ssh_keys,omitempty"`
	MalwareScanSchedule string               `json:"malware_scan_schedule,omitempty"`
}

type VinylSpec struct {
	Enabled       bool     `json:"enabled"`
	Preset        string   `json:"preset,omitempty"`
	TTL           int      `json:"default_ttl_seconds,omitempty"`
	BypassPaths   []string `json:"bypass_paths,omitempty"`
	BypassCookies []string `json:"bypass_cookies,omitempty"`
}

type ValkeySpec struct {
	Enabled  bool `json:"enabled"`
	MemoryMB int  `json:"max_memory_mb,omitempty"`
}

type SSHKeySpec struct {
	Label       string `json:"label"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type SiteSpec struct {
	Name          string   `json:"name"`
	OriginUID     int      `json:"origin_uid,omitempty"`
	Docroot       string   `json:"docroot"`
	PHPVersion    string   `json:"php_version,omitempty"`
	Vinyl         bool     `json:"vinyl"`
	WebServer     string   `json:"web_server,omitempty"`
	HSTS          bool     `json:"hsts"`
	RedirectTo    string   `json:"redirect_to,omitempty"`
	WAFMode       string   `json:"waf_mode,omitempty"`
	WAFExceptions []int32  `json:"waf_exceptions,omitempty"`
	NginxRules    string   `json:"nginx_rules,omitempty"`
	Aliases       []string `json:"aliases,omitempty"`
}

type DatabaseSpec struct {
	Name      string `json:"name"`
	Suffix    string `json:"suffix"`
	Charset   string `json:"charset,omitempty"`
	Collation string `json:"collation_name,omitempty"`
	DumpPath  string `json:"dump_path"`
}

type DatabaseUserSpec struct {
	Username    string              `json:"username"`
	Suffix      string              `json:"suffix"`
	HostPattern string              `json:"host_pattern,omitempty"`
	Grants      []DatabaseGrantSpec `json:"grants,omitempty"`
}

type DatabaseGrantSpec struct {
	DatabaseSuffix string   `json:"database_suffix"`
	Privileges     []string `json:"privileges"`
}

type MailDomainSpec struct {
	Domain       string          `json:"domain"`
	DKIMSelector string          `json:"dkim_selector,omitempty"`
	Mailboxes    []MailboxSpec   `json:"mailboxes,omitempty"`
	Aliases      []MailAliasSpec `json:"aliases,omitempty"`
}

type MailboxSpec struct {
	LocalPart    string              `json:"local_part"`
	PasswordHash string              `json:"password_hash"`
	QuotaMB      int                 `json:"quota_mb,omitempty"`
	SieveRules   []mailcfg.SieveRule `json:"sieve_rules,omitempty"`
}

type MailAliasSpec struct {
	SourceLocalPart string   `json:"source_local_part"`
	Destinations    []string `json:"destinations"`
}

type DNSZoneSpec struct {
	Domain  string           `json:"domain"`
	Serial  int64            `json:"serial"`
	Records []dnszone.Record `json:"records,omitempty"`
}

type CronJobSpec struct {
	Description string `json:"description,omitempty"`
	CronExpr    string `json:"cron_expr"`
	Command     string `json:"command"`
	PHPVersion  string `json:"php_version,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// Checksums records exact home counts and SHA-256 digests of streamed DB dumps at archive end.
type Checksums struct {
	FormatVersion int          `json:"format_version"`
	FilesCount    int64        `json:"files_count"`
	HomeBytes     int64        `json:"home_bytes"`
	DatabaseDumps []DumpDigest `json:"database_dumps,omitempty"`
}

type DumpDigest struct {
	Suffix    string `json:"suffix"`
	DumpPath  string `json:"dump_path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// DatabaseDumper streams one MySQL database dump directly into w without adding CREATE DATABASE / USE.
type DatabaseDumper interface {
	StreamDump(ctx context.Context, dbName string, w io.Writer) error
}

// Exporter packages one UltraPanel tenant cleanly into a streaming .tar.zst (default) or .tar.gz bundle.
type Exporter struct {
	HomeRoot    string      // tenant homes parent dir, e.g. /srv/tenants; empty exports empty home/
	TempDir     string      // spool dir only for oversized (>4 MiB) single DB SQL dumps; "" uses os.TempDir()
	Compression Compression // empty defaults to CompressionZstd (.tar.zst)
	ZstdLevel   zstd.EncoderLevel
	Dumper      DatabaseDumper
}

func (e *Exporter) compression() Compression {
	if e.Compression == "" {
		return CompressionZstd
	}
	return e.Compression
}

func (e *Exporter) newCompressWriter(w io.Writer) (io.WriteCloser, error) {
	switch e.compression() {
	case CompressionZstd:
		lvl := e.ZstdLevel
		if lvl == 0 {
			lvl = zstd.SpeedDefault
		}
		return zstd.NewWriter(w, zstd.WithEncoderLevel(lvl), zstd.WithEncoderConcurrency(1))
	case CompressionGzip:
		return gzip.NewWriter(w), nil
	case CompressionNone:
		return nopWriteCloser{w}, nil
	default:
		return nil, fmt.Errorf("pkgacct: unsupported compression %q", e.Compression)
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// StripTenantPrefix converts "t100001_wp" to portable suffix "wp".
func StripTenantPrefix(uid int, name string) string {
	prefix := fmt.Sprintf("t%d_", uid)
	if strings.HasPrefix(name, prefix) {
		return strings.TrimPrefix(name, prefix)
	}
	return name
}

// Validate prepares defaults and checks manifest fields cleanly before streaming export.
func (m *Manifest) Validate() error {
	if m.FormatVersion == 0 {
		m.FormatVersion = CurrentFormatVersion
	}
	if m.FormatVersion < 1 || m.FormatVersion > CurrentFormatVersion {
		return fmt.Errorf("pkgacct: unsupported manifest format version %d", m.FormatVersion)
	}
	if m.UltraPanelVersion == "" {
		m.UltraPanelVersion = version.Version
	}
	if m.ExportedAt.IsZero() {
		m.ExportedAt = time.Now().UTC()
	}
	m.Account.Username = strings.TrimSpace(m.Account.Username)
	if !reSafeName.MatchString(m.Account.Username) {
		return fmt.Errorf("pkgacct: invalid username %q", m.Account.Username)
	}
	if m.Account.Email == "" {
		return errors.New("pkgacct: account email is required")
	}
	if m.Account.OriginUID < 0 {
		return fmt.Errorf("pkgacct: invalid origin uid %d", m.Account.OriginUID)
	}
	seenSuffix := map[string]bool{}
	for i := range m.Databases {
		d := &m.Databases[i]
		if d.Suffix == "" {
			d.Suffix = StripTenantPrefix(m.Account.OriginUID, d.Name)
		}
		if !reSafeSuffix.MatchString(d.Suffix) {
			return fmt.Errorf("pkgacct: invalid database suffix %q", d.Suffix)
		}
		if seenSuffix[d.Suffix] {
			return fmt.Errorf("pkgacct: duplicate database suffix %q", d.Suffix)
		}
		seenSuffix[d.Suffix] = true
		d.DumpPath = path.Join("databases", d.Suffix+".sql")
	}
	return nil
}

func isExcludedHomePath(rel string) bool {
	if rel == "." || rel == "" {
		return false
	}
	for _, prefix := range []string{".cache", ".local", ".config", ".ssh", ".bash_history", ".viminfo"} {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return strings.HasPrefix(path.Base(rel), ".restore-")
}

// Export writes manifest.json first, streams home files using kernel os.Root confinement,
// streams each tenant MySQL dump using constant Go memory, and appends checksums.json.
func (e *Exporter) Export(ctx context.Context, m Manifest, w io.Writer) (Checksums, error) {
	var cs Checksums
	if err := m.Validate(); err != nil {
		return cs, err
	}
	if len(m.Databases) > 0 && e.Dumper == nil {
		return cs, errors.New("pkgacct: database dumper is required when databases exist")
	}

	cw, err := e.newCompressWriter(w)
	if err != nil {
		return cs, err
	}
	tw := tar.NewWriter(cw)
	closed := false
	defer func() {
		if !closed {
			_ = tw.Close()
			_ = cw.Close()
		}
	}()

	now := m.ExportedAt
	manifestJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return cs, err
	}
	if err := writeTarBytes(tw, ManifestFile, 0o640, now, manifestJSON); err != nil {
		return cs, err
	}

	cs.FormatVersion = m.FormatVersion
	filesCount, homeBytes, err := e.writeHome(ctx, tw, m.Account.OriginUID, now)
	if err != nil {
		return cs, err
	}
	cs.FilesCount = filesCount
	cs.HomeBytes = homeBytes

	// Export per-domain isolated homes when site unix_uid differs from account OriginUID.
	seenSiteUID := map[int]bool{m.Account.OriginUID: true}
	wroteSiteRoot := false
	for _, s := range m.Sites {
		if s.OriginUID < 100000 || seenSiteUID[s.OriginUID] {
			continue
		}
		seenSiteUID[s.OriginUID] = true
		if !wroteSiteRoot {
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir, Name: "site-homes/", Mode: 0o755, ModTime: now,
			}); err != nil {
				return cs, err
			}
			wroteSiteRoot = true
		}
		sf, sb, serr := e.writeHomeAt(ctx, tw, s.OriginUID, path.Join("site-homes", strconv.Itoa(s.OriginUID)), now)
		if serr != nil {
			return cs, serr
		}
		cs.FilesCount += sf
		cs.HomeBytes += sb
	}

	if len(m.Databases) > 0 {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir, Name: "databases/", Mode: 0o755, ModTime: now,
		}); err != nil {
			return cs, err
		}
		for _, db := range m.Databases {
			dig, err := e.streamDatabaseEntry(ctx, tw, db, now)
			if err != nil {
				return cs, err
			}
			cs.DatabaseDumps = append(cs.DatabaseDumps, dig)
		}
	}

	csJSON, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return cs, err
	}
	if err := writeTarBytes(tw, ChecksumsFile, 0o640, now, csJSON); err != nil {
		return cs, err
	}

	closed = true
	if err := tw.Close(); err != nil {
		_ = cw.Close()
		return cs, err
	}
	if err := cw.Close(); err != nil {
		return cs, err
	}
	return cs, nil
}

func writeTarBytes(tw *tar.Writer, name string, mode int64, modTime time.Time, b []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     name,
		Size:     int64(len(b)),
		Mode:     mode,
		ModTime:  modTime,
	}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

func (e *Exporter) writeHome(ctx context.Context, tw *tar.Writer, uid int, now time.Time) (files int64, totalBytes int64, err error) {
	return e.writeHomeAt(ctx, tw, uid, "home", now)
}

func (e *Exporter) writeHomeAt(ctx context.Context, tw *tar.Writer, uid int, rootPrefix string, now time.Time) (files int64, totalBytes int64, err error) {
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir, Name: rootPrefix + "/", Mode: 0o755, ModTime: now,
	}); err != nil {
		return 0, 0, err
	}
	if e.HomeRoot == "" || uid < 100000 {
		return 0, 0, nil
	}
	homeDir := filepath.Join(e.HomeRoot, strconv.Itoa(uid))
	root, err := os.OpenRoot(homeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer root.Close()

	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		rel = filepath.ToSlash(rel)
		if isExcludedHomePath(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		typ := d.Type()
		if typ&fs.ModeSymlink != 0 || typ&(fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return nil
		}
		if d.IsDir() {
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     path.Join(rootPrefix, rel) + "/",
				Mode:     int64(info.Mode().Perm()),
				ModTime:  info.ModTime(),
			})
		}
		f, oerr := root.Open(filepath.FromSlash(rel))
		if oerr != nil {
			return oerr
		}
		defer f.Close()
		info, serr := f.Stat()
		if serr != nil || !info.Mode().IsRegular() {
			return serr
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     path.Join(rootPrefix, rel),
			Size:     info.Size(),
			Mode:     int64(info.Mode().Perm()),
			ModTime:  info.ModTime(),
		}); err != nil {
			return err
		}
		n, cerr := io.CopyN(tw, f, info.Size())
		if cerr != nil {
			return cerr
		}
		files++
		totalBytes += n
		return nil
	})
	return files, totalBytes, err
}

// sqlSpool keeps small/medium SQL dumps purely in RAM and only spills single large
// (>4 MiB) dumps to an unlinked temp fd to determine tar Header.Size without buffering gigabytes.
type sqlSpool struct {
	tempDir string
	mem     bytes.Buffer
	file    *os.File
	size    int64
}

func (s *sqlSpool) Write(p []byte) (int, error) {
	if s.file != nil {
		n, err := s.file.Write(p)
		s.size += int64(n)
		return n, err
	}
	if int64(s.mem.Len()+len(p)) <= inMemSQLSpillThreshold {
		n, err := s.mem.Write(p)
		s.size += int64(n)
		return n, err
	}
	f, err := os.CreateTemp(s.tempDir, "up-pkgacct-*.sql")
	if err != nil {
		return 0, err
	}
	// Remove while open so interrupted transfers never leave orphaned SQL files on disk.
	_ = os.Remove(f.Name())
	if s.mem.Len() > 0 {
		if _, werr := f.Write(s.mem.Bytes()); werr != nil {
			_ = f.Close()
			return 0, werr
		}
		s.mem = bytes.Buffer{}
	}
	s.file = f
	n, err := s.file.Write(p)
	s.size += int64(n)
	return n, err
}

func (s *sqlSpool) Reader() (io.Reader, error) {
	if s.file == nil {
		return bytes.NewReader(s.mem.Bytes()), nil
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.file, nil
}

func (s *sqlSpool) Close() error {
	s.mem = bytes.Buffer{}
	if s.file != nil {
		f := s.file
		s.file = nil
		return f.Close()
	}
	return nil
}

func (e *Exporter) streamDatabaseEntry(ctx context.Context, tw *tar.Writer, db DatabaseSpec, now time.Time) (DumpDigest, error) {
	var dig DumpDigest
	dig.Suffix, dig.DumpPath = db.Suffix, db.DumpPath

	spool := &sqlSpool{tempDir: e.TempDir}
	defer func() { _ = spool.Close() }()

	hasher := sha256.New()
	mw := io.MultiWriter(spool, hasher)
	if err := e.Dumper.StreamDump(ctx, db.Name, mw); err != nil {
		return dig, fmt.Errorf("pkgacct: dump database %s: %w", db.Name, err)
	}
	r, err := spool.Reader()
	if err != nil {
		return dig, err
	}
	size := spool.size
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     db.DumpPath,
		Size:     size,
		Mode:     0o640,
		ModTime:  now,
	}); err != nil {
		return dig, err
	}
	if _, err := io.CopyN(tw, r, size); err != nil {
		return dig, err
	}
	dig.SizeBytes = size
	dig.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	return dig, nil
}

// OpenTarReader auto-detects Zstandard (.tar.zst), Gzip (.tar.gz), or raw tar streams
// and wraps them sequentially without buffering or spawning background read-ahead workers.
func OpenTarReader(r io.Reader) (*tar.Reader, func() error, error) {
	br := bufio.NewReaderSize(r, 128<<10)
	magic, _ := br.Peek(4)
	switch {
	case len(magic) >= 4 && bytes.Equal(magic[:4], zstdMagic):
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil, nil, fmt.Errorf("pkgacct: invalid zstd stream: %w", err)
		}
		return tar.NewReader(zr), func() error { zr.Close(); return nil }, nil
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("pkgacct: invalid gzip stream: %w", err)
		}
		return tar.NewReader(gz), gz.Close, nil
	default:
		return tar.NewReader(br), func() error { return nil }, nil
	}
}

// Inspect reads manifest.json directly from a .tar.zst, .tar.gz, or plain tar stream
// without unpacking files or SQL dumps.
func Inspect(r io.Reader) (Manifest, error) {
	var m Manifest
	tr, closeFn, err := OpenTarReader(r)
	if err != nil {
		return m, err
	}
	defer func() { _ = closeFn() }()
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return m, errors.New("pkgacct: archive does not contain manifest.json")
		}
		if err != nil {
			return m, fmt.Errorf("pkgacct: read archive header: %w", err)
		}
		clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if clean == ManifestFile {
			if hdr.Size > maxManifestBytes {
				return m, fmt.Errorf("pkgacct: %s exceeds %d bytes", ManifestFile, maxManifestBytes)
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
			if err != nil {
				return m, err
			}
			if err := json.Unmarshal(raw, &m); err != nil {
				return m, fmt.Errorf("pkgacct: decode %s: %w", ManifestFile, err)
			}
			return m, nil
		}
	}
}
