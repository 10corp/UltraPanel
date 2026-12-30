package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/storage/xfsquota"
)

// UsageCollector measures what each tenant on this node uses (Phase 6): disk and inodes
// from its XFS project (id = uid), CPU time and memory from its systemd slice, database
// sizes (t<uid>_*), and cumulative HTTP/HTTPS bandwidth from Caddy JSON access logs.
type UsageCollector struct {
	Root               string
	Cgroup             string
	LogDir             string
	BandwidthStateFile string
	SiteUIDs           func() (map[string]uint32, error)
	Runner             Runner
	FS                 HostFS
	// DBSizes gives data+index bytes per schema; nil on nodes without the db role.
	DBSizes func(ctx context.Context) (map[string]int64, error)

	bwMu    sync.Mutex
	bwState *bandwidthState
}

type bandwidthLogOffset struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type bandwidthTotals struct {
	RX uint64 `json:"rx"`
	TX uint64 `json:"tx"`
}

type bandwidthState struct {
	Files  map[string]bandwidthLogOffset `json:"files"`
	Totals map[uint32]bandwidthTotals    `json:"totals"`
}

var reTenantSchema = regexp.MustCompile(`^t([0-9]+)_`)

// SiteUIDMap builds a domain -> unix_uid map from SpecStore domain specs.
func SiteUIDMap(specs *SpecStore) (map[string]uint32, error) {
	if specs == nil {
		return nil, nil
	}
	ids, err := specs.IDs(kindDomain)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint32, len(ids))
	for _, id := range ids {
		var ds agentv1.DomainSpec
		ok, err := specs.Get(kindDomain, id, &ds)
		if err != nil || !ok || ds.GetName() == "" || ds.GetUnixUid() < minFileTenantUID {
			continue
		}
		out[strings.ToLower(ds.GetName())] = ds.GetUnixUid()
	}
	return out, nil
}

// Collect returns a sample per tenant project on the volume.
func (u *UsageCollector) Collect(ctx context.Context) ([]*agentv1.UsageSample, error) {
	argv, err := xfsquota.ReportArgv(u.Root)
	if err != nil {
		return nil, err
	}
	out, err := u.Runner.Run(ctx, argv)
	if err != nil {
		return nil, err
	}
	quota := xfsquota.ParseReport(out)
	dbs := map[uint32]map[string]uint64{}
	if u.DBSizes != nil {
		sizes, err := u.DBSizes(ctx)
		if err != nil {
			return nil, err // a sample without its databases would read as "0 bytes"
		}
		for name, n := range sizes {
			m := reTenantSchema.FindStringSubmatch(name)
			if m == nil || n < 0 {
				continue
			}
			uid, err := strconv.ParseUint(m[1], 10, 32)
			if err != nil {
				continue
			}
			if dbs[uint32(uid)] == nil {
				dbs[uint32(uid)] = map[string]uint64{}
			}
			dbs[uint32(uid)][name] = uint64(n)
		}
	}
	bwTotals := u.collectBandwidth()
	uids := make([]uint32, 0, len(quota))
	for uid := range quota {
		uids = append(uids, uid)
	}
	slices.Sort(uids)
	samples := make([]*agentv1.UsageSample, 0, len(uids))
	for _, uid := range uids {
		slice := u.Cgroup + "/user-" + strconv.FormatUint(uint64(uid), 10) + ".slice/"
		rb, wb, ri, wi := u.ioStat(slice + "io.stat")
		bw := bwTotals[uid]
		samples = append(samples, &agentv1.UsageSample{
			UnixUid: uid, DiskBytes: quota[uid].Bytes, Inodes: quota[uid].Inodes,
			CpuUsecTotal: u.number(slice+"cpu.stat", "usage_usec"), MemoryBytes: u.number(slice+"memory.current", ""),
			PidsCurrent: u.number(slice+"pids.current", ""),
			NetRxBytes:  bw.RX, NetTxBytes: bw.TX,
			IoReadBytes: rb, IoWriteBytes: wb, IoReadIops: ri, IoWriteIops: wi,
			DatabaseBytes: dbs[uid],
		})
	}
	return samples, nil
}

func (u *UsageCollector) collectBandwidth() map[uint32]bandwidthTotals {
	if u.LogDir == "" || u.SiteUIDs == nil || u.FS == nil {
		return nil
	}
	siteUIDs, err := u.SiteUIDs()
	if err != nil || len(siteUIDs) == 0 {
		return nil
	}
	u.bwMu.Lock()
	defer u.bwMu.Unlock()
	if u.bwState == nil {
		st := &bandwidthState{
			Files:  map[string]bandwidthLogOffset{},
			Totals: map[uint32]bandwidthTotals{},
		}
		if u.BandwidthStateFile != "" {
			if raw, err := u.FS.ReadFile(u.BandwidthStateFile); err == nil {
				_ = json.Unmarshal(raw, st)
				if st.Files == nil {
					st.Files = map[string]bandwidthLogOffset{}
				}
				if st.Totals == nil {
					st.Totals = map[uint32]bandwidthTotals{}
				}
			}
		}
		u.bwState = st
	}

	changed := false
	for domain, uid := range siteUIDs {
		logPath := filepath.Join(u.LogDir, domain+".access.log")
		rx, tx, fileChanged := u.readAccessLogDelta(logPath)
		if fileChanged {
			cur := u.bwState.Totals[uid]
			cur.RX += rx
			cur.TX += tx
			u.bwState.Totals[uid] = cur
			changed = true
		}
	}
	if changed && u.BandwidthStateFile != "" {
		if encoded, err := json.Marshal(u.bwState); err == nil {
			_ = u.FS.WriteFile(u.BandwidthStateFile, encoded, 0o600)
		}
	}
	out := make(map[uint32]bandwidthTotals, len(u.bwState.Totals))
	for k, v := range u.bwState.Totals {
		out[k] = v
	}
	return out
}

func (u *UsageCollector) readAccessLogDelta(logPath string) (rx, tx uint64, changed bool) {
	prev := u.bwState.Files[logPath]
	var data []byte
	var inode uint64
	var fileSize int64

	if _, isReal := u.FS.(RealFS); isReal {
		st, err := os.Stat(logPath)
		if err != nil {
			return 0, 0, false
		}
		fileSize = st.Size()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			inode = sys.Ino
		}
		offset := prev.Offset
		if prev.Inode != 0 && inode != 0 && prev.Inode != inode {
			offset = 0
		}
		if fileSize < offset {
			offset = 0
		}
		if fileSize == offset {
			return 0, 0, false
		}
		f, err := os.Open(logPath)
		if err != nil {
			return 0, 0, false
		}
		defer f.Close()
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return 0, 0, false
			}
		}
		// Bound single poll chunk to 64 MiB to protect memory during spikes.
		raw, err := io.ReadAll(io.LimitReader(f, 64<<20))
		if err != nil || len(raw) == 0 {
			return 0, 0, false
		}
		lastNL := bytes.LastIndexByte(raw, '\n')
		if lastNL < 0 {
			return 0, 0, false
		}
		data = raw[:lastNL+1]
		u.bwState.Files[logPath] = bandwidthLogOffset{Inode: inode, Offset: offset + int64(len(data))}
	} else {
		raw, err := u.FS.ReadFile(logPath)
		if err != nil {
			return 0, 0, false
		}
		offset := prev.Offset
		if int64(len(raw)) < offset {
			offset = 0
		}
		if int64(len(raw)) == offset {
			return 0, 0, false
		}
		chunk := raw[offset:]
		lastNL := bytes.LastIndexByte(chunk, '\n')
		if lastNL < 0 {
			return 0, 0, false
		}
		data = chunk[:lastNL+1]
		u.bwState.Files[logPath] = bandwidthLogOffset{Inode: prev.Inode, Offset: offset + int64(len(data))}
	}

	rx, tx = parseCaddyAccessLogBytes(data)
	return rx, tx, true
}

func parseCaddyAccessLogBytes(data []byte) (rx, tx uint64) {
	type caddyReq struct {
		Method  string              `json:"method"`
		URI     string              `json:"uri"`
		Host    string              `json:"host"`
		Headers map[string][]string `json:"headers"`
	}
	type caddyLogEntry struct {
		Size    int64    `json:"size"`
		Request caddyReq `json:"request"`
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e caddyLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if e.Size > 0 {
			tx += uint64(e.Size)
		}
		var bodyLen uint64
		for k, vals := range e.Request.Headers {
			if strings.EqualFold(k, "Content-Length") && len(vals) > 0 {
				if n, err := strconv.ParseUint(strings.TrimSpace(vals[0]), 10, 64); err == nil {
					bodyLen = n
				}
				break
			}
		}
		rx += bodyLen + uint64(len(e.Request.Method)+len(e.Request.URI)+len(e.Request.Host)+32)
	}
	return rx, tx
}

// ioStat sums rbytes/wbytes/rios/wios across all block devices in a cgroup v2 io.stat file.
func (u *UsageCollector) ioStat(path string) (rbytes, wbytes, rios, wios uint64) {
	b, err := u.FS.ReadFile(path)
	if err != nil {
		return 0, 0, 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, tok := range strings.Fields(line) {
			switch {
			case strings.HasPrefix(tok, "rbytes="):
				if v, perr := strconv.ParseUint(strings.TrimPrefix(tok, "rbytes="), 10, 64); perr == nil {
					rbytes += v
				}
			case strings.HasPrefix(tok, "wbytes="):
				if v, perr := strconv.ParseUint(strings.TrimPrefix(tok, "wbytes="), 10, 64); perr == nil {
					wbytes += v
				}
			case strings.HasPrefix(tok, "rios="):
				if v, perr := strconv.ParseUint(strings.TrimPrefix(tok, "rios="), 10, 64); perr == nil {
					rios += v
				}
			case strings.HasPrefix(tok, "wios="):
				if v, perr := strconv.ParseUint(strings.TrimPrefix(tok, "wios="), 10, 64); perr == nil {
					wios += v
				}
			}
		}
	}
	return rbytes, wbytes, rios, wios
}

// number reads a counter from a cgroup file: the whole file, or the line "key N". A slice
// that isn't running has no files: 0.
func (u *UsageCollector) number(path, key string) uint64 {
	b, err := u.FS.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		switch {
		case key == "" && len(f) == 1:
			n, _ := strconv.ParseUint(f[0], 10, 64)
			return n
		case key != "" && len(f) == 2 && f[0] == key:
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}
