package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func (s *Server) dnsZoneExport(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	z, recs, err := s.db.DNSZoneByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plainRecs := make([]dnszone.Record, len(recs))
	for i, x := range recs {
		plainRecs[i] = x.Record
	}
	body := dnszone.Render(z.Name, uint32(max(z.Serial, 1)), plainRecs)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.zone"`, z.Name))
	_, _ = w.Write(body)
}

func (s *Server) dnsZoneExportCSV(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	z, recs, err := s.db.DNSZoneByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plainRecs := make([]dnszone.Record, len(recs))
	for i, x := range recs {
		plainRecs[i] = x.Record
	}
	body, err := dnszone.RenderCSV(plainRecs)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.csv"`, z.Name))
	_, _ = w.Write(body)
}

func (s *Server) dnsZoneExportJSON(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	z, recs, err := s.db.DNSZoneByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plainRecs := make([]dnszone.Record, len(recs))
	for i, x := range recs {
		plainRecs[i] = x.Record
	}
	body, err := dnszone.RenderJSON(z.Name, uint32(max(z.Serial, 1)), plainRecs)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, z.Name))
	_, _ = w.Write(body)
}

func detectZoneImportFormat(filename, requestedFormat, raw string) string {
	switch strings.ToLower(strings.TrimSpace(requestedFormat)) {
	case "csv", "json", "bind":
		return strings.ToLower(strings.TrimSpace(requestedFormat))
	}
	lowName := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lowName, ".json"):
		return "json"
	case strings.HasSuffix(lowName, ".csv"):
		return "csv"
	}
	trim := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
		return "json"
	}
	if looksLikeCSVZone(filename, raw) {
		return "csv"
	}
	return "bind"
}

func looksLikeCSVZone(filename, raw string) bool {
	if strings.HasSuffix(strings.ToLower(filename), ".csv") {
		return true
	}
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "$") {
			return false
		}
		if strings.Contains(t, "\t") || strings.Contains(t, " IN ") {
			return false
		}
		return strings.Contains(t, ",")
	}
	return false
}

func (s *Server) dnsZoneImport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)

	var raw, filename, format, mode string
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") {
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			s.renderZone(w, r, http.StatusBadRequest, id, page{Error: "Upload failed (max 4 MiB)."}, nil)
			return
		}
		format = strings.ToLower(strings.TrimSpace(r.FormValue("format")))
		mode = strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
		if fh, hdr, ferr := r.FormFile("zone_file"); ferr == nil {
			defer fh.Close()
			filename = hdr.Filename
			b, rerr := io.ReadAll(io.LimitReader(fh, 4<<20))
			if rerr != nil {
				s.renderZone(w, r, http.StatusBadRequest, id, page{Error: "Could not read uploaded file."}, nil)
				return
			}
			raw = string(b)
		} else {
			raw = r.FormValue("raw_zone")
		}
	} else {
		format = strings.ToLower(strings.TrimSpace(r.PostFormValue("format")))
		mode = strings.ToLower(strings.TrimSpace(r.PostFormValue("mode")))
		raw = r.PostFormValue("raw_zone")
	}
	if mode != "merge" && mode != "replace" {
		mode = "replace"
	}

	detected := detectZoneImportFormat(filename, format, raw)
	res, err := s.db.ImportDNSZoneWithMode(r.Context(), viewerFrom(r.Context()).scope(), id, detected, mode, raw)

	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, map[string]string{"type": "A", "ttl": "3600"})
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	kind := strings.ToUpper(detected)
	if kind == "BIND" {
		kind = "BIND9"
	}
	s.audit(r, "dns_zone.imported_"+detected, "dns_zone", id, map[string]any{
		"zone": res.Origin, "records": res.Added, "skipped": res.Skipped, "total": res.Total, "format": kind, "mode": mode,
	})
	msg := fmt.Sprintf("Imported %d %s DNS record(s) into %s and synced DNS.", res.Total, kind, res.Origin)
	if mode == "merge" {
		msg = fmt.Sprintf("Imported %d new %s DNS record(s) into %s (%d duplicate(s) skipped) and synced DNS.", res.Added, kind, res.Origin, res.Skipped)
	}
	s.renderZone(w, r, http.StatusOK, id, page{Notice: msg}, nil)
}

func (s *Server) dnsZoneReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	origin, count, err := s.db.ResetDNSZone(r.Context(), viewerFrom(r.Context()).scope(), id, s.opt.Nameservers)
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, nil)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_zone.reset", "dns_zone", id, map[string]any{"zone": origin, "records": count})
	s.renderZone(w, r, http.StatusOK, id, page{
		Notice: fmt.Sprintf("Reset %s to clean default records (%d records) and synced PowerDNS.", origin, count),
	}, nil)
}

func (s *Server) dnsRecordTLSA(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.TrimSpace(r.PostFormValue("tlsa_name"))
	if name == "" {
		name = "_443._tcp"
	}
	parseU8 := func(k string, def uint8) uint8 {
		n, err := strconv.ParseUint(strings.TrimSpace(r.PostFormValue(k)), 10, 8)
		if err != nil {
			return def
		}
		return uint8(n)
	}
	usage := parseU8("usage", 3)
	selector := parseU8("selector", 1)
	matching := parseU8("matching", 1)
	certPEM := []byte(r.PostFormValue("cert_pem"))

	tlsaVal, err := dnszone.ComputeTLSA(certPEM, usage, selector, matching)
	if err != nil {
		s.renderZone(w, r, http.StatusUnprocessableEntity, id, page{Error: err.Error()}, nil)
		return
	}
	rec, err := s.db.AddDNSRecord(r.Context(), viewerFrom(r.Context()).scope(), id, dnszone.Record{
		Name:    name,
		Type:    "TLSA",
		TTL:     3600,
		Content: tlsaVal,
		Comment: "DANE TLSA",
	})
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, nil)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_record.tlsa_added", "dns_zone", id, map[string]any{"name": rec.Name, "content": rec.Content})
	s.renderZone(w, r, http.StatusOK, id, page{
		Notice: fmt.Sprintf("Added TLSA record for %s (%s).", rec.Name, rec.Content),
	}, nil)
}

func (s *Server) dnsDDNSCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hostname := strings.TrimSpace(r.PostFormValue("hostname"))
	rtype := strings.TrimSpace(r.PostFormValue("record_type"))
	tok, plain, err := s.db.CreateDDNSToken(r.Context(), viewerFrom(r.Context()).scope(), id, hostname, rtype)
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, nil)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_ddns.created", "dns_zone", id, map[string]any{"hostname": tok.Hostname, "type": tok.RecordType, "prefix": tok.TokenPrefix})
	base := s.opt.PublicURL
	if base == "" {
		base = "https://" + r.Host
	}
	updateURL := strings.TrimRight(base, "/") + "/ddns/update?token=" + plain + "&ip=auto"
	s.renderZone(w, r, http.StatusOK, id, page{
		Notice: fmt.Sprintf("Created scoped %s DDNS token for %s.", tok.RecordType, tok.Hostname),
		Secret: &secret{
			Label: "Dynamic DNS Update URL (shown once — hashed at rest with SHA-256)",
			Value: updateURL,
		},
	}, nil)
}

func (s *Server) dnsDDNSDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid := r.PathValue("tid")
	err := s.db.DeleteDDNSToken(r.Context(), viewerFrom(r.Context()).scope(), id, tid)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderZone(w, r, http.StatusNotFound, id, page{Error: "That DDNS token no longer exists."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_ddns.deleted", "dns_zone", id, map[string]any{"token_id": tid})
	s.renderZone(w, r, http.StatusOK, id, page{Notice: "DDNS token revoked."}, nil)
}

func (s *Server) dnsDDNSUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	okRate, rerr := s.db.RateLimitHit(r.Context(), "ddns:ip:"+clientIP(r).String(), 60, time.Minute)
	if rerr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("911\n"))
		return
	}
	if !okRate {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("abuse\n"))
		return
	}
	q := r.URL.Query()
	token := strings.TrimSpace(q.Get("token"))
	ip := strings.TrimSpace(q.Get("ip"))
	if ip == "" || strings.EqualFold(ip, "auto") {
		ip = clientIP(r).String()
	}

	fqdn, updatedIP, changed, err := s.db.UpdateDDNSByToken(r.Context(), token, ip)
	if errors.Is(err, paneldb.ErrNotFound) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("badauth\n"))
		return
	}
	var de dnszone.Error
	if errors.As(err, &de) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("dnserr: " + string(de) + "\n"))
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("911\n"))
		return
	}
	if !changed {
		_, _ = fmt.Fprintf(w, "nochg %s %s\n", updatedIP, fqdn)
		return
	}
	_, _ = fmt.Fprintf(w, "good %s %s\n", updatedIP, fqdn)
}
