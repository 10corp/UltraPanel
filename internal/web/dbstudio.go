package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

// StudioClient is the subset of nodes.Manager used by the browser SQL Studio.
type StudioClient interface {
	ListDatabaseTables(ctx context.Context, nodeID string, req *agentv1.ListDatabaseTablesRequest) (*agentv1.ListDatabaseTablesResponse, error)
	RunDatabaseQuery(ctx context.Context, nodeID string, req *agentv1.RunDatabaseQueryRequest) (*agentv1.RunDatabaseQueryResponse, error)
	ImportDatabaseSQL(ctx context.Context, nodeID string, meta *agentv1.ImportDatabaseMeta, r io.Reader) (*agentv1.ImportDatabaseSQLResponse, error)
	ExportDatabaseSQL(ctx context.Context, nodeID string, req *agentv1.ExportDatabaseSQLRequest, w io.Writer) (filename string, size int64, err error)
}

type studioCell struct {
	Value  string
	IsNull bool
}

type studioResultView struct {
	Columns      []string
	Rows         [][]studioCell
	RowsAffected int64
	Truncated    bool
	DurationMs   int64
}

type dbStudioData struct {
	DB      paneldb.DatabaseTarget
	BaseURL string
	BackURL string
	Tables  []*agentv1.DatabaseTable
	SQL     string
	Result  *studioResultView
}

func (s *Server) studioContext(w http.ResponseWriter, r *http.Request, write bool) (paneldb.DatabaseTarget, *viewer, bool) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	dbTarget, err := s.db.DatabaseByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return dbTarget, v, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return dbTarget, v, false
	}
	if write && !dbTarget.Writable() {
		s.blocked(w, r, "This account is "+dbTarget.Status+", so SQL changes are paused.")
		return dbTarget, v, false
	}
	if s.opt.Studio == nil {
		http.Error(w, "Database SQL Studio is unavailable.", http.StatusServiceUnavailable)
		return dbTarget, v, false
	}
	return dbTarget, v, true
}

func studioErrMsg(err error) (int, string) {
	switch status.Code(err) {
	case codes.InvalidArgument:
		return http.StatusUnprocessableEntity, status.Convert(err).Message()
	case codes.PermissionDenied:
		return http.StatusForbidden, status.Convert(err).Message()
	case codes.Unavailable, codes.DeadlineExceeded:
		return http.StatusBadGateway, "Database node is unreachable or timed out: " + status.Convert(err).Message()
	}
	return http.StatusBadGateway, err.Error()
}

func toStudioResultView(res *agentv1.RunDatabaseQueryResponse, dur time.Duration) *studioResultView {
	if res == nil {
		return nil
	}
	rows := make([][]studioCell, 0, len(res.GetRows()))
	for _, row := range res.GetRows() {
		vals := row.GetValues()
		nulls := row.GetIsNull()
		cells := make([]studioCell, len(vals))
		for i, v := range vals {
			cells[i] = studioCell{Value: v, IsNull: i < len(nulls) && nulls[i]}
		}
		rows = append(rows, cells)
	}
	return &studioResultView{
		Columns:      res.GetColumns(),
		Rows:         rows,
		RowsAffected: res.GetRowsAffected(),
		Truncated:    res.GetTruncated(),
		DurationMs:   dur.Milliseconds(),
	}
}

func (s *Server) renderDBStudio(w http.ResponseWriter, r *http.Request, dbTarget paneldb.DatabaseTarget, v *viewer, sqlText string, res *studioResultView, statusCode int, p page) {
	resp, err := s.opt.Studio.ListDatabaseTables(r.Context(), dbTarget.NodeID, &agentv1.ListDatabaseTablesRequest{
		UnixUid:  uint32(dbTarget.UID),
		Database: dbTarget.Name,
	})
	var tables []*agentv1.DatabaseTable
	if err != nil && p.Error == "" {
		_, p.Error = studioErrMsg(err)
	} else if resp != nil {
		tables = resp.GetTables()
	}
	baseURL := v.Base + "/databases/" + dbTarget.ID + "/studio"
	if sqlText == "" {
		sqlText = "SHOW TABLES;"
	}
	p.Title, p.Active, p.URL = "SQL Studio · "+dbTarget.Name, v.nav("databases"), baseURL
	p.Data = dbStudioData{
		DB:      dbTarget,
		BaseURL: baseURL,
		BackURL: v.Base + "/databases",
		Tables:  tables,
		SQL:     sqlText,
		Result:  res,
	}
	s.render(w, r, statusCode, "dbstudio", p)
}

func (s *Server) dbStudioPage(w http.ResponseWriter, r *http.Request) {
	dbTarget, v, ok := s.studioContext(w, r, false)
	if !ok {
		return
	}
	sqlText := strings.TrimSpace(r.URL.Query().Get("sql"))
	s.renderDBStudio(w, r, dbTarget, v, sqlText, nil, http.StatusOK, page{})
}

func (s *Server) dbStudioQuery(w http.ResponseWriter, r *http.Request) {
	dbTarget, v, ok := s.studioContext(w, r, true)
	if !ok {
		return
	}
	sqlText := strings.TrimSpace(r.PostFormValue("sql"))
	if sqlText == "" || len(sqlText) > 256<<10 {
		s.renderDBStudio(w, r, dbTarget, v, sqlText, nil, http.StatusUnprocessableEntity, page{Error: "Enter a SQL query up to 256 KiB."})
		return
	}
	start := time.Now()
	res, err := s.opt.Studio.RunDatabaseQuery(r.Context(), dbTarget.NodeID, &agentv1.RunDatabaseQueryRequest{
		UnixUid:  uint32(dbTarget.UID),
		Database: dbTarget.Name,
		Sql:      sqlText,
		MaxRows:  200,
	})
	dur := time.Since(start)
	if err != nil {
		code, msg := studioErrMsg(err)
		s.renderDBStudio(w, r, dbTarget, v, sqlText, nil, code, page{Error: msg})
		return
	}
	view := toStudioResultView(res, dur)
	s.audit(r, "database.sql_query", "database", dbTarget.ID, map[string]any{
		"database": dbTarget.Name, "rows": len(res.GetRows()), "affected": res.GetRowsAffected(),
	})
	s.renderDBStudio(w, r, dbTarget, v, sqlText, view, http.StatusOK, page{
		Notice: "Query ran (" + strconv.FormatInt(view.DurationMs, 10) + " ms).",
	})
}

func (s *Server) dbStudioImport(w http.ResponseWriter, r *http.Request) {
	dbTarget, v, ok := s.studioContext(w, r, true)
	if !ok {
		return
	}
	if r.MultipartForm == nil {
		r.Body = http.MaxBytesReader(w, r.Body, 34<<20)
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			s.renderDBStudio(w, r, dbTarget, v, "", nil, http.StatusBadRequest, page{Error: "Uploaded SQL file is too large (32 MiB max)."})
			return
		}
	}
	f, fh, err := r.FormFile("file")
	if err != nil {
		s.renderDBStudio(w, r, dbTarget, v, "", nil, http.StatusUnprocessableEntity, page{Error: "Choose a .sql file to import."})
		return
	}
	defer f.Close()
	if fh.Size > 32<<20 {
		s.renderDBStudio(w, r, dbTarget, v, "", nil, http.StatusRequestEntityTooLarge, page{Error: "SQL import files are capped at 32 MiB (use SSH/mysql CLI for larger dumps)."})
		return
	}
	resp, err := s.opt.Studio.ImportDatabaseSQL(r.Context(), dbTarget.NodeID, &agentv1.ImportDatabaseMeta{
		UnixUid:   uint32(dbTarget.UID),
		Database:  dbTarget.Name,
		TotalSize: fh.Size,
	}, f)
	if err != nil {
		code, msg := studioErrMsg(err)
		s.renderDBStudio(w, r, dbTarget, v, "", nil, code, page{Error: msg})
		return
	}
	s.audit(r, "database.sql_imported", "database", dbTarget.ID, map[string]any{
		"database": dbTarget.Name, "file": fh.Filename, "bytes": resp.GetBytesImported(),
	})
	s.renderDBStudio(w, r, dbTarget, v, "", nil, http.StatusOK, page{
		Notice: "Imported " + fh.Filename + " (" + size(resp.GetBytesImported()) + ").",
	})
}

func (s *Server) dbStudioExport(w http.ResponseWriter, r *http.Request) {
	dbTarget, _, ok := s.studioContext(w, r, false)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/sql; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+dbTarget.Name+`.sql"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, sz, err := s.opt.Studio.ExportDatabaseSQL(r.Context(), dbTarget.NodeID, &agentv1.ExportDatabaseSQLRequest{
		UnixUid:  uint32(dbTarget.UID),
		Database: dbTarget.Name,
	}, w)
	if err != nil {
		s.opt.Logger.Error("sql export failed", "database", dbTarget.Name, "err", err)
		return
	}
	s.audit(r, "database.sql_exported", "database", dbTarget.ID, map[string]any{"database": dbTarget.Name, "bytes": sz})
}
