package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

// FileClient is the subset of nodes.Manager used by the web File Manager.
type FileClient interface {
	ListFiles(ctx context.Context, nodeID string, req *agentv1.ListFilesRequest) (*agentv1.ListFilesResponse, error)
	ReadFile(ctx context.Context, nodeID string, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error)
	WriteFile(ctx context.Context, nodeID string, req *agentv1.WriteFileRequest) (*agentv1.WriteFileResponse, error)
	CreateFileEntry(ctx context.Context, nodeID string, req *agentv1.CreateFileEntryRequest) (*agentv1.CreateFileEntryResponse, error)
	RenameFileEntry(ctx context.Context, nodeID string, req *agentv1.RenameFileEntryRequest) (*agentv1.RenameFileEntryResponse, error)
	CopyFileEntry(ctx context.Context, nodeID string, req *agentv1.CopyFileEntryRequest) (*agentv1.CopyFileEntryResponse, error)
	DeleteFileEntry(ctx context.Context, nodeID string, req *agentv1.DeleteFileEntryRequest) (*agentv1.DeleteFileEntryResponse, error)
	ChmodFileEntry(ctx context.Context, nodeID string, req *agentv1.ChmodFileEntryRequest) (*agentv1.ChmodFileEntryResponse, error)
	ExtractArchive(ctx context.Context, nodeID string, req *agentv1.ExtractArchiveRequest) (*agentv1.ExtractArchiveResponse, error)
	CompressFiles(ctx context.Context, nodeID string, req *agentv1.CompressFilesRequest) (*agentv1.CompressFilesResponse, error)
	UploadFile(ctx context.Context, nodeID string, meta *agentv1.UploadFileMeta, r io.Reader) (*agentv1.UploadFileResponse, error)
	DownloadFile(ctx context.Context, nodeID string, req *agentv1.DownloadFileRequest, w io.Writer) (filename string, size int64, err error)
	RepairFilePermissions(ctx context.Context, nodeID string, req *agentv1.RepairPermissionsRequest) (*agentv1.RepairPermissionsResponse, error)
}

type fileEntryView struct {
	Name, Path, Target string
	IsDir, IsSymlink   bool
	IsArchive          bool
	Size               int64
	Mode               uint32
	ModTime            time.Time
}

type fileCrumb struct {
	Name, Path string
}

type filesData struct {
	A          paneldb.CustomerAccount
	TargetUID  int
	SiteID     string
	SiteName   string
	Sites      []paneldb.Site
	BaseURL    string
	Dir        string
	ParentDir  string
	HasParent  bool
	Crumbs     []fileCrumb
	Entries    []fileEntryView
	Writable   bool
	RenamePath string
	ChmodPath  string
	Clip       *fileClipboard
}

type fileClipboard struct {
	Op        string   `json:"op"` // copy | cut
	AccountID string   `json:"account_id"`
	TargetUID int      `json:"uid"`
	Paths     []string `json:"paths"`
}

const fileClipCookie = "up_fm_clip"

type fileViewData struct {
	A         paneldb.CustomerAccount
	TargetUID int
	SiteID    string
	SiteName  string
	Sites     []paneldb.Site
	BaseURL   string
	Dir       string
	FilePath  string
	FileName  string
	Lang      string
	Content   string
	Size      int64
	Mode      uint32
	Truncated bool
	IsBinary  bool
	Writable  bool
}

type fileContext struct {
	Acct      paneldb.CustomerAccount
	TargetUID int
	SiteID    string
	SiteName  string
	Sites     []paneldb.Site
	Viewer    *viewer
}

func filesBaseURL(v *viewer, acctID string) (base, active, titlePrefix string) {
	if v.Account != nil {
		return "/my/files", "my/files", "File manager"
	}
	return v.Base + "/accounts/" + acctID + "/files", v.nav("accounts"), "Files"
}

// resolveSiteTarget returns the account's sites oldest-first, resolves optional ?site=
// (query or non-multipart POST field), and defaults to the primary site's isolated UID
// when sites exist or acct.UID otherwise.
func (s *Server) resolveSiteTarget(ctx context.Context, r *http.Request, acct paneldb.CustomerAccount) ([]paneldb.Site, *paneldb.Site, int, error) {
	uid := acct.UID
	if s.db == nil {
		return nil, nil, uid, nil
	}
	rawSites, err := s.db.ListSites(ctx, paneldb.OnlyAccount(acct.ID))
	if err != nil {
		return nil, nil, uid, err
	}
	sites := make([]paneldb.Site, len(rawSites))
	for i := range rawSites {
		sites[i] = rawSites[len(rawSites)-1-i]
	}
	reqSite := strings.TrimSpace(r.URL.Query().Get("site"))
	if reqSite == "" && r.Method == http.MethodPost {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if !strings.HasPrefix(ct, "multipart/form-data") {
			reqSite = strings.TrimSpace(r.PostFormValue("site"))
		}
	}
	if reqSite != "" {
		for i := range sites {
			if sites[i].ID == reqSite {
				sel := sites[i]
				if sel.UID > 0 {
					uid = sel.UID
				}
				return sites, &sel, uid, nil
			}
		}
		return nil, nil, 0, paneldb.ErrNotFound
	}
	if len(sites) == 0 {
		return nil, nil, uid, nil
	}
	sel := sites[0]
	for i := range sites {
		if sites[i].Docroot == "public_html" {
			sel = sites[i]
			break
		}
	}
	if sel.UID > 0 {
		uid = sel.UID
	}
	return sites, &sel, uid, nil
}

func (s *Server) fileContext(w http.ResponseWriter, r *http.Request, write bool) (fileContext, bool) {
	v := viewerFrom(r.Context())
	id := actingAccount(r, r.PathValue("id"))
	acct, err := s.db.AccountByID(r.Context(), v.scope(), id)
	fc := fileContext{Acct: acct, TargetUID: acct.UID, Viewer: v}
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return fc, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return fc, false
	}
	if !v.IsAdmin() && !acct.Has("filemanager") {
		s.blocked(w, r, "This plan doesn't include the file manager.")
		return fc, false
	}
	if write && !acctWritableFor(v, acct) {
		s.blocked(w, r, "This account is "+acct.Status+", so files cannot be modified right now.")
		return fc, false
	}
	sites, sel, targetUID, serr := s.resolveSiteTarget(r.Context(), r, acct)
	if errors.Is(serr, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return fc, false
	}
	if serr != nil {
		s.serverError(w, r, serr)
		return fc, false
	}
	fc.Sites = sites
	fc.TargetUID = targetUID
	if sel != nil {
		fc.SiteID = sel.ID
		fc.SiteName = sel.Name
	}
	if s.opt.Files == nil {
		s.render(w, r, http.StatusServiceUnavailable, "blocked", page{
			Title:  "File manager unavailable",
			Active: func() string { _, act, _ := filesBaseURL(v, acct.ID); return act }(),
			Data:   struct{ Message string }{"File manager requires a connected node agent."},
		})
		return fc, false
	}
	return fc, true
}

func acctWritableFor(v *viewer, acct paneldb.CustomerAccount) bool {
	if v.IsAdmin() {
		return acct.Status != "terminating"
	}
	if v.Reseller != nil {
		if acct.Status == "terminating" {
			return false
		}
		if acct.Status == "suspended" && acct.SuspendedBy != "reseller" {
			return false
		}
		return true
	}
	return acct.Writable()
}

func fileDirURL(baseURL, dir string) string {
	return fileDirSiteURL(baseURL, "", dir)
}

func fileDirSiteURL(baseURL, siteID, dir string) string {
	q := url.Values{}
	if siteID != "" {
		q.Set("site", siteID)
	}
	if dir != "" && dir != "." {
		q.Set("path", dir)
	}
	if len(q) == 0 {
		return baseURL
	}
	return baseURL + "?" + q.Encode()
}

func buildFileCrumbs(dir string) ([]fileCrumb, string, bool) {
	dir = strings.Trim(strings.TrimSpace(dir), "/")
	if dir == "" || dir == "." {
		return nil, ".", false
	}
	parts := strings.Split(dir, "/")
	crumbs := make([]fileCrumb, 0, len(parts))
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		crumbs = append(crumbs, fileCrumb{Name: part, Path: cur})
	}
	parent := path.Dir(dir)
	if parent == "" {
		parent = "."
	}
	return crumbs, parent, true
}

func isArchiveName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".gz")
}

func detectEditorLang(filename string) string {
	base := strings.ToLower(path.Base(filename))
	if base == ".htaccess" || base == ".user.ini" || base == "dockerfile" || base == "makefile" {
		return "ini"
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".php", ".phtml", ".inc":
		return "php"
	case ".html", ".htm", ".xhtml", ".xml", ".svg", ".tmpl":
		return "html"
	case ".css", ".scss", ".less":
		return "css"
	case ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx":
		return "js"
	case ".json", ".map":
		return "json"
	case ".sql":
		return "sql"
	case ".ini", ".conf", ".cnf", ".env", ".vcl", ".service":
		return "ini"
	case ".sh", ".bash", ".zsh":
		return "sh"
	case ".yml", ".yaml":
		return "yaml"
	case ".md", ".markdown":
		return "md"
	default:
		return "text"
	}
}

func fileErrMessage(err error) (int, string) {
	st, ok := status.FromError(err)
	if !ok {
		return http.StatusServiceUnavailable, "The server couldn't complete that file operation right now."
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return http.StatusUnprocessableEntity, st.Message()
	case codes.PermissionDenied:
		return http.StatusForbidden, st.Message()
	case codes.AlreadyExists:
		return http.StatusConflict, st.Message()
	case codes.NotFound:
		return http.StatusNotFound, st.Message()
	case codes.ResourceExhausted:
		return http.StatusUnprocessableEntity, st.Message()
	case codes.FailedPrecondition:
		return http.StatusServiceUnavailable, st.Message()
	default:
		return http.StatusServiceUnavailable, "Could not reach the account's server: " + st.Message()
	}
}

func (s *Server) renderFiles(w http.ResponseWriter, r *http.Request, fc fileContext, dir string, statusCode int, p page) {
	s.renderFilesWithClip(w, r, fc, dir, statusCode, p, readFileClipboard(r, fc), false)
}

func (s *Server) renderFilesWithClip(w http.ResponseWriter, r *http.Request, fc fileContext, dir string, statusCode int, p page, clip *fileClipboard, hasExplicitClip bool) {
	if !hasExplicitClip {
		clip = readFileClipboard(r, fc)
	}
	acct, v := fc.Acct, fc.Viewer
	baseURL, active, titlePrefix := filesBaseURL(v, acct.ID)
	dir = strings.TrimSpace(dir)
	if dir == "" {
		dir = "."
	}
	resp, err := s.opt.Files.ListFiles(r.Context(), acct.NodeID, &agentv1.ListFilesRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    dir,
	})
	var entries []fileEntryView
	resolvedDir := dir
	if err != nil {
		code, msg := fileErrMessage(err)
		if p.Error == "" {
			p.Error = msg
		}
		if statusCode == http.StatusOK {
			statusCode = code
		}
	} else {
		resolvedDir = resp.GetPath()
		entries = make([]fileEntryView, 0, len(resp.GetEntries()))
		for _, e := range resp.GetEntries() {
			var mt time.Time
			if e.GetModTime() != nil {
				mt = e.GetModTime().AsTime().Local()
			}
			entries = append(entries, fileEntryView{
				Name:      e.GetName(),
				Path:      e.GetPath(),
				Target:    e.GetTarget(),
				IsDir:     e.GetIsDir(),
				IsSymlink: e.GetIsSymlink(),
				IsArchive: !e.GetIsDir() && isArchiveName(e.GetName()),
				Size:      e.GetSize(),
				Mode:      e.GetMode(),
				ModTime:   mt,
			})
		}
	}

	crumbs, parent, hasParent := buildFileCrumbs(resolvedDir)
	title := titlePrefix
	if v.Account == nil {
		title = "Files of " + acct.Username
	}
	p.Title = title
	p.Active = active
	p.URL = fileDirSiteURL(baseURL, fc.SiteID, resolvedDir)
	p.Data = filesData{
		A:          acct,
		TargetUID:  fc.TargetUID,
		SiteID:     fc.SiteID,
		SiteName:   fc.SiteName,
		Sites:      fc.Sites,
		BaseURL:    baseURL,
		Dir:        resolvedDir,
		ParentDir:  parent,
		HasParent:  hasParent,
		Crumbs:     crumbs,
		Entries:    entries,
		Writable:   acctWritableFor(v, acct),
		RenamePath: strings.TrimSpace(r.URL.Query().Get("rename")),
		ChmodPath:  strings.TrimSpace(r.URL.Query().Get("chmod")),
		Clip:       clip,
	}
	s.render(w, r, statusCode, "files", p)
}

func (s *Server) filesPage(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, false)
	if !ok {
		return
	}
	s.renderFiles(w, r, fc, r.URL.Query().Get("path"), http.StatusOK, page{})
}

func (s *Server) filesView(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, false)
	if !ok {
		return
	}
	acct, v := fc.Acct, fc.Viewer
	filePath := strings.TrimSpace(r.URL.Query().Get("path"))
	if filePath == "" {
		s.renderFiles(w, r, fc, ".", http.StatusUnprocessableEntity, page{Error: "Choose a file to open."})
		return
	}
	resp, err := s.opt.Files.ReadFile(r.Context(), acct.NodeID, &agentv1.ReadFileRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    filePath,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, path.Dir(filePath), code, page{Error: msg})
		return
	}
	baseURL, active, _ := filesBaseURL(v, acct.ID)
	dir := path.Dir(resp.GetPath())
	if dir == "" {
		dir = "."
	}
	content := ""
	if !resp.GetIsBinary() {
		content = string(resp.GetContent())
	}
	s.render(w, r, http.StatusOK, "fileview", page{
		Title:  path.Base(resp.GetPath()),
		Active: active,
		URL:    fileDirSiteURL(baseURL+"/view", fc.SiteID, resp.GetPath()),
		Data: fileViewData{
			A:         acct,
			TargetUID: fc.TargetUID,
			SiteID:    fc.SiteID,
			SiteName:  fc.SiteName,
			Sites:     fc.Sites,
			BaseURL:   baseURL,
			Dir:       dir,
			FilePath:  resp.GetPath(),
			FileName:  path.Base(resp.GetPath()),
			Lang:      detectEditorLang(resp.GetPath()),
			Content:   content,
			Size:      resp.GetSize(),
			Mode:      resp.GetMode(),
			Truncated: resp.GetTruncated(),
			IsBinary:  resp.GetIsBinary(),
			Writable:  acctWritableFor(v, acct),
		},
	})
}

func (s *Server) filesSave(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct, v := fc.Acct, fc.Viewer
	filePath := strings.TrimSpace(r.PostFormValue("path"))
	content := strings.ReplaceAll(r.PostFormValue("content"), "\r\n", "\n")
	if filePath == "" {
		s.renderFiles(w, r, fc, ".", http.StatusUnprocessableEntity, page{Error: "File path is required."})
		return
	}
	baseURL, active, _ := filesBaseURL(v, acct.ID)
	dir := path.Dir(filePath)
	if dir == "" {
		dir = "."
	}
	_, err := s.opt.Files.WriteFile(r.Context(), acct.NodeID, &agentv1.WriteFileRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    filePath,
		Content: []byte(content),
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.render(w, r, code, "fileview", page{
			Title:  path.Base(filePath),
			Active: active,
			URL:    fileDirSiteURL(baseURL+"/view", fc.SiteID, filePath),
			Error:  msg,
			Data: fileViewData{
				A: acct, TargetUID: fc.TargetUID, SiteID: fc.SiteID, SiteName: fc.SiteName, Sites: fc.Sites,
				BaseURL: baseURL, Dir: dir, FilePath: filePath, FileName: path.Base(filePath), Lang: detectEditorLang(filePath),
				Content: content, Size: int64(len(content)), Writable: acctWritableFor(v, acct),
			},
		})
		return
	}
	s.audit(r, "files.saved", "account", acct.ID, map[string]any{"path": filePath, "bytes": len(content), "unix_uid": fc.TargetUID})
	s.render(w, r, http.StatusOK, "fileview", page{
		Title:  path.Base(filePath),
		Active: active,
		URL:    fileDirSiteURL(baseURL+"/view", fc.SiteID, filePath),
		Notice: "Saved " + path.Base(filePath) + ".",
		Data: fileViewData{
			A: acct, TargetUID: fc.TargetUID, SiteID: fc.SiteID, SiteName: fc.SiteName, Sites: fc.Sites,
			BaseURL: baseURL, Dir: dir, FilePath: filePath, FileName: path.Base(filePath), Lang: detectEditorLang(filePath),
			Content: content, Size: int64(len(content)), Writable: acctWritableFor(v, acct),
		},
	})
}

type downloadHeaderWriter struct {
	w           http.ResponseWriter
	name        string
	contentType string
	started     bool
}

func (d *downloadHeaderWriter) Write(p []byte) (int, error) {
	if !d.started {
		d.started = true
		ct := d.contentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		d.w.Header().Set("Content-Type", ct)
		d.w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": d.name}))
		d.w.Header().Set("X-Content-Type-Options", "nosniff")
		d.w.WriteHeader(http.StatusOK)
	}
	return d.w.Write(p)
}

func (s *Server) filesDownload(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, false)
	if !ok {
		return
	}
	acct := fc.Acct
	filePath := strings.TrimSpace(r.URL.Query().Get("path"))
	if filePath == "" {
		s.renderFiles(w, r, fc, ".", http.StatusUnprocessableEntity, page{Error: "Choose a file to download."})
		return
	}
	base := path.Base(filePath)
	if base == "" || base == "." || base == "/" {
		base = "download.bin"
	}
	dw := &downloadHeaderWriter{w: w, name: base}
	_, _, err := s.opt.Files.DownloadFile(r.Context(), acct.NodeID, &agentv1.DownloadFileRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    filePath,
	}, dw)
	if err != nil {
		if !dw.started {
			code, msg := fileErrMessage(err)
			s.renderFiles(w, r, fc, path.Dir(filePath), code, page{Error: msg})
		}
		return
	}
	if !dw.started {
		// Empty 0-byte file: send headers cleanly.
		_, _ = dw.Write(nil)
	}
}

func (s *Server) filesUpload(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	if r.MultipartForm == nil {
		r.Body = http.MaxBytesReader(w, r.Body, 34<<20)
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			s.renderFiles(w, r, fc, r.FormValue("dir"), http.StatusRequestEntityTooLarge, page{Error: "Upload is too large (32 MiB limit) or malformed."})
			return
		}
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	dir := strings.TrimSpace(r.FormValue("dir"))
	if dir == "" {
		dir = "."
	}
	overwrite := r.FormValue("overwrite") == "on" || r.FormValue("overwrite") == "1"
	headers := r.MultipartForm.File["file"]
	if len(headers) == 0 {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Choose at least one file to upload."})
		return
	}
	uploaded := make([]string, 0, len(headers))
	for _, fh := range headers {
		f, err := fh.Open()
		if err != nil {
			s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Could not read uploaded file " + fh.Filename + "."})
			return
		}
		_, uerr := s.opt.Files.UploadFile(r.Context(), acct.NodeID, &agentv1.UploadFileMeta{
			UnixUid:   uint32(fc.TargetUID),
			Dir:       dir,
			Filename:  path.Base(strings.ReplaceAll(fh.Filename, `\`, "/")),
			Overwrite: overwrite,
			TotalSize: fh.Size,
		}, f)
		_ = f.Close()
		if uerr != nil {
			code, msg := fileErrMessage(uerr)
			s.renderFiles(w, r, fc, dir, code, page{Error: msg})
			return
		}
		uploaded = append(uploaded, fh.Filename)
	}
	s.audit(r, "files.uploaded", "account", acct.ID, map[string]any{"dir": dir, "files": uploaded, "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Uploaded " + strings.Join(uploaded, ", ") + "."})
}

func (s *Server) filesCreate(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	kind := strings.TrimSpace(r.PostFormValue("kind"))
	if dir == "" {
		dir = "."
	}
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Enter a valid file or folder name without slashes."})
		return
	}
	target := name
	if dir != "." {
		target = dir + "/" + name
	}
	isDir := kind == "dir"
	_, err := s.opt.Files.CreateFileEntry(r.Context(), acct.NodeID, &agentv1.CreateFileEntryRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    target,
		IsDir:   isDir,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	what := "file"
	if isDir {
		what = "folder"
	}
	s.audit(r, "files.created", "account", acct.ID, map[string]any{"path": target, "kind": what, "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Created " + what + " " + name + "."})
}

func (s *Server) filesRename(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	oldPath := strings.TrimSpace(r.PostFormValue("old_path"))
	newName := strings.TrimSpace(r.PostFormValue("new_name"))
	if dir == "" {
		dir = path.Dir(oldPath)
		if dir == "" {
			dir = "."
		}
	}
	if oldPath == "" || newName == "" || strings.ContainsAny(newName, "/\\") || newName == "." || newName == ".." {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Enter a valid new name without slashes."})
		return
	}
	newPath := newName
	if parent := path.Dir(oldPath); parent != "." && parent != "" {
		newPath = parent + "/" + newName
	}
	_, err := s.opt.Files.RenameFileEntry(r.Context(), acct.NodeID, &agentv1.RenameFileEntryRequest{
		UnixUid: uint32(fc.TargetUID),
		OldPath: oldPath,
		NewPath: newPath,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.renamed", "account", acct.ID, map[string]any{"old_path": oldPath, "new_path": newPath, "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Renamed to " + newName + "."})
}

func (s *Server) filesChmod(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	target := strings.TrimSpace(r.PostFormValue("path"))
	modeStr := strings.TrimSpace(r.PostFormValue("mode"))
	recursive := r.PostFormValue("recursive") == "on"
	if dir == "" {
		dir = "."
	}
	parsed, err := strconv.ParseUint(modeStr, 8, 32)
	if target == "" || err != nil || parsed > 0o777 {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Permissions must be a 3-digit octal mode like 0644 or 0755."})
		return
	}
	_, err = s.opt.Files.ChmodFileEntry(r.Context(), acct.NodeID, &agentv1.ChmodFileEntryRequest{
		UnixUid:   uint32(fc.TargetUID),
		Path:      target,
		Mode:      uint32(parsed),
		Recursive: recursive,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.chmod", "account", acct.ID, map[string]any{"path": target, "mode": modeStr, "recursive": recursive, "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Updated permissions on " + path.Base(target) + " to " + modeStr + "."})
}

func (s *Server) filesDelete(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	target := strings.TrimSpace(r.PostFormValue("path"))
	if dir == "" {
		dir = "."
	}
	if target == "" || target == "." {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Choose a file or folder to delete."})
		return
	}
	_, err := s.opt.Files.DeleteFileEntry(r.Context(), acct.NodeID, &agentv1.DeleteFileEntryRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    target,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.deleted", "account", acct.ID, map[string]any{"path": target, "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Deleted " + path.Base(target) + "."})
}

func (s *Server) filesExtract(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	archive := strings.TrimSpace(r.PostFormValue("path"))
	if dir == "" {
		dir = "."
	}
	if archive == "" {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Choose an archive to extract."})
		return
	}
	resp, err := s.opt.Files.ExtractArchive(r.Context(), acct.NodeID, &agentv1.ExtractArchiveRequest{
		UnixUid:     uint32(fc.TargetUID),
		ArchivePath: archive,
		DestDir:     dir,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.extracted", "account", acct.ID, map[string]any{"archive": archive, "dest": dir, "files": resp.GetFilesExtracted(), "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{
		Notice: "Extracted " + strconv.FormatUint(uint64(resp.GetFilesExtracted()), 10) + " items from " + path.Base(archive) + ".",
	})
}

func (s *Server) filesCompress(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	_ = r.ParseForm()
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	format := strings.TrimSpace(r.PostFormValue("format"))
	selected := r.PostForm["selected"]
	if dir == "" {
		dir = "."
	}
	if format != "tar.gz" {
		format = "zip"
	}
	if len(selected) == 0 {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Select at least one file or folder to compress."})
		return
	}
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Enter a valid archive filename without slashes."})
		return
	}
	ext := "." + format
	if !strings.HasSuffix(strings.ToLower(name), ext) {
		name += ext
	}
	dest := name
	if dir != "." {
		dest = dir + "/" + name
	}
	_, err := s.opt.Files.CompressFiles(r.Context(), acct.NodeID, &agentv1.CompressFilesRequest{
		UnixUid:  uint32(fc.TargetUID),
		DestPath: dest,
		Paths:    selected,
		Format:   format,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.compressed", "account", acct.ID, map[string]any{"dest": dest, "count": len(selected), "unix_uid": fc.TargetUID})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{Notice: "Created archive " + name + "."})
}

func (s *Server) filesRepair(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	if dir == "" {
		dir = "."
	}
	resp, err := s.opt.Files.RepairFilePermissions(r.Context(), acct.NodeID, &agentv1.RepairPermissionsRequest{
		UnixUid: uint32(fc.TargetUID),
		Path:    dir,
	})
	if err != nil {
		code, msg := fileErrMessage(err)
		s.renderFiles(w, r, fc, dir, code, page{Error: msg})
		return
	}
	s.audit(r, "files.permissions_repaired", "account", acct.ID, map[string]any{
		"path": dir, "dirs": resp.GetDirsFixed(), "files": resp.GetFilesFixed(), "unix_uid": fc.TargetUID,
	})
	s.renderFiles(w, r, fc, dir, http.StatusOK, page{
		Notice: "Repaired permissions on " + dir + " (" +
			strconv.FormatUint(uint64(resp.GetDirsFixed()), 10) + " folders set to 0755, " +
			strconv.FormatUint(uint64(resp.GetFilesFixed()), 10) + " files set to 0644).",
	})
}

func readFileClipboard(r *http.Request, fc fileContext) *fileClipboard {
	c, err := r.Cookie(fileClipCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil
	}
	var clip fileClipboard
	if err := json.Unmarshal(raw, &clip); err != nil {
		return nil
	}
	if clip.AccountID != fc.Acct.ID || clip.TargetUID != fc.TargetUID || (clip.Op != "copy" && clip.Op != "cut") || len(clip.Paths) == 0 {
		return nil
	}
	return &clip
}

func (s *Server) writeFileClipboard(w http.ResponseWriter, clip *fileClipboard) {
	if clip == nil || len(clip.Paths) == 0 {
		http.SetCookie(w, &http.Cookie{
			Name:     fileClipCookie,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   s.opt.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
		return
	}
	b, _ := json.Marshal(clip)
	http.SetCookie(w, &http.Cookie{
		Name:     fileClipCookie,
		Value:    base64.RawURLEncoding.EncodeToString(b),
		Path:     "/",
		HttpOnly: true,
		Secure:   s.opt.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
}

func cleanClipTargetDir(raw string) string {
	d := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "/")
	if d == "" || d == "." {
		return "."
	}
	return path.Clean(d)
}

func makeCopyDestPath(destDir, src string, attempt int) string {
	base := path.Base(src)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	suffix := "_copy"
	if attempt > 1 {
		suffix = "_copy" + strconv.Itoa(attempt)
	}
	name := stem + suffix + ext
	if stem == "" {
		name = base + suffix
	}
	if destDir == "." || destDir == "" {
		return name
	}
	return destDir + "/" + name
}

func (s *Server) filesClipboard(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	_ = r.ParseForm()
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	if dir == "" {
		dir = "."
	}
	op := strings.ToLower(strings.TrimSpace(r.PostFormValue("op")))
	if op == "clear" {
		s.writeFileClipboard(w, nil)
		s.renderFilesWithClip(w, r, fc, dir, http.StatusOK, page{Notice: "Clipboard cleared."}, nil, true)
		return
	}
	if op != "copy" && op != "cut" {
		op = "copy"
	}
	var items []string
	if single := strings.TrimSpace(r.PostFormValue("path")); single != "" {
		items = []string{single}
	} else {
		items = r.PostForm["selected"]
	}
	seen := map[string]bool{}
	cleaned := make([]string, 0, len(items))
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t != "" && t != "." && !seen[t] && len(cleaned) < 25 {
			seen[t] = true
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		s.renderFiles(w, r, fc, dir, http.StatusUnprocessableEntity, page{Error: "Select at least one file or folder to copy or cut."})
		return
	}
	clip := &fileClipboard{Op: op, AccountID: fc.Acct.ID, TargetUID: fc.TargetUID, Paths: cleaned}
	s.writeFileClipboard(w, clip)
	verb := "Copied"
	if op == "cut" {
		verb = "Cut"
	}
	s.renderFilesWithClip(w, r, fc, dir, http.StatusOK, page{
		Notice: verb + " " + strconv.Itoa(len(cleaned)) + " item(s) to clipboard. Navigate to the destination folder and click Paste.",
	}, clip, true)
}

func (s *Server) filesPaste(w http.ResponseWriter, r *http.Request) {
	fc, ok := s.fileContext(w, r, true)
	if !ok {
		return
	}
	acct := fc.Acct
	curDir := strings.TrimSpace(r.PostFormValue("dir"))
	if curDir == "" {
		curDir = "."
	}
	destDir := cleanClipTargetDir(r.PostFormValue("dest_dir"))
	if strings.TrimSpace(r.PostFormValue("dest_dir")) == "" {
		destDir = cleanClipTargetDir(curDir)
	}
	clip := readFileClipboard(r, fc)
	if clip == nil || len(clip.Paths) == 0 {
		s.renderFiles(w, r, fc, curDir, http.StatusUnprocessableEntity, page{Error: "Clipboard is empty. Select Copy or Cut on a file or folder first."})
		return
	}
	if strings.Contains(destDir, "..") {
		s.renderFiles(w, r, fc, curDir, http.StatusUnprocessableEntity, page{Error: "Invalid destination folder."})
		return
	}

	pasted := make([]string, 0, len(clip.Paths))
	for _, src := range clip.Paths {
		base := path.Base(src)
		if base == "" || base == "." || base == "/" {
			continue
		}
		dst := base
		if destDir != "." {
			dst = destDir + "/" + base
		}
		if clip.Op == "cut" {
			if dst == src {
				continue
			}
			_, err := s.opt.Files.RenameFileEntry(r.Context(), acct.NodeID, &agentv1.RenameFileEntryRequest{
				UnixUid: uint32(fc.TargetUID), OldPath: src, NewPath: dst,
			})
			if err != nil {
				code, msg := fileErrMessage(err)
				s.renderFilesWithClip(w, r, fc, curDir, code, page{Error: msg}, clip, true)
				return
			}
			pasted = append(pasted, dst)
			continue
		}

		// Copy mode: if pasting into same parent folder or destination exists, try _copy suffixes.
		target := dst
		if target == src {
			target = makeCopyDestPath(destDir, src, 1)
		}
		var err error
		for attempt := 1; attempt <= 10; attempt++ {
			_, err = s.opt.Files.CopyFileEntry(r.Context(), acct.NodeID, &agentv1.CopyFileEntryRequest{
				UnixUid: uint32(fc.TargetUID), SrcPath: src, DestPath: target,
			})
			if err == nil || status.Code(err) != codes.AlreadyExists {
				break
			}
			target = makeCopyDestPath(destDir, src, attempt+1)
		}
		if err != nil {
			code, msg := fileErrMessage(err)
			s.renderFilesWithClip(w, r, fc, curDir, code, page{Error: msg}, clip, true)
			return
		}
		pasted = append(pasted, target)
	}

	nextClip := clip
	hasExplicit := false
	action := "files.copied"
	verb := "Copied"
	if clip.Op == "cut" {
		s.writeFileClipboard(w, nil)
		nextClip = nil
		hasExplicit = true
		action = "files.moved"
		verb = "Moved"
	}
	s.audit(r, action, "account", acct.ID, map[string]any{"dest_dir": destDir, "items": pasted, "unix_uid": fc.TargetUID})
	_ = slices.Clone(pasted)
	s.renderFilesWithClip(w, r, fc, curDir, http.StatusOK, page{
		Notice: verb + " " + strconv.Itoa(len(pasted)) + " item(s) into " + destDir + ".",
	}, nextClip, hasExplicit)
}
