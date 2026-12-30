package web

// Plans and feature lists: what customers buy and which tools they see.
// Admins manage global plans/feature sets at /plans; resellers manage their own custom
// hosting packages and feature lists at /r/plans within their reseller package limits.

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

type plansData struct {
	Plans            []paneldb.Plan // editable plans (admin: all; reseller: custom owned)
	SharedPlans      []paneldb.Plan // reseller read-only provider plans
	FeatureSets      []paneldb.FeatureSet
	Features         []string
	PHP              []string
	Form             map[string]string
	PHPForm          []string
	FSForm           map[string]string
	FSFeatures       []string
	AllowCustomPlans bool
	MaxDiskMB        int64
	MaxBandwidthMB   int64
	AllowOverselling bool
}

type planEditData struct {
	Plan        paneldb.Plan
	FeatureSets []paneldb.FeatureSet
	PHP         []string
	Form        map[string]string
	PHPForm     []string
	Editable    bool
}

type featureSetData struct {
	Set      paneldb.FeatureSet
	Features []string
	Form     map[string]string
	Ticked   []string
	Editable bool
}

func (s *Server) plansPage(w http.ResponseWriter, r *http.Request) {
	s.renderPlans(w, r, http.StatusOK, page{}, plansData{})
}

func (s *Server) renderPlans(w http.ResponseWriter, r *http.Request, status int, p page, d plansData) {
	v := viewerFrom(r.Context())
	sc := v.scope()
	allPlans, err := s.db.ListPlansForScope(r.Context(), sc)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	fsets, err := s.db.ListFeatureSetsForScope(r.Context(), sc)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	features := paneldb.Features
	d.AllowCustomPlans = true
	if v.Reseller != nil {
		d.AllowCustomPlans = v.Reseller.AllowCustomPlans
		d.MaxDiskMB = v.Reseller.MaxDiskMB
		d.MaxBandwidthMB = v.Reseller.MaxBandwidthMB
		d.AllowOverselling = v.Reseller.AllowOverselling
		features = v.Reseller.AllowedFeatureChoices()
		var owned, shared []paneldb.Plan
		for _, pl := range allPlans {
			if pl.OwnerResellerID == v.Reseller.ID {
				owned = append(owned, pl)
			} else {
				shared = append(shared, pl)
			}
		}
		d.Plans = owned
		d.SharedPlans = shared
	} else {
		d.Plans = allPlans
	}
	d.FeatureSets = fsets
	if d.Form == nil {
		diskDef, bwDef := "10", "0"
		if v.Reseller != nil && !v.Reseller.AllowOverselling {
			if v.Reseller.MaxDiskMB > 0 && v.Reseller.MaxDiskMB < 10*1024 {
				diskDef = trimFloat(float64(v.Reseller.MaxDiskMB) / 1024)
			}
			if v.Reseller.MaxBandwidthMB > 0 {
				bwDef = trimFloat(float64(min(v.Reseller.MaxBandwidthMB, 100*1024)) / 1024)
			}
		}
		d.Form = map[string]string{
			"disk_gb": diskDef, "inodes": "250000", "max_bandwidth_gb": bwDef,
			"cpu": "1", "memory_gb": "1", "tasks_max": "0", "iops_limit": "0",
			"max_domains": "10", "max_subdomains": "20", "max_databases": "10", "max_mailboxes": "25",
			"mailbox_quota_mb": "2048", "max_hourly_email": "200", "max_db_connections": "0",
			"max_backup_destinations": "1", "backup_retention_days": "14",
			"php_max_children": "10", "max_upload_mb": "64", "valkey_max_mb": "256",
		}
		d.PHPForm = phpChoices
	}
	if d.FSForm == nil {
		d.FSForm, d.FSFeatures = map[string]string{}, features
	}
	d.Features, d.PHP = features, phpChoices
	p.Title, p.Active, p.URL = "Packages & Features", v.nav("plans"), v.Base+"/plans"
	p.Data = d
	s.render(w, r, status, "plans", p)
}

var planKeys = []string{
	"name", "description", "feature_set", "disk_gb", "inodes", "max_bandwidth_gb", "bandwidth_suspend",
	"cpu", "memory_gb", "tasks_max", "iops_limit",
	"max_domains", "max_subdomains", "max_databases", "max_mailboxes", "mailbox_quota_mb", "max_hourly_email", "max_db_connections",
	"max_backup_destinations", "backup_retention_days", "php_max_children", "max_upload_mb", "valkey_max_mb",
}

// parsePlanForm reads and checks the plan form. msg is set when it isn't valid.
func parsePlanForm(r *http.Request) (form map[string]string, php []string, in paneldb.PlanInput, msg string) {
	form = map[string]string{}
	for _, k := range planKeys {
		form[k] = strings.TrimSpace(r.PostFormValue(k))
	}
	_ = r.ParseForm()
	for _, v := range phpChoices { // keep the canonical order, drop anything unknown
		if slices.Contains(r.PostForm["php"], v) {
			php = append(php, v)
		}
	}
	if php == nil {
		php = []string{}
	}
	switch {
	case !reUUID.MatchString(form["feature_set"]):
		return form, php, in, "Choose a feature set."
	case form["name"] == "" || len([]rune(form["name"])) > 64:
		return form, php, in, "Plan name is required (up to 64 characters)."
	case len(form["description"]) > 500:
		return form, php, in, "Description is too long (500 characters max)."
	}
	num := func(k string, max float64) (float64, bool) {
		f, err := strconv.ParseFloat(form[k], 64)
		return f, err == nil && f >= 0 && f <= max
	}
	// Backwards-compatible defaults for optional fields on older callers.
	for k, v := range map[string]string{
		"max_subdomains": "0", "max_bandwidth_gb": "0",
		"mailbox_quota_mb": "0", "max_hourly_email": "0", "max_backup_destinations": "1", "backup_retention_days": "14",
		"php_max_children": "10", "max_upload_mb": "64", "valkey_max_mb": "256", "tasks_max": "0", "iops_limit": "0",
	} {
		if form[k] == "" {
			form[k] = v
		}
	}
	diskGB, ok1 := num("disk_gb", 100_000)
	inodes, ok2 := num("inodes", 1e10)
	bwGB, okBW := num("max_bandwidth_gb", 10_000_000)
	cpu, ok3 := num("cpu", 512)
	memGB, ok4 := num("memory_gb", 4096)
	dom, ok5 := num("max_domains", 1e6)
	subdom, okSub := num("max_subdomains", 1e6)
	dbs, ok6 := num("max_databases", 1e6)
	mbx, ok7 := num("max_mailboxes", 1e6)
	conns, ok8 := num("max_db_connections", 10_000)
	mbxMB, ok9 := num("mailbox_quota_mb", 1<<20)
	hourly, ok10 := num("max_hourly_email", 1e6)
	bdest, ok11 := num("max_backup_destinations", 100)
	bdays, ok12 := num("backup_retention_days", 3650)
	tasksMax, ok13 := num("tasks_max", 100_000)
	iopsLim, ok14 := num("iops_limit", 1_000_000)
	if !(ok1 && ok2 && okBW && ok3 && ok4 && ok5 && okSub && ok6 && ok7 && ok8 && ok9 && ok10 && ok11 && ok12 && ok13 && ok14) {
		return form, php, in, "Limits must be numbers of 0 or more (0 = unlimited)."
	}
	children, err1 := strconv.Atoi(form["php_max_children"])
	upload, err2 := strconv.Atoi(form["max_upload_mb"])
	valkey, err3 := strconv.Atoi(form["valkey_max_mb"])
	if err1 != nil || err2 != nil || err3 != nil || children < 1 || children > 200 || upload < 1 || upload > 128 || valkey < minValkeyMB || valkey > 4096 {
		return form, php, in, "PHP processes are 1 to 200, uploads 1 to 128 MB, and Valkey memory 32 to 4096 MB."
	}
	if bdays < 1 || bdest != float64(int(bdest)) || bdays != float64(int(bdays)) {
		return form, php, in, "Own backup destinations is a whole number (0 = none); backups are kept 1 to 3650 days."
	}
	in = paneldb.PlanInput{
		Name: form["name"], Description: form["description"], FeatureSetID: form["feature_set"],
		DiskMB: int64(diskGB * 1024), Inodes: int64(inodes),
		MaxBandwidthMB: int64(bwGB * 1024), BandwidthSuspend: form["bandwidth_suspend"] == "on",
		CPUMillicores: int(cpu * 1000), MemoryMB: int(memGB * 1024),
		TasksMax: int(tasksMax), IOPSLimit: int(iopsLim),
		MaxDomains: int(dom), MaxSubdomains: int(subdom),
		MaxDatabases: int(dbs), MaxMailboxes: int(mbx), MaxDBConnections: int(conns),
		MailboxQuotaMB: int(mbxMB), MaxHourlyEmail: int(hourly),
		MaxBackupDestinations: int(bdest), BackupRetentionDays: int(bdays),
		PHPMaxChildren: children, MaxUploadMB: upload, ValkeyMaxMB: valkey,
		PHPVersions: php,
	}
	return form, php, in, ""
}

func (s *Server) plansCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	form, php, in, msg := parsePlanForm(r)
	bad := func(code int, msg string) {
		s.renderPlans(w, r, code, page{Error: msg}, plansData{Form: form, PHPForm: php})
	}
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id, err := s.db.CreatePlanForScope(r.Context(), v.scope(), in)
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "A plan with that name already exists.")
		return
	case errors.Is(err, paneldb.ErrNoRef):
		bad(http.StatusUnprocessableEntity, "That feature set doesn't exist or isn't in your scope.")
		return
	case err != nil:
		if code, msg, ok := resellerLimit(err); ok {
			bad(code, msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "plan.created", "plan", id, map[string]string{"name": form["name"]})
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Plan " + form["name"] + " created."}, plansData{})
}

func (s *Server) planPage(w http.ResponseWriter, r *http.Request) {
	s.renderPlan(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) renderPlan(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, php []string) {
	v := viewerFrom(r.Context())
	sc := v.scope()
	plan, err := s.db.PlanByIDForScope(r.Context(), sc, r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	fsets, err := s.db.ListFeatureSetsForScope(r.Context(), sc)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		bwSuspend := ""
		if plan.BandwidthSuspend {
			bwSuspend = "on"
		}
		form = map[string]string{
			"name": plan.Name, "description": plan.Description, "feature_set": plan.FeatureSetID,
			"disk_gb": trimFloat(float64(plan.DiskMB) / 1024), "inodes": strconv.FormatInt(plan.Inodes, 10),
			"max_bandwidth_gb": trimFloat(float64(plan.MaxBandwidthMB) / 1024), "bandwidth_suspend": bwSuspend,
			"cpu": trimFloat(float64(plan.CPUMillicores) / 1000), "memory_gb": trimFloat(float64(plan.MemoryMB) / 1024),
			"tasks_max": strconv.Itoa(plan.TasksMax), "iops_limit": strconv.Itoa(plan.IOPSLimit),
			"max_domains": strconv.Itoa(plan.MaxDomains), "max_subdomains": strconv.Itoa(plan.MaxSubdomains),
			"max_databases": strconv.Itoa(plan.MaxDatabases),
			"max_mailboxes": strconv.Itoa(plan.MaxMailboxes), "max_db_connections": strconv.Itoa(plan.MaxDBConnections),
			"mailbox_quota_mb": strconv.Itoa(plan.MailboxQuotaMB), "max_hourly_email": strconv.Itoa(plan.MaxHourlyEmail),
			"max_backup_destinations": strconv.Itoa(plan.MaxBackupDestinations), "backup_retention_days": strconv.Itoa(plan.BackupRetentionDays),
			"php_max_children": strconv.Itoa(plan.PHPMaxChildren), "max_upload_mb": strconv.Itoa(plan.MaxUploadMB), "valkey_max_mb": strconv.Itoa(plan.ValkeyMaxMB),
		}
		php = plan.PHPVersions
	}
	editable := v.IsAdmin() || (v.Reseller != nil && v.Reseller.AllowCustomPlans && plan.OwnerResellerID == v.Reseller.ID)
	p.Title, p.Active, p.URL = "Plan "+plan.Name, v.nav("plans"), v.Base+"/plans/"+plan.ID
	p.Data = planEditData{Plan: plan, FeatureSets: fsets, PHP: phpChoices, Form: form, PHPForm: php, Editable: editable}
	s.render(w, r, status, "plan", p)
}

func trimFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func (s *Server) planUpdate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	form, php, in, msg := parsePlanForm(r)
	bad := func(code int, msg string) { s.renderPlan(w, r, code, page{Error: msg}, form, php) }
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id := r.PathValue("id")
	n, err := s.db.UpdatePlanForScope(r.Context(), v.scope(), id, in)
	var inUse *paneldb.PHPInUseError
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.As(err, &inUse):
		bad(http.StatusUnprocessableEntity, "Sites on this plan still use PHP "+strings.Join(inUse.Versions, ", ")+". Keep it, or move those sites first.")
		return
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "A plan with that name already exists.")
		return
	case errors.Is(err, paneldb.ErrNoRef):
		bad(http.StatusUnprocessableEntity, "That feature set doesn't exist or isn't in your scope.")
		return
	case err != nil:
		if code, msg, ok := resellerLimit(err); ok {
			bad(code, msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "plan.updated", "plan", id, map[string]any{"name": in.Name, "accounts": n})
	notice := "Plan " + in.Name + " saved."
	if n > 0 {
		notice += fmt.Sprintf(" The new limits are queued for %d account%s.", n, plural(n))
	}
	s.renderPlan(w, r, http.StatusOK, page{Notice: notice}, nil, nil)
}

func (s *Server) planDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	err := s.db.DeletePlanForScope(r.Context(), v.scope(), id)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrPlanInUse):
		s.renderPlan(w, r, http.StatusConflict, page{Error: "This plan still has active accounts. Move them to another plan before deleting it."}, nil, nil)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "plan.deleted", "plan", id, nil)
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Plan deleted."}, plansData{})
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ───────────────────────────── feature sets

func parseFeatureSetForm(r *http.Request) (form map[string]string, features []string, msg string) {
	form = map[string]string{"name": strings.TrimSpace(r.PostFormValue("name"))}
	features, ok := paneldb.CleanFeatures(r.PostForm["feature"])
	switch {
	case !ok:
		return form, features, "Unknown feature."
	case form["name"] == "" || len([]rune(form["name"])) > 64:
		return form, features, "Feature list name is required (up to 64 characters)."
	}
	return form, features, ""
}

func (s *Server) featureSetsCreate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	form, features, msg := parseFeatureSetForm(r)
	bad := func(code int, msg string) {
		s.renderPlans(w, r, code, page{Error: msg}, plansData{FSForm: form, FSFeatures: features})
	}
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id, err := s.db.CreateFeatureSetForScope(r.Context(), v.scope(), form["name"], features)
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "A feature set with that name already exists.")
		return
	case err != nil:
		if code, msg, ok := resellerLimit(err); ok {
			bad(code, msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "feature_set.created", "feature_set", id, map[string]any{"name": form["name"], "features": features})
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Feature set " + form["name"] + " created."}, plansData{})
}

func (s *Server) featureSetPage(w http.ResponseWriter, r *http.Request) {
	s.renderFeatureSet(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) renderFeatureSet(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, ticked []string) {
	v := viewerFrom(r.Context())
	set, err := s.db.FeatureSetByIDForScope(r.Context(), v.scope(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form, ticked = map[string]string{"name": set.Name}, set.Features
	}
	features := paneldb.Features
	editable := v.IsAdmin()
	if v.Reseller != nil {
		features = v.Reseller.AllowedFeatureChoices()
		editable = v.Reseller.AllowCustomPlans && set.OwnerResellerID == v.Reseller.ID
	}
	p.Title, p.Active, p.URL = "Feature list "+set.Name, v.nav("plans"), v.Base+"/feature-sets/"+set.ID
	p.Data = featureSetData{Set: set, Features: features, Form: form, Ticked: ticked, Editable: editable}
	s.render(w, r, status, "featureset", p)
}

func (s *Server) featureSetUpdate(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	form, features, msg := parseFeatureSetForm(r)
	bad := func(code int, msg string) {
		s.renderFeatureSet(w, r, code, page{Error: msg}, form, features)
	}
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id := r.PathValue("id")
	err := s.db.UpdateFeatureSetForScope(r.Context(), v.scope(), id, form["name"], features)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "A feature set with that name already exists.")
		return
	case err != nil:
		if code, msg, ok := resellerLimit(err); ok {
			bad(code, msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "feature_set.updated", "feature_set", id, map[string]any{"name": form["name"], "features": features})
	s.renderFeatureSet(w, r, http.StatusOK, page{Notice: "Feature set " + form["name"] + " saved. Customers see the change on their next page."}, nil, nil)
}

func (s *Server) featureSetDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	id := r.PathValue("id")
	err := s.db.DeleteFeatureSetForScope(r.Context(), v.scope(), id)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrFeatureSetInUse):
		s.renderFeatureSet(w, r, http.StatusConflict, page{Error: "This feature list is used by a plan. Switch or delete those plans first."}, nil, nil)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "feature_set.deleted", "feature_set", id, nil)
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Feature list deleted."}, plansData{})
}
