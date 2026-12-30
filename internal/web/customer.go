package web

// The customer area (/my/...). Customers reuse the admin's site, database and security
// handlers; what changes is the scope: every query is limited to the customer's own
// account (viewer.scope), forms act on that account only (formAccount), and routes are
// gated by the plan's features and the account's status (Server.customer).

import (
	"net/http"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

type overviewData struct {
	A     *paneldb.CustomerAccount
	Usage *paneldb.Usage // nil until measured
}

func (s *Server) myOverview(w http.ResponseWriter, r *http.Request) {
	s.renderOverview(w, r, http.StatusOK, page{})
}

func (s *Server) renderOverview(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	u, err := s.db.AccountUsage(r.Context(), v.scope(), v.Account.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "Overview", "my", "/my"
	p.Data = overviewData{A: v.Account, Usage: u}
	s.render(w, r, status, "my", p)
}
