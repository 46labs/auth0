package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

// userGrant is a person's consent to a third-party client for an API, as
// Auth0 records it when such a client's sign-in completes. Deleting it
// revokes every refresh token issued under it.
type userGrant struct {
	ID       string   `json:"id"`
	ClientID string   `json:"clientID"`
	UserID   string   `json:"user_id"`
	Audience string   `json:"audience"`
	Scope    []string `json:"scope"`
}

// grantFor records userID's grant to a third-party client for audience,
// widening its scope, and returns its id; a first-party client gets none.
func (s *Server) grantFor(userID, clientID, audience, scope string) string {
	c := s.lookupClient(clientID)
	if c == nil || c.IsFirstParty == nil || *c.IsFirstParty {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.userGrants {
		if g.UserID == userID && g.ClientID == c.ClientID && g.Audience == audience {
			for _, sc := range strings.Fields(scope) {
				if !slices.Contains(g.Scope, sc) {
					g.Scope = append(g.Scope, sc)
				}
			}
			return g.ID
		}
	}
	g := &userGrant{ID: "cgr_" + s.generateID(), ClientID: c.ClientID, UserID: userID, Audience: audience, Scope: strings.Fields(scope)}
	s.userGrants[g.ID] = g
	return g.ID
}

// handleUserGrants is GET /api/v2/grants, filtered by user_id, client_id,
// and audience.
func (s *Server) handleUserGrants(w http.ResponseWriter, r *http.Request) {
	s.setCORS(w, r)
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		writeAuth0Error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	client := q.Get("client_id")
	if c := s.lookupClient(client); c != nil {
		client = c.ClientID
	}
	s.mu.RLock()
	out := []*userGrant{}
	for _, g := range s.userGrants {
		if (q.Get("user_id") == "" || g.UserID == q.Get("user_id")) && (client == "" || g.ClientID == client) &&
			(q.Get("audience") == "" || g.Audience == q.Get("audience")) {
			c := *g
			out = append(out, &c)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(out, func(a, b *userGrant) int { return strings.Compare(a.ID, b.ID) })
	if q.Get("include_totals") == "true" {
		_ = json.NewEncoder(w).Encode(map[string]any{"grants": out, "start": 0, "limit": len(out), "total": len(out)})
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

// handleUserGrant is DELETE /api/v2/grants/{id}: the grant goes, and with it
// every refresh token issued under it.
func (s *Server) handleUserGrant(w http.ResponseWriter, r *http.Request) {
	s.setCORS(w, r)
	if r.Method != http.MethodDelete {
		writeAuth0Error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v2/grants/")
	s.mu.Lock()
	_, ok := s.userGrants[id]
	delete(s.userGrants, id)
	for token, st := range s.refreshTokens {
		if st.Grant == id {
			delete(s.refreshTokens, token)
		}
	}
	for token, rt := range s.retiredRefreshTokens {
		if rt.State != nil && rt.State.Grant == id {
			delete(s.retiredRefreshTokens, token)
		}
	}
	s.mu.Unlock()
	if !ok {
		writeAuth0Error(w, http.StatusNotFound, "grant not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
