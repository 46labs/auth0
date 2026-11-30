package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/46labs/auth0/pkg/config"
)

// A third-party client registered from its metadata document signs in to an
// RFC 9068 API through a redirect Action: the Action sends the person to an
// outside page during /authorize with a token it encoded, the page sends
// them back to /continue with one it signed for that transaction, and the
// claims and narrowed scopes from onContinuePostLogin reach the tokens. A
// refresh runs the Action again, which narrows and stamps the new token.
func TestRedirectActions_ConnectFlow(t *testing.T) {
	s, ts := setupTestServer(t)
	defer ts.Close()
	const (
		aud      = "https://fmly.test/mcp"
		doc      = "https://claude.ai/oauth/claude-code-client-metadata"
		callback = "http://localhost:4567/callback"
		confirm  = "https://fmly.test/connect"
	)
	s.cfg.APIs = []config.API{{Identifier: aud, Name: "agents", TokenDialect: "rfc9068_profile", TokenLifetime: 900}}
	m := mgmt{t, ts.URL}
	st, reg := m.do("POST", "/api/v2/clients/cimd/register", map[string]any{"external_client_id": doc})
	if st != 201 && st != 200 {
		t.Fatalf("register: %d %v", st, reg)
	}
	if st, out := m.do("PATCH", "/api/v2/clients/"+reg["client_id"].(string), map[string]any{"client_metadata": map[string]string{"famnet_agent": "entry-1"}}); st != 200 {
		t.Fatalf("metadata: %d %v", st, out)
	}
	m.deployBound("agent-access", `
		const AUD = "`+aud+`";
		exports.onExecutePostLogin = async (event, api) => {
		  if (!event.resource_server || event.resource_server.identifier !== AUD) return;
		  if (!event.client.metadata.famnet_agent) { api.access.deny("not an agent"); return; }
		  if (event.transaction.protocol === "oauth2-refresh-token") {
		    api.accessToken.setCustomClaim("https://ns/conn", "refreshed");
		    api.accessToken.removeScope("activity:read");
		    return;
		  }
		  if (!api.redirect.canRedirect()) { api.access.deny("cannot redirect"); return; }
		  const token = api.redirect.encodeToken({ secret: event.secrets.REDIRECT, expiresInSeconds: 600,
		    payload: { client_id: event.client.client_id, scopes: event.transaction.requested_scopes, redirect_uri: event.transaction.redirect_uri } });
		  api.redirect.sendUserTo("`+confirm+`", { query: { session_token: token } });
		};
		exports.onContinuePostLogin = async (event, api) => {
		  let proof;
		  try { proof = api.redirect.validateToken({ secret: event.secrets.CONTINUE, tokenParameterName: "session_token" }); }
		  catch (e) { api.access.deny("bad proof"); return; }
		  api.accessToken.setCustomClaim("https://ns/conn", proof.connection);
		  api.transaction.removeTargetScope("activity:read");
		};`, map[string]string{"name": "REDIRECT", "value": "r-secret"}, map[string]string{"name": "CONTINUE", "value": "c-secret"})

	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier, challenge := generatePKCE()
	startLogin := func() *url.URL {
		t.Helper()
		resp, err := hc.Get(ts.URL + "/authorize?" + url.Values{
			"response_type": {"code"}, "client_id": {doc}, "redirect_uri": {callback}, "state": {"client-state"},
			"scope": {"openid offline_access family:read activity:read"}, "resource": {aud},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		match := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(string(body))
		if match == nil {
			t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		resp, err = hc.PostForm(ts.URL+"/authorize", url.Values{"session_id": {match[1]}, "phone": {"+14155551234"}, "code": {"123456"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if loc == nil || !strings.HasPrefix(loc.String(), confirm) {
			t.Fatalf("login went to %q, want the confirm page", resp.Header.Get("Location"))
		}
		return loc
	}
	cont := func(state string, claims jwt.MapClaims) *url.URL {
		t.Helper()
		tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("c-secret"))
		resp, err := hc.Get(ts.URL + "/continue?" + url.Values{"state": {state}, "session_token": {tok}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if loc == nil {
			t.Fatalf("continue: %d", resp.StatusCode)
		}
		return loc
	}

	// The page gets the Action's token and Auth0's state.
	loc := startLogin()
	state := loc.Query().Get("state")
	sent := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(loc.Query().Get("session_token"), sent, func(*jwt.Token) (any, error) { return []byte("r-secret"), nil }); err != nil || state == "" {
		t.Fatalf("session token: %v, state %q", err, state)
	}
	if sent["client_id"] != reg["client_id"] || sent["redirect_uri"] != callback || sent["sub"] == "" {
		t.Fatalf("session token claims = %v", sent)
	}

	// A proof for another transaction is refused, at the client.
	if back := cont(state, jwt.MapClaims{"state": "other", "connection": "c1", "exp": time.Now().Add(time.Minute).Unix()}); back.Query().Get("error") != "access_denied" {
		t.Fatalf("a proof for another state: %v", back)
	}

	loc = startLogin()
	state = loc.Query().Get("state")
	back := cont(state, jwt.MapClaims{"state": state, "connection": "c1", "exp": time.Now().Add(time.Minute).Unix()})
	if back.Query().Get("code") == "" || back.Query().Get("state") != "client-state" {
		t.Fatalf("continue sent the person to %v", back)
	}
	if replay := cont(state, jwt.MapClaims{"state": state, "connection": "c1", "exp": time.Now().Add(time.Minute).Unix()}); replay.Query().Get("code") != "" {
		t.Fatal("a second continue issued a code")
	}

	token := func(form url.Values) map[string]any {
		t.Helper()
		resp, err := http.PostForm(ts.URL+"/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != 200 {
			t.Fatalf("token: %d %v", resp.StatusCode, out)
		}
		return out
	}
	check := func(raw any, conn string) {
		t.Helper()
		parsed, _, err := jwt.NewParser().ParseUnverified(raw.(string), jwt.MapClaims{})
		if err != nil {
			t.Fatal(err)
		}
		c := parsed.Claims.(jwt.MapClaims)
		scopes := strings.Fields(c["scope"].(string))
		if parsed.Header["typ"] != "at+jwt" || c["client_id"] != doc || c["https://ns/conn"] != conn ||
			!slices.Contains(scopes, "family:read") || slices.Contains(scopes, "activity:read") ||
			c["exp"].(float64)-c["iat"].(float64) != 900 {
			t.Fatalf("access token %v %v", parsed.Header, c)
		}
	}
	out := token(url.Values{"grant_type": {"authorization_code"}, "client_id": {doc}, "code": {back.Query().Get("code")},
		"redirect_uri": {callback}, "code_verifier": {verifier}})
	check(out["access_token"], "c1")
	refreshed := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {doc}, "refresh_token": {out["refresh_token"].(string)}})
	check(refreshed["access_token"], "refreshed")

	// The sign-in left a user grant; deleting it revokes the refresh token.
	sub, _ := sent["sub"].(string)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/grants?"+url.Values{"user_id": {sub}, "client_id": {doc}, "audience": {aud}, "include_totals": {"true"}}.Encode(), nil)
	req.Header.Set("Authorization", "Bearer mgmt")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Grants []struct {
			ID       string `json:"id"`
			ClientID string `json:"clientID"`
		} `json:"grants"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&list)
	_ = resp.Body.Close()
	if len(list.Grants) != 1 || list.Grants[0].ClientID != reg["client_id"] {
		t.Fatalf("grants = %+v", list)
	}
	if st, _ := m.do("DELETE", "/api/v2/grants/"+list.Grants[0].ID, nil); st != http.StatusNoContent {
		t.Fatalf("delete grant: %d", st)
	}
	live, ok := refreshed["refresh_token"].(string)
	if !ok {
		live = out["refresh_token"].(string)
	}
	resp, err = http.PostForm(ts.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {doc}, "refresh_token": {live}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("a refresh token outlived its grant")
	}
}
