package server

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/golang-jwt/jwt/v5"

	"github.com/46labs/auth0/pkg/config"
)

// Redirect Actions, as Auth0 runs them: a post-login Action that can send the
// person away (it exports onContinuePostLogin) runs during /authorize, before
// the code is issued. api.redirect.sendUserTo parks the login under a state;
// /continue with that state runs onContinuePostLogin and finishes it. Claims
// such an Action sets and scopes it removes ride on the code to the token
// endpoint, where it does not run again. Other Actions still run when the
// code is redeemed.

// continuationLifetime bounds how long a parked login waits at /continue.
const continuationLifetime = 10 * time.Minute

// continuation is a login an Action sent away, waiting at /continue.
type continuation struct {
	code    *authCode
	params  url.Values
	binding int
	claims  flowClaims
	expires time.Time
}

// flowClaims is what redirect Actions changed so far: claims they set and
// the scopes left.
type flowClaims struct {
	id, access jwt.MapClaims
}

// flow is one Action run's view of its login transaction.
type flow struct {
	r         *http.Request
	state     string
	authorize bool
	redirect  string
	userID    string
}

// redirectCapable reports whether a bound Action can send a person away.
func redirectCapable(b *ActionBinding) bool {
	return b.Action.DeployedVersion != nil && strings.Contains(b.Action.DeployedVersion.Code, "onContinuePostLogin")
}

// authorizeActions runs the redirect Actions from index from, then issues
// the code. It answers the request either way.
func (s *Server) authorizeActions(w http.ResponseWriter, r *http.Request, params url.Values, code *authCode, from int, fc flowClaims, state string) {
	bindings := s.actions.listBindings(TriggerPostLogin)
	user := code.User
	client := s.lookupClient(code.ClientID)
	req := requestFromToken(r, code.Query, "oidc-basic-profile", nil)
	req.SessionID, req.Connection = code.SessionID, code.Connection
	for i := from; i < len(bindings); i++ {
		b := bindings[i]
		if !redirectCapable(b) {
			continue
		}
		if code.ActionsRan == nil {
			code.ActionsRan = map[string]bool{}
		}
		code.ActionsRan[b.Action.ID] = true
		if state == "" {
			state = s.generateID()
		}
		f := &flow{r: r, state: state, authorize: true, userID: user.ID}
		if err := s.runFlowAction(b, "onExecutePostLogin", &user, client, code.OrgID, req, fc, f); err != nil {
			s.flowError(w, r, params, err)
			return
		}
		if f.redirect != "" {
			s.mu.Lock()
			s.continuations[state] = &continuation{code: code, params: params, binding: i, claims: fc, expires: time.Now().Add(continuationLifetime)}
			s.mu.Unlock()
			http.Redirect(w, r, f.redirect, http.StatusFound)
			return
		}
	}
	s.issueCode(w, r, params, code, fc)
}

// handleContinue resumes a parked login: the redirecting Action's
// onContinuePostLogin, then the redirect Actions after it.
func (s *Server) handleContinue(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	state := r.FormValue("state")
	s.mu.Lock()
	c := s.continuations[state]
	delete(s.continuations, state)
	s.mu.Unlock()
	if c == nil || time.Now().After(c.expires) {
		http.Error(w, `{"error":"invalid_request","error_description":"no login is waiting for this state"}`, http.StatusBadRequest)
		return
	}
	bindings := s.actions.listBindings(TriggerPostLogin)
	if c.binding >= len(bindings) {
		http.Error(w, `{"error":"invalid_request","error_description":"the Action is gone"}`, http.StatusBadRequest)
		return
	}
	user := c.code.User
	req := requestFromToken(r, c.code.Query, "oidc-basic-profile", nil)
	req.SessionID, req.Connection = c.code.SessionID, c.code.Connection
	f := &flow{r: r, state: state, userID: user.ID}
	if err := s.runFlowAction(bindings[c.binding], "onContinuePostLogin", &user, s.lookupClient(c.code.ClientID), c.code.OrgID, req, c.claims, f); err != nil {
		s.flowError(w, r, c.params, err)
		return
	}
	s.authorizeActions(w, r, c.params, c.code, c.binding+1, c.claims, state)
}

// issueCode mints the code with what the redirect Actions changed and sends
// the person back to the client.
func (s *Server) issueCode(w http.ResponseWriter, r *http.Request, params url.Values, code *authCode, fc flowClaims) {
	if len(code.ActionsRan) > 0 {
		if scope, ok := fc.access["scope"].(string); ok {
			code.Scope = keepScopes(code.Scope, scope)
		}
		code.ActionAccessClaims = customClaims(fc.access)
		code.ActionIDClaims = customClaims(fc.id)
	}
	redirectURL := parseRedirectURI(params.Get("redirect_uri"))
	if redirectURL == nil {
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}
	id := s.generateID()
	s.mu.Lock()
	s.authCodes[id] = code
	s.mu.Unlock()
	q := redirectURL.Query()
	q.Set("code", id)
	if st := params.Get("state"); st != "" {
		q.Set("state", st)
	}
	redirectURL.RawQuery = q.Encode()
	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

// flowError ends a login a redirect Action denied or failed, back at the
// client with access_denied, as Auth0 does.
func (s *Server) flowError(w http.ResponseWriter, r *http.Request, params url.Values, err error) {
	var denied *errAccessDenied
	if !errors.As(err, &denied) {
		log.Printf("action failed: %v", err)
		denied = &errAccessDenied{reason: err.Error()}
	}
	u := parseRedirectURI(params.Get("redirect_uri"))
	if u == nil {
		http.Error(w, `{"error":"access_denied"}`, http.StatusForbidden)
		return
	}
	q := u.Query()
	q.Set("error", "access_denied")
	q.Set("error_description", denied.reason)
	if st := params.Get("state"); st != "" {
		q.Set("state", st)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// runFlowAction runs one export of a redirect Action against the claims the
// login holds so far, with the transaction and redirect APIs.
func (s *Server) runFlowAction(b *ActionBinding, export string, user *config.User, client *config.Client, orgID string, req postLoginRequest, fc flowClaims, f *flow) error {
	var denied *errAccessDenied
	err := s.runAction(b.Action, b, export, func(vm *goja.Runtime) (goja.Value, goja.Value) {
		api := s.newActionAPI(vm, user, orgID, fc.id, fc.access, func(reason string) {
			if denied == nil {
				denied = &errAccessDenied{reason: reason}
			}
		})
		addFlowAPI(vm, api, fc.access, f, s.cfg.Issuer)
		ev := s.buildEvent(b.Action, b, user, client, orgID, req)
		if aud, _ := fc.access.GetAudience(); len(aud) > 0 && aud[0] != "" {
			ev["resource_server"] = map[string]any{"identifier": aud[0]}
		}
		if scope, ok := fc.access["scope"].(string); ok {
			ev["transaction"].(map[string]any)["target_scopes"] = strings.Fields(scope)
		}
		return vm.ToValue(ev), api
	})
	if err != nil {
		return err
	}
	if denied != nil {
		return denied
	}
	return nil
}

// addFlowAPI adds what a login transaction offers an Action: removing
// scopes, and redirecting with signed tokens.
func addFlowAPI(vm *goja.Runtime, api *goja.Object, access jwt.MapClaims, f *flow, issuer string) {
	remove := func(scope string) {
		if s, ok := access["scope"].(string); ok {
			access["scope"] = strings.Join(slices.DeleteFunc(strings.Fields(s), func(x string) bool { return x == scope }), " ")
		}
	}
	tx := vm.NewObject()
	_ = tx.Set("removeTargetScope", remove)
	_ = api.Set("transaction", tx)

	throw := func(err error) { panic(vm.NewGoError(err)) }
	redirect := vm.NewObject()
	_ = redirect.Set("canRedirect", func() bool { return f.authorize })
	_ = redirect.Set("sendUserTo", func(target string, opts map[string]any) {
		if !f.authorize {
			throw(errors.New("api.redirect.sendUserTo is not available here"))
		}
		u, err := url.Parse(target)
		if err != nil {
			throw(err)
		}
		q := u.Query()
		if query, ok := opts["query"].(map[string]any); ok {
			for k, v := range query {
				q.Set(k, fmt.Sprint(v))
			}
		}
		q.Set("state", f.state)
		u.RawQuery = q.Encode()
		f.redirect = u.String()
	})
	_ = redirect.Set("encodeToken", func(opts map[string]any) string {
		secret, _ := opts["secret"].(string)
		if secret == "" {
			throw(errors.New("encodeToken needs a secret"))
		}
		ttl := int64(900)
		if v, ok := opts["expiresInSeconds"].(int64); ok && v > 0 {
			ttl = v
		}
		now := time.Now()
		claims := jwt.MapClaims{"iss": issuer, "sub": f.userID, "iat": now.Unix(), "exp": now.Unix() + ttl}
		if payload, ok := opts["payload"].(map[string]any); ok {
			maps.Copy(claims, payload)
		}
		t, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
		if err != nil {
			throw(err)
		}
		return t
	})
	_ = redirect.Set("validateToken", func(opts map[string]any) map[string]any {
		secret, _ := opts["secret"].(string)
		name, _ := opts["tokenParameterName"].(string)
		if name == "" {
			name = "session_token"
		}
		raw := f.r.FormValue(name)
		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return []byte(secret), nil },
			jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
		if err != nil {
			throw(fmt.Errorf("the session token is invalid: %w", err))
		}
		if claims["state"] != f.state {
			throw(errors.New("the session token is for another transaction"))
		}
		return claims
	})
	_ = api.Set("redirect", redirect)
}

// standardClaims are the token's own; the rest an Action set.
var standardClaims = map[string]bool{"sub": true, "azp": true, "iss": true, "aud": true, "exp": true, "iat": true, "scope": true,
	"client_id": true, "jti": true, "org_id": true, "nonce": true, "auth_time": true, "sid": true}

func customClaims(c jwt.MapClaims) jwt.MapClaims {
	out := jwt.MapClaims{}
	for k, v := range c {
		if !standardClaims[k] {
			out[k] = v
		}
	}
	return out
}

// keepScopes is requested without what the Actions removed from granted.
func keepScopes(requested, left string) string {
	keep := strings.Fields(left)
	return strings.Join(slices.DeleteFunc(strings.Fields(requested), func(s string) bool {
		return s != "openid" && s != "profile" && s != "email" && s != "offline_access" && !slices.Contains(keep, s)
	}), " ")
}
