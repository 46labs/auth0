package server

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/auth0/go-auth0"
	"github.com/auth0/go-auth0/management"
)

// A client registered from its metadata document through the SDK's raw
// request, as go-auth0's own CIMD test does: third party, marked cimd and
// admin-made, refused twice for one document; then named, given a logo and
// callbacks, granted on an API for users, the grant narrowed and deleted,
// and the client deleted with any grant it still has.
func TestCIMDClientLifecycle(t *testing.T) {
	_, m, _ := grantMgmt(t)
	ctx := context.Background()
	const doc = "https://claude.ai/oauth/claude-code-client-metadata"

	reg := struct {
		ExternalClientID string `json:"external_client_id"`
		ClientID         string `json:"client_id,omitempty"`
	}{ExternalClientID: doc}
	if err := m.Request(ctx, http.MethodPost, m.URI("clients", "cimd", "register"), &reg); err != nil {
		t.Fatalf("register: %v", err)
	}
	if reg.ClientID == "" {
		t.Fatal("register answered no client_id")
	}
	again := struct {
		ExternalClientID string `json:"external_client_id"`
	}{doc}
	var merr management.Error
	if err := m.Request(ctx, http.MethodPost, m.URI("clients", "cimd", "register"), &again); !errors.As(err, &merr) || merr.Status() != http.StatusConflict {
		t.Fatalf("registering the document twice = %v, want 409", err)
	}
	bad := struct {
		ExternalClientID string `json:"external_client_id"`
	}{"http://claude.ai/meta"}
	if err := m.Request(ctx, http.MethodPost, m.URI("clients", "cimd", "register"), &bad); !errors.As(err, &merr) || merr.Status() != http.StatusBadRequest {
		t.Fatalf("an http document = %v, want 400", err)
	}

	c, err := m.Client.Read(ctx, reg.ClientID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if c.GetExternalClientID() != doc || c.GetExternalMetadataType() != "cimd" || c.GetExternalMetadataCreatedBy() != "admin" || c.GetIsFirstParty() {
		t.Fatalf("registered client = %+v", c)
	}

	callbacks := []string{"http://127.0.0.1/callback"}
	meta := map[string]any{"famnet_agent": "entry-1"}
	if err := m.Client.Update(ctx, reg.ClientID, &management.Client{
		Name: auth0.String("Claude Code"), LogoURI: auth0.String("https://claude.ai/logo.png"), Callbacks: &callbacks, ClientMetadata: &meta,
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	list, err := m.Client.List(ctx, management.IncludeFields("client_id", "external_client_id"))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, cl := range list.Clients {
		found = found || (cl.GetClientID() == reg.ClientID && cl.GetExternalClientID() == doc)
	}
	if c, _ = m.Client.Read(ctx, reg.ClientID); !found || c.GetName() != "Claude Code" || c.GetLogoURI() != "https://claude.ai/logo.png" {
		t.Fatalf("after update: listed %v, client %+v", found, c)
	}

	g := &management.ClientGrant{
		ClientID: auth0.String(reg.ClientID), Audience: auth0.String("https://mcp.example"),
		Scope: &[]string{"family:read", "activity:read"}, SubjectType: auth0.String("user"),
	}
	if err := m.ClientGrant.Create(ctx, g); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if err := m.ClientGrant.Update(ctx, g.GetID(), &management.ClientGrant{Scope: &[]string{"family:read"}}); err != nil {
		t.Fatalf("narrow: %v", err)
	}
	got, err := m.ClientGrant.List(ctx, management.Parameter("client_id", reg.ClientID))
	if err != nil || len(got.ClientGrants) != 1 || len(got.ClientGrants[0].GetScope()) != 1 || got.ClientGrants[0].GetSubjectType() != "user" {
		t.Fatalf("grants after narrowing = %+v, %v", got, err)
	}
	if err := m.ClientGrant.Delete(ctx, g.GetID()); err != nil {
		t.Fatalf("delete grant: %v", err)
	}
	if err := m.ClientGrant.Delete(ctx, g.GetID()); !errors.As(err, &merr) || merr.Status() != http.StatusNotFound {
		t.Fatalf("deleting it twice = %v, want 404", err)
	}

	if err := m.ClientGrant.Create(ctx, &management.ClientGrant{ClientID: auth0.String(reg.ClientID), Audience: auth0.String("https://mcp.example"), Scope: &[]string{}}); err != nil {
		t.Fatalf("grant again: %v", err)
	}
	if err := m.Client.Delete(ctx, reg.ClientID); err != nil {
		t.Fatalf("delete client: %v", err)
	}
	if got, _ = m.ClientGrant.List(ctx, management.Parameter("client_id", reg.ClientID)); len(got.ClientGrants) != 0 {
		t.Fatalf("grants outlived their client: %+v", got.ClientGrants)
	}
	if err := m.Request(ctx, http.MethodPost, m.URI("clients", "cimd", "register"), &again); err != nil {
		t.Fatalf("registering the document after its client was deleted: %v", err)
	}
}
