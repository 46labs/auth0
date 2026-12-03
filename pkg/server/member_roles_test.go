package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/auth0/go-auth0/management"
)

// TestListMemberRoles reads a member's roles through the SDK, as a consumer
// reconciling roles does before it assigns and removes them.
func TestListMemberRoles(t *testing.T) {
	f, cleanup := newInviteFixture(t)
	defer cleanup()
	ctx := context.Background()

	if err := f.m.Organization.AddMembers(ctx, f.orgID, []string{"test_user_1"}); err != nil {
		t.Fatalf("AddMembers: %v", err)
	}
	// The seeded member holds a role; start from none.
	if err := f.m.Organization.DeleteMemberRoles(ctx, f.orgID, "test_user_1", []string{f.adminRoleID}); err != nil {
		t.Fatalf("DeleteMemberRoles: %v", err)
	}
	list, err := f.m.Organization.MemberRoles(ctx, f.orgID, "test_user_1")
	if err != nil {
		t.Fatalf("MemberRoles before any role: %v", err)
	}
	if len(list.Roles) != 0 {
		t.Fatalf("a member with no role lists %v", list.Roles)
	}

	if err := f.m.Organization.AssignMemberRoles(ctx, f.orgID, "test_user_1", []string{f.adminRoleID}); err != nil {
		t.Fatalf("AssignMemberRoles: %v", err)
	}
	list, err = f.m.Organization.MemberRoles(ctx, f.orgID, "test_user_1")
	if err != nil {
		t.Fatalf("MemberRoles: %v", err)
	}
	if len(list.Roles) != 1 || list.Roles[0].GetID() != f.adminRoleID || list.Roles[0].GetName() != "admin" {
		t.Fatalf("MemberRoles = %+v, want the admin role by id and name", list.Roles)
	}
	if list.Total != 1 {
		t.Errorf("total = %d, want 1", list.Total)
	}

	if err := f.m.Organization.DeleteMemberRoles(ctx, f.orgID, "test_user_1", []string{f.adminRoleID}); err != nil {
		t.Fatalf("DeleteMemberRoles: %v", err)
	}
	list, err = f.m.Organization.MemberRoles(ctx, f.orgID, "test_user_1")
	if err != nil {
		t.Fatalf("MemberRoles after removal: %v", err)
	}
	if len(list.Roles) != 0 {
		t.Fatalf("a removed role is still listed: %v", list.Roles)
	}

	cases := []struct {
		name, org, user string
	}{
		{"unknown organization", "org_missing", "test_user_1"},
		{"not a member", f.orgID, "nobody"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.m.Organization.MemberRoles(ctx, c.org, c.user)
			assertStatus(t, err, http.StatusNotFound)
		})
	}

	// Without include_totals the answer is the bare array, as Auth0's.
	var bare []management.OrganizationMemberRole
	if err := f.m.Request(ctx, http.MethodGet, f.m.URI("organizations", f.orgID, "members", "test_user_1", "roles"), &bare); err != nil {
		t.Fatalf("bare list: %v", err)
	}
}
