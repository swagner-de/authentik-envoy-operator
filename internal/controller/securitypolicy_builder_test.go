package controller_test

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/swagner-de/authentik-envoy-operator/api/v1alpha1"
	"github.com/swagner-de/authentik-envoy-operator/internal/controller"
)

func TestBuildSecurityPolicyAuthorizesOnGroupsOnly(t *testing.T) {
	forward := true
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: "monitoring", UID: "app-uid"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups:             []v1alpha1.GroupRef{{Name: "admins"}, {Name: "devs"}},
			ForwardAccessToken: &forward,
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com/",
		ApplicationSlug: "monitoring-grafana",
		ClientID:        "monitoring-grafana",
		SecretName:      "grafana-oidc",
	})

	if sp.Spec.Authorization == nil || len(sp.Spec.Authorization.Rules) != 1 {
		t.Fatalf("expected 1 authorization rule")
	}
	rule := sp.Spec.Authorization.Rules[0]
	if rule.Principal.JWT == nil {
		t.Fatal("expected JWT principal")
	}

	// (a) No hardcoded scopes on the JWT principal.
	if len(rule.Principal.JWT.Scopes) != 0 {
		t.Errorf("expected no hardcoded scopes on the JWT principal, got %+v", rule.Principal.JWT.Scopes)
	}

	// (b) The groups claim Values equal the group names.
	if len(rule.Principal.JWT.Claims) != 1 {
		t.Fatalf("expected 1 claim, got %d", len(rule.Principal.JWT.Claims))
	}
	claim := rule.Principal.JWT.Claims[0]
	if claim.Name != "groups" || len(claim.Values) != 2 {
		t.Errorf("expected groups claim with 2 values, got %+v", claim)
	}
	if claim.Values[0] != "admins" || claim.Values[1] != "devs" {
		t.Errorf("expected group names [admins devs], got %v", claim.Values)
	}

	// (c) Issuer has no double slash when the host ends in '/'.
	if got := sp.Spec.JWT.Providers[0].Issuer; got != "https://auth.example.com/application/o/monitoring-grafana/" {
		t.Errorf("issuer double-slash not normalized: %s", got)
	}
	if got := sp.Spec.JWT.Providers[0].RemoteJWKS.URI; got != "https://auth.example.com/application/o/monitoring-grafana/jwks/" {
		t.Errorf("jwksURI double-slash not normalized: %s", got)
	}
	if got := sp.Spec.OIDC.Provider.Issuer; got != "https://auth.example.com/application/o/monitoring-grafana/" {
		t.Errorf("OIDC issuer double-slash not normalized: %s", got)
	}
}

func TestBuildSecurityPolicyMetadata(t *testing.T) {
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: "monitoring", UID: "app-uid"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups: []v1alpha1.GroupRef{{Name: "admins"}},
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "monitoring-grafana",
		ClientID:        "monitoring-grafana",
		SecretName:      "grafana-oidc",
	})

	if sp.Name != "grafana-route" {
		t.Errorf("expected name grafana-route, got %s", sp.Name)
	}
	if sp.Namespace != "monitoring" {
		t.Errorf("expected namespace monitoring, got %s", sp.Namespace)
	}
	if len(sp.OwnerReferences) != 1 {
		t.Fatalf("expected 1 owner reference, got %d", len(sp.OwnerReferences))
	}
	owner := sp.OwnerReferences[0]
	if owner.Kind != "OIDCApplication" {
		t.Errorf("expected owner kind OIDCApplication, got %s", owner.Kind)
	}
	if owner.Name != "grafana" || owner.UID != "app-uid" {
		t.Errorf("unexpected owner ref: %+v", owner)
	}
}

func TestBuildSecurityPolicyCookiePrefix(t *testing.T) {
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: "monitoring"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups:       []v1alpha1.GroupRef{{Name: "admins"}},
			CookieConfig: &v1alpha1.CookieConfig{NamePrefix: "gf"},
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "monitoring-grafana",
		ClientID:        "monitoring-grafana",
		SecretName:      "grafana-oidc",
	})

	if *sp.Spec.OIDC.CookieNames.AccessToken != "gf-accessToken" {
		t.Errorf("unexpected access token cookie: %s", *sp.Spec.OIDC.CookieNames.AccessToken)
	}
	if *sp.Spec.OIDC.CookieNames.IDToken != "gf-idToken" {
		t.Errorf("unexpected id token cookie: %s", *sp.Spec.OIDC.CookieNames.IDToken)
	}
}

// TestBuildSecurityPolicyNoClaimToHeaders guards the non-breaking claim: an app
// without the field must produce the same provider as before the feature.
func TestBuildSecurityPolicyNoClaimToHeaders(t *testing.T) {
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: "monitoring"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups: []v1alpha1.GroupRef{{Name: "admins"}},
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "monitoring-grafana",
		ClientID:        "monitoring-grafana",
		SecretName:      "grafana-oidc",
	})

	if got := sp.Spec.JWT.Providers[0].ClaimToHeaders; got != nil {
		t.Errorf("expected no claimToHeaders when unset, got %+v", got)
	}
}

func TestBuildSecurityPolicyClaimToHeaders(t *testing.T) {
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "akvorado", Namespace: "net"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups: []v1alpha1.GroupRef{{Name: "admins"}, {Name: "devs"}},
			ClaimToHeaders: []v1alpha1.ClaimToHeader{
				{Claim: "preferred_username", Header: "Remote-User"},
				{Claim: "name", Header: "Remote-Name"},
				{Claim: "email", Header: "Remote-Email"},
			},
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "net-akvorado",
		ClientID:        "net-akvorado",
		SecretName:      "akvorado-oidc",
	})

	cth := sp.Spec.JWT.Providers[0].ClaimToHeaders
	if len(cth) != 3 {
		t.Fatalf("expected 3 claimToHeaders, got %d", len(cth))
	}
	// Order is significant: it must survive the copy unchanged.
	wantClaims := []string{"preferred_username", "name", "email"}
	wantHeaders := []string{"Remote-User", "Remote-Name", "Remote-Email"}
	for i := range cth {
		if cth[i].Claim != wantClaims[i] || cth[i].Header != wantHeaders[i] {
			t.Errorf("claimToHeaders[%d] = %+v, want {%s %s}", i, cth[i], wantHeaders[i], wantClaims[i])
		}
	}

	// The group authorization rule must be untouched by the mapping.
	if sp.Spec.Authorization == nil || len(sp.Spec.Authorization.Rules) != 1 {
		t.Fatalf("expected the single group authorization rule to remain")
	}
	claims := sp.Spec.Authorization.Rules[0].Principal.JWT.Claims
	if len(claims) != 1 || claims[0].Name != "groups" || len(claims[0].Values) != 2 {
		t.Errorf("group authorization rule changed: %+v", claims)
	}
}

// TestBuildSecurityPolicyClaimToHeadersPerTargetRef ensures every generated
// policy carries the mappings, since one policy is built per targetRef.
func TestBuildSecurityPolicyClaimToHeadersPerTargetRef(t *testing.T) {
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "akvorado", Namespace: "net"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups:         []v1alpha1.GroupRef{{Name: "admins"}},
			ClaimToHeaders: []v1alpha1.ClaimToHeader{{Claim: "preferred_username", Header: "Remote-User"}},
			TargetRefs:     []v1alpha1.TargetRef{{Name: "route-a"}, {Name: "route-b"}},
		},
	}
	params := controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "net-akvorado",
		ClientID:        "net-akvorado",
		SecretName:      "akvorado-oidc",
	}

	for _, tr := range app.Spec.TargetRefs {
		sp := controller.BuildSecurityPolicy(app, tr, params)
		cth := sp.Spec.JWT.Providers[0].ClaimToHeaders
		if len(cth) != 1 || cth[0].Header != "Remote-User" || cth[0].Claim != "preferred_username" {
			t.Errorf("targetRef %s: expected the mapping on its own policy, got %+v", tr.Name, cth)
		}
		if sp.Name != "akvorado-"+tr.Name {
			t.Errorf("unexpected policy name %s for targetRef %s", sp.Name, tr.Name)
		}
	}
}

func TestBuildSecurityPolicyCookieConfigWired(t *testing.T) {
	forward := false
	app := &v1alpha1.OIDCApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "grafana", Namespace: "monitoring"},
		Spec: v1alpha1.OIDCApplicationSpec{
			Groups:             []v1alpha1.GroupRef{{Name: "admins"}},
			ForwardAccessToken: &forward,
			CookieConfig:       &v1alpha1.CookieConfig{SameSite: "Strict", Domain: "example.com"},
		},
	}

	sp := controller.BuildSecurityPolicy(app, v1alpha1.TargetRef{Name: "route"}, controller.SecurityPolicyParams{
		AuthentikHost:   "https://auth.example.com",
		ApplicationSlug: "monitoring-grafana",
		ClientID:        "monitoring-grafana",
		SecretName:      "grafana-oidc",
	})

	if sp.Spec.OIDC.CookieConfig == nil || sp.Spec.OIDC.CookieConfig.SameSite == nil || *sp.Spec.OIDC.CookieConfig.SameSite != "Strict" {
		t.Errorf("expected SameSite=Strict wired into OIDC cookie config, got %+v", sp.Spec.OIDC.CookieConfig)
	}
	if sp.Spec.OIDC.CookieDomain == nil || *sp.Spec.OIDC.CookieDomain != "example.com" {
		t.Errorf("expected cookieDomain=example.com, got %v", sp.Spec.OIDC.CookieDomain)
	}
	if sp.Spec.OIDC.ForwardAccessToken == nil || *sp.Spec.OIDC.ForwardAccessToken {
		t.Errorf("expected forwardAccessToken=false to be honored, got %v", sp.Spec.OIDC.ForwardAccessToken)
	}
}
