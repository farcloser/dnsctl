package desec

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/mycophonic/primordium/fault"
)

// Admin talks to a deSEC account with a token that may manage tokens
// (perm_manage_tokens). That token can give itself, or any other, every
// right the account has: it is the account's root, and it is held apart
// from the client the plans run with, which never sees it.
type Admin struct {
	client *Client
}

// Token is an API token as deSEC returns it, less what the tool does not
// read. Secret is the token itself, which deSEC returns once, in the
// answer to its creation, and never again.
type Token struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	PermCreateDomain bool   `json:"perm_create_domain"` //nolint:tagliatelle // the API's spelling
	PermDeleteDomain bool   `json:"perm_delete_domain"` //nolint:tagliatelle // the API's spelling
	PermManageTokens bool   `json:"perm_manage_tokens"` //nolint:tagliatelle // the API's spelling
	AutoPolicy       bool   `json:"auto_policy"`        //nolint:tagliatelle // the API's spelling
	// IsValid is false once the token's maximum age or unused period has
	// passed; nil when the answer does not say.
	IsValid *bool  `json:"is_valid"` //nolint:tagliatelle // the API's spelling
	Secret  string `json:"token"`
}

// TokenSpec is the rights a token is created with, or set to.
type TokenSpec struct {
	Name             string `json:"name,omitempty"`
	PermCreateDomain bool   `json:"perm_create_domain"` //nolint:tagliatelle // the API's spelling
	PermDeleteDomain bool   `json:"perm_delete_domain"` //nolint:tagliatelle // the API's spelling
	PermManageTokens bool   `json:"perm_manage_tokens"` //nolint:tagliatelle // the API's spelling
	AutoPolicy       bool   `json:"auto_policy"`        //nolint:tagliatelle // the API's spelling
}

// Policy is one write policy of a token. Domain, Subname and Type say what
// it covers, nil meaning any; all three nil is the token's default policy,
// which must exist before any other and outlive them all. The policy that
// covers a record set is the one that names the most of it: its zone before
// its name, its name before its type. A token with no policy writes any
// record set of the account.
type Policy struct {
	ID        string  `json:"id,omitempty"`
	Domain    *string `json:"domain"`
	Subname   *string `json:"subname"`
	Type      *string `json:"type"`
	PermWrite bool    `json:"perm_write"` //nolint:tagliatelle // the API's spelling
}

// IsDefault reports whether the policy is the token's default one.
func (p Policy) IsDefault() bool {
	return p.Domain == nil && p.Subname == nil && p.Type == nil
}

// Covers reports whether the two policies cover the same record sets.
func (p Policy) Covers(other Policy) bool {
	return same(p.Domain, other.Domain) && same(p.Subname, other.Subname) && same(p.Type, other.Type)
}

func same(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}

	return *a == *b
}

// NewAdmin returns a client for token management.
func NewAdmin(httpClient *http.Client, baseURL, token string) (*Admin, error) {
	client, err := New(httpClient, baseURL, token, "")
	if err != nil {
		return nil, err
	}

	return &Admin{client: client}, nil
}

// HasDomain reports whether the account holds the zone. A policy can name
// only a zone that exists.
func (a *Admin) HasDomain(ctx context.Context, name string) (bool, error) {
	_, err := a.client.GetDomain(ctx, name)

	switch {
	case err == nil:
		return true, nil
	case IsNotFound(err):
		return false, nil
	default:
		return false, err
	}
}

// Tokens returns the account's tokens. deSEC answers with at most 500 and
// refuses the request beyond that, which is reported as it comes: no
// account this tool is for has that many.
func (a *Admin) Tokens(ctx context.Context) ([]Token, error) {
	var tokens []Token
	if err := a.client.do(ctx, http.MethodGet, "auth/tokens/", nil, &tokens); err != nil {
		return nil, err
	}

	return tokens, nil
}

// CreateToken creates a token and returns it, its secret included. The
// request is made once, whatever the HTTP client retries: a name is a label
// at deSEC, so a second request is a second token, and the first one's
// secret is gone with the answer that was lost. An error does not say that
// nothing was created; Tokens does.
func (a *Admin) CreateToken(ctx context.Context, spec TokenSpec) (*Token, error) {
	var token Token
	if err := a.client.send(ctx, a.client.token, http.MethodPost, "auth/tokens/", spec, &token, true); err != nil {
		return nil, err
	}

	if token.ID == "" || token.Secret == "" {
		return nil, fmt.Errorf(
			"%w: deSEC created a token and returned no id or no secret",
			fault.ErrUnacceptableResponse,
		)
	}

	return &token, nil
}

// SetTokenRights sets the token's rights to the specification's. The name
// is left as it is.
func (a *Admin) SetTokenRights(ctx context.Context, id string, spec TokenSpec) error {
	spec.Name = ""

	return a.client.do(ctx, http.MethodPatch, tokenPath(id), spec, nil)
}

// Policies returns the token's policies.
func (a *Admin) Policies(ctx context.Context, tokenID string) ([]Policy, error) {
	var policies []Policy
	if err := a.client.do(ctx, http.MethodGet, policiesPath(tokenID), nil, &policies); err != nil {
		return nil, err
	}

	return policies, nil
}

// CreatePolicy adds a policy to the token.
func (a *Admin) CreatePolicy(ctx context.Context, tokenID string, policy Policy) error {
	policy.ID = ""

	return a.client.do(ctx, http.MethodPost, policiesPath(tokenID), policy, nil)
}

// SetPolicyWrite sets whether the policy lets the token write.
func (a *Admin) SetPolicyWrite(ctx context.Context, tokenID, policyID string, write bool) error {
	return a.client.do(
		ctx, http.MethodPatch, policiesPath(tokenID)+url.PathEscape(policyID)+"/",
		map[string]bool{"perm_write": write}, nil,
	)
}

// DeletePolicy removes a policy from the token.
func (a *Admin) DeletePolicy(ctx context.Context, tokenID, policyID string) error {
	return a.client.do(ctx, http.MethodDelete, policiesPath(tokenID)+url.PathEscape(policyID)+"/", nil, nil)
}

func tokenPath(id string) string {
	return "auth/tokens/" + url.PathEscape(id) + "/"
}

func policiesPath(tokenID string) string {
	return tokenPath(tokenID) + "policies/rrsets/"
}
