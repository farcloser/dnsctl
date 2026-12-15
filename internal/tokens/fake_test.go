package tokens_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/farcloser/dnsctl/internal/desec"
	"github.com/farcloser/dnsctl/internal/tokens"
)

const adminToken = "admin-secret"

// account is a deSEC account's tokens as the token API serves them, with
// the rules of deSEC's the tool leans on: a policy names a zone the account
// holds, the default policy comes first and goes last, a record set is
// answered for by the policy that names the most of it, and only a token
// that may manage tokens is answered. writes is every request that changed
// something, in order, and trail what every token could do after each.
type account struct {
	mu       sync.Mutex
	domains  []string
	tokens   []desec.Token
	policies map[string][]desec.Policy
	writes   []string
	trail    []map[string][]string
	serial   int
	// failCreate makes deSEC refuse the creation of a token; loseAnswer
	// makes it create the token and answer that it failed.
	failCreate, loseAnswer bool
}

func newAccount(domains ...string) *account {
	return &account{domains: domains, policies: map[string][]desec.Policy{}}
}

// add puts a token in the account as a hand would have made it.
func (a *account) add(token desec.Token, policies ...desec.Policy) {
	a.serial++
	if token.ID == "" {
		token.ID = fmt.Sprintf("id-%d", a.serial)
	}

	for i := range policies {
		a.serial++
		policies[i].ID = fmt.Sprintf("policy-%d", a.serial)
	}

	a.tokens = append(a.tokens, token)
	a.policies[token.ID] = policies
}

// mayWrite is deSEC's answer for one record set: the policy that names the
// most of it decides, its zone before its name, its name before its type,
// and a token with no policy writes.
func (a *account) mayWrite(id, domain, subname, kind string) bool {
	covers := func(field *string, value string) bool { return field == nil || *field == value }
	allowed, best := true, -1

	for _, policy := range a.policies[id] {
		if !covers(policy.Domain, domain) || !covers(policy.Subname, subname) || !covers(policy.Type, kind) {
			continue
		}

		rank := 0

		for _, field := range []*string{policy.Domain, policy.Subname, policy.Type} {
			rank *= 2

			if field != nil {
				rank++
			}
		}

		if rank > best {
			allowed, best = policy.PermWrite, rank
		}
	}

	return allowed
}

// can lists what each token of the account can do, by its id: its rights,
// and every record set it may write.
func (a *account) can() map[string][]string {
	out := map[string][]string{}

	for _, token := range a.tokens {
		list := []string{}

		for right, has := range map[string]bool{
			"create domains": token.PermCreateDomain, "delete domains": token.PermDeleteDomain,
			"manage tokens": token.PermManageTokens, "auto policy": token.AutoPolicy,
		} {
			if has {
				list = append(list, right)
			}
		}

		for _, domain := range a.domains {
			for _, subname := range []string{"", "www"} {
				for _, kind := range []string{"A", "TXT"} {
					if a.mayWrite(token.ID, domain, subname, kind) {
						list = append(list, fmt.Sprintf("write %s %q %s", domain, subname, kind))
					}
				}
			}
		}

		slices.Sort(list)
		out[token.ID] = list
	}

	return out
}

// wrote records a request that changed something, and what it left.
func (a *account) wrote(what string) {
	a.writes = append(a.writes, what)
	a.trail = append(a.trail, a.can())
}

func (a *account) token(name string) (desec.Token, []desec.Policy) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, token := range a.tokens {
		if token.Name == name {
			return token, slices.Clone(a.policies[token.ID])
		}
	}

	return desec.Token{}, nil
}

func (a *account) manager(t *testing.T) *tokens.Manager {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)

	admin, err := desec.NewAdmin(srv.Client(), srv.URL+"/api/v1/", adminToken)
	if err != nil {
		t.Fatal(err)
	}

	return &tokens.Manager{DeSEC: admin}
}

func refuse(w http.ResponseWriter, status int, why string) {
	http.Error(w, `{"detail": "`+why+`"}`, status)
}

func (a *account) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if r.Header.Get("Authorization") != "Token "+adminToken {
		refuse(w, http.StatusForbidden, "no right to manage tokens")

		return
	}

	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/"), "/")

	switch {
	case len(parts) == 2 && parts[0] == "domains" && r.Method == http.MethodGet:
		if !slices.Contains(a.domains, parts[1]) {
			refuse(w, http.StatusNotFound, "no such domain")

			return
		}

		_ = json.NewEncoder(w).Encode(desec.Domain{Name: parts[1]})
	case len(parts) == 2 && parts[0] == "auth" && parts[1] == "tokens":
		a.serveTokens(w, r)
	case len(parts) == 3 && parts[1] == "tokens" && r.Method == http.MethodPatch:
		a.setRights(w, r, parts[2])
	case len(parts) >= 5 && parts[3] == "policies" && parts[4] == "rrsets":
		a.servePolicies(w, r, parts[2], parts[5:])
	default:
		refuse(w, http.StatusNotFound, r.Method+" "+r.URL.Path)
	}
}

func (a *account) serveTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// The secret is returned at creation and never again.
		listed := slices.Clone(a.tokens)
		for i := range listed {
			listed[i].Secret = ""
		}

		_ = json.NewEncoder(w).Encode(listed)
	case http.MethodPost:
		var spec desec.TokenSpec

		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || a.failCreate {
			refuse(w, http.StatusBadRequest, "cannot create")

			return
		}

		a.serial++
		token := desec.Token{
			ID: fmt.Sprintf("id-%d", a.serial), Name: spec.Name, Secret: "secret-of-" + spec.Name,
			PermCreateDomain: spec.PermCreateDomain, PermDeleteDomain: spec.PermDeleteDomain,
			PermManageTokens: spec.PermManageTokens, AutoPolicy: spec.AutoPolicy,
		}
		a.tokens = append(a.tokens, token)
		a.wrote("create token " + spec.Name)

		if a.loseAnswer {
			refuse(w, http.StatusBadGateway, "the answer is lost")

			return
		}

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(token)
	default:
		refuse(w, http.StatusMethodNotAllowed, r.Method)
	}
}

func (a *account) find(id string) int {
	return slices.IndexFunc(a.tokens, func(token desec.Token) bool { return token.ID == id })
}

func (a *account) setRights(w http.ResponseWriter, r *http.Request, id string) {
	index := a.find(id)

	var spec desec.TokenSpec

	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || index < 0 || spec.Name != "" {
		refuse(w, http.StatusBadRequest, "cannot set")

		return
	}

	token := &a.tokens[index]
	token.PermCreateDomain, token.PermDeleteDomain = spec.PermCreateDomain, spec.PermDeleteDomain
	token.PermManageTokens, token.AutoPolicy = spec.PermManageTokens, spec.AutoPolicy
	a.wrote("set rights of " + token.Name)

	_ = json.NewEncoder(w).Encode(token)
}

func (a *account) servePolicies(w http.ResponseWriter, r *http.Request, id string, rest []string) {
	index := a.find(id)
	if index < 0 {
		refuse(w, http.StatusNotFound, "no such token")

		return
	}

	name, held := a.tokens[index].Name, a.policies[id]
	hasDefault := slices.ContainsFunc(held, desec.Policy.IsDefault)

	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		if held == nil {
			held = []desec.Policy{}
		}

		_ = json.NewEncoder(w).Encode(held)
	case len(rest) == 0 && r.Method == http.MethodPost:
		var policy desec.Policy

		switch err := json.NewDecoder(r.Body).Decode(&policy); {
		case err != nil:
			refuse(w, http.StatusBadRequest, "bad policy")
		case !policy.IsDefault() && !hasDefault:
			refuse(w, http.StatusBadRequest, "the default policy comes first")
		case policy.Domain != nil && !slices.Contains(a.domains, *policy.Domain):
			refuse(w, http.StatusBadRequest, "no such domain")
		case slices.ContainsFunc(held, policy.Covers):
			refuse(w, http.StatusBadRequest, "a policy covers that already")
		default:
			a.serial++
			policy.ID = fmt.Sprintf("policy-%d", a.serial)
			a.policies[id] = append(held, policy)
			a.wrote(fmt.Sprintf("create policy of %s: %s write=%t", name, tokens.Scope(policy), policy.PermWrite))

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(policy)
		}
	case len(rest) == 1:
		a.servePolicy(w, r, id, name, rest[0])
	default:
		refuse(w, http.StatusMethodNotAllowed, r.Method)
	}
}

func (a *account) servePolicy(w http.ResponseWriter, r *http.Request, id, name, policyID string) {
	var (
		held  desec.Policy
		index = -1
	)

	for i, policy := range a.policies[id] {
		if policy.ID == policyID {
			held, index = policy, i
		}
	}

	if index < 0 {
		refuse(w, http.StatusNotFound, "no such policy")

		return
	}

	switch r.Method {
	case http.MethodPatch:
		var body struct {
			PermWrite *bool `json:"perm_write"` //nolint:tagliatelle // the API's spelling
		}

		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.PermWrite == nil {
			refuse(w, http.StatusBadRequest, "bad policy")

			return
		}

		held.PermWrite = *body.PermWrite
		a.policies[id] = slices.Replace(a.policies[id], index, index+1, held)
		a.wrote(fmt.Sprintf("set policy of %s: %s write=%t", name, tokens.Scope(held), held.PermWrite))

		_ = json.NewEncoder(w).Encode(held)
	case http.MethodDelete:
		if held.IsDefault() && len(a.policies[id]) > 1 {
			refuse(w, http.StatusBadRequest, "the default policy goes last")

			return
		}

		a.policies[id] = slices.Delete(a.policies[id], index, index+1)
		a.wrote(fmt.Sprintf("delete policy of %s: %s", name, tokens.Scope(held)))

		w.WriteHeader(http.StatusNoContent)
	default:
		refuse(w, http.StatusMethodNotAllowed, r.Method)
	}
}
