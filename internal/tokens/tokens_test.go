package tokens_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mycophonic/primordium/fault"
	"go.farcloser.world/fragglerock"
	"go.farcloser.world/fragglerock/desec"

	"github.com/farcloser/dnsctl/internal/tokens"
	"github.com/farcloser/dnsctl/internal/zones"
)

// config is a file of two zones, one the account does not hold yet in most
// tests, and a token for each role.
func config() *zones.Config {
	return &zones.Config{
		Zones:  []zones.Zone{{Name: "one.example"}, {Name: "two.example"}},
		Tokens: zones.Tokens{Plan: "infra-plan", Apply: "infra-apply", Create: "infra-create"},
	}
}

func write(domain string) desec.Policy  { return desec.Policy{Domain: &domain, PermWrite: true} }
func deny() desec.Policy                { return desec.Policy{} }
func text(plan *tokens.Plan) string     { var out bytes.Buffer; plan.Write(&out); return out.String() }
func scopes(p []desec.Policy) []string  { return sorted(p, false) }
func granted(p []desec.Policy) []string { return sorted(p, true) }

// sorted lists what the policies cover, those that grant write only when
// asked.
func sorted(policies []desec.Policy, writeOnly bool) []string {
	out := []string{}

	for _, policy := range policies {
		if !writeOnly || policy.PermWrite {
			out = append(out, tokens.Scope(policy))
		}
	}

	slices.Sort(out)

	return out
}

// An account with none of the file's tokens: the plan creates the three,
// each with its role's rights and no more, the apply token with write on
// the zone that exists and a line for the one that does not. Apply writes
// each secret to a file of its own and prints none, and the next plan has
// nothing to do but wait for the zone.
func TestFreshAccountGetsTheThreeTokens(t *testing.T) {
	t.Parallel()

	acct := newAccount("one.example")
	acct.add(desec.Token{Name: "somebody-else's", PermDeleteDomain: true})

	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), config(), false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	const want = `token infra-plan, for plan
  + the token itself, its secret written to desec-plan.token
  + policy: no write on everything else (the default policy)
token infra-apply, for apply
  + the token itself, its secret written to desec-apply.token
  + policy: no write on everything else (the default policy)
  + policy: write on zone one.example
  = policy: write on zone two.example waits for the zone: deSEC does not hold it yet, and a policy can name only a zone that exists. Run this again after the apply that creates it
token infra-create, for create
  + the token itself, its secret written to desec-create.token
  + right: create domains
  + policy: no write on everything else (the default policy)
1 token in the account not named in the file: not looked at.
`

	if got := text(plan); got != want || plan.Empty() || plan.Refused() != nil {
		t.Fatalf("Refused %v, plan:\n%s\nwant:\n%s", plan.Refused(), got, want)
	}

	// Nowhere to put a secret: nothing is created.
	if err = m.Apply(t.Context(), plan, ""); !errors.Is(err, fault.ErrMissingRequirements) || len(acct.writes) != 0 {
		t.Fatalf("Apply without a directory = %v, writes %v", err, acct.writes)
	}

	dir := t.TempDir()
	if err = m.Apply(t.Context(), plan, dir); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	for role, name := range map[string]string{"plan": "infra-plan", "apply": "infra-apply", "create": "infra-create"} {
		path := filepath.Join(dir, tokens.SecretFile(role))

		secret, readErr := os.ReadFile(path)
		if readErr != nil || string(secret) != "secret-of-"+name+"\n" {
			t.Errorf("%s: %q, %v", path, secret, readErr)
		}

		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("%s: %v", path, statErr)
		}

		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", path, info.Mode())
		}

		token, policies := acct.token(name)
		if token.PermCreateDomain != (role == "create") || token.PermDeleteDomain || token.PermManageTokens ||
			token.AutoPolicy {
			t.Errorf("%s: rights %+v", name, token)
		}

		wantWrite := []string{}
		if role == "apply" {
			wantWrite = []string{"zone one.example"}
		}

		if !slices.Equal(granted(policies), wantWrite) || !slices.ContainsFunc(policies, desec.Policy.IsDefault) {
			t.Errorf("%s: policies %v", name, scopes(policies))
		}
	}

	again, err := m.Plan(t.Context(), config(), false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	const settled = `token infra-apply, for apply
  = policy: write on zone two.example waits for the zone: deSEC does not hold it yet, and a policy can name only a zone that exists. Run this again after the apply that creates it
1 token in the account not named in the file: not looked at.
No changes.
`

	if got := text(again); got != settled || !again.Empty() {
		t.Fatalf("second plan:\n%s\nwant:\n%s", got, settled)
	}

	// The zone is created: its policy is the one change left.
	acct.domains = append(acct.domains, "two.example")

	last, err := m.Plan(t.Context(), config(), false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	acct.writes = nil

	if err = m.Apply(t.Context(), last, ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if want := []string{"create policy of infra-apply: zone two.example write=true"}; !slices.Equal(acct.writes, want) {
		t.Fatalf("writes = %v, want %v", acct.writes, want)
	}

	// The token the file does not name is as it was.
	if other, _ := acct.token("somebody-else's"); !other.PermDeleteDomain {
		t.Errorf("a token the file does not name was changed: %+v", other)
	}
}

// Tokens made by hand, each wider than its role: every right the role does
// not have is taken away, and the one it lacks given.
func TestRightsAreSetToTheRoles(t *testing.T) {
	t.Parallel()

	acct := newAccount("one.example", "two.example")
	// No policy at all: the token writes everywhere.
	acct.add(desec.Token{Name: "infra-plan", PermCreateDomain: true, PermDeleteDomain: true})
	// A default policy that grants: the same, said outright.
	acct.add(desec.Token{Name: "infra-apply", PermDeleteDomain: true}, desec.Policy{PermWrite: true})
	// A creation token that cannot create, and would write what it creates.
	acct.add(desec.Token{Name: "infra-create", AutoPolicy: true}, deny(), desec.Policy{Domain: new("one.example")})

	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), config(), true)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	const want = `token infra-plan, for plan
  - right: create domains
  - right: delete domains
  + policy: no write on everything else (the default policy)
token infra-apply, for apply
  - right: delete domains
  ~ policy: no write on everything else (the default policy), was write
  + policy: write on zone one.example
  + policy: write on zone two.example
token infra-create, for create
  + right: create domains
  - right: write on a zone it creates (auto policy)
  - policy: no write on zone one.example
`

	if got := text(plan); got != want {
		t.Fatalf("plan:\n%s\nwant:\n%s", got, want)
	}

	if err = m.Apply(t.Context(), plan, ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// The default policy is denied before any zone is granted.
	set := slices.Index(acct.writes, "set policy of infra-apply: everything else (the default policy) write=false")
	grant := slices.Index(acct.writes, "create policy of infra-apply: zone one.example write=true")

	if set < 0 || grant < set {
		t.Errorf("writes = %v", acct.writes)
	}

	again, err := m.Plan(t.Context(), config(), true)
	if err != nil {
		t.Fatalf("second plan: %v", err)
	}

	if !again.Empty() || text(again) != "No changes.\n" {
		t.Fatalf("second plan:\n%s", text(again))
	}
}

// What Apply will not do, each refused whole: no token of the file is
// written, the refused one or another.
func TestRefusals(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		add   func(*account)
		prune bool
		want  string
	}{
		"write on a zone that is not in the file": {
			add:  func(a *account) { a.add(desec.Token{Name: "infra-apply"}, deny(), write("other.example")) },
			want: "it has 1 policy the file does not imply",
		},
		"a policy on one name": {
			add: func(a *account) {
				a.add(desec.Token{Name: "infra-plan"}, deny(),
					desec.Policy{Domain: new("one.example"), Subname: new("www"), PermWrite: true},
					desec.Policy{Type: new("TXT"), PermWrite: true})
			},
			want: "it has 2 policies the file does not imply",
		},
		"a token that manages tokens": {
			add:   func(a *account) { a.add(desec.Token{Name: "infra-create", PermManageTokens: true}) },
			prune: true,
			want:  "it may manage tokens",
		},
		"a token deSEC no longer takes": {
			add:   func(a *account) { a.add(desec.Token{Name: "infra-plan", IsValid: new(false)}, deny()) },
			prune: true,
			want:  "deSEC no longer takes it",
		},
		"two tokens of one name": {
			add: func(a *account) {
				a.add(desec.Token{Name: "infra-plan"})
				a.add(desec.Token{Name: "infra-plan"})
			},
			prune: true,
			want:  "the account holds 2 tokens of that name (ids id-1, id-2)",
		},
	} {
		acct := newAccount("one.example", "two.example", "other.example")
		tc.add(acct)

		m := acct.manager(t)

		plan, err := m.Plan(t.Context(), config(), tc.prune)
		if err != nil {
			t.Fatalf("%s: Plan: %v", name, err)
		}

		if !errors.Is(plan.Refused(), tokens.ErrRefused) || !strings.Contains(text(plan), "  ! refused: "+tc.want) {
			t.Errorf("%s: Refused = %v\n%s", name, plan.Refused(), text(plan))
		}

		if err = m.Apply(t.Context(), plan, t.TempDir()); !errors.Is(err, tokens.ErrRefused) || len(acct.writes) != 0 {
			t.Errorf("%s: Apply = %v, writes %v", name, err, acct.writes)
		}
	}
}

// With prune, a policy the file does not imply is removed, and before
// anything is granted.
func TestPruneRemovesWhatTheFileDoesNotImply(t *testing.T) {
	t.Parallel()

	acct := newAccount("one.example", "two.example", "other.example")
	acct.add(desec.Token{Name: "infra-apply"}, deny(), write("other.example"), write("one.example"))

	m := acct.manager(t)

	cfg := config()
	cfg.Tokens = zones.Tokens{Apply: "infra-apply"}

	plan, err := m.Plan(t.Context(), cfg, true)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if plan.Refused() != nil {
		t.Fatalf("Plan: %v", plan.Refused())
	}

	if err = m.Apply(t.Context(), plan, ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := []string{
		"delete policy of infra-apply: zone other.example",
		"create policy of infra-apply: zone two.example write=true",
	}
	if !slices.Equal(acct.writes, want) {
		t.Fatalf("writes = %v, want %v", acct.writes, want)
	}
}

// A token is tightened before it is widened, and the order is deSEC's to
// dictate: a policy that denies is removed only after the broader one that
// grants, here the default one, is set to deny, or what it covered would be
// handed to the grant.
func TestATokenIsTightenedBeforeItIsWidened(t *testing.T) {
	t.Parallel()

	acct := newAccount("one.example", "two.example", "other.example", "spare.example")
	acct.add(desec.Token{Name: "infra-apply", PermDeleteDomain: true},
		desec.Policy{Domain: new("one.example")},   // denies a zone of the file: to grant
		desec.Policy{PermWrite: true},              // the default policy grants: to deny
		desec.Policy{Domain: new("other.example")}, // denies under that grant: to remove, and not first
		write("spare.example"),                     // not the file's: to remove
	)
	acct.add(desec.Token{Name: "infra-create"}, desec.Policy{PermWrite: true})

	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), &zones.Config{
		Zones:  config().Zones,
		Tokens: zones.Tokens{Apply: "infra-apply", Create: "infra-create"},
	}, true)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if err = m.Apply(t.Context(), plan, ""); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := []string{
		"set rights of infra-apply",
		"set policy of infra-apply: everything else (the default policy) write=false",
		"delete policy of infra-apply: zone spare.example",
		"delete policy of infra-apply: zone other.example",
		"set policy of infra-apply: zone one.example write=true",
		"create policy of infra-apply: zone two.example write=true",
		// A right is given once the token writes nothing.
		"set policy of infra-create: everything else (the default policy) write=false",
		"set rights of infra-create",
	}
	if !slices.Equal(acct.writes, want) {
		t.Fatalf("writes:\n%s\nwant:\n%s", strings.Join(acct.writes, "\n"), strings.Join(want, "\n"))
	}
}

// A secret is never written over a file that is there, and the token is
// not created then.
func TestASecretFileIsNeverWrittenOver(t *testing.T) {
	t.Parallel()

	cfg := config()
	cfg.Tokens = zones.Tokens{Plan: "infra-plan"}

	acct := newAccount("one.example", "two.example")
	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), cfg, false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, tokens.SecretFile(tokens.RolePlan))

	if err = os.WriteFile(path, []byte("an earlier secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err = m.Apply(t.Context(), plan, dir); !errors.Is(err, fault.ErrWriteFailure) || len(acct.writes) != 0 {
		t.Fatalf("Apply over a file = %v, writes %v", err, acct.writes)
	}

	if kept, _ := os.ReadFile(path); string(kept) != "an earlier secret\n" {
		t.Fatalf("the file was written over: %q", kept)
	}
}

// A secret is not written where git would see it: a directory in a work
// tree, at any depth, or in a git directory, is refused before anything is
// asked of deSEC, so no token is made and no file written. A directory in
// no repository is taken.
func TestASecretsDirectoryInARepositoryIsRefused(t *testing.T) {
	t.Parallel()

	cfg := config()
	cfg.Tokens = zones.Tokens{Plan: "infra-plan"}

	// The directory as the error names it, the links on the way to it followed.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{
		"clone/.git/hooks", "clone/sub/deeper", "linked/sub", "bare/objects", "bare/refs", "outside/sub",
	} {
		if err = os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// A linked work tree and a submodule have a file for a .git.
	for file, content := range map[string]string{
		"linked/.git": "gitdir: ../clone/.git/worktrees/linked\n", "bare/HEAD": "ref: refs/heads/main\n",
	} {
		if err = os.WriteFile(filepath.Join(root, filepath.FromSlash(file)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Each directory refused, and the repository it is in; none for the one
	// that does not exist.
	refused := map[string]string{
		"clone": "clone", "clone/sub": "clone", "clone/sub/deeper": "clone",
		"clone/.git": "clone", "clone/.git/hooks": "clone",
		"linked": "linked", "linked/sub": "linked",
		"bare": "bare", "bare/objects": "bare",
		"absent": "",
	}

	// A link that leads into a repository is in it. Not every Windows
	// account may make one.
	if err = os.Symlink(filepath.Join(root, "clone", "sub"), filepath.Join(root, "outside", "link")); err == nil {
		refused["outside/link"] = "clone"
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	for dir, repository := range refused {
		acct := newAccount("one.example", "two.example")
		m := acct.manager(t)

		plan, planErr := m.Plan(t.Context(), cfg, false)
		if planErr != nil {
			t.Fatalf("Plan: %v", planErr)
		}

		err = m.Apply(t.Context(), plan, filepath.Join(root, filepath.FromSlash(dir)))
		if err == nil || !errors.Is(err, fault.ErrInvalidArgument) || len(acct.writes) != 0 {
			t.Errorf("Apply with %s = %v, writes %v", dir, err, acct.writes)

			continue
		}

		named := "is in the git repository at " + filepath.Join(root, repository) + ", where"
		if strings.Contains(err.Error(), "is in the git repository at") != (repository != "") ||
			repository != "" && !strings.Contains(err.Error(), named) {
			t.Errorf("Apply with %s = %v, want the repository %q named", dir, err, repository)
		}
	}

	walkErr := filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		if strings.HasSuffix(path, ".token") {
			t.Errorf("a secret is written at %s", path)
		}

		return err
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}

	acct := newAccount("one.example", "two.example")
	m := acct.manager(t)

	plan, err := m.Plan(t.Context(), cfg, false)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	outside := filepath.Join(root, "outside", "sub")
	if err = m.Apply(t.Context(), plan, outside); err != nil {
		t.Fatalf("Apply with a directory in no repository: %v", err)
	}

	if _, err = os.Stat(filepath.Join(outside, tokens.SecretFile(tokens.RolePlan))); err != nil {
		t.Fatalf("the secret is not where it was asked for: %v", err)
	}
}

// A creation that fails says what it left in the account, which the error
// alone does not: nothing when deSEC refused it, and, when deSEC made the
// token and its answer was lost, a token nobody holds the secret of, named
// by its id for a hand to delete. Neither leaves a file behind, and the lost
// token is given nothing.
func TestAFailedCreationSaysWhatItLeft(t *testing.T) {
	t.Parallel()

	cfg := config()
	cfg.Tokens = zones.Tokens{Create: "infra-create"}

	for name, tc := range map[string]struct {
		set    func(*account)
		want   string
		writes []string
	}{
		"refused": {
			set:  func(a *account) { a.failCreate = true },
			want: "creating it, and deSEC made nothing",
		},
		"made, and the answer lost": {
			set:    func(a *account) { a.loseAnswer = true },
			want:   "deSEC made it (id id-1) and its answer, which alone carries the secret, did not arrive",
			writes: []string{"create token infra-create"},
		},
	} {
		acct := newAccount("one.example", "two.example")
		m := acct.manager(t)

		plan, err := m.Plan(t.Context(), cfg, false)
		if err != nil {
			t.Fatalf("%s: Plan: %v", name, err)
		}

		tc.set(acct)

		dir := t.TempDir()

		err = m.Apply(t.Context(), plan, dir)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !slices.Equal(acct.writes, tc.writes) {
			t.Errorf("%s: Apply = %v, writes %v", name, err, acct.writes)
		}

		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: a failed creation left %v behind", name, left[0].Name())
		}

		if lost, policies := acct.token("infra-create"); lost.PermCreateDomain || len(policies) != 0 {
			t.Errorf("%s: the token nobody holds was given %+v, %v", name, lost, scopes(policies))
		}
	}
}

// A token that may not manage tokens is told so, not only refused.
func TestATokenWithoutTheRightIsToldSo(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(newAccount().serve))
	t.Cleanup(srv.Close)

	admin, err := desec.NewAdmin(srv.Client(), srv.URL+"/api/v1/", "a-routine-token")
	if err != nil {
		t.Fatal(err)
	}

	_, err = (&tokens.Manager{DeSEC: admin}).Plan(t.Context(), config(), false)
	if !errors.Is(err, fragglerock.ErrUnauthorized) || !strings.Contains(err.Error(), "may manage tokens") ||
		strings.Contains(err.Error(), "a-routine-token") {
		t.Fatalf("Plan = %v", err)
	}
}

func TestPlanNeedsATokenInTheFile(t *testing.T) {
	t.Parallel()

	cfg := config()
	cfg.Tokens = zones.Tokens{}

	if _, err := newAccount().manager(t).Plan(t.Context(), cfg, false); !errors.Is(err, fault.ErrMissingRequirements) ||
		!strings.Contains(err.Error(), "names no token") {
		t.Fatalf("Plan = %v", err)
	}
}

// within reports whether every thing listed is among those allowed.
func within(things, allowed []string) bool {
	return !slices.ContainsFunc(things, func(thing string) bool { return !slices.Contains(allowed, thing) })
}

// world is an account drawn at random: each of the file's tokens absent or
// present with rights and policies of any kind, some zones of the file not
// created yet, and tokens the file does not name.
func world(rng *rand.Rand) (*account, *zones.Config) {
	all := []string{"one.example", "two.example", "three.example", "other.example"}

	var held []string

	for _, domain := range all {
		if rng.IntN(4) > 0 {
			held = append(held, domain)
		}
	}

	acct := newAccount(held...)
	cfg := &zones.Config{Zones: []zones.Zone{{Name: "one.example"}, {Name: "two.example"}, {Name: "three.example"}}}

	policies := func() []desec.Policy {
		if rng.IntN(3) == 0 {
			return nil
		}

		out := []desec.Policy{{PermWrite: rng.IntN(2) == 0}}

		for _, domain := range held {
			if rng.IntN(2) == 0 {
				out = append(out, desec.Policy{Domain: &domain, PermWrite: rng.IntN(3) > 0})
			}
		}

		// Narrower ones, under a zone's or under the default one.
		if len(held) > 0 && rng.IntN(4) == 0 {
			out = append(out, desec.Policy{Domain: &held[0], Type: new("TXT"), PermWrite: rng.IntN(2) == 0})
		}

		if len(held) > 0 && rng.IntN(4) == 0 {
			out = append(out, desec.Policy{
				Domain: &held[len(held)-1], Subname: new("www"), PermWrite: rng.IntN(2) == 0,
			})
		}

		if rng.IntN(6) == 0 {
			out = append(out, desec.Policy{Type: new("TXT"), PermWrite: rng.IntN(2) == 0})
		}

		return out
	}

	token := func(name string) {
		acct.add(desec.Token{
			Name: name, PermCreateDomain: rng.IntN(2) == 0, PermDeleteDomain: rng.IntN(3) == 0,
			AutoPolicy: rng.IntN(4) == 0, PermManageTokens: rng.IntN(12) == 0,
		}, policies()...)
	}

	for _, r := range []struct {
		name string
		into *string
	}{{"infra-plan", &cfg.Tokens.Plan}, {"infra-apply", &cfg.Tokens.Apply}, {"infra-create", &cfg.Tokens.Create}} {
		switch rng.IntN(5) {
		case 0: // not named in the file, and in the account: not this file's
			token(r.name)
		case 1: // named, and not in the account: to create
			*r.into = r.name
		default:
			*r.into = r.name
			token(r.name)
		}
	}

	if !cfg.Tokens.Declared() {
		cfg.Tokens.Plan = "infra-plan"
	}

	token("another-file's-apply")
	token("a-hand's")

	return acct, cfg
}

// Whatever the account holds, a plan that is not refused applies in one run
// to this: each of the file's tokens has its role's rights and none other,
// the apply token writes the file's zones that exist and nothing else, the
// others write nothing, every token the file does not name is untouched, and
// the next plan has nothing to do. On the way there, after each write, what
// a token that was in the account can do is within what it could do before,
// or within what it is to do after: a run that stops anywhere leaves none
// wider than both. A token the run creates is the exception, between its
// creation and its default policy. A refused plan writes nothing.
func TestAnyAccountConvergesOrIsRefused(t *testing.T) {
	t.Parallel()

	applied, refused, states := 0, 0, 0

	for seed := range 200 {
		rng := rand.New(rand.NewPCG(uint64(seed), 7))
		acct, cfg := world(rng)
		prune := rng.IntN(2) == 0

		named := []string{cfg.Tokens.Plan, cfg.Tokens.Apply, cfg.Tokens.Create}
		before := map[string][2]any{}

		for _, token := range acct.tokens {
			if !slices.Contains(named, token.Name) {
				before[token.Name] = [2]any{token, slices.Clone(acct.policies[token.ID])}
			}
		}

		could := acct.can()
		m := acct.manager(t)

		plan, err := m.Plan(t.Context(), cfg, prune)
		if err != nil {
			t.Fatalf("seed %d: Plan: %v", seed, err)
		}

		err = m.Apply(t.Context(), plan, t.TempDir())

		if plan.Refused() != nil {
			refused++

			if !errors.Is(err, tokens.ErrRefused) || len(acct.writes) != 0 {
				t.Fatalf("seed %d: a refused plan: Apply = %v, writes %v\n%s", seed, err, acct.writes, text(plan))
			}

			continue
		}

		applied++

		if err != nil {
			t.Fatalf("seed %d: Apply: %v\n%s", seed, err, text(plan))
		}

		for role, name := range map[string]string{
			tokens.RolePlan: cfg.Tokens.Plan, tokens.RoleApply: cfg.Tokens.Apply, tokens.RoleCreate: cfg.Tokens.Create,
		} {
			if name == "" {
				continue
			}

			token, policies := acct.token(name)
			if token.PermCreateDomain != (role == tokens.RoleCreate) || token.PermDeleteDomain || token.AutoPolicy ||
				token.PermManageTokens {
				t.Errorf("seed %d: %s has rights %+v", seed, name, token)
			}

			want := []string{}

			if role == tokens.RoleApply {
				for i := range cfg.Zones {
					if slices.Contains(acct.domains, cfg.Zones[i].Name) {
						want = append(want, "zone "+cfg.Zones[i].Name)
					}
				}

				slices.Sort(want)
			}

			if !slices.Equal(granted(policies), want) || len(policies) != len(want)+1 {
				t.Errorf("seed %d: %s has policies %v, write on %v, want write on %v alone and the default",
					seed, name, scopes(policies), granted(policies), want)
			}
		}

		is := acct.can()

		for step, state := range acct.trail {
			for id, can := range state {
				was, held := could[id]
				if held && !within(can, was) && !within(can, is[id]) {
					t.Errorf("seed %d: after %q, token %s can\n%v\nwhich is wider than what it could:\n%v\n"+
						"and than what it is to:\n%v\n%s", seed, acct.writes[step], id, can, was, is[id], text(plan))
				}
			}

			states += len(state)
		}

		for _, token := range acct.tokens {
			was, kept := before[token.Name]
			if !slices.Contains(named, token.Name) && (!kept || !reflect.DeepEqual(was[0], token) ||
				!reflect.DeepEqual(was[1], acct.policies[token.ID])) {
				t.Errorf("seed %d: token %s, which the file does not name, was changed", seed, token.Name)
			}
		}

		again, err := m.Plan(t.Context(), cfg, prune)
		if err != nil {
			t.Fatalf("seed %d: the second plan: %v", seed, err)
		}

		if !again.Empty() || again.Refused() != nil {
			t.Fatalf("seed %d: the second plan is not empty:\n%s", seed, text(again))
		}
	}

	// Both ends are walked: a generator that only ever made one would
	// prove nothing of the other.
	if applied < 40 || refused < 40 || states < 1000 {
		t.Fatalf("%d worlds applied, %d refused, %d states looked at: the generator has drifted to one side",
			applied, refused, states)
	}
}
