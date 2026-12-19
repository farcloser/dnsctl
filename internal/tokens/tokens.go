// Package tokens gives the deSEC tokens a zones file names the rights its
// zones imply, and no other. The file names one token a role; what a role
// may do is not in the file, it follows from the zones:
//
//   - plan reads, and writes nothing: a default policy that denies write;
//   - apply writes the record sets of the file's zones: the same default
//     policy, and a policy that grants write on each zone;
//   - create creates a zone and writes nothing: the right to create
//     domains, and the default policy that denies write.
//
// None may delete a domain or manage tokens. Plan reads the account and
// lists every difference; Apply makes the changes. Only the tokens the file
// names are looked at: there is no file of every zone, so a token another
// file names is not this one's to judge, and none is ever deleted.
//
// Two things are refused, and nothing applied, rather than guessed at. A
// policy the file does not imply on one of its tokens (write on a zone
// that is not in it, a policy on one name or one type) is a right given by
// hand or by another file: Prune removes it, and nothing else does. And a
// token named for a role that may manage tokens is the account's root
// under a role's name: taking the right away could be this very run
// locking itself out, so it is a hand's to do.
//
// deSEC lets a policy name only a zone the account holds. A zone the file
// declares and deSEC does not have yet gets its policy on the run after
// the apply that creates it, and the plan says so.
//
// Apply tightens a token before it widens it: stopped between two requests,
// a token is within what it could do before or within what it is to do
// after. The order that takes is deSEC's to dictate, and applyPolicies has
// it.
package tokens

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mycophonic/primordium/fault"
	"go.farcloser.world/fragglerock"
	"go.farcloser.world/fragglerock/desec"

	"github.com/farcloser/dnsctl/internal/zones"
)

// The roles, in the order they are planned and printed.
const (
	RolePlan   = "plan"
	RoleApply  = "apply"
	RoleCreate = "create"
)

// secretMode is the mode of a file a new token's secret is written to.
const secretMode = 0o600

// ErrRefused is a plan Apply will not make.
var ErrRefused = fault.ErrMissingRequirements

// Plan is every change one apply would make, token by token.
type Plan struct {
	Tokens []TokenPlan
	// Unjudged is how many tokens the account holds that the file does
	// not name. They are counted and not looked at.
	Unjudged int
}

// Right is one of a token's rights that differs from its role's.
type Right struct {
	Name string
	Want bool
}

// TokenPlan is the changes for one token.
type TokenPlan struct {
	Role string
	Name string
	// ID is the token's, empty for one to create.
	ID string
	// Create is a token the account does not hold yet.
	Create bool
	// Rights are the token's rights to set, and Spec what they are set to.
	// Kept is the rights it has and keeps, none for a token to create: what
	// it is narrowed to first, a right being given only once its policies
	// are tightened.
	Rights []Right
	Spec   desec.TokenSpec
	Kept   desec.TokenSpec
	// The default policy comes first in ToCreate: deSEC takes no other
	// before it.
	ToCreate []desec.Policy
	ToSet    []desec.Policy
	ToDelete []desec.Policy
	// Pending are the file's zones deSEC does not hold yet: their policy
	// cannot be made before they exist.
	Pending []string
	// Refusal is why Apply will not make this plan, empty when it will.
	Refusal string
}

// Empty reports whether the token needs no change.
func (t *TokenPlan) Empty() bool {
	return !t.Create && len(t.Rights) == 0 && len(t.ToCreate) == 0 && len(t.ToSet) == 0 && len(t.ToDelete) == 0
}

// Empty reports whether nothing would change.
func (p *Plan) Empty() bool {
	for i := range p.Tokens {
		if !p.Tokens[i].Empty() {
			return false
		}
	}

	return true
}

// Refused returns ErrRefused, naming the tokens, when Apply would refuse
// the plan, and nil when it would not.
func (p *Plan) Refused() error {
	var refused []string

	for i := range p.Tokens {
		if p.Tokens[i].Refusal != "" {
			refused = append(refused, p.Tokens[i].Name)
		}
	}

	if len(refused) == 0 {
		return nil
	}

	return fmt.Errorf("%w: token %s", ErrRefused, strings.Join(refused, ", "))
}

// Manager holds the client that may manage tokens.
type Manager struct {
	DeSEC *desec.Admin
}

// role is a token the file names.
type role struct {
	name  string
	token string
}

func declared(cfg *zones.Config) []role {
	var roles []role

	for _, r := range []role{
		{RolePlan, cfg.Tokens.Plan}, {RoleApply, cfg.Tokens.Apply}, {RoleCreate, cfg.Tokens.Create},
	} {
		if r.token != "" {
			roles = append(roles, r)
		}
	}

	return roles
}

// Plan computes the changes for every token the configuration names. With
// prune, a policy the file does not imply is one to delete; without, it
// refuses the token's plan.
func (m *Manager) Plan(ctx context.Context, cfg *zones.Config, prune bool) (*Plan, error) {
	roles := declared(cfg)
	if len(roles) == 0 {
		return nil, fmt.Errorf(
			"%w: the zones file names no token (tokens: plan, apply, create)",
			fault.ErrMissingRequirements,
		)
	}

	held, err := m.DeSEC.Tokens(ctx)

	switch {
	case errors.Is(err, fragglerock.ErrUnauthorized):
		return nil, fmt.Errorf("reading the tokens (the token given must be one that may manage tokens): %w", err)
	case err != nil:
		return nil, fmt.Errorf("reading the tokens: %w", err)
	}

	// The zones a policy can name: the file's, that the account holds.
	var existing, pending []string

	for i := range cfg.Zones {
		has, hasErr := m.DeSEC.HasDomain(ctx, cfg.Zones[i].Name)
		if hasErr != nil {
			return nil, fmt.Errorf("zone %s: %w", cfg.Zones[i].Name, hasErr)
		}

		if has {
			existing = append(existing, cfg.Zones[i].Name)
		} else {
			pending = append(pending, cfg.Zones[i].Name)
		}
	}

	plan := &Plan{}

	for _, token := range held {
		if !slices.ContainsFunc(roles, func(r role) bool { return r.token == token.Name }) {
			plan.Unjudged++
		}
	}

	for _, r := range roles {
		tokenPlan, planErr := m.planToken(ctx, r, held, existing, pending, prune)
		if planErr != nil {
			return nil, fmt.Errorf("token %s: %w", r.token, planErr)
		}

		plan.Tokens = append(plan.Tokens, *tokenPlan)
	}

	return plan, nil
}

// spec is the rights of a role.
func spec(roleName, token string) desec.TokenSpec {
	return desec.TokenSpec{Name: token, PermCreateDomain: roleName == RoleCreate}
}

// wanted is the policies of a role over the zones that exist, the default
// one first.
func wanted(roleName string, existing []string) []desec.Policy {
	policies := []desec.Policy{{}}

	if roleName == RoleApply {
		for _, zone := range existing {
			policies = append(policies, desec.Policy{Domain: &zone, PermWrite: true})
		}
	}

	return policies
}

// rights lists the rights that differ from the specification's, and
// returns the specification less the rights the token does not have yet.
func rights(token desec.Token, want desec.TokenSpec) ([]Right, desec.TokenSpec) {
	var out []Right

	kept := desec.TokenSpec{
		Name:             want.Name,
		PermCreateDomain: want.PermCreateDomain && token.PermCreateDomain,
		PermDeleteDomain: want.PermDeleteDomain && token.PermDeleteDomain,
		AutoPolicy:       want.AutoPolicy && token.AutoPolicy,
	}

	for _, right := range []struct {
		name      string
		has, want bool
	}{
		{"create domains", token.PermCreateDomain, want.PermCreateDomain},
		{"delete domains", token.PermDeleteDomain, want.PermDeleteDomain},
		{"write on a zone it creates (auto policy)", token.AutoPolicy, want.AutoPolicy},
	} {
		if right.has != right.want {
			out = append(out, Right{Name: right.name, Want: right.want})
		}
	}

	return out, kept
}

// diff sorts the policies into those to create, to set and to delete.
func (t *TokenPlan) diff(want, have []desec.Policy) {
	for _, policy := range want {
		held, found := covering(have, policy)

		switch {
		case !found:
			t.ToCreate = append(t.ToCreate, policy)
		case held.PermWrite != policy.PermWrite:
			policy.ID = held.ID
			t.ToSet = append(t.ToSet, policy)
		default:
		}
	}

	for _, policy := range have {
		if !slices.ContainsFunc(want, policy.Covers) {
			t.ToDelete = append(t.ToDelete, policy)
		}
	}
}

// covering returns the policy among those given that covers what the one
// asked for does.
func covering(policies []desec.Policy, policy desec.Policy) (desec.Policy, bool) {
	for _, held := range policies {
		if held.Covers(policy) {
			return held, true
		}
	}

	return desec.Policy{}, false
}

// judge refuses what Apply must not do to the token as it is.
func (t *TokenPlan) judge(token desec.Token, prune bool) {
	switch {
	case token.PermManageTokens:
		t.Refusal = "it may manage tokens, which makes it the account's root under a role's name, " +
			"and it may be the token this run is made with. Take the right away by hand, or name another token"
	case token.IsValid != nil && !*token.IsValid:
		t.Refusal = "deSEC no longer takes it (its maximum age or unused period has passed), and nothing " +
			"sets that back. Delete it by hand and run again to have it created, or name another token"
	case len(t.ToDelete) > 0 && !prune:
		t.Refusal = fmt.Sprintf(
			"it has %s the file does not imply, given by hand or by another file: a token belongs to one "+
				"file. --prune removes them; nothing else does", count(len(t.ToDelete), "policy", "policies"),
		)
	default:
	}
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}

	return fmt.Sprintf("%d %s", n, many)
}

// CheckSecretsDir refuses a directory a secret is not to be written to: one
// in a git repository, where a secret is one `git add` from published. That
// is a work tree, down to its last subdirectory, and a git directory, a bare
// repository's included. What the repository ignores is refused all the
// same: an ignore rule is not the directory's, and the next edit of it or a
// `git add -f` undoes it.
func CheckSecretsDir(dir string) error {
	resolved, err := filepath.Abs(dir)
	if err == nil {
		// A link that leads into a repository is in it.
		resolved, err = filepath.EvalSymlinks(resolved)
	}

	if err != nil {
		return fmt.Errorf("%w: the secrets directory %s: %w", fault.ErrInvalidArgument, dir, err)
	}

	for current := resolved; ; current = filepath.Dir(current) {
		found, err := repository(current)
		if err != nil {
			return fmt.Errorf(
				"the secrets directory %s: whether %s is a git repository cannot be told: %w", dir, current, err,
			)
		}

		if found {
			return fmt.Errorf(
				"%w: the secrets directory %s is in the git repository at %s, where a secret is one "+
					"`git add` from published. Name a directory that is in no repository",
				fault.ErrInvalidArgument, dir, current,
			)
		}

		if filepath.Dir(current) == current {
			return nil
		}
	}
}

// repository reports whether dir is the top of a git work tree or a git
// directory. A work tree's top holds a .git: a directory, or the file a
// linked work tree and a submodule have, and a .git that is neither counts
// too. A git directory, which has no .git, is known by what git itself asks
// of one.
func repository(dir string) (bool, error) {
	if found, err := holds(dir, ".git"); found || err != nil {
		return found, err
	}

	for _, name := range []string{"HEAD", "objects", "refs"} {
		if found, err := holds(dir, name); !found || err != nil {
			return false, err
		}
	}

	return true, nil
}

// holds reports whether dir has an entry of that name. One that cannot be
// looked for is an error, never an absence.
func holds(dir, name string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, name))
	if err == nil {
		return true, nil
	}

	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	return false, fmt.Errorf("%w: %w", fault.ErrReadFailure, err)
}

// Apply makes every change in the plan, and creates the tokens the account
// lacks, each one's secret written to a file of its own in secretsDir: deSEC
// returns a secret once, and it is printed nowhere. A refused plan is not
// applied, and neither is one that would create a token with nowhere to put
// its secret, nor any plan given a directory CheckSecretsDir refuses.
func (m *Manager) Apply(ctx context.Context, plan *Plan, secretsDir string) error {
	if err := plan.Refused(); err != nil {
		return err
	}

	if secretsDir != "" {
		if err := CheckSecretsDir(secretsDir); err != nil {
			return err
		}
	}

	for i := range plan.Tokens {
		if plan.Tokens[i].Create && secretsDir == "" {
			return fmt.Errorf(
				"%w: token %s would be created, and no directory is given to put its secret in (--secrets-dir)",
				fault.ErrMissingRequirements, plan.Tokens[i].Name,
			)
		}
	}

	for i := range plan.Tokens {
		if err := m.applyToken(ctx, &plan.Tokens[i], secretsDir); err != nil {
			return fmt.Errorf("token %s: %w", plan.Tokens[i].Name, err)
		}
	}

	return nil
}

func (m *Manager) planToken(
	ctx context.Context, declared role, held []desec.Token, existing, pending []string, prune bool,
) (*TokenPlan, error) {
	tokenPlan := &TokenPlan{
		Role: declared.name, Name: declared.token,
		Spec: spec(declared.name, declared.token), Kept: desec.TokenSpec{Name: declared.token},
	}
	want := wanted(declared.name, existing)

	if declared.name == RoleApply {
		tokenPlan.Pending = pending
	}

	var matches []desec.Token

	for _, token := range held {
		if token.Name == declared.token {
			matches = append(matches, token)
		}
	}

	switch len(matches) {
	case 0:
		tokenPlan.Create = true
		tokenPlan.ToCreate = want

		return tokenPlan, nil
	case 1:
	default:
		ids := make([]string, 0, len(matches))
		for _, token := range matches {
			ids = append(ids, token.ID)
		}

		// A name is a label at deSEC, and nothing keeps it to one token.
		tokenPlan.Refusal = fmt.Sprintf(
			"the account holds %d tokens of that name (ids %s), and nothing says which the file means. "+
				"Rename or delete all but one", len(matches), strings.Join(ids, ", "),
		)

		return tokenPlan, nil
	}

	token := matches[0]
	tokenPlan.ID = token.ID

	policies, err := m.DeSEC.Policies(ctx, token.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the policies: %w", err)
	}

	tokenPlan.Rights, tokenPlan.Kept = rights(token, tokenPlan.Spec)
	tokenPlan.diff(want, policies)
	tokenPlan.judge(token, prune)

	return tokenPlan, nil
}

// applyToken tightens before it widens, so that a run that stops between
// two writes leaves the token no wider than both what it was and what it is
// to be: rights taken away, policies tightened, policies widened, rights
// given. A token to create is the one exception deSEC leaves no way around:
// it is made with no right, and writes anywhere until its default policy is
// there, the request after. Its secret is in the file by then, and nowhere
// else.
func (m *Manager) applyToken(ctx context.Context, tokenPlan *TokenPlan, secretsDir string) error {
	tokenID := tokenPlan.ID
	takes := slices.ContainsFunc(tokenPlan.Rights, func(right Right) bool { return !right.Want })

	switch {
	case tokenPlan.Create:
		created, err := m.create(ctx, tokenPlan, secretsDir)
		if err != nil {
			return err
		}

		tokenID = created
	case takes:
		if err := m.DeSEC.SetTokenRights(ctx, tokenID, tokenPlan.Kept); err != nil {
			return fmt.Errorf("taking its rights away: %w", err)
		}
	default:
	}

	if err := m.applyPolicies(ctx, tokenID, tokenPlan); err != nil {
		return err
	}

	if tokenPlan.Spec != tokenPlan.Kept {
		if err := m.DeSEC.SetTokenRights(ctx, tokenID, tokenPlan.Spec); err != nil {
			return fmt.Errorf("giving it its rights: %w", err)
		}
	}

	return nil
}

// applyPolicies makes the policies' changes in the one order that never
// widens the token on the way. deSEC answers for a record set with the
// policy that names the most of it, so removing a policy hands what it
// covered to a broader one: a policy that denies is removed only once every
// broader one that grants and is not to stay is set to deny or removed.
func (m *Manager) applyPolicies(ctx context.Context, tokenID string, tokenPlan *TokenPlan) error {
	set := func(policy desec.Policy) error {
		return m.DeSEC.SetPolicyWrite(ctx, tokenID, policy.ID, policy.PermWrite)
	}
	remove := func(policy desec.Policy) error { return m.DeSEC.DeletePolicy(ctx, tokenID, policy.ID) }
	create := func(policy desec.Policy) error { return m.DeSEC.CreatePolicy(ctx, tokenID, policy) }

	for _, step := range []struct {
		doing    string
		does     func(desec.Policy) error
		policies []desec.Policy
		grants   bool
	}{
		{"setting", set, tokenPlan.ToSet, false},
		{"removing", remove, tokenPlan.ToDelete, true},
		{"removing", remove, tokenPlan.ToDelete, false},
		{"setting", set, tokenPlan.ToSet, true},
		// The default policy is the one to create that denies, and deSEC
		// takes no other before it.
		{"creating", create, tokenPlan.ToCreate, false},
		{"creating", create, tokenPlan.ToCreate, true},
	} {
		for _, policy := range step.policies {
			if policy.PermWrite != step.grants {
				continue
			}

			if err := step.does(policy); err != nil {
				return fmt.Errorf("%s the policy on %s: %w", step.doing, Scope(policy), err)
			}
		}
	}

	return nil
}

// SecretFile is the name of the file a role's new token is written to.
func SecretFile(roleName string) string {
	return "desec-" + roleName + ".token"
}

// create makes the token, with no right, and writes its secret. The file
// is made first, and only if nothing is there: a token whose secret could
// not be kept is a token nobody can use, and a secret written over another
// is one lost.
func (m *Manager) create(ctx context.Context, tokenPlan *TokenPlan, secretsDir string) (string, error) {
	path := filepath.Join(secretsDir, SecretFile(tokenPlan.Role))

	file, err := os.OpenFile(
		path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		secretMode,
	) // #nosec G304 -- the operator's own directory
	if err != nil {
		return "", fmt.Errorf("%w: the file for its secret: %w", fault.ErrWriteFailure, err)
	}

	token, err := m.DeSEC.CreateToken(ctx, tokenPlan.Kept)
	if err != nil {
		// The file holds no secret, and would only be in the way of the
		// next run. It is closed first: Windows removes no open file.
		return "", errors.Join(m.lost(ctx, tokenPlan.Name, err), file.Close(), os.Remove(path))
	}

	_, err = file.WriteString(token.Secret + "\n")
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		// What the file holds is no secret anybody can use, and it would
		// stop the run that follows the token's deletion.
		return "", errors.Join(fmt.Errorf(
			"%w: token %s is created and its secret could not be written to %s: nobody holds it. Delete the "+
				"token at deSEC and run again: %w", fault.ErrWriteFailure, token.ID, path, err,
		), os.Remove(path))
	}

	return token.ID, nil
}

// lost says what a creation that failed left behind. The request is not
// one to make again, and an error does not say that deSEC made nothing: the
// answer may be what was lost, and with it the secret, which deSEC gives
// once. So the account is read again. A token of the name, where the plan
// saw none, is one nobody holds the secret of, and the next run would take
// it for the role's and give it its rights: it is named, for a hand to
// delete. None is ever deleted here, this one included: the name is all
// that says it is this run's.
func (m *Manager) lost(ctx context.Context, name string, cause error) error {
	held, err := m.DeSEC.Tokens(ctx)
	if err != nil {
		return fmt.Errorf(
			"creating it: %w; and whether deSEC made it all the same could not be read (%w). Look in the account "+
				"for a token of that name: nobody holds its secret. Delete it before running again", cause, err,
		)
	}

	var ids []string

	for _, token := range held {
		if token.Name == name {
			ids = append(ids, token.ID)
		}
	}

	if len(ids) == 0 {
		return fmt.Errorf("creating it, and deSEC made nothing: %w", cause)
	}

	return fmt.Errorf(
		"%w: deSEC made it (id %s) and its answer, which alone carries the secret, did not arrive: nobody holds "+
			"it. Delete that token at deSEC and run again: %w",
		fault.ErrUnacceptableResponse, strings.Join(ids, ", "), cause,
	)
}

// Scope says what a policy covers.
func Scope(policy desec.Policy) string {
	if policy.IsDefault() {
		return "everything else (the default policy)"
	}

	var parts []string

	if policy.Domain != nil {
		parts = append(parts, "zone "+*policy.Domain)
	}

	if policy.Subname != nil {
		parts = append(parts, fmt.Sprintf("name %q", *policy.Subname))
	}

	if policy.Type != nil {
		parts = append(parts, "type "+*policy.Type)
	}

	return strings.Join(parts, ", ")
}

func write(allowed bool) string {
	if allowed {
		return "write"
	}

	return "no write"
}

// Write prints the plan: a token, its changes under it (`+` given or made,
// `-` taken away, `=` what waits, `!` why it is refused), and how many
// tokens of the account were not looked at.
func (p *Plan) Write(out io.Writer) {
	for i := range p.Tokens {
		p.Tokens[i].write(out)
	}

	if p.Unjudged > 0 {
		fmt.Fprintf(out, "%s in the account not named in the file: not looked at.\n",
			count(p.Unjudged, "token", "tokens"))
	}

	if p.Empty() {
		fmt.Fprintln(out, "No changes.")
	}
}

func (t *TokenPlan) write(out io.Writer) {
	if t.Empty() && t.Refusal == "" && len(t.Pending) == 0 {
		return
	}

	fmt.Fprintf(out, "token %s, for %s\n", t.Name, t.Role)

	if t.Create {
		fmt.Fprintf(out, "  + the token itself, its secret written to %s\n", SecretFile(t.Role))

		if t.Spec.PermCreateDomain {
			fmt.Fprintln(out, "  + right: create domains")
		}
	}

	for _, right := range t.Rights {
		mark := "-"
		if right.Want {
			mark = "+"
		}

		fmt.Fprintf(out, "  %s right: %s\n", mark, right.Name)
	}

	for _, policy := range t.ToDelete {
		fmt.Fprintf(out, "  - policy: %s on %s\n", write(policy.PermWrite), Scope(policy))
	}

	for _, policy := range t.ToSet {
		fmt.Fprintf(
			out,
			"  ~ policy: %s on %s, was %s\n",
			write(policy.PermWrite),
			Scope(policy),
			write(!policy.PermWrite),
		)
	}

	for _, policy := range t.ToCreate {
		fmt.Fprintf(out, "  + policy: %s on %s\n", write(policy.PermWrite), Scope(policy))
	}

	for _, zone := range t.Pending {
		fmt.Fprintf(out, "  = policy: write on zone %s waits for the zone: deSEC does not hold it yet, and a policy "+
			"can name only a zone that exists. Run this again after the apply that creates it\n", zone)
	}

	if t.Refusal != "" {
		fmt.Fprintf(out, "  ! refused: %s\n", t.Refusal)
	}
}
