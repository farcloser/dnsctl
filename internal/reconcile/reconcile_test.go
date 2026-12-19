package reconcile_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mycophonic/primordium/fault"
	"go.farcloser.world/fragglerock/desec"
	"go.farcloser.world/fragglerock/gandi"

	"github.com/farcloser/dnsctl/internal/reconcile"
	"github.com/farcloser/dnsctl/internal/zones"
)

// fakeServices is a deSEC and a Gandi, enough of each for the reconciler:
// one zone, its record sets and keys, the delegation and the published
// keys. Every write is recorded in the order it arrived.
type fakeServices struct {
	mu          sync.Mutex
	domains     map[string]desec.Domain
	rrsets      map[string][]desec.RRset
	nameservers map[string][]string
	published   map[string][]gandi.Key
	nextKeyID   int
	writes      []string
}

// The tokens the fakes answer to: deSEC creates a zone for the creation
// token alone and does the rest for the routine one alone.
const (
	routineToken   = "routine"
	creationToken  = "creation"
	registrarToken = "registrar"
)

func newFake() *fakeServices {
	return &fakeServices{
		domains:     map[string]desec.Domain{},
		rrsets:      map[string][]desec.RRset{},
		nameservers: map[string][]string{},
		published:   map[string][]gandi.Key{},
		nextKeyID:   100,
	}
}

func (f *fakeServices) desecHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")

	// A call is answered to the token that may make it, and to no other.
	may := "Token " + routineToken
	if r.Method == http.MethodPost && path == "domains/" {
		may = "Token " + creationToken
	}

	if r.Header.Get("Authorization") != may {
		http.Error(w, "not this token's to do", http.StatusForbidden)

		return
	}

	switch {
	case r.Method == http.MethodPost && path == "domains/":
		var body struct {
			Name string `json:"name"`
		}

		_ = json.NewDecoder(r.Body).Decode(&body)
		d := desec.Domain{Name: body.Name, Keys: []desec.Key{{DNSKey: "257 3 13 NEWKEY", Flags: 257, Managed: true}}}
		f.domains[body.Name] = d
		f.writes = append(f.writes, "desec create "+body.Name)

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(d)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "domains/") && strings.HasSuffix(path, "/rrsets/"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "domains/"), "/rrsets/")
		_ = json.NewEncoder(w).Encode(f.rrsets[name])
	case r.Method == http.MethodPut && strings.HasSuffix(path, "/rrsets/"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "domains/"), "/rrsets/")

		var sets []desec.RRset

		_ = json.NewDecoder(r.Body).Decode(&sets)

		for _, s := range sets {
			f.rrsets[name] = slices.DeleteFunc(f.rrsets[name], func(h desec.RRset) bool {
				return h.Subname == s.Subname && h.Type == s.Type
			})

			if len(s.Records) > 0 {
				f.rrsets[name] = append(f.rrsets[name], s)
			}
		}

		f.writes = append(f.writes, "desec rrsets "+name)
		_, _ = io.WriteString(w, "[]")
	case r.Method == http.MethodGet && strings.HasPrefix(path, "domains/"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "domains/"), "/")

		d, ok := f.domains[name]
		if !ok {
			http.Error(w, "no", http.StatusNotFound)

			return
		}

		_ = json.NewEncoder(w).Encode(d)
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

func (f *fakeServices) gandiHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	path := strings.TrimPrefix(r.URL.Path, "/v5/domain/domains/")
	name, rest, _ := strings.Cut(path, "/")

	if r.Header.Get("Authorization") != "Bearer "+registrarToken {
		http.Error(w, "not this token's to do", http.StatusForbidden)

		return
	}

	switch {
	case r.Method == http.MethodGet && rest == "nameservers":
		_ = json.NewEncoder(w).Encode(f.nameservers[name])
	case r.Method == http.MethodPut && rest == "nameservers":
		var body struct {
			Nameservers []string `json:"nameservers"`
		}

		_ = json.NewDecoder(r.Body).Decode(&body)
		f.nameservers[name] = body.Nameservers
		f.writes = append(f.writes, "gandi nameservers "+name)

		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodGet && rest == "dnskeys":
		keys := f.published[name]
		if keys == nil {
			keys = []gandi.Key{}
		}

		_ = json.NewEncoder(w).Encode(keys)
	case r.Method == http.MethodPost && rest == "dnskeys":
		var spec gandi.KeySpec

		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.nextKeyID++
		f.published[name] = append(
			f.published[name],
			gandi.Key{ID: f.nextKeyID, Algorithm: spec.Algorithm, Type: spec.Type, PublicKey: spec.PublicKey},
		)
		f.writes = append(f.writes, "gandi create key "+name)

		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodDelete && strings.HasPrefix(rest, "dnskeys/"):
		id := strings.TrimPrefix(rest, "dnskeys/")
		f.published[name] = slices.DeleteFunc(f.published[name], func(k gandi.Key) bool {
			return id == strconv.Itoa(k.ID)
		})
		f.writes = append(f.writes, "gandi delete key "+name+" "+id)

		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

func reconciler(t *testing.T, f *fakeServices) *reconcile.Reconciler {
	t.Helper()

	return reconcilerWith(t, f, creationToken)
}

// reconcilerWith is a reconciler on the fakes, with the creation token
// given, or without one when it is empty.
func reconcilerWith(t *testing.T, f *fakeServices, create string) *reconcile.Reconciler {
	t.Helper()

	ds := httptest.NewTLSServer(http.HandlerFunc(f.desecHandler))
	gs := httptest.NewTLSServer(http.HandlerFunc(f.gandiHandler))

	t.Cleanup(ds.Close)
	t.Cleanup(gs.Close)

	var (
		rec = &reconcile.Reconciler{}
		err error
	)

	if rec.Zones, err = desec.NewReader(ds.Client(), ds.URL+"/api/v1/", routineToken); err != nil {
		t.Fatal(err)
	}

	if rec.Records, err = desec.NewWriter(ds.Client(), ds.URL+"/api/v1/", routineToken); err != nil {
		t.Fatal(err)
	}

	if create != "" {
		if rec.Creation, err = desec.NewWriter(ds.Client(), ds.URL+"/api/v1/", create); err != nil {
			t.Fatal(err)
		}
	}

	if rec.Registry, err = gandi.NewReader(gs.Client(), gs.URL+"/v5/domain/", registrarToken); err != nil {
		t.Fatal(err)
	}

	if rec.Registrar, err = gandi.NewWriter(gs.Client(), gs.URL+"/v5/domain/", registrarToken); err != nil {
		t.Fatal(err)
	}

	return rec
}

func config() *zones.Config {
	return &zones.Config{Zones: []zones.Zone{{
		Name:      "example.org",
		Registrar: zones.RegistrarGandi,
		Records: []zones.RRset{
			{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
		},
	}}}
}

// A new domain, delegated to its registrar's default nameservers and never
// signed: created and delegated at phase delegated, signed by the apply
// that follows the phase's removal. With no phase the two would be one
// run, and that plan is refused.
func TestNewZoneIsCreatedAndDelegatedThenSigned(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.nameservers["example.org"] = []string{"ns-1.gandi.net"}
	r := reconciler(t, f)

	plan, text := planText(t, r, config())
	if !errors.Is(plan.Refused(), reconcile.ErrRefused) ||
		!strings.Contains(
			text,
			"! refused: the delegation would move to deSEC and deSEC's key be published in one run",
		) {
		t.Fatalf("a new zone with no phase: Refused = %v\n%s", plan.Refused(), text)
	}

	if err := r.Apply(t.Context(), plan); !errors.Is(err, reconcile.ErrRefused) || len(f.writes) != 0 {
		t.Fatalf("Apply = %v, writes %v", err, f.writes)
	}

	plan, text = planText(t, r, held(zones.PhaseDelegated))

	zp := plan.Zones[0]
	if !zp.CreateDomain || zp.KeysPending || !zp.Held.KeysPending || zp.Nameservers == nil || len(zp.RRsets) != 1 {
		t.Fatalf("unexpected zone plan: %+v", zp)
	}

	for _, want := range []string{"create zone", "www CNAME", "~ delegation", "= DNSSEC keys: deSEC's are known once the zone exists"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan text lacks %q:\n%s", want, text)
		}
	}

	if applyErr := r.Apply(t.Context(), plan); applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}

	want := []string{"desec create example.org", "desec rrsets example.org", "gandi nameservers example.org"}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}

	plan, text = planText(t, r, config())
	if plan.Refused() != nil {
		t.Fatalf("the delegation moved, the key alone is refused: %v\n%s", plan.Refused(), text)
	}

	if applyErr := r.Apply(t.Context(), plan); applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}

	if want = append(want, "gandi create key example.org"); !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}

	if len(f.published["example.org"]) != 1 || f.published["example.org"][0].PublicKey != "NEWKEY" ||
		f.published["example.org"][0].Algorithm != 13 {
		t.Fatalf("published keys = %+v", f.published["example.org"])
	}

	if again, after := planText(t, r, config()); !again.Empty() {
		t.Fatalf("the last plan should be empty:\n%s", after)
	}
}

// A zone deSEC does not hold, its delegation already deSEC's: nothing
// moves, so it is created and signed in one run.
func TestNewZoneAlreadyDelegatedIsCreatedAndSignedInOneApply(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.nameservers["example.org"] = reconcile.Nameservers()
	r := reconciler(t, f)

	plan, text := planText(t, r, config())
	if !plan.Zones[0].KeysPending || !strings.Contains(text, "known once the zone exists; plan again after apply") {
		t.Fatalf("unexpected plan:\n%s", text)
	}

	if err := r.Apply(t.Context(), plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := []string{"desec create example.org", "desec rrsets example.org", "gandi create key example.org"}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

func TestExistingZoneConvergesAndDropsUndeclaredSets(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
		{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
		{DNSKey: "256 3 13 ZSK", Flags: 256, Managed: true},
	}}
	f.rrsets["example.org"] = []desec.RRset{
		{Subname: "", Type: "NS", TTL: 3600, Records: []string{"ns1.desec.io.", "ns2.desec.org."}},
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"old.pages.dev."}},
		{Subname: "stale", Type: "A", TTL: 3600, Records: []string{"192.0.2.1"}},
	}
	f.nameservers["example.org"] = []string{"ns2.desec.org", "ns1.desec.io"}
	f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: "ksk", PublicKey: "OLDKEY"}}
	r := reconciler(t, f)

	plan, err := r.Plan(t.Context(), config())
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	zp := plan.Zones[0]

	if zp.CreateDomain || zp.KeysPending {
		t.Fatalf("zone exists; plan = %+v", zp)
	}

	if zp.Nameservers != nil {
		t.Fatalf("delegation already right in a different order; plan wants %v", zp.Nameservers)
	}

	keys := func(sets []desec.RRset) []string {
		out := make([]string, 0, len(sets))
		for _, s := range sets {
			out = append(out, s.Subname+"/"+s.Type+"="+strings.Join(s.Records, ","))
		}

		return out
	}

	if got, want := keys(zp.RRsets), []string{"stale/A=", "www/CNAME=site.pages.dev."}; !slices.Equal(got, want) {
		t.Fatalf("rrsets = %v, want %v (apex NS untouched, stale deleted, www replaced)", got, want)
	}

	if len(zp.KeysToCreate) != 1 || zp.KeysToCreate[0].PublicKey != "KEY1" || len(zp.KeysToDelete) != 1 ||
		zp.KeysToDelete[0].ID != 5 {
		t.Fatalf("keys: create %+v delete %+v (the ZSK must not be delegated)", zp.KeysToCreate, zp.KeysToDelete)
	}

	if applyErr := r.Apply(t.Context(), plan); applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}

	want := []string{"desec rrsets example.org", "gandi create key example.org", "gandi delete key example.org 5"}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}

	plan, err = r.Plan(t.Context(), config())
	if err != nil || !plan.Empty() {
		t.Fatalf("second plan: err=%v empty=%v", err, plan != nil && plan.Empty())
	}
}

func TestMissingZoneWithoutCreationTokenPlansAndRefusesToApply(t *testing.T) {
	t.Parallel()

	// The existing zone comes first and has a record set to write: the
	// refusal must come before it, not at the missing zone's turn.
	f := newFake()
	f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
		{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
	}}
	f.rrsets["example.org"] = []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"old.pages.dev."}},
	}
	f.nameservers["example.org"] = reconcile.Nameservers()
	f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: "ksk", PublicKey: "KEY1"}}
	f.nameservers["new.example"] = []string{"ns-1.gandi.net"}

	r := reconcilerWith(t, f, "")

	// Held at phase delegated, as a new domain is: with no phase its plan
	// would be refused for the delegation and the key in one run, and this
	// is the other refusal.
	cfg := config()
	cfg.Zones = append(cfg.Zones, zones.Zone{
		Name:      "new.example",
		Registrar: zones.RegistrarGandi,
		Phase:     zones.PhaseDelegated,
		Records: []zones.RRset{
			{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
		},
	})

	plan, err := r.Plan(t.Context(), cfg)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	if len(plan.Zones) != 2 || plan.Zones[0].CreateDomain || len(plan.Zones[0].RRsets) == 0 ||
		!plan.Zones[1].CreateDomain {
		t.Fatalf("plan = %+v, want a write to the first zone and the second's creation", plan.Zones)
	}

	if plan.Refused() != nil {
		t.Fatalf("the plan itself is not refused: %v", plan.Refused())
	}

	err = r.Apply(t.Context(), plan)
	if err == nil || !errors.Is(err, fault.ErrMissingRequirements) ||
		!strings.Contains(err.Error(), "no deSEC creation token") {
		t.Fatalf("apply err = %v, want ErrMissingRequirements for the creation token", err)
	}

	if len(f.writes) != 0 {
		t.Fatalf("nothing may be written, wrote %v", f.writes)
	}
}

// signedElsewhere is a zone deSEC does not hold yet, delegated to another
// provider that signs it: the registrar publishes that provider's key.
func signedElsewhere() *fakeServices {
	f := newFake()
	f.nameservers["example.org"] = []string{"ns-1.gandi.net", "ns-2.gandi.net"}
	f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "THEIRKEY"}}

	return f
}

func held(phase string) *zones.Config {
	cfg := config()
	cfg.Zones[0].Phase = phase

	return cfg
}

func planText(t *testing.T, r *reconcile.Reconciler, cfg *zones.Config) (*reconcile.Plan, string) {
	t.Helper()

	plan, err := r.Plan(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Plan at phase %q: %v", cfg.Zones[0].Phase, err)
	}

	var out strings.Builder

	plan.Write(&out)

	return plan, out.String()
}

// The move of a zone signed elsewhere, phase by phase: each apply takes its
// own step and no other, the plan says what the phase holds back, and a
// phase with its step taken changes nothing while still saying what it
// holds.
func TestSignedZoneMovesPhaseByPhase(t *testing.T) {
	t.Parallel()

	f := signedElsewhere()
	r := reconciler(t, f)

	steps := []struct {
		phase  string
		writes []string
		says   []string
		after  []string
	}{
		{
			phase:  zones.PhaseStaged,
			writes: []string{"desec create example.org", "desec rrsets example.org"},
			says: []string{
				"zone example.org, held at phase staged",
				"+ create zone at deSEC",
				"= DNSSEC key at registrar: id 5 alg 13 ksk stays; phase unsigned withdraws it",
				"= delegation at registrar: stays ns-1.gandi.net ns-2.gandi.net; phase delegated moves it to ns1.desec.io ns2.desec.org\n",
				"= DNSSEC keys: deSEC's are known once the zone exists; after phase delegated, removing the phase publishes them\n",
			},
			after: []string{
				"= DNSSEC key at registrar: id 5 alg 13 ksk stays; phase unsigned withdraws it",
				"= DNSSEC key at registrar: alg 13 ksk not published; after phase delegated, removing the phase publishes it\n",
			},
		},
		{
			phase:  zones.PhaseUnsigned,
			writes: []string{"gandi delete key example.org 5"},
			says: []string{
				"zone example.org, held at phase unsigned",
				"- DNSSEC key at registrar: id 5 alg 13 ksk",
				"phase delegated moves it to ns1.desec.io ns2.desec.org, once the withdrawn key's DS record has expired",
			},
			after: []string{
				"= delegation at registrar: stays ns-1.gandi.net ns-2.gandi.net; phase delegated moves it",
				"= DNSSEC key at registrar: alg 13 ksk not published; after phase delegated, removing the phase publishes it\n",
			},
		},
		{
			phase:  zones.PhaseDelegated,
			writes: []string{"gandi nameservers example.org"},
			says: []string{
				"zone example.org, held at phase delegated",
				"~ delegation at registrar: ns1.desec.io ns2.desec.org",
				"ksk not published; removing the phase publishes it, once the old delegation has expired from resolvers",
			},
			after: []string{"= DNSSEC key at registrar: alg 13 ksk not published"},
		},
		{
			phase:  "",
			writes: []string{"gandi create key example.org"},
			says:   []string{"zone example.org\n", "+ DNSSEC key at registrar: alg 13 ksk"},
		},
	}

	for _, step := range steps {
		cfg := held(step.phase)

		plan, text := planText(t, r, cfg)
		if plan.Empty() || plan.Refused() != nil {
			t.Fatalf("phase %q: empty=%v refused=%v\n%s", step.phase, plan.Empty(), plan.Refused(), text)
		}

		for _, want := range step.says {
			if !strings.Contains(text, want) {
				t.Errorf("phase %q: the plan lacks %q:\n%s", step.phase, want, text)
			}
		}

		// The keys a held zone cannot know yet are held, not pending: no
		// apply at this phase would publish them.
		if step.phase != "" && (strings.Contains(text, "? DNSSEC keys") || plan.Zones[0].KeysPending) {
			t.Errorf("phase %q: the plan asks to plan again for keys it holds back:\n%s", step.phase, text)
		}

		f.writes = nil

		if err := r.Apply(t.Context(), plan); err != nil {
			t.Fatalf("phase %q: Apply: %v", step.phase, err)
		}

		if !slices.Equal(f.writes, step.writes) {
			t.Fatalf("phase %q: writes = %v, want %v", step.phase, f.writes, step.writes)
		}

		again, text := planText(t, r, cfg)
		if !again.Empty() || !strings.Contains(text, "No changes.") {
			t.Fatalf("phase %q: the plan after its apply is not empty:\n%s", step.phase, text)
		}

		for _, want := range step.after {
			if !strings.Contains(text, want) {
				t.Errorf("phase %q: the plan after its apply lacks %q:\n%s", step.phase, want, text)
			}
		}

		if step.phase == "" && text != "No changes.\n" {
			t.Errorf("a zone that is not held and does not change is printed:\n%s", text)
		}
	}

	if !slices.Equal(f.nameservers["example.org"], reconcile.Nameservers()) || len(f.published["example.org"]) != 1 ||
		f.published["example.org"][0].PublicKey != "NEWKEY" {
		t.Fatalf("the move ends at %v with keys %+v", f.nameservers["example.org"], f.published["example.org"])
	}
}

// The one order that breaks a signed zone, the delegation moved while the
// other signer's key is still published, is refused wherever it would
// happen: with no phase and at phase delegated, the zone at deSEC or not
// yet. Nothing is written, another zone's record sets included.
func TestDelegationIsRefusedWhileAnotherSignersKeyIsPublished(t *testing.T) {
	t.Parallel()

	for _, phase := range []string{"", zones.PhaseDelegated} {
		for _, exists := range []bool{false, true} {
			t.Run(fmt.Sprintf("phase %q, zone at deSEC %v", phase, exists), func(t *testing.T) {
				t.Parallel()

				f := signedElsewhere()
				if exists {
					f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
						{DNSKey: "257 3 13 NEWKEY", Flags: 257, Managed: true},
					}}
				}

				// A second zone, first in the file, with a record set to
				// write and nothing wrong with it.
				f.domains["first.example"] = desec.Domain{Name: "first.example"}
				f.nameservers["first.example"] = reconcile.Nameservers()

				r := reconciler(t, f)

				cfg := held(phase)
				cfg.Zones = append([]zones.Zone{{
					Name:      "first.example",
					Registrar: zones.RegistrarGandi,
					Records:   []zones.RRset{{Subname: "www", Type: "A", TTL: 3600, Records: []string{"192.0.2.1"}}},
				}}, cfg.Zones...)

				plan, text := planText(t, r, cfg)

				if !strings.Contains(
					text,
					"! refused: the delegation would move to deSEC while the registrar publishes",
				) ||
					!strings.Contains(text, "(id 5)") ||
					!strings.Contains(text, "~ www A") {
					t.Errorf("the plan does not say the refusal beside the rest:\n%s", text)
				}

				if plan.Empty() {
					t.Error("a refused plan is not an empty one")
				}

				if err := plan.Refused(); !errors.Is(err, reconcile.ErrRefused) ||
					!strings.Contains(err.Error(), "zone example.org") {
					t.Fatalf("Refused = %v", err)
				}

				if err := r.Apply(t.Context(), plan); !errors.Is(err, reconcile.ErrRefused) {
					t.Fatalf("Apply = %v, want ErrRefused", err)
				}

				if len(f.writes) != 0 {
					t.Fatalf("nothing may be written, wrote %v", f.writes)
				}
			})
		}
	}
}

// A phase carries the steps before it, so one skipped is taken with the
// next: unsigned on a zone deSEC does not hold creates it, writes it and
// withdraws the key, and leaves the delegation alone.
func TestAPhaseCarriesTheStepsBeforeIt(t *testing.T) {
	t.Parallel()

	f := signedElsewhere()
	r := reconciler(t, f)

	plan, _ := planText(t, r, held(zones.PhaseUnsigned))
	if err := r.Apply(t.Context(), plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := []string{"desec create example.org", "desec rrsets example.org", "gandi delete key example.org 5"}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

// A phase never undoes a step: set on a zone that is whole, it changes
// nothing, deSEC's published key and the delegation included.
func TestAPhaseNeverUndoesAStep(t *testing.T) {
	t.Parallel()

	for _, phase := range zones.Phases() {
		f := newFake()
		f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
			{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
		}}
		f.rrsets["example.org"] = []desec.RRset{
			{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
		}
		f.nameservers["example.org"] = reconcile.Nameservers()
		f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "KEY1"}}
		r := reconciler(t, f)

		plan, text := planText(t, r, held(phase))
		if !plan.Empty() || text != "No changes.\n" {
			t.Fatalf("phase %q on a whole zone: %s", phase, text)
		}

		if err := r.Apply(t.Context(), plan); err != nil || len(f.writes) != 0 {
			t.Fatalf("phase %q: Apply = %v, writes %v", phase, err, f.writes)
		}
	}
}

// A zone created with no phase while the registrar still publishes a key,
// the delegation already deSEC's: the stale key goes in the same run, after
// deSEC's is published.
func TestStaleKeyOfANewZoneIsWithdrawnInTheCreatingRun(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.nameservers["example.org"] = reconcile.Nameservers()
	f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "STALE"}}
	r := reconciler(t, f)

	plan, text := planText(t, r, config())
	if err := r.Apply(t.Context(), plan); err != nil {
		t.Fatalf("Apply: %v\n%s", err, text)
	}

	want := []string{
		"desec create example.org",
		"desec rrsets example.org",
		"gandi create key example.org",
		"gandi delete key example.org 5",
	}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}

	if again, after := planText(t, r, config()); !again.Empty() {
		t.Fatalf("the plan after the apply is not empty:\n%s", after)
	}
}

// The same refusal for a zone deSEC already holds, its key known: staged
// and never delegated, with no phase it would be delegated and signed in
// one run.
func TestStagedZoneIsNotDelegatedAndSignedInOneApply(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
		{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
	}}
	f.rrsets["example.org"] = []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
	}
	f.nameservers["example.org"] = []string{"ns-1.gandi.net"}
	r := reconciler(t, f)

	plan, text := planText(t, r, config())
	if !errors.Is(plan.Refused(), reconcile.ErrRefused) || !strings.Contains(text, "be published in one run") {
		t.Fatalf("Refused = %v\n%s", plan.Refused(), text)
	}

	if err := r.Apply(t.Context(), plan); !errors.Is(err, reconcile.ErrRefused) || len(f.writes) != 0 {
		t.Fatalf("Apply = %v, writes %v", err, f.writes)
	}

	for _, phase := range []string{zones.PhaseDelegated, ""} {
		plan, text = planText(t, r, held(phase))
		if err := r.Apply(t.Context(), plan); err != nil {
			t.Fatalf("phase %q: Apply: %v\n%s", phase, err, text)
		}
	}

	want := []string{"gandi nameservers example.org", "gandi create key example.org"}
	if !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

// A delegation that drifted away from a zone that is whole, deSEC's key
// published: nothing waits on anything, and it is set back in one run.
func TestDriftedDelegationOfAWholeZoneIsSetBack(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
		{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
	}}
	f.rrsets["example.org"] = []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
	}
	f.nameservers["example.org"] = []string{"ns-1.gandi.net"}
	f.published["example.org"] = []gandi.Key{{ID: 5, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "KEY1"}}
	r := reconciler(t, f)

	plan, text := planText(t, r, config())
	if err := r.Apply(t.Context(), plan); err != nil {
		t.Fatalf("Apply: %v\n%s", err, text)
	}

	if want := []string{"gandi nameservers example.org"}; !slices.Equal(f.writes, want) {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

// A state the tool never makes and a hand does: deSEC's key added at the
// registrar beside the other signer's, the delegation still elsewhere.
// Withdrawing the other key would leave deSEC's DS alone over a zone
// another provider serves, so every phase that withdraws refuses, and
// says the way out, which is not a phase; staged touches nothing.
func TestOtherSignersKeyIsNotWithdrawnFromBesideDeSECsKey(t *testing.T) {
	t.Parallel()

	for _, phase := range []string{zones.PhaseStaged, zones.PhaseUnsigned, zones.PhaseDelegated, ""} {
		f := signedElsewhere()
		f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
			{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
		}}
		f.published["example.org"] = append(
			f.published["example.org"],
			gandi.Key{ID: 6, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "KEY1"},
		)
		r := reconciler(t, f)

		plan, text := planText(t, r, held(phase))

		if phase == zones.PhaseStaged {
			if err := r.Apply(t.Context(), plan); err != nil {
				t.Fatalf("phase staged: Apply: %v\n%s", err, text)
			}

			if want := []string{"desec rrsets example.org"}; !slices.Equal(f.writes, want) {
				t.Fatalf("phase staged: writes = %v, want %v", f.writes, want)
			}

			continue
		}

		if !errors.Is(plan.Refused(), reconcile.ErrRefused) ||
			!strings.Contains(
				text,
				"! refused: the registrar publishes deSEC's key and a key deSEC does not have (id 5)",
			) ||
			!strings.Contains(text, "Withdraw deSEC's key at the registrar by hand") ||
			strings.Contains(text, "Hold the zone at phase") {
			t.Fatalf("phase %q: Refused = %v\n%s", phase, plan.Refused(), text)
		}

		if err := r.Apply(t.Context(), plan); !errors.Is(err, reconcile.ErrRefused) || len(f.writes) != 0 {
			t.Fatalf("phase %q: Apply = %v, writes %v", phase, err, f.writes)
		}
	}

	// The same two keys over deSEC's own delegation are a zone with a
	// stale key, and it goes.
	f := signedElsewhere()
	f.domains["example.org"] = desec.Domain{Name: "example.org", Keys: []desec.Key{
		{DNSKey: "257 3 13 KEY1", Flags: 257, Managed: true},
	}}
	f.nameservers["example.org"] = reconcile.Nameservers()
	f.published["example.org"] = append(
		f.published["example.org"],
		gandi.Key{ID: 6, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "KEY1"},
	)
	r := reconciler(t, f)

	plan, text := planText(t, r, held(""))
	if err := r.Apply(t.Context(), plan); err != nil {
		t.Fatalf("delegated to deSEC: Apply: %v\n%s", err, text)
	}

	if !slices.Contains(f.writes, "gandi delete key example.org 5") {
		t.Fatalf("delegated to deSEC: writes = %v, want the stale key withdrawn", f.writes)
	}
}
