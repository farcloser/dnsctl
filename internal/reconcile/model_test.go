package reconcile_test

// The reconciler's contract, over generated worlds: "the file is the whole
// zone", so a plan names every declared set that differs from what deSEC
// holds, a deletion for every held set the file does not name (the apex NS
// set excepted, which is deSEC's own), the delegation when it is not
// deSEC's, and the keys the registrar lacks or has in excess; and one apply
// converges, so the plan after it is empty. A zone's phase holds the
// registrar's part of that back, step by step; a plan that would move the
// delegation while the registrar publishes a key deSEC does not have, or
// move it and publish deSEC's key in one run, is refused, and nothing of
// it is applied; and a zone walked through the
// phases that remain ends as the file and deSEC's keys say. The fake
// services are the owner's; the worlds and the model are written from the
// package comment.

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/farcloser/dnsctl/internal/desec"
	"github.com/farcloser/dnsctl/internal/gandi"
	"github.com/farcloser/dnsctl/internal/reconcile"
	"github.com/farcloser/dnsctl/internal/zones"
)

// vocabulary is the generated world's: four subnames, four types, two
// TTLs and two values per type.
type vocabulary struct {
	subnames, types []string
	ttls            []int
	values          map[string][]string
}

func words() vocabulary {
	return vocabulary{
		subnames: []string{"", "www", "api", "_dmarc"},
		types:    []string{"A", "AAAA", "TXT", "CNAME"},
		ttls:     []int{3600, 7200},
		values: map[string][]string{
			"A":     {"192.0.2.1", "192.0.2.2"},
			"AAAA":  {"2001:db8::1", "2001:db8::2"},
			"TXT":   {"\"v=spf1 -all\"", "\"x\""},
			"CNAME": {"a.pages.dev.", "b.pages.dev."},
		},
	}
}

// world is one generated state: the declared zone, what deSEC holds, the
// delegation and the keys on both sides.
type world struct {
	zone        zones.Zone
	held        []desec.RRset
	nameservers []string
	published   []gandi.Key
	keys        []desec.Key
}

// generate is a declared zone and a held state, each a random subset of the
// vocabulary, the held state with the apex NS set deSEC always holds and,
// sometimes, a set the file does not name.
func generate(rng *rand.Rand) world {
	v := words()
	subnames, types, ttls, values := v.subnames, v.types, v.ttls, v.values
	zone := zones.Zone{Name: "example.org", Registrar: zones.RegistrarGandi}

	var held []desec.RRset

	for _, subname := range subnames {
		for _, typ := range types {
			if typ == "CNAME" && subname == "" {
				continue
			}

			pickRecords := func() []string {
				n := 1
				if typ != "CNAME" && rng.IntN(2) == 0 {
					n = 2
				}

				return slices.Clone(values[typ][:n])
			}

			switch rng.IntN(4) {
			case 0: // declared only
				zone.Records = append(
					zone.Records,
					zones.RRset{Subname: subname, Type: typ, TTL: ttls[rng.IntN(2)], Records: pickRecords()},
				)
			case 1: // held only
				held = append(
					held,
					desec.RRset{Subname: subname, Type: typ, TTL: ttls[rng.IntN(2)], Records: pickRecords()},
				)
			case 2: // both, maybe the same
				declared := zones.RRset{Subname: subname, Type: typ, TTL: ttls[rng.IntN(2)], Records: pickRecords()}
				zone.Records = append(zone.Records, declared)

				current := desec.RRset{
					Subname: subname,
					Type:    typ,
					TTL:     declared.TTL,
					Records: slices.Clone(declared.Records),
				}
				if rng.IntN(2) == 0 {
					current.TTL = ttls[1-slices.Index(ttls, declared.TTL)]
				}

				if rng.IntN(3) == 0 {
					slices.Reverse(current.Records)
				}

				held = append(held, current)
			default: // neither
			}
		}
	}

	held = append(
		held,
		desec.RRset{Subname: "", Type: "NS", TTL: 3600, Records: []string{"ns1.desec.io.", "ns2.desec.org."}},
	)

	nameservers := []string{"ns1.desec.io", "ns2.desec.org"}

	switch rng.IntN(3) {
	case 0:
		nameservers = []string{"ns-1.gandi.net", "ns-2.gandi.net"}
	case 1:
		slices.Reverse(nameservers)
	default:
	}

	desecKeys := []desec.Key{
		{DNSKey: "257 3 13 KSKONE", Flags: 257, Managed: true},
		{DNSKey: "256 3 13 ZSKONE", Flags: 256, Managed: true},
	}
	if rng.IntN(2) == 0 {
		desecKeys = append(desecKeys, desec.Key{DNSKey: "257 3 13 FOREIGN", Flags: 257, Managed: false})
	}

	var published []gandi.Key

	if rng.IntN(2) == 0 {
		published = append(published, gandi.Key{ID: 1, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "KSKONE"})
	}

	if rng.IntN(3) == 0 {
		published = append(published, gandi.Key{ID: 2, Algorithm: 13, Type: gandi.KeyTypeKSK, PublicKey: "STALE"})
	}

	// Drawn last, so the worlds above are the ones the seeds always made:
	// held at one of the three phases, or not held.
	zone.Phase = []string{"", "staged", "unsigned", "delegated"}[rng.IntN(4)]

	return world{zone: zone, held: held, nameservers: nameservers, published: published, keys: desecKeys}
}

// expected is the model's plan for the world: the keys of the sets to
// write, the keys of the sets to delete, whether the delegation changes,
// the keys to publish and withdraw, what of those three the phase holds
// back, and whether the plan is refused.
type expected struct {
	writes, deletes, publish, withdraw []string
	delegation                         bool
	heldPublish, heldWithdraw          []string
	heldDelegation                     bool
	refused                            bool
}

func model(w world) expected {
	zone, held, nameservers, published, keys := w.zone, w.held, w.nameservers, w.published, w.keys

	var e expected

	byKey := map[string]desec.RRset{}
	for _, set := range held {
		byKey[set.Subname+"/"+set.Type] = set
	}

	declared := map[string]bool{}

	for _, want := range zone.Records {
		key := want.Subname + "/" + want.Type
		declared[key] = true

		current, ok := byKey[key]
		same := ok && current.TTL == want.TTL && sameStrings(current.Records, want.Records)

		if !same {
			e.writes = append(e.writes, key)
		}
	}

	for key, set := range byKey {
		if !declared[key] && !(set.Subname == "" && set.Type == "NS") {
			e.deletes = append(e.deletes, key)
		}
	}

	e.delegation = !sameStrings(nameservers, []string{"ns1.desec.io", "ns2.desec.org"})

	wanted := map[string]bool{}

	for _, key := range keys {
		if key.Managed && key.Flags%2 == 1 {
			public := strings.Fields(key.DNSKey)[3]
			wanted[public] = true

			if !slices.ContainsFunc(
				published,
				func(p gandi.Key) bool { return p.PublicKey == public && p.Algorithm == 13 },
			) {
				e.publish = append(e.publish, public)
			}
		}
	}

	for _, p := range published {
		if !wanted[p.PublicKey] {
			e.withdraw = append(e.withdraw, strconv.Itoa(p.ID))
		}
	}

	slices.Sort(e.writes)
	slices.Sort(e.deletes)
	slices.Sort(e.publish)
	slices.Sort(e.withdraw)

	// The phase: staged leaves the registrar alone, unsigned withdraws,
	// delegated also moves the delegation, and no phase also publishes.
	switch zone.Phase {
	case "staged":
		e.heldWithdraw, e.withdraw = e.withdraw, nil
		e.heldDelegation, e.delegation = e.delegation, false
		e.heldPublish, e.publish = e.publish, nil
	case "unsigned":
		e.heldDelegation, e.delegation = e.delegation, false
		e.heldPublish, e.publish = e.publish, nil
	case "delegated":
		e.heldPublish, e.publish = e.publish, nil
	default:
	}

	// Never the delegation with a withdrawal, nor with a publication, in
	// one run: a wait separates each pair. And never a withdrawal from
	// beside deSEC's published key while the delegation is elsewhere.
	elsewhere := !sameStrings(nameservers, []string{"ns1.desec.io", "ns2.desec.org"})
	ours := slices.ContainsFunc(published, func(p gandi.Key) bool { return wanted[p.PublicKey] })

	e.refused = e.delegation && len(e.withdraw)+len(e.publish) > 0 || elsewhere && ours && len(e.withdraw) > 0

	return e
}

// registrar is what the registrar holds at one moment, as a resolver's
// cache would come to see it.
type registrar struct {
	elsewhere    bool
	ours, theirs bool
}

func observe(f *fakeServices, zone string) registrar {
	var r registrar

	r.elsewhere = !sameStrings(f.nameservers[zone], reconcile.Nameservers())

	for _, key := range f.published[zone] {
		if key.PublicKey == "KSKONE" {
			r.ours = true
		} else {
			r.theirs = true
		}
	}

	return r
}

// safe holds one apply to what it may do to a resolver, whatever the plan
// said, from the registrar before it, the registrar after and the writes
// in between: the model above is the rule written twice, this is its
// outcome. A run that moves the delegation finds no key of another signer
// and publishes none; and no run ends with deSEC's key the one key
// published over a delegation that is elsewhere, unless it began so.
func safe(t *testing.T, phase string, before, after registrar, writes []string) {
	t.Helper()

	moved := slices.ContainsFunc(writes, func(w string) bool { return strings.HasPrefix(w, "gandi nameservers ") })
	created := slices.ContainsFunc(writes, func(w string) bool { return strings.HasPrefix(w, "gandi create key ") })
	deleted := slices.ContainsFunc(writes, func(w string) bool { return strings.HasPrefix(w, "gandi delete key ") })

	if moved && before.theirs {
		t.Errorf("phase %q moved the delegation under another signer's published key: %v", phase, writes)
	}

	if moved && (created || deleted) {
		t.Errorf("phase %q moved the delegation and changed the keys in one run: %v", phase, writes)
	}

	if after.elsewhere && after.ours && !after.theirs && (before.theirs || !before.ours) {
		t.Errorf("phase %q left deSEC's key alone over a delegation elsewhere: %v", phase, writes)
	}

	if phase == "staged" && (moved || created || deleted) {
		t.Errorf("phase staged wrote to the registrar: %v", writes)
	}

	if phase != "" && created {
		t.Errorf("phase %q published a key: %v", phase, writes)
	}
}

// read is the plan the reconciler made, in the model's terms.
func read(zp *reconcile.ZonePlan) expected {
	var got expected

	for _, set := range zp.RRsets {
		if len(set.Records) == 0 {
			got.deletes = append(got.deletes, set.Subname+"/"+set.Type)
		} else {
			got.writes = append(got.writes, set.Subname+"/"+set.Type)
		}
	}

	for _, spec := range zp.KeysToCreate {
		got.publish = append(got.publish, spec.PublicKey)
	}

	for _, key := range zp.KeysToDelete {
		got.withdraw = append(got.withdraw, strconv.Itoa(key.ID))
	}

	for _, spec := range zp.Held.KeysToCreate {
		got.heldPublish = append(got.heldPublish, spec.PublicKey)
	}

	for _, key := range zp.Held.KeysToDelete {
		got.heldWithdraw = append(got.heldWithdraw, strconv.Itoa(key.ID))
	}

	got.delegation = zp.Nameservers != nil
	got.heldDelegation = zp.Held.Nameservers != nil
	got.refused = zp.Refusal != ""

	slices.Sort(got.writes)
	slices.Sort(got.deletes)
	slices.Sort(got.publish)
	slices.Sort(got.withdraw)
	slices.Sort(got.heldPublish)
	slices.Sort(got.heldWithdraw)

	return got
}

func sameStrings(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)

	return slices.Equal(x, y)
}

func TestPlanIsTheWholeZoneAndApplyConverges(t *testing.T) {
	t.Parallel()

	for seed := range 48 {
		t.Run(fmt.Sprintf("world %d", seed), func(t *testing.T) {
			t.Parallel()

			rng := rand.New(rand.NewPCG(uint64(seed), 11))
			w := generate(rng)
			zone, held := w.zone, w.held
			want := model(w)

			f := newFake()
			f.domains[zone.Name] = desec.Domain{Name: zone.Name, Keys: w.keys}
			f.rrsets[zone.Name] = held
			f.nameservers[zone.Name] = w.nameservers
			f.published[zone.Name] = w.published
			r := reconciler(t, f)

			cfg := &zones.Config{Zones: []zones.Zone{zone}}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("the generated zone is not valid: %v", err)
			}

			plan, err := r.Plan(t.Context(), cfg)
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}

			zp := plan.Zones[0]
			got := read(&zp)

			if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
				t.Fatalf(
					"phase %q\nplan %+v\nmodel %+v\ndeclared %+v\nheld %+v",
					zone.Phase,
					got,
					want,
					zone.Records,
					held,
				)
			}

			if zp.CreateDomain || zp.KeysPending {
				t.Fatalf("an existing zone is planned as new: %+v", zp)
			}

			// The sets to write are sorted by key, the plan's text names
			// each of them, and the plan is empty exactly when nothing
			// differs.
			keysInOrder := make([]string, 0, len(zp.RRsets))
			for _, set := range zp.RRsets {
				keysInOrder = append(keysInOrder, set.Subname+"/"+set.Type)
			}

			if !slices.IsSorted(keysInOrder) {
				t.Errorf("sets out of order: %v", keysInOrder)
			}

			var text strings.Builder

			plan.Write(&text)

			nothing := len(want.writes)+len(want.deletes)+len(want.publish)+len(want.withdraw) == 0 && !want.delegation
			if plan.Empty() != nothing || (nothing != strings.Contains(text.String(), "No changes.")) {
				t.Errorf("Empty = %v, text %q, model says nothing=%v", plan.Empty(), text.String(), nothing)
			}

			// What is held back is said, changes or none; so is a refusal.
			holds := len(want.heldPublish)+len(want.heldWithdraw) > 0 || want.heldDelegation
			if holds != strings.Contains(text.String(), "  = ") ||
				holds && !strings.Contains(text.String(), "held at phase "+zone.Phase) {
				t.Errorf("the model holds=%v at phase %q, text %q", holds, zone.Phase, text.String())
			}

			if want.refused != strings.Contains(text.String(), "  ! refused: ") {
				t.Errorf("the model refuses=%v, text %q", want.refused, text.String())
			}

			// A refused plan is not applied at all, its record sets included.
			if want.refused {
				applyErr := r.Apply(t.Context(), plan)
				if !errors.Is(applyErr, reconcile.ErrRefused) || !errors.Is(plan.Refused(), reconcile.ErrRefused) {
					t.Fatalf("Apply = %v, Refused = %v, want ErrRefused from both", applyErr, plan.Refused())
				}

				if len(f.writes) != 0 {
					t.Fatalf("a refused plan wrote %v", f.writes)
				}

				return
			}

			if plan.Refused() != nil {
				t.Fatalf("Refused = %v, the model refuses nothing", plan.Refused())
			}

			before := observe(f, zone.Name)

			if applyErr := r.Apply(t.Context(), plan); applyErr != nil {
				t.Fatalf("Apply: %v", applyErr)
			}

			safe(t, zone.Phase, before, observe(f, zone.Name), f.writes)

			again, err := r.Plan(t.Context(), cfg)
			if err != nil {
				t.Fatalf("Plan after Apply: %v", err)
			}

			if !again.Empty() {
				var after strings.Builder

				again.Write(&after)
				t.Fatalf("the plan after one apply is not empty:\n%s", after.String())
			}

			// What deSEC holds is the file, record for record, plus the
			// apex NS set.
			for _, set := range f.rrsets[zone.Name] {
				if set.Subname == "" && set.Type == "NS" {
					continue
				}

				i := slices.IndexFunc(
					zone.Records,
					func(r zones.RRset) bool { return r.Subname == set.Subname && r.Type == set.Type },
				)
				if i < 0 || !sameStrings(zone.Records[i].Records, set.Records) || zone.Records[i].TTL != set.TTL {
					t.Errorf("deSEC holds %+v, not in the file as such", set)
				}
			}

			if len(f.rrsets[zone.Name])-1 != len(zone.Records) {
				t.Errorf("deSEC holds %d sets, the file %d", len(f.rrsets[zone.Name])-1, len(zone.Records))
			}

			// What the phase held, the registrar still has as it was.
			if want.heldDelegation && !sameStrings(f.nameservers[zone.Name], w.nameservers) {
				t.Errorf("phase %q moved the delegation to %v", zone.Phase, f.nameservers[zone.Name])
			}

			for _, id := range want.heldWithdraw {
				if !slices.ContainsFunc(
					f.published[zone.Name],
					func(k gandi.Key) bool { return strconv.Itoa(k.ID) == id },
				) {
					t.Errorf("phase %q withdrew key %s", zone.Phase, id)
				}
			}

			for _, public := range want.heldPublish {
				if slices.ContainsFunc(
					f.published[zone.Name],
					func(k gandi.Key) bool { return k.PublicKey == public },
				) {
					t.Errorf("phase %q published key %s", zone.Phase, public)
				}
			}

			// Walked through the phases that remain, one apply each, the
			// zone ends whole: deSEC's nameservers, and deSEC's delegation
			// key the one key published. Every step is held to the same
			// outcome, and none is refused, but in the one state no phase
			// leads out of: both keys published and the delegation
			// elsewhere, which stops the walk where it stands.
			phases := append(zones.Phases(), "")

			for _, next := range phases[slices.Index(phases, zone.Phase)+1:] {
				cfg.Zones[0].Phase = next
				before = observe(f, zone.Name)
				f.writes = nil

				step, planErr := r.Plan(t.Context(), cfg)
				if planErr != nil {
					t.Fatalf("Plan at phase %q: %v", next, planErr)
				}

				if before.elsewhere && before.ours && before.theirs {
					if applyErr := r.Apply(
						t.Context(),
						step,
					); !errors.Is(applyErr, reconcile.ErrRefused) ||
						len(f.writes) != 0 {
						t.Fatalf("Apply at phase %q = %v, writes %v, want a refusal", next, applyErr, f.writes)
					}

					return
				}

				if applyErr := r.Apply(t.Context(), step); applyErr != nil {
					t.Fatalf("Apply at phase %q: %v", next, applyErr)
				}

				safe(t, next, before, observe(f, zone.Name), f.writes)
			}

			if !sameStrings(f.nameservers[zone.Name], reconcile.Nameservers()) {
				t.Errorf("the delegation ends at %v", f.nameservers[zone.Name])
			}

			if got := f.published[zone.Name]; len(got) != 1 || got[0].PublicKey != "KSKONE" {
				t.Errorf("the published keys end as %+v, want deSEC's KSKONE alone", got)
			}
		})
	}
}
