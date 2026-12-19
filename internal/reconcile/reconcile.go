// Package reconcile turns the zones file into what deSEC and the registrar
// hold. Plan reads both and lists every difference; Apply makes the
// changes, in the order the DNSSEC chain requires: the zone, its record
// sets, the delegation, and only then the key published at the registrar.
//
// A zone whose delegation is not deSEC's yet cannot take that order in one
// run: two of its steps are each followed by a wait. A resolver holds a DS
// record for its TTL after the registrar withdraws it, so a delegation
// moved to deSEC while another signer's key is published, or inside that
// time, sends the resolver to answers its DS does not validate. And a
// resolver holds a delegation for its NS records' TTL, so deSEC's key
// published in the run that moves the delegation meets resolvers still
// asking the old nameservers, whose answers it does not validate either.
// In both cases the whole domain fails. So a plan is refused, and nothing
// of it applied, when it would move the delegation while the registrar
// publishes a key deSEC does not have, or move the delegation and publish
// deSEC's key in one run; and when it would withdraw another signer's key
// from beside deSEC's while the delegation is elsewhere, a state only a
// hand makes. The zone moves by phases instead
// (zones.PhaseStaged, PhaseUnsigned, PhaseDelegated), each a run of its
// own with the wait between them the reader's to keep: the tool keeps no
// state and cannot time it. A phase holds apply at one step and carries
// the steps before it; what it holds back is in the plan, with the phase
// that does it. A phase never undoes a step already taken.
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/mycophonic/primordium/fault"
	"go.farcloser.world/fragglerock"
	"go.farcloser.world/fragglerock/desec"
	"go.farcloser.world/fragglerock/gandi"

	"github.com/farcloser/dnsctl/internal/zones"
)

// dnskeyFields is the DNSKEY presentation format: flags, protocol,
// algorithm, and the key itself.
const dnskeyFields = 4

// Nameservers returns deSEC's set, the same for every zone it serves.
func Nameservers() []string {
	return []string{"ns1.desec.io", "ns2.desec.org"}
}

// Plan is every change one apply would make, zone by zone.
type Plan struct {
	Zones []ZonePlan
}

// ZonePlan is the changes for one zone.
type ZonePlan struct {
	Name string
	// Phase is the phase the file holds the zone at, empty when it is not
	// held.
	Phase        string
	CreateDomain bool
	// RRsets to write in one bulk request; a set with no records is a
	// deletion.
	RRsets []desec.RRset
	// Nameservers to set at the registrar, nil when already right.
	Nameservers []string
	// Keys to publish at the registrar and keys to withdraw. Unknown
	// until the domain exists: a zone being created leaves both empty and
	// KeysPending set, and the next plan shows them.
	KeysToCreate []gandi.KeySpec
	KeysToDelete []gandi.Key
	KeysPending  bool
	// Held is what the zone's phase keeps this apply from doing. It is
	// not part of the changes: a plan that holds something and changes
	// nothing is empty.
	Held Held
	// Refusal, when not empty, is why apply will not run: the plan would
	// take two steps of the chain that a wait must separate.
	Refusal string

	// What the registrar holds now: the delegation, for the plan's text,
	// and the published keys, which a zone created in the run is diffed
	// against once deSEC has returned its own.
	delegation []string
	published  []gandi.Key
}

// Held is the part of a zone's reconciliation its phase holds back: the
// same three changes a ZonePlan carries at the registrar.
type Held struct {
	Nameservers  []string
	KeysToCreate []gandi.KeySpec
	KeysToDelete []gandi.Key
	KeysPending  bool
}

func (h *Held) empty() bool {
	return h.Nameservers == nil && len(h.KeysToCreate) == 0 && len(h.KeysToDelete) == 0 && !h.KeysPending
}

// ErrRefused is what a plan apply will not run wraps.
var ErrRefused = fault.ErrMissingRequirements

// Refused returns the first zone's refusal as an error, nil when apply can
// run the plan.
func (p *Plan) Refused() error {
	for i := range p.Zones {
		if p.Zones[i].Refusal != "" {
			return fmt.Errorf("zone %s: %w: %s", p.Zones[i].Name, ErrRefused, p.Zones[i].Refusal)
		}
	}

	return nil
}

// Empty reports whether the plan changes nothing.
func (p *Plan) Empty() bool {
	for i := range p.Zones {
		if !p.Zones[i].empty() {
			return false
		}
	}

	return true
}

// Write prints the plan for a reader. A plan that changes nothing says so,
// after the zones whose phase holds something back: a zone in the middle
// of its move is never out of sight.
func (p *Plan) Write(out io.Writer) {
	empty := p.Empty()

	for i := range p.Zones {
		if !empty || !p.Zones[i].Held.empty() {
			p.Zones[i].write(out)
		}
	}

	if empty {
		fmt.Fprintln(out, "No changes.")
	}
}

func (z *ZonePlan) empty() bool {
	return !z.CreateDomain && len(z.RRsets) == 0 && z.Nameservers == nil &&
		len(z.KeysToCreate) == 0 && len(z.KeysToDelete) == 0 && !z.KeysPending
}

func (z *ZonePlan) write(out io.Writer) {
	if z.Phase == "" {
		fmt.Fprintf(out, "zone %s\n", z.Name)
	} else {
		fmt.Fprintf(out, "zone %s, held at phase %s\n", z.Name, z.Phase)
	}

	if z.CreateDomain {
		fmt.Fprintln(out, "  + create zone at deSEC")
	}

	for _, set := range z.RRsets {
		writeRRset(out, set)
	}

	if z.Nameservers != nil {
		fmt.Fprintf(out, "  ~ delegation at registrar: %s\n", strings.Join(z.Nameservers, " "))
	}

	for _, key := range z.KeysToCreate {
		fmt.Fprintf(out, "  + DNSSEC key at registrar: alg %d %s\n", key.Algorithm, key.Type)
	}

	for _, key := range z.KeysToDelete {
		fmt.Fprintf(out, "  - DNSSEC key at registrar: id %d alg %d %s\n", key.ID, key.Algorithm, key.Type)
	}

	if z.KeysPending {
		fmt.Fprintln(out, "  ? DNSSEC keys: known once the zone exists; plan again after apply")
	}

	z.writeHeld(out)

	if z.Refusal != "" {
		fmt.Fprintf(out, "  ! refused: %s\n", z.Refusal)
	}
}

// writeHeld prints what the phase holds back, each line with the phase
// that does it and the wait that comes first.
func (z *ZonePlan) writeHeld(out io.Writer) {
	held := &z.Held

	for _, key := range held.KeysToDelete {
		fmt.Fprintf(out, "  = DNSSEC key at registrar: id %d alg %d %s stays; phase %s withdraws it\n",
			key.ID, key.Algorithm, key.Type, zones.PhaseUnsigned)
	}

	if held.Nameservers != nil {
		wait := ""
		if z.Phase == zones.PhaseUnsigned {
			wait = ", once the withdrawn key's DS record has expired from resolvers " +
				"(its TTL, from the registry no longer serving it)"
		}

		fmt.Fprintf(out, "  = delegation at registrar: stays %s; phase %s moves it to %s%s\n",
			strings.Join(z.delegation, " "), zones.PhaseDelegated, strings.Join(held.Nameservers, " "), wait)
	}

	// The key follows the delegation, in a run of its own: while the
	// delegation is held too, removing the phase would ask for both at
	// once, and be refused.
	when := "removing the phase publishes"
	if held.Nameservers != nil {
		when = "after phase " + zones.PhaseDelegated + ", removing the phase publishes"
	}

	wait := ""
	if z.Phase == zones.PhaseDelegated {
		wait = ", once the old delegation has expired from resolvers (its NS TTL, from the registry serving the new one)"
	}

	for _, key := range held.KeysToCreate {
		fmt.Fprintf(out, "  = DNSSEC key at registrar: alg %d %s not published; %s it%s\n",
			key.Algorithm, key.Type, when, wait)
	}

	if held.KeysPending {
		fmt.Fprintf(out, "  = DNSSEC keys: deSEC's are known once the zone exists; %s them%s\n", when, wait)
	}
}

func writeRRset(out io.Writer, set desec.RRset) {
	name := set.Subname
	if name == "" {
		name = "@"
	}

	if len(set.Records) == 0 {
		fmt.Fprintf(out, "  - %s %s\n", name, set.Type)

		return
	}

	fmt.Fprintf(out, "  ~ %s %s ttl=%d %s\n", name, set.Type, set.TTL, strings.Join(set.Records, " "))
}

// Reconciler holds the clients, each made with the token its calls take.
type Reconciler struct {
	// Zones reads deSEC and Records writes its record sets, both with the
	// routine token.
	Zones   *desec.Reader
	Records *desec.Writer
	// Creation creates a zone, with the token whose right that is. Nil
	// when none was given: apply refuses a plan that creates a zone.
	Creation *desec.Writer
	// Registry reads the registrar and Registrar writes to it.
	Registry  *gandi.Reader
	Registrar *gandi.Writer
}

// Plan computes the changes for every zone in the configuration.
func (r *Reconciler) Plan(ctx context.Context, cfg *zones.Config) (*Plan, error) {
	plan := &Plan{Zones: make([]ZonePlan, 0, len(cfg.Zones))}

	for i := range cfg.Zones {
		zonePlan, err := r.planZone(ctx, &cfg.Zones[i])
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", cfg.Zones[i].Name, err)
		}

		plan.Zones = append(plan.Zones, *zonePlan)
	}

	return plan, nil
}

// Apply makes every change in the plan. A zone created here, its
// delegation already deSEC's, has its keys published too: deSEC returns
// them on creation. A plan with a refusal in it is not applied at all.
func (r *Reconciler) Apply(ctx context.Context, plan *Plan) error {
	// Refused before any zone is written, not after the record sets and
	// delegation of other zones have been.
	if err := plan.Refused(); err != nil {
		return err
	}

	if r.Creation == nil {
		for i := range plan.Zones {
			if plan.Zones[i].CreateDomain {
				return fmt.Errorf(
					"zone %s: %w: zone does not exist and no deSEC creation token was given",
					plan.Zones[i].Name, fault.ErrMissingRequirements,
				)
			}
		}
	}

	for i := range plan.Zones {
		if err := r.applyZone(ctx, &plan.Zones[i]); err != nil {
			return fmt.Errorf("zone %s: %w", plan.Zones[i].Name, err)
		}
	}

	return nil
}

func (r *Reconciler) planZone(ctx context.Context, zone *zones.Zone) (*ZonePlan, error) {
	zonePlan := &ZonePlan{Name: zone.Name, Phase: zone.Phase}

	// The keys deSEC has for the zone: none while it does not exist, so
	// every key the registrar publishes then is one deSEC does not have.
	var keys []desec.Key

	domain, err := r.Zones.GetDomain(ctx, zone.Name)

	switch {
	case errors.Is(err, fragglerock.ErrNotFound):
		zonePlan.CreateDomain = true
		zonePlan.KeysPending = true
		zonePlan.RRsets = wantedRRsets(zone)
	case err != nil:
		return nil, fmt.Errorf("reading zone: %w", err)
	default:
		keys = domain.Keys

		current, listErr := r.Zones.ListRRsets(ctx, zone.Name)
		if listErr != nil {
			return nil, fmt.Errorf("reading record sets: %w", listErr)
		}

		zonePlan.RRsets = diffRRsets(current, wantedRRsets(zone))
	}

	zonePlan.published, err = r.Registry.Keys(ctx, zone.Name)
	if err != nil {
		return nil, fmt.Errorf("reading published keys: %w", err)
	}

	zonePlan.KeysToCreate, zonePlan.KeysToDelete = diffKeys(zonePlan.published, keys)

	zonePlan.delegation, err = r.Registry.Nameservers(ctx, zone.Name)
	if err != nil {
		return nil, fmt.Errorf("reading delegation: %w", err)
	}

	if !sameSet(zonePlan.delegation, Nameservers()) {
		zonePlan.Nameservers = Nameservers()
	}

	zonePlan.hold()

	return zonePlan, nil
}

// The steps a phase lets apply take at the registrar. The zone and its
// record sets are written at every phase.
func withdrawsKeys(phase string) bool  { return phase != zones.PhaseStaged }
func setsDelegation(phase string) bool { return phase == "" || phase == zones.PhaseDelegated }
func publishesKeys(phase string) bool  { return phase == "" }

// hold moves what the zone's phase does not allow yet out of the changes
// and into Held, then refuses what is left if it would leave resolvers a
// DS record the zone they reach does not carry. Three orders do:
//
//   - a key deSEC does not have withdrawn while deSEC's is published and
//     the delegation is elsewhere: deSEC's would be the one DS left over a
//     zone another provider serves. The tool never makes that state, a key
//     added at the registrar by hand does, and no phase leads out of it;
//   - the delegation moved while the registrar publishes a key deSEC does
//     not have (that key is in KeysToDelete, and the wait between the two
//     is its DS record's TTL);
//   - deSEC's key published in the run that moves the delegation (the
//     wait is the old delegation's NS TTL). Only a zone with no phase can
//     ask for it: phase delegated holds the key.
func (z *ZonePlan) hold() {
	// Read before the phase has its say: where the delegation is and whose
	// keys the registrar publishes do not depend on what this run may do.
	elsewhere := z.Nameservers != nil
	ours := len(z.published) > len(z.KeysToDelete)

	if !withdrawsKeys(z.Phase) {
		z.Held.KeysToDelete, z.KeysToDelete = z.KeysToDelete, nil
	}

	if !setsDelegation(z.Phase) {
		z.Held.Nameservers, z.Nameservers = z.Nameservers, nil
	}

	if !publishesKeys(z.Phase) {
		z.Held.KeysToCreate, z.KeysToCreate = z.KeysToCreate, nil
		z.Held.KeysPending, z.KeysPending = z.KeysPending, false
	}

	switch {
	case elsewhere && ours && len(z.KeysToDelete) > 0:
		z.Refusal = fmt.Sprintf(
			"the registrar publishes deSEC's key and a key deSEC does not have (id %s) while the delegation is "+
				"not deSEC's: withdrawing the other key would leave resolvers deSEC's DS record over a zone "+
				"another provider serves, and fail the whole domain. Withdraw deSEC's key at the registrar by "+
				"hand; the move publishes it again at its end",
			keyIDs(z.KeysToDelete),
		)
	case z.Nameservers == nil:
	case len(z.KeysToDelete) > 0:
		z.Refusal = fmt.Sprintf(
			"the delegation would move to deSEC while the registrar publishes a key deSEC does not have (id %s): "+
				"resolvers holding its DS record would fail the whole domain. Hold the zone at phase %s to "+
				"withdraw the key, wait out the DS record's TTL, then move the delegation at phase %s",
			keyIDs(z.KeysToDelete), zones.PhaseUnsigned, zones.PhaseDelegated,
		)
	case len(z.KeysToCreate) > 0 || z.KeysPending:
		z.Refusal = fmt.Sprintf(
			"the delegation would move to deSEC and deSEC's key be published in one run: resolvers still "+
				"holding the old delegation would fail the whole domain. Hold the zone at phase %s to move "+
				"the delegation, wait out the old delegation's NS TTL, then remove the phase",
			zones.PhaseDelegated,
		)
	default:
	}
}

func keyIDs(keys []gandi.Key) string {
	ids := make([]string, 0, len(keys))
	for _, key := range keys {
		ids = append(ids, strconv.Itoa(key.ID))
	}

	return strings.Join(ids, ", ")
}

func (r *Reconciler) applyZone(ctx context.Context, zonePlan *ZonePlan) error {
	toCreate, toDelete := zonePlan.KeysToCreate, zonePlan.KeysToDelete

	if zonePlan.CreateDomain {
		created, err := r.Creation.CreateDomain(ctx, zonePlan.Name)
		if err != nil {
			return fmt.Errorf("creating zone: %w", err)
		}

		slog.InfoContext(ctx, "zone created", "zone", zonePlan.Name)

		// The plan could not know deSEC's keys; the keys to withdraw it
		// already has, every published one, and the phase has had its say
		// on them.
		switch {
		case len(created.Keys) == 0:
			slog.WarnContext(ctx, "zone created without keys yet; plan again to publish DNSSEC", "zone", zonePlan.Name)
		case publishesKeys(zonePlan.Phase):
			toCreate, _ = diffKeys(zonePlan.published, created.Keys)
		default:
		}
	}

	if len(zonePlan.RRsets) > 0 {
		if err := r.Records.PutRRsets(ctx, zonePlan.Name, zonePlan.RRsets); err != nil {
			return fmt.Errorf("writing record sets: %w", err)
		}

		slog.InfoContext(ctx, "record sets written", "zone", zonePlan.Name, "count", len(zonePlan.RRsets))
	}

	if zonePlan.Nameservers != nil {
		if err := r.Registrar.SetNameservers(ctx, zonePlan.Name, zonePlan.Nameservers); err != nil {
			return fmt.Errorf("setting delegation: %w", err)
		}

		slog.InfoContext(ctx, "delegation set", "zone", zonePlan.Name, "nameservers", zonePlan.Nameservers)
	}

	return r.applyKeys(ctx, zonePlan.Name, toCreate, toDelete)
}

func (r *Reconciler) applyKeys(ctx context.Context, zone string, toCreate []gandi.KeySpec, toDelete []gandi.Key) error {
	for _, spec := range toCreate {
		if err := r.Registrar.CreateKey(ctx, zone, spec); err != nil {
			return fmt.Errorf("publishing key: %w", err)
		}

		slog.InfoContext(ctx, "DNSSEC key published", "zone", zone, "algorithm", spec.Algorithm)
	}

	for _, key := range toDelete {
		if err := r.Registrar.DeleteKey(ctx, zone, key.ID); err != nil {
			return fmt.Errorf("withdrawing key %d: %w", key.ID, err)
		}

		slog.InfoContext(ctx, "DNSSEC key withdrawn", "zone", zone, "id", key.ID)
	}

	return nil
}

func wantedRRsets(zone *zones.Zone) []desec.RRset {
	out := make([]desec.RRset, 0, len(zone.Records))

	for _, rrset := range zone.Records {
		records := slices.Clone(rrset.Records)
		slices.Sort(records)
		out = append(out, desec.RRset{Subname: rrset.Subname, Type: rrset.Type, TTL: rrset.TTL, Records: records})
	}

	return out
}

// diffRRsets returns the sets to write: every wanted set that differs from
// what the zone holds, and a deletion for every held set the file does not
// name. The apex NS set is deSEC's own and is never touched.
func diffRRsets(current, wanted []desec.RRset) []desec.RRset {
	have := make(map[string]desec.RRset, len(current))

	for _, set := range current {
		have[set.Subname+"/"+set.Type] = set
	}

	var out []desec.RRset

	for _, want := range wanted {
		key := want.Subname + "/" + want.Type

		held, ok := have[key]
		delete(have, key)

		if ok && held.TTL == want.TTL && sameSet(held.Records, want.Records) {
			continue
		}

		out = append(out, want)
	}

	for _, held := range have {
		if held.Subname == "" && held.Type == "NS" {
			continue
		}

		out = append(out, desec.RRset{Subname: held.Subname, Type: held.Type, TTL: held.TTL, Records: []string{}})
	}

	slices.SortFunc(out, func(a, b desec.RRset) int {
		return strings.Compare(a.Subname+"/"+a.Type, b.Subname+"/"+b.Type)
	})

	return out
}

// diffKeys returns the deSEC-managed keys fit for delegation that the
// registrar does not publish, and the registrar's keys deSEC no longer
// has. A key with even flags is a zone-signing key and never delegated.
func diffKeys(published []gandi.Key, keys []desec.Key) ([]gandi.KeySpec, []gandi.Key) {
	wanted := make([]gandi.KeySpec, 0, len(keys))

	for _, key := range keys {
		if !key.Managed || key.Flags%2 == 0 {
			continue
		}

		spec, err := keySpec(key.DNSKey)
		if err != nil {
			slog.Warn("skipping unparseable DNSKEY", "dnskey", key.DNSKey, "err", err)

			continue
		}

		wanted = append(wanted, spec)
	}

	var toCreate []gandi.KeySpec

	for _, spec := range wanted {
		if !slices.ContainsFunc(published, func(key gandi.Key) bool { return key.Matches(spec) }) {
			toCreate = append(toCreate, spec)
		}
	}

	var toDelete []gandi.Key

	for _, key := range published {
		if !slices.ContainsFunc(wanted, key.Matches) {
			toDelete = append(toDelete, key)
		}
	}

	return toCreate, toDelete
}

// keySpec splits a DNSKEY presentation "flags protocol algorithm key" into
// what the registrar takes: the algorithm number and the key alone.
func keySpec(dnskey string) (gandi.KeySpec, error) {
	fields := strings.Fields(dnskey)
	if len(fields) < dnskeyFields {
		return gandi.KeySpec{}, fmt.Errorf("%w: DNSKEY %q has %d fields, want %d",
			fault.ErrUnacceptableResponse, dnskey, len(fields), dnskeyFields)
	}

	algorithm, err := strconv.Atoi(fields[2])
	if err != nil {
		return gandi.KeySpec{}, fmt.Errorf("%w: DNSKEY algorithm %q: %w", fault.ErrUnacceptableResponse, fields[2], err)
	}

	return gandi.KeySpec{Algorithm: algorithm, Type: gandi.KeyTypeKSK, PublicKey: strings.Join(fields[3:], "")}, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)

	return slices.Equal(x, y)
}
