// Package domains reports on the registrations behind the zones file. A
// zone is served only while its domain is registered and delegated, so a
// registration that lapses, or is transferred away, takes every record
// down whatever the zone holds. Check reads each domain at the registrar
// and says what needs a look: a registration about to end, auto-renew off,
// the transfer lock off, a hold. It reads and never writes: turning
// auto-renew on is a purchase, and the owner's to make.
package domains

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/farcloser/dnsctl/internal/gandi"
	"github.com/farcloser/dnsctl/internal/zones"
)

const day = 24 * time.Hour

// transferProhibited ends the two EPP statuses a transfer lock shows as,
// the registrar's (client) and the registry's (server).
const transferProhibited = "TransferProhibited"

// Finding is one line about a domain. Flagged is what needs a look.
type Finding struct {
	Text    string
	Flagged bool
}

// Domain is the findings for one domain, in the order they are printed.
type Domain struct {
	Name     string
	Findings []Finding
}

// Report is the findings for every domain in the file.
type Report struct {
	Domains []Domain
}

// Check reads the registration of every zone in the configuration. A
// registration that ends within the given time of now is flagged.
func Check(
	ctx context.Context, registrar *gandi.Client, cfg *zones.Config, now time.Time, within time.Duration,
) (*Report, error) {
	report := &Report{Domains: make([]Domain, 0, len(cfg.Zones))}

	for i := range cfg.Zones {
		name := cfg.Zones[i].Name

		registration, err := registrar.Domain(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("domain %s: %w", name, err)
		}

		report.Domains = append(report.Domains, Domain{Name: name, Findings: Judge(registration, now, within)})
	}

	return report, nil
}

// Judge is what there is to say about one registration at one moment.
func Judge(registration *gandi.Domain, now time.Time, within time.Duration) []Finding {
	findings := []Finding{end(registration.Dates.RegistryEndsAt, now, within)}

	switch enabled := registration.AutoRenew.Enabled; {
	case enabled == nil:
		findings = append(findings, Finding{Text: "auto-renew: not in the registrar's answer", Flagged: true})
	case *enabled:
		findings = append(findings, Finding{Text: "auto-renew on"})
	default:
		findings = append(findings, Finding{Text: "auto-renew off", Flagged: true})
	}

	locked := slices.ContainsFunc(registration.Status, func(status string) bool {
		return strings.HasSuffix(status, transferProhibited)
	})

	switch {
	case locked:
		findings = append(findings, Finding{Text: "transfer lock on"})
	case registration.CanTLDLock != nil && !*registration.CanTLDLock:
		findings = append(findings, Finding{Text: "transfer lock not offered for this top-level domain"})
	default:
		findings = append(findings, Finding{Text: "transfer lock off", Flagged: true})
	}

	for _, status := range slices.Sorted(slices.Values(registration.Status)) {
		if trouble(status) {
			findings = append(findings, Finding{Text: "status " + status, Flagged: true})
		}
	}

	return findings
}

// end is the finding on the registration's end. An end not in the answer
// is flagged, not passed over: it is the one date this report is for.
func end(ends *time.Time, now time.Time, within time.Duration) Finding {
	if ends == nil {
		return Finding{Text: "registration end: not in the registrar's answer", Flagged: true}
	}

	date := ends.UTC().Format(time.DateOnly)
	left := ends.Sub(now)

	if left < 0 {
		return Finding{Text: fmt.Sprintf("registration ended %s, %s ago", date, days(-left)), Flagged: true}
	}

	return Finding{Text: fmt.Sprintf("registration ends %s, in %s", date, days(left)), Flagged: left < within}
}

func days(d time.Duration) string {
	if count := int(d / day); count != 1 {
		return fmt.Sprintf("%d days", count)
	}

	return "1 day"
}

// trouble reports the EPP statuses under which a domain does not resolve,
// or is on its way out: a hold by the registrar or the registry, no
// delegation, and the three that follow a registration's end.
func trouble(status string) bool {
	switch status {
	case "clientHold", "serverHold", "inactive", "redemptionPeriod", "pendingRestore", "pendingDelete":
		return true
	default:
		return false
	}
}

// Flagged is how many findings need a look.
func (r *Report) Flagged() int {
	count := 0

	for i := range r.Domains {
		for _, finding := range r.Domains[i].Findings {
			if finding.Flagged {
				count++
			}
		}
	}

	return count
}

// Write prints the report: a domain, its findings under it, the flagged
// ones marked with `!`, and the count that needs a look.
func (r *Report) Write(out io.Writer) {
	for i := range r.Domains {
		fmt.Fprintf(out, "domain %s\n", r.Domains[i].Name)

		for _, finding := range r.Domains[i].Findings {
			mark := " "
			if finding.Flagged {
				mark = "!"
			}

			fmt.Fprintf(out, "  %s %s\n", mark, finding.Text)
		}
	}

	if flagged := r.Flagged(); flagged > 0 {
		fmt.Fprintf(out, "%d to look at.\n", flagged)

		return
	}

	fmt.Fprintln(out, "Nothing to look at.")
}
