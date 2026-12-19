package domains_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/fragglerock"
	"go.farcloser.world/fragglerock/gandi"

	"github.com/farcloser/dnsctl/internal/domains"
	"github.com/farcloser/dnsctl/internal/zones"
)

const month = 30 * 24 * time.Hour

func now() time.Time { return time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC) }

// registration is a domain with nothing to look at, changed by each case.
func registration(change func(*gandi.Domain)) *gandi.Domain {
	d := &gandi.Domain{Status: []string{"clientTransferProhibited"}, CanTLDLock: new(true)}
	d.AutoRenew.Enabled = new(true)
	d.Dates.RegistryEndsAt = new(now().Add(400 * 24 * time.Hour))

	if change != nil {
		change(d)
	}

	return d
}

func TestJudge(t *testing.T) {
	t.Parallel()

	healthy := []domains.Finding{
		{Text: "registration ends 2028-01-19, in 400 days"},
		{Text: "auto-renew on"},
		{Text: "transfer lock on"},
	}

	with := func(index int, finding domains.Finding) []domains.Finding {
		out := slices.Clone(healthy)
		out[index] = finding

		return out
	}

	for name, tc := range map[string]struct {
		change func(*gandi.Domain)
		want   []domains.Finding
	}{
		"nothing to look at": {want: healthy},
		"ends inside the window": {
			change: func(d *gandi.Domain) { d.Dates.RegistryEndsAt = new(now().Add(month - time.Second)) },
			want:   with(0, domains.Finding{Text: "registration ends 2027-01-14, in 29 days", Flagged: true}),
		},
		"ends at the window's edge": {
			change: func(d *gandi.Domain) { d.Dates.RegistryEndsAt = new(now().Add(month)) },
			want:   with(0, domains.Finding{Text: "registration ends 2027-01-14, in 30 days"}),
		},
		"ends tomorrow": {
			change: func(d *gandi.Domain) { d.Dates.RegistryEndsAt = new(now().Add(36 * time.Hour)) },
			want:   with(0, domains.Finding{Text: "registration ends 2026-12-17, in 1 day", Flagged: true}),
		},
		"ended": {
			change: func(d *gandi.Domain) { d.Dates.RegistryEndsAt = new(now().Add(-50 * time.Hour)) },
			want:   with(0, domains.Finding{Text: "registration ended 2026-12-13, 2 days ago", Flagged: true}),
		},
		"no end in the answer": {
			change: func(d *gandi.Domain) { d.Dates.RegistryEndsAt = nil },
			want:   with(0, domains.Finding{Text: "registration end: not in the registrar's answer", Flagged: true}),
		},
		"auto-renew off": {
			change: func(d *gandi.Domain) { d.AutoRenew.Enabled = new(false) },
			want:   with(1, domains.Finding{Text: "auto-renew off", Flagged: true}),
		},
		"no auto-renew in the answer": {
			change: func(d *gandi.Domain) { d.AutoRenew.Enabled = nil },
			want:   with(1, domains.Finding{Text: "auto-renew: not in the registrar's answer", Flagged: true}),
		},
		"lock off": {
			change: func(d *gandi.Domain) { d.Status = []string{"ok"} },
			want:   with(2, domains.Finding{Text: "transfer lock off", Flagged: true}),
		},
		"lock off, nothing said of the top-level domain": {
			change: func(d *gandi.Domain) { d.Status, d.CanTLDLock = nil, nil },
			want:   with(2, domains.Finding{Text: "transfer lock off", Flagged: true}),
		},
		"no lock to have": {
			change: func(d *gandi.Domain) { d.Status, d.CanTLDLock = nil, new(false) },
			want:   with(2, domains.Finding{Text: "transfer lock not offered for this top-level domain"}),
		},
		"the registry's lock": {
			change: func(d *gandi.Domain) { d.Status = []string{"serverTransferProhibited"} },
			want:   healthy,
		},
		"held and on its way out": {
			change: func(d *gandi.Domain) {
				d.Status = []string{"serverHold", "clientTransferProhibited", "pendingDelete", "clientUpdateProhibited"}
			},
			want: append(slices.Clone(healthy),
				domains.Finding{Text: "status pendingDelete", Flagged: true},
				domains.Finding{Text: "status serverHold", Flagged: true},
			),
		},
	} {
		got := domains.Judge(registration(tc.change), now(), month)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tc.want)
		}
	}
}

// Check reads every domain of the file, in the file's order, and the
// report prints them with what is flagged marked and counted.
func TestCheckReportsEveryDomain(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v5/domain/domains/fine.org":
			_, _ = io.WriteString(w, `{"status": ["clientTransferProhibited"], "can_tld_lock": true,
				"autorenew": {"enabled": true}, "dates": {"registry_ends_at": "2028-01-19T12:00:00Z"}}`)
		case "/v5/domain/domains/poor.org":
			_, _ = io.WriteString(w, `{"status": ["clientHold"], "can_tld_lock": true,
				"autorenew": {"enabled": false}, "dates": {"registry_ends_at": "2026-12-25T12:00:00Z"}}`)
		default:
			http.Error(w, r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := gandi.NewReader(srv.Client(), srv.URL+"/v5/domain/", "pat")
	if err != nil {
		t.Fatal(err)
	}

	cfg := &zones.Config{Zones: []zones.Zone{{Name: "fine.org"}, {Name: "poor.org"}}}

	report, err := domains.Check(t.Context(), client, cfg, now(), month)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	var out bytes.Buffer

	report.Write(&out)

	const want = `domain fine.org
    registration ends 2028-01-19, in 400 days
    auto-renew on
    transfer lock on
domain poor.org
  ! registration ends 2026-12-25, in 10 days
  ! auto-renew off
  ! transfer lock off
  ! status clientHold
4 to look at.
`

	if out.String() != want || report.Flagged() != 4 {
		t.Errorf("flagged %d, report:\n%s\nwant:\n%s", report.Flagged(), out.String(), want)
	}

	out.Reset()

	clean, err := domains.Check(t.Context(), client, &zones.Config{Zones: cfg.Zones[:1]}, now(), month)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	clean.Write(&out)

	if clean.Flagged() != 0 || !bytes.HasSuffix(out.Bytes(), []byte("transfer lock on\nNothing to look at.\n")) {
		t.Errorf("flagged %d, report:\n%s", clean.Flagged(), out.String())
	}

	// A domain the registrar does not have fails the report, named: a
	// domain passed over would read as a domain with nothing to look at.
	cfg.Zones = append(cfg.Zones, zones.Zone{Name: "absent.org"})

	if _, err = domains.Check(t.Context(), client, cfg, now(), month); !errors.Is(err, fragglerock.ErrNotFound) ||
		!strings.Contains(err.Error(), "domain absent.org") {
		t.Errorf("absent domain: err = %v", err)
	}
}
