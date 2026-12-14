package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/farcloser/dnsctl/internal/desec"
	"github.com/farcloser/dnsctl/internal/reconcile"
)

// The zones file the fakes are made to match, so a plan has nothing to do.
const zonesFile = `
zones:
  - name: example.org
    registrar: gandi
    records:
      - subname: www
        type: CNAME
        ttl: 3600
        records: ["site.pages.dev."]
`

// fakes serves one zone at deSEC and its delegation at Gandi, read-only:
// enough for plan, which never writes. elsewhere is the zone still
// delegated to another provider that signs it, whose key the registrar
// publishes.
type fakes struct {
	rrsets    []desec.RRset
	elsewhere bool
}

func (f *fakes) desec(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")

	switch {
	case r.Method == http.MethodGet && path == "domains/example.org/rrsets/":
		_ = json.NewEncoder(w).Encode(f.rrsets)
	case r.Method == http.MethodGet && path == "domains/example.org/":
		_ = json.NewEncoder(w).Encode(desec.Domain{Name: "example.org", Keys: []desec.Key{}})
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

func (f *fakes) gandi(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v5/domain/domains/example.org/")

	switch {
	case r.Method == http.MethodGet && path == "nameservers" && f.elsewhere:
		_ = json.NewEncoder(w).Encode([]string{"ns-1.gandi.net", "ns-2.gandi.net"})
	case r.Method == http.MethodGet && path == "nameservers":
		_ = json.NewEncoder(w).Encode(reconcile.Nameservers())
	case r.Method == http.MethodGet && path == "dnskeys" && f.elsewhere:
		_, _ = w.Write([]byte(`[{"id": 5, "algorithm": 13, "type": "ksk", "public_key": "THEIRKEY"}]`))
	case r.Method == http.MethodGet && path == "dnskeys":
		_, _ = w.Write([]byte("[]"))
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

// plan runs the command end to end, kong included, against the fakes.
func plan(t *testing.T, f *fakes) (code int, stdout, stderr string) {
	t.Helper()

	return command(t, f, "plan", zonesFile)
}

// command runs plan or apply on a zones file against the fakes.
func command(t *testing.T, f *fakes, name, file string) (code int, stdout, stderr string) {
	t.Helper()

	ds := httptest.NewServer(http.HandlerFunc(f.desec))
	gs := httptest.NewServer(http.HandlerFunc(f.gandi))

	t.Cleanup(ds.Close)
	t.Cleanup(gs.Close)

	path := filepath.Join(t.TempDir(), "zones.yaml")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer

	// Tokens as flags, not environment: the tests then share nothing and
	// run in parallel.
	code = run(t.Context(), []string{
		"--desec-token", "routine",
		"--gandi-token", "gandi",
		"--desec-base-url", ds.URL + "/api/v1/",
		"--gandi-base-url", gs.URL + "/v5/domain/",
		name, path,
	}, &out, &errOut)

	return code, out.String(), errOut.String()
}

func TestPlanWithNothingToChangeExitsZero(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := plan(t, &fakes{rrsets: []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
	}})

	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}

	if !strings.Contains(stdout, "No changes.") {
		t.Fatalf("stdout %q", stdout)
	}
}

func TestPlanWithChangesExitsTwo(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := plan(t, &fakes{rrsets: []desec.RRset{}})

	if code != exitChanges {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}

	if !strings.Contains(stdout, "www") {
		t.Fatalf("stdout %q", stdout)
	}
}

func TestUsageErrorExitsOne(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(t.Context(), []string{"--no-such-flag"}, &stdout, &stderr)

	if code != exitError {
		t.Fatalf("exit %d", code)
	}

	if !strings.Contains(stderr.String(), "no-such-flag") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

func TestCheckAcceptsAValidFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "zones.yaml")
	if err := os.WriteFile(path, []byte(zonesFile), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer

	code := run(t.Context(), []string{"check", path}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}

	if !strings.Contains(out.String(), "valid, zones: 1") {
		t.Fatalf("stdout %q", out.String())
	}
}

func TestCheckRejectsAnInvalidFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "zones.yaml")

	relative := strings.Replace(zonesFile, "site.pages.dev.", "site.pages.dev", 1)
	if err := os.WriteFile(path, []byte(relative), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer

	code := run(t.Context(), []string{"check", path}, &out, &errOut)
	if code != exitError {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}

	if !strings.Contains(errOut.String(), "trailing dot") {
		t.Fatalf("stderr %q", errOut.String())
	}
}

func TestPlanWithoutTokensIsRefused(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "zones.yaml")
	if err := os.WriteFile(path, []byte(zonesFile), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer

	code := run(t.Context(), []string{"plan", path}, &out, &errOut)
	if code != exitError {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}

	if !strings.Contains(errOut.String(), "DESEC_API_TOKEN is not set") {
		t.Fatalf("stderr %q", errOut.String())
	}
}

func TestVersionPrintsTheStamp(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer

	code := run(t.Context(), []string{"version"}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}

	if out.String() != version+"\n" {
		t.Fatalf("stdout %q, want %q", out.String(), version+"\n")
	}
}

// A zone signed elsewhere, in a file that would move its delegation at
// once: plan prints the plan, the refusal in it, and fails, and so does
// apply, before either service is written to (the fakes refuse any write
// with a 404, which would be the error reported).
func TestARefusedPlanExitsOne(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"plan", "apply"} {
		code, stdout, stderr := command(t, &fakes{rrsets: []desec.RRset{}, elsewhere: true}, name, zonesFile)

		if code != exitError {
			t.Fatalf("%s: exit %d, stdout %q", name, code, stdout)
		}

		if !strings.Contains(stdout, "~ www CNAME") ||
			!strings.Contains(stdout, "! refused: the delegation would move") {
			t.Fatalf("%s: stdout %q", name, stdout)
		}

		if !strings.Contains(stderr, "zone example.org: requirements failed: the delegation would move") {
			t.Fatalf("%s: stderr %q", name, stderr)
		}
	}
}

// The same zone held at its first phase: the record sets are the change,
// the registrar's part is held and said, and plan exits as for any change.
func TestAHeldZonePlansItsOwnStep(t *testing.T) {
	t.Parallel()

	staged := strings.Replace(zonesFile, "registrar: gandi", "registrar: gandi\n    phase: staged", 1)

	code, stdout, stderr := command(t, &fakes{rrsets: []desec.RRset{}, elsewhere: true}, "plan", staged)
	if code != exitChanges {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}

	for _, want := range []string{
		"zone example.org, held at phase staged",
		"~ www CNAME",
		"= DNSSEC key at registrar: id 5 alg 13 ksk stays; phase unsigned withdraws it",
		"= delegation at registrar: stays ns-1.gandi.net ns-2.gandi.net; phase delegated moves it to ns1.desec.io ns2.desec.org",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// Its record sets written, the held zone changes nothing and exits 0,
	// and still says what it holds.
	code, stdout, stderr = command(t, &fakes{elsewhere: true, rrsets: []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
	}}, "plan", staged)
	if code != exitOK || !strings.Contains(stdout, "No changes.") ||
		!strings.Contains(stdout, "phase unsigned withdraws it") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
