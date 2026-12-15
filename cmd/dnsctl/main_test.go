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
	"time"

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
	// registration is the domain as the registrar answers it, JSON.
	registration string
}

// The tokens the fakes answer to, and nothing else: a token read wrong, a
// newline kept from its file say, is a 401.
const (
	routineToken   = "routine-token"
	registrarToken = "registrar-token"
)

func (f *fakes) desec(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")

	switch {
	case r.Header.Get("Authorization") != "Token "+routineToken:
		http.Error(w, "bad token", http.StatusUnauthorized)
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
	case r.Header.Get("Authorization") != "Bearer "+registrarToken:
		http.Error(w, "bad token", http.StatusUnauthorized)
	case r.Method == http.MethodGet && r.URL.Path == "/v5/domain/domains/example.org" && f.registration != "":
		_, _ = w.Write([]byte(f.registration))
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

// environment is a process environment of a test's own: the tests then
// share nothing and run in parallel.
type environment map[string]string

func (e environment) lookup(name string) string { return e[name] }

// command runs plan or apply on a zones file against the fakes, the two
// tokens in their variables.
func command(t *testing.T, f *fakes, name, file string) (code int, stdout, stderr string) {
	t.Helper()

	return commandWith(t, f, environment{envDesec: routineToken, envGandi: registrarToken}, name, file)
}

// commandWith is command in the environment given. name is the command,
// with its flags when it has some.
func commandWith(
	t *testing.T, f *fakes, env environment, name, file string,
) (code int, stdout, stderr string) {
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

	args := append([]string{
		"--desec-base-url", ds.URL + "/api/v1/",
		"--gandi-base-url", gs.URL + "/v5/domain/",
	}, strings.Fields(name)...)

	code = run(t.Context(), env.lookup, append(args, path), &out, &errOut)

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

	code := run(t.Context(), environment{}.lookup, []string{"--no-such-flag"}, &stdout, &stderr)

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

	code := run(t.Context(), environment{}.lookup, []string{"check", path}, &out, &errOut)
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

	code := run(t.Context(), environment{}.lookup, []string{"check", path}, &out, &errOut)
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

	code := run(t.Context(), environment{}.lookup, []string{"plan", path}, &out, &errOut)
	if code != exitError {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}

	if !strings.Contains(errOut.String(), "DESEC_API_TOKEN is not set, nor DESEC_API_TOKEN_FILE") {
		t.Fatalf("stderr %q", errOut.String())
	}
}

// tokenFile writes content to a file of its own and returns the path.
func tokenFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// A token is read from the file its _FILE variable names, less the newline
// a file ends with: the fakes answer 401 to anything but the exact token.
// One token from a file and the other from its variable is the same run.
func TestTokensAreReadFromFiles(t *testing.T) {
	t.Parallel()

	for name, env := range map[string]environment{
		"both from files": {
			envDesec + fileSuffix: tokenFile(t, routineToken+"\n"),
			envGandi + fileSuffix: tokenFile(t, registrarToken+"\r\n"),
		},
		"no newline": {
			envDesec + fileSuffix: tokenFile(t, routineToken),
			envGandi + fileSuffix: tokenFile(t, registrarToken),
		},
		"one of each": {
			envDesec:              routineToken,
			envGandi + fileSuffix: tokenFile(t, registrarToken+"\n"),
		},
	} {
		f := &fakes{
			rrsets: []desec.RRset{{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}}},
		}

		code, stdout, stderr := commandWith(t, f, env, "plan", zonesFile)
		if code != exitOK {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

// What a token variable or file may not be, each refused before either
// service is asked anything, in words that name the variable and carry
// nothing the environment held: not the token, and not the path either,
// which is a token when one was put where the path goes.
func TestBadTokenSourcesAreRefused(t *testing.T) {
	t.Parallel()

	const secret = "sekrit-value"

	missing := filepath.Join(t.TempDir(), "absent")

	for name, tc := range map[string]struct {
		env  environment
		want string
	}{
		"variable and file": {
			env:  environment{envDesec: secret, envDesec + fileSuffix: tokenFile(t, secret)},
			want: "DESEC_API_TOKEN and DESEC_API_TOKEN_FILE are both set",
		},
		"file missing": {
			env:  environment{envDesec + fileSuffix: missing},
			want: "DESEC_API_TOKEN_FILE: failed to read resource: ",
		},
		"a token where the path goes": {
			env:  environment{envDesec + fileSuffix: secret},
			want: "DESEC_API_TOKEN_FILE: failed to read resource: ",
		},
		"file empty": {
			env:  environment{envDesec + fileSuffix: tokenFile(t, "\n")},
			want: "DESEC_API_TOKEN_FILE: invalid argument: the file is empty",
		},
		"byte order mark": {
			env:  environment{envDesec + fileSuffix: tokenFile(t, "\ufeff"+secret+"\n")},
			want: "DESEC_API_TOKEN_FILE does not hold one token",
		},
		"no-break space": {
			env:  environment{envDesec: secret + "\u00a0"},
			want: "DESEC_API_TOKEN does not hold one token",
		},
		"a letter outside ASCII": {
			env:  environment{envDesec: "sékrit-value"},
			want: "DESEC_API_TOKEN does not hold one token",
		},
		"bytes that are not text": {
			env:  environment{envDesec + fileSuffix: tokenFile(t, secret+"\xff\xfe")},
			want: "DESEC_API_TOKEN_FILE does not hold one token",
		},
		"delete": {
			env:  environment{envDesec: secret + "\x7f"},
			want: "DESEC_API_TOKEN does not hold one token",
		},
		"file of two lines": {
			env:  environment{envDesec + fileSuffix: tokenFile(t, secret+"\n"+secret+"\n")},
			want: "DESEC_API_TOKEN_FILE does not hold one token",
		},
		"file too large": {
			env:  environment{envDesec + fileSuffix: tokenFile(t, strings.Repeat(secret, 400))},
			want: "DESEC_API_TOKEN_FILE: invalid argument: the file holds more than 4096 bytes",
		},
		"variable with a space": {
			env:  environment{envDesec: secret + " " + secret},
			want: "DESEC_API_TOKEN does not hold one token",
		},
		"the creation token's file": {
			env: environment{
				envDesec: routineToken, envGandi: registrarToken,
				envDesecCreate + fileSuffix: missing,
			},
			want: "DESEC_CREATE_TOKEN_FILE: failed to read resource",
		},
		"the registrar's token": {
			env:  environment{envDesec: routineToken},
			want: "GANDI_PERSONAL_ACCESS_TOKEN is not set, nor GANDI_PERSONAL_ACCESS_TOKEN_FILE",
		},
	} {
		// The fakes answer nothing: a request is a 404, and a different error.
		code, stdout, stderr := commandWith(t, &fakes{}, tc.env, "plan", zonesFile)

		if code != exitError || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: exit %d, stderr %q, want %q", name, code, stderr, tc.want)
		}

		if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, "sékrit") {
			t.Errorf("%s: the output carries the token: %q %q", name, stdout, stderr)
		}

		for variable, value := range tc.env {
			if strings.Contains(stdout+stderr, value) {
				t.Errorf("%s: the output carries what %s held: %q %q", name, variable, stdout, stderr)
			}
		}
	}
}

// A token is not a flag any more: the old flag is an unknown one, and its
// value is not echoed back.
func TestATokenIsNotAFlag(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--desec-token", "sekrit-value", "version"},
		{"--desec-token=sekrit-value", "version"},
		{"--gandi-token=sekrit-value", "version"},
		{"--desec-create-token=sekrit-value", "version"},
	} {
		var out, errOut bytes.Buffer

		code := run(t.Context(), environment{}.lookup, args, &out, &errOut)
		if code != exitError || !strings.Contains(errOut.String(), "unknown flag") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}

		if strings.Contains(out.String()+errOut.String(), "sekrit-value") {
			t.Errorf("%v: the output carries the value: %q %q", args, out.String(), errOut.String())
		}
	}
}

// The usage names the three variables, since no flag does.
func TestUsageNamesTheTokenVariables(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer

	if code := run(t.Context(), environment{}.lookup, []string{"--help"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}

	for _, want := range []string{envDesec, envDesecCreate, envGandi, fileSuffix} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the usage lacks %q:\n%s", want, out.String())
		}
	}

	if strings.Contains(out.String(), "--desec-token") || strings.Contains(out.String(), "--gandi-token") {
		t.Errorf("the usage still has a token flag:\n%s", out.String())
	}
}

func TestVersionPrintsTheStamp(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer

	code := run(t.Context(), environment{}.lookup, []string{"version"}, &out, &errOut)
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

// --help prints the usage and ends the run there, with no error and
// status 0, wherever it is on the line: the command named beside it does
// not run. check and version stand for apply here, which would write.
func TestHelpEndsTheRun(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "zones.yaml")
	if err := os.WriteFile(path, []byte(zonesFile), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"--help"},
		{"plan", "--help"},
		{"apply", "--help"},
		{"check", path, "--help"},
		{"check", "--help", path},
		{"version", "--help"},
		{"--help", "version"},
	} {
		var out, errOut bytes.Buffer

		code := run(t.Context(), environment{}.lookup, args, &out, &errOut)
		if code != exitOK || errOut.Len() != 0 || !strings.Contains(out.String(), "Usage: dnsctl") {
			t.Errorf("%v: exit %d, stderr %q, stdout %q", args, code, errOut.String(), out.String())
		}

		if strings.Contains(out.String(), "valid, zones") || strings.Contains(out.String(), version+"\n") {
			t.Errorf("%v: the command ran after its help:\n%s", args, out.String())
		}
	}
}

// registrationEnding is a locked, auto-renewing domain whose registration
// ends that long from now.
func registrationEnding(in time.Duration) string {
	return `{"status": ["clientTransferProhibited"], "can_tld_lock": true, "autorenew": {"enabled": true},
		"dates": {"registry_ends_at": "` + time.Now().Add(in).UTC().Format(time.RFC3339) + `"}}`
}

// domains asks the registrar only: with its token and no other, a domain
// with nothing to look at exits 0, and one whose registration ends inside
// the window exits 2, as plan does for changes. The window is --days.
func TestDomainsReportsTheRegistrations(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour

	env := environment{envGandi: registrarToken}

	for name, tc := range map[string]struct {
		ends    time.Duration
		command string
		code    int
		want    string
	}{
		"far off":            {ends: 400 * day, command: "domains", code: exitOK, want: "Nothing to look at.\n"},
		"inside the default": {ends: 20 * day, command: "domains", code: exitChanges, want: "  ! registration ends "},
		"a shorter window":   {ends: 20 * day, command: "domains --days 7", code: exitOK, want: "Nothing to look at.\n"},
		"a longer window":    {ends: 400 * day, command: "domains --days 500", code: exitChanges, want: "1 to look at.\n"},
	} {
		f := &fakes{registration: registrationEnding(tc.ends)}

		code, stdout, stderr := commandWith(t, f, env, tc.command, zonesFile)
		if code != tc.code || !strings.Contains(stdout, tc.want) || !strings.HasPrefix(stdout, "domain example.org\n") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

func TestDomainsFailures(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		env     environment
		command string
		want    string
	}{
		"no token": {
			env:     environment{envDesec: routineToken},
			command: "domains",
			want:    "GANDI_PERSONAL_ACCESS_TOKEN is not set, nor GANDI_PERSONAL_ACCESS_TOKEN_FILE",
		},
		"a domain the registrar does not have": {
			env:     environment{envGandi: registrarToken},
			command: "domains",
			want:    "reading the registrations: domain example.org: resource not found",
		},
		"a window before now": {
			env:     environment{envGandi: registrarToken},
			command: "domains --days=-1",
			want:    "--days is -1",
		},
	} {
		// No registration in the fakes: the registrar answers 404.
		code, stdout, stderr := commandWith(t, &fakes{}, tc.env, tc.command, zonesFile)
		if code != exitError || !strings.Contains(stderr, tc.want) || stdout != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}
