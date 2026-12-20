package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/fragglerock/desec"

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
	// tokens is the account's tokens as deSEC lists them, JSON. Each has
	// the one default policy, which denies write.
	tokens string
	// created counts the tokens made: each creation is answered with an
	// error, the token made all the same.
	created atomic.Int32
	// asked counts the requests deSEC got.
	asked atomic.Int32
}

// The tokens the fakes answer to, and nothing else: a token read wrong, a
// newline kept from its file say, is a 401.
const (
	routineToken   = "routine-token"
	creationToken  = "creation-token"
	registrarToken = "registrar-token"
	adminToken     = "admin-token"
)

// admin is deSEC as the token that may manage tokens sees it, read-only.
func (f *fakes) admin(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case r.Method == http.MethodPost && path == "auth/tokens/":
		// The token is made, and the answer that carries its secret lost.
		f.created.Add(1)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	case r.Method != http.MethodGet:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	case path == "auth/tokens/" && f.created.Load() > 0:
		made := make([]desec.Token, f.created.Load())
		for i := range made {
			made[i] = desec.Token{ID: fmt.Sprintf("made-%d", i+1), Name: "infra-plan"}
		}

		_ = json.NewEncoder(w).Encode(made)
	case path == "auth/tokens/":
		_, _ = w.Write([]byte(f.tokens))
	case strings.HasSuffix(path, "/policies/rrsets/"):
		_, _ = w.Write([]byte(`[{"id": "p", "domain": null, "subname": null, "type": null, "perm_write": false}]`))
	case path == "domains/example.org/":
		_ = json.NewEncoder(w).Encode(desec.Domain{Name: "example.org"})
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

func (f *fakes) desec(w http.ResponseWriter, r *http.Request) {
	f.asked.Add(1)

	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")

	switch {
	case r.Header.Get("Authorization") == "Token "+adminToken && f.tokens != "":
		f.admin(w, r, path)
	case r.Header.Get("Authorization") != "Token "+routineToken:
		http.Error(w, "bad token", http.StatusUnauthorized)
	case strings.HasPrefix(path, "auth/"):
		// The routine token may not manage tokens.
		http.Error(w, "no right", http.StatusForbidden)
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

	return commandOn(t, f.desec, f.gandi, env, name, file)
}

// commandOn is commandWith against the two services given.
func commandOn(
	t *testing.T, desecAPI, gandiAPI http.HandlerFunc, env environment, name, file string,
) (code int, stdout, stderr string) {
	t.Helper()

	return commandAt(t, standIn(t, desecAPI, nil), standIn(t, gandiAPI, nil), env, name, file)
}

// standIn serves a service over TLS as config has it, httptest's own when
// it is nil.
func standIn(t *testing.T, api http.HandlerFunc, config *tls.Config) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(api)
	srv.TLS = config
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv
}

// commandAt is commandWith against the two stand-ins given, their
// certificate the roots the command is told to trust.
func commandAt(
	t *testing.T, ds, gs *httptest.Server, env environment, name, file string,
) (code int, stdout, stderr string) {
	t.Helper()

	dir := t.TempDir()

	path := filepath.Join(dir, "zones.yaml")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}

	// The two stand-ins present the one certificate httptest has.
	roots := filepath.Join(dir, "roots.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ds.Certificate().Raw})

	if err := os.WriteFile(roots, certificate, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer

	args := append([]string{
		"--desec-base-url", ds.URL + "/api/v1/",
		"--gandi-base-url", gs.URL + "/v5/domain/",
		"--roots", roots,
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

// created is deSEC and Gandi for an apply that creates the zone: deSEC does
// not hold it and its delegation is deSEC's already. A call is answered to
// the token that may make it and to no other, and the writes are kept.
type created struct {
	mu     sync.Mutex
	exists bool
	writes []string
	// How many POSTs each service is still to turn away with a 429
	// before it takes one.
	desecLimit, gandiLimit int
}

// turnedAway answers a POST with a 429 while some are left to be, and
// reports whether it did.
func (c *created) turnedAway(w http.ResponseWriter, r *http.Request, left *int) bool {
	if r.Method != http.MethodPost || *left == 0 {
		return false
	}

	*left--

	c.writes = append(c.writes, "429")

	w.Header().Set("Retry-After", "1")
	http.Error(w, "too many requests", http.StatusTooManyRequests)

	return true
}

func (c *created) desec(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()

	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	creation := r.Method == http.MethodPost && path == "domains/"

	may := "Token " + routineToken
	if creation {
		may = "Token " + creationToken
	}

	switch {
	case r.Header.Get("Authorization") != may:
		c.writes = append(c.writes, "refused: "+r.Method+" "+path)

		http.Error(w, "not this token's to do", http.StatusForbidden)
	case c.turnedAway(w, r, &c.desecLimit):
	case creation:
		c.exists = true
		c.writes = append(c.writes, "desec create")

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(desec.Domain{
			Name: "example.org", Keys: []desec.Key{{DNSKey: "257 3 13 NEWKEY", Flags: 257, Managed: true}},
		})
	case r.Method == http.MethodGet && path == "domains/example.org/" && c.exists:
		_ = json.NewEncoder(w).Encode(desec.Domain{Name: "example.org"})
	case r.Method == http.MethodGet && path == "domains/example.org/rrsets/":
		_, _ = w.Write([]byte("[]"))
	case r.Method == http.MethodPut && path == "domains/example.org/rrsets/":
		c.writes = append(c.writes, "desec rrsets")
		_, _ = w.Write([]byte("[]"))
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

func (c *created) gandi(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()

	path := strings.TrimPrefix(r.URL.Path, "/v5/domain/domains/example.org/")

	switch {
	case r.Header.Get("Authorization") != "Bearer "+registrarToken:
		c.writes = append(c.writes, "refused: "+r.Method+" "+path)

		http.Error(w, "not this token's to do", http.StatusForbidden)
	case c.turnedAway(w, r, &c.gandiLimit):
	case r.Method == http.MethodGet && path == "nameservers":
		_ = json.NewEncoder(w).Encode(reconcile.Nameservers())
	case r.Method == http.MethodGet && path == "dnskeys":
		_, _ = w.Write([]byte("[]"))
	case r.Method == http.MethodPost && path == "dnskeys":
		c.writes = append(c.writes, "gandi create key")

		w.WriteHeader(http.StatusCreated)
	default:
		http.Error(w, r.Method+" "+path, http.StatusNotFound)
	}
}

// The creation token creates the zone and does nothing else, the routine
// token writes its records, and the registrar's token publishes its key.
func TestApplyMakesEachCallWithItsOwnToken(t *testing.T) {
	t.Parallel()

	services := &created{}
	env := environment{envDesec: routineToken, envDesecCreate: creationToken, envGandi: registrarToken}

	code, stdout, stderr := commandOn(t, services.desec, services.gandi, env, "apply", zonesFile)

	want := []string{"desec create", "desec rrsets", "gandi create key"}
	if code != exitOK || !slices.Equal(services.writes, want) {
		t.Fatalf("exit %d, writes %v, want %v\nstdout %q\nstderr %q", code, services.writes, want, stdout, stderr)
	}
}

// Gandi answers at TLS 1.2 and no higher, and is reached; deSEC is asked at
// TLS 1.3 with a post-quantum hybrid key exchange, and a server that has
// less gets no request.
func TestEachServiceIsAskedAtItsTLSLevel(t *testing.T) {
	t.Parallel()

	held := []desec.RRset{{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}}}
	env := environment{envDesec: routineToken, envGandi: registrarToken}

	f := &fakes{rrsets: held}
	old := standIn(t, f.gandi, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})

	code, stdout, stderr := commandAt(t, standIn(t, f.desec, nil), old, env, "plan", zonesFile)
	if code != exitOK || !strings.Contains(stdout, "No changes.") {
		t.Errorf("Gandi at TLS 1.2: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	lesser := map[string]*tls.Config{
		"TLS 1.2": {MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
		"no hybrid key exchange": {
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384},
		},
	}

	// Every client deSEC is asked with: the routine token's, and the one
	// of the token that manages tokens.
	for command, with := range map[string]struct {
		env  environment
		file string
	}{
		"plan":        {env: env, file: zonesFile},
		"tokens plan": {env: environment{envDesecAdmin: adminToken}, file: tokensFile},
	} {
		for name, config := range lesser {
			f := &fakes{rrsets: held, tokens: "[]"}

			code, stdout, stderr := commandAt(
				t, standIn(t, f.desec, config), standIn(t, f.gandi, nil), with.env, command, with.file,
			)
			if code != exitError || f.asked.Load() != 0 {
				t.Errorf(
					"%s, deSEC with %s: exit %d, requests %d, stdout %q, stderr %q",
					command, name, code, f.asked.Load(), stdout, stderr,
				)
			}
		}
	}
}

// A read that deSEC fails once is asked again, and the plan is that of a
// deSEC that answered.
func TestAReadThatFailsIsAskedAgain(t *testing.T) {
	t.Parallel()

	f := &fakes{rrsets: []desec.RRset{
		{Subname: "www", Type: "CNAME", TTL: 3600, Records: []string{"site.pages.dev."}},
	}}

	var failed atomic.Bool

	flaky := func(w http.ResponseWriter, r *http.Request) {
		if failed.CompareAndSwap(false, true) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)

			return
		}

		f.desec(w, r)
	}

	env := environment{envDesec: routineToken, envGandi: registrarToken}

	code, stdout, stderr := commandOn(t, flaky, f.gandi, env, "plan", zonesFile)
	if code != exitOK || !failed.Load() || !strings.Contains(stdout, "No changes.") {
		t.Fatalf("exit %d, failed once %t, stdout %q, stderr %q", code, failed.Load(), stdout, stderr)
	}
}

// A stand-in is trusted for the roots the command is given and for nothing
// else: without them its certificate is refused and it gets no request.
func TestRootsAreWhatTrustsAStandIn(t *testing.T) {
	t.Parallel()

	f := &fakes{}
	ds, gs := standIn(t, f.desec, nil), standIn(t, f.gandi, nil)

	dir := t.TempDir()
	zones, empty := filepath.Join(dir, "zones.yaml"), filepath.Join(dir, "empty.pem")

	for path, content := range map[string]string{zones: zonesFile, empty: "no certificate\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	env := environment{envDesec: routineToken, envGandi: registrarToken}
	bases := []string{"--desec-base-url", ds.URL + "/api/v1/", "--gandi-base-url", gs.URL + "/v5/domain/"}

	for name, tc := range map[string]struct {
		flags []string
		want  string
	}{
		"no roots":                       {want: "certificate"},
		"roots that hold no certificate": {flags: []string{"--roots", empty}, want: "holds no certificate"},
	} {
		var out, errOut bytes.Buffer

		args := slices.Concat(bases, tc.flags, []string{"plan", zones})

		code := run(t.Context(), env.lookup, args, &out, &errOut)
		if code != exitError || !strings.Contains(errOut.String(), tc.want) || f.asked.Load() != 0 {
			t.Errorf("%s: exit %d, requests %d, stderr %q", name, code, f.asked.Load(), errOut.String())
		}
	}
}

// A creation a service turns away with a 429 is asked again after the wait
// it names, the zone's at deSEC and the key's at Gandi, and the run goes on.
func TestACreationTurnedAwayForItsRateIsAskedAgain(t *testing.T) {
	t.Parallel()

	services := &created{desecLimit: 1, gandiLimit: 1}
	env := environment{envDesec: routineToken, envDesecCreate: creationToken, envGandi: registrarToken}

	code, stdout, stderr := commandOn(t, services.desec, services.gandi, env, "apply", zonesFile)

	want := []string{"429", "desec create", "desec rrsets", "429", "gandi create key"}
	if code != exitOK || !slices.Equal(services.writes, want) {
		t.Fatalf("exit %d, writes %v, want %v\nstdout %q\nstderr %q", code, services.writes, want, stdout, stderr)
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
			want:    "reading the registrations: domain example.org: Gandi: GET domains/example.org: 404",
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

const tokensFile = zonesFile + `
tokens:
  plan: infra-plan
`

// The command's own client retries a request that fails, and a creation is
// not one to make twice: deSEC made the token, the answer was lost, and the
// run says which token nobody holds the secret of, having made no second.
func TestTokensApplyCreatesATokenOnce(t *testing.T) {
	t.Parallel()

	f := &fakes{tokens: `[]`}
	dir := t.TempDir()

	code, stdout, stderr := commandWith(
		t, f, environment{envDesecAdmin: adminToken}, "tokens apply --secrets-dir="+dir, tokensFile,
	)
	if code != exitError || f.created.Load() != 1 ||
		!strings.Contains(stderr, "deSEC made it (id made-1) and its answer") {
		t.Fatalf("exit %d after %d creations, stdout %q, stderr %q", code, f.created.Load(), stdout, stderr)
	}

	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("a secret file is left for a secret that never arrived: %v", left[0].Name())
	}
}

// A secrets directory in a git repository ends the run before deSEC is
// asked anything, with a token to create or with none: at the work tree's
// top, under it, and in its git directory.
func TestTokensApplyRefusesASecretsDirectoryInARepository(t *testing.T) {
	t.Parallel()

	clone := t.TempDir()
	for _, dir := range []string{".git", "sub"} {
		if err := os.Mkdir(filepath.Join(clone, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	for _, held := range []string{`[]`, `[{"id": "1", "name": "infra-plan"}]`} {
		for _, dir := range []string{clone, filepath.Join(clone, "sub"), filepath.Join(clone, ".git")} {
			f := &fakes{tokens: held}

			code, stdout, stderr := commandWith(
				t, f, environment{envDesecAdmin: adminToken}, "tokens apply --secrets-dir="+dir, tokensFile,
			)
			if code != exitError || f.asked.Load() != 0 || !strings.Contains(stderr, "is in the git repository at") {
				t.Errorf(
					"%s, account %s: exit %d after %d requests, stdout %q, stderr %q",
					dir, held, code, f.asked.Load(), stdout, stderr,
				)
			}

			if left, _ := os.ReadDir(dir); len(left) != 0 && dir != clone {
				t.Errorf("%s: something is written there: %v", dir, left[0].Name())
			}
		}
	}
}

// The tokens commands read the admin token and no other, and end as plan
// and apply do: 0 with nothing to change, 2 with something, 1 when the plan
// is refused or cannot be made.
func TestTokensCommands(t *testing.T) {
	t.Parallel()

	env := environment{envDesecAdmin: adminToken}

	for name, tc := range map[string]struct {
		env     environment
		tokens  string
		file    string
		command string
		code    int
		stdout  string
		stderr  string
	}{
		"as the file implies": {
			env: env, tokens: `[{"id": "1", "name": "infra-plan"}, {"id": "2", "name": "another"}]`,
			file: tokensFile, command: "tokens plan", code: exitOK,
			stdout: "1 token in the account not named in the file: not looked at.\nNo changes.\n",
		},
		"a token to create": {
			env: env, tokens: `[]`, file: tokensFile, command: "tokens plan", code: exitChanges,
			stdout: "  + the token itself, its secret written to desec-plan.token\n",
		},
		"a token to create and nowhere for its secret": {
			env: env, tokens: `[]`, file: tokensFile, command: "tokens apply", code: exitError,
			stderr: "no directory is given to put its secret in (--secrets-dir)",
		},
		"a refused plan": {
			env: env, tokens: `[{"id": "1", "name": "infra-plan", "perm_manage_tokens": true}]`,
			file: tokensFile, command: "tokens plan", code: exitError,
			stdout: "  ! refused: it may manage tokens", stderr: "plan refused: requirements failed: token infra-plan",
		},
		"a refused plan is not applied": {
			env: env, tokens: `[{"id": "1", "name": "infra-plan", "perm_manage_tokens": true}]`,
			file: tokensFile, command: "tokens apply", code: exitError, stderr: "plan refused",
		},
		"no admin token": {
			env: environment{envDesec: routineToken, envGandi: registrarToken}, tokens: `[]`,
			file: tokensFile, command: "tokens plan", code: exitError,
			stderr: "DESEC_ADMIN_TOKEN is not set, nor DESEC_ADMIN_TOKEN_FILE",
		},
		"a token that may not manage tokens": {
			env: environment{envDesecAdmin: routineToken}, tokens: `[]`,
			file: tokensFile, command: "tokens plan", code: exitError,
			stderr: "the token given must be one that may manage tokens",
		},
		"a file that names no token": {
			env: env, tokens: `[]`, file: zonesFile, command: "tokens plan", code: exitError,
			stderr: "the zones file names no token",
		},
	} {
		code, stdout, stderr := commandWith(t, &fakes{tokens: tc.tokens}, tc.env, tc.command, tc.file)
		if code != tc.code || !strings.Contains(stdout, tc.stdout) || !strings.Contains(stderr, tc.stderr) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}

		if strings.Contains(stdout+stderr, adminToken) || strings.Contains(stdout+stderr, routineToken) {
			t.Errorf("%s: the output carries a token: %q %q", name, stdout, stderr)
		}
	}
}
