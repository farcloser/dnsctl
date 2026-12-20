// dnsctl makes deSEC and the registrar match the zones file.
//
// plan reads both and prints every change; apply makes them. A zone's phase
// in the file holds apply at one step of its move, and a plan that would
// move a delegation under another signer's published key is refused by
// both. Tokens come from the environment, each in a variable of its own or
// in a file a variable names, and never from a flag (tokens.go).
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/alecthomas/kong"
	"github.com/mycophonic/primordium/app"
	"github.com/mycophonic/primordium/app/shutdown"
	"github.com/mycophonic/primordium/fault"
	"go.farcloser.world/fragglerock/desec"
	"go.farcloser.world/fragglerock/gandi"
	"go.farcloser.world/xhttp"
	"go.farcloser.world/xhttp/limit"
	"go.farcloser.world/xhttp/retry"

	"github.com/farcloser/dnsctl/internal/domains"
	"github.com/farcloser/dnsctl/internal/reconcile"
	"github.com/farcloser/dnsctl/internal/tokens"
	"github.com/farcloser/dnsctl/internal/zones"
)

// Exit statuses: plan says whether anything would change the way
// `tofu plan -detailed-exitcode` does, so a workflow can gate on it, and
// domains says the same way whether anything needs a look.
const (
	exitOK      = 0
	exitError   = 1
	exitChanges = 2
)

const hoursPerDay = 24

// deSEC allows two record-set writes per second per zone, and both
// services answer 429 with Retry-After, which the transport honours for a
// read and a PUT: a POST that is refused is not sent again, and the run
// fails. deSEC is asked at TLS 1.3 with a post-quantum hybrid key exchange
// and nothing less.
const (
	requestsPerSecond = 2
	maxRetries        = 5
	initialBackoff    = time.Second
	maxBackoff        = time.Minute
)

// description is the head of the usage text. The tokens are in it because
// no flag carries them, so nothing else in the usage would name them.
const description = `Make deSEC and the registrar match the zones file.

Tokens come from the environment, never from a flag. Each is read from its variable, or from the file named by the same variable with ` + fileSuffix + ` appended:

  ` + envDesec + `
      deSEC token, restricted to the zones in the file.
  ` + envDesecCreate + `
      deSEC token whose only right is to create domains. apply needs
      it when a zone in the file does not exist yet.
  ` + envGandi + `
      Gandi personal access token with domain management.
  ` + envDesecAdmin + `
      deSEC token that may manage tokens: the account's root. Only the
      tokens commands read it; give it to no other run.`

// version is stamped by the build (-X main.version): the tag on a release,
// `git describe` on a development build.
var version = "dev"

type rootCommand struct {
	DesecBaseURL string `default:"https://desec.io/api/v1/"                                                                  help:"deSEC API base."        hidden:""`
	GandiBaseURL string `default:"https://api.gandi.net/v5/domain/"                                                          help:"Gandi domain API base." hidden:""`
	Roots        string `help:"Certificate authorities both API bases are trusted by, in place of the system's: a PEM file." hidden:""                     type:"existingfile"`

	Check   checkCommand   `cmd:"" help:"Load and validate the zones file. No token and no network."`
	Plan    planCommand    `cmd:"" help:"Show what apply would change. Exit 2 when something would, 1 when apply would refuse it."`
	Apply   applyCommand   `cmd:"" help:"Make deSEC and the registrar match the zones file."`
	Tokens  tokensCommand  `cmd:"" help:"Give the deSEC tokens the zones file names the rights its zones imply."`
	Domains domainsCommand `cmd:"" help:"Report each domain's registration at the registrar: its end, auto-renew, the transfer lock. Reads only. Exit 2 when something needs a look."`
	Version versionCommand `cmd:"" help:"Print the version."`

	// Where the plan is written, and where the tokens are looked up;
	// unexported, so kong leaves them alone.
	out io.Writer
	env func(string) string
}

type checkCommand struct {
	Zones string `arg:"" help:"The zones file." type:"existingfile"`
}

type planCommand struct {
	Zones string `arg:"" help:"The zones file." type:"existingfile"`
}

type applyCommand struct {
	Zones string `arg:"" help:"The zones file." type:"existingfile"`
}

type domainsCommand struct {
	Zones string `arg:""       help:"The zones file."                                      type:"existingfile"`
	Days  int    `default:"30" help:"Flag a registration that ends within this many days."`
}

type tokensCommand struct {
	Plan  tokensPlanCommand  `cmd:"" help:"Show how the tokens the file names differ from what its zones imply. Exit 2 when they do, 1 when apply would refuse."`
	Apply tokensApplyCommand `cmd:"" help:"Set the tokens the file names to what its zones imply, and create those the account lacks."`
}

type tokensPlanCommand struct {
	Zones string `arg:""                                                                              help:"The zones file." type:"existingfile"`
	Prune bool   `help:"Plan the removal of every policy the file does not imply, on its own tokens."`
}

type tokensApplyCommand struct {
	Zones      string `arg:""                                                                                                                             help:"The zones file." type:"existingfile"`
	Prune      bool   `help:"Remove every policy the file does not imply, on its own tokens."`
	SecretsDir string `help:"Directory a new token's secret is written to, in a file of its own, never over another. One in a git repository is refused." type:"existingdir"`
}

type versionCommand struct{}

// The two ways a run ends with exitChanges, each after printing what it
// found: a plan with changes, and a report with something flagged.
var (
	errChanges = errors.New("changes pending")
	errFlagged = errors.New("something to look at")
)

// client returns one service's HTTP client, at the TLS level that service
// takes: each has a transport of its own, so its level and its pace are
// its alone.
func (root *rootCommand) client(level xhttp.TLSLevel) (*http.Client, error) {
	config := xhttp.Config{
		TLS: level,
		// Both services are vouched for by the public web's authorities,
		// none of which issues the keys xhttp takes by default.
		Certificates: xhttp.AnyKeys,
		UserAgent:    "dnsctl",
	}

	// The system's roots when the flag is not given.
	if root.Roots != "" {
		pem, err := os.ReadFile(root.Roots)
		if err != nil {
			return nil, fmt.Errorf("%w: --roots: %w", fault.ErrReadFailure, err)
		}

		config.Roots = x509.NewCertPool()
		if !config.Roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: --roots: %s holds no certificate", fault.ErrInvalidArgument, root.Roots)
		}
	}

	client := xhttp.NewClient(config)

	// The pace under the retries: a retry is spaced as a first attempt is.
	transport := limit.Spaced(client.Transport, time.Second/requestsPerSecond)
	client.Transport = retry.NewTransport(transport, retry.Options{
		Retries:    maxRetries,
		Backoff:    initialBackoff,
		MaxBackoff: maxBackoff,
	})

	return client, nil
}

// registrar returns what reads Gandi and what writes to it, on one
// connection pool and one rate limit. The token is read here, not while
// parsing: check runs without it.
func (root *rootCommand) registrar() (*gandi.Reader, *gandi.Writer, error) {
	token, err := root.required(envGandi)
	if err != nil {
		return nil, nil, err
	}

	// api.gandi.net refuses a TLS 1.3 handshake ("protocol version not
	// supported", the server's alert, on every attempt) and answers at
	// 1.2, so this one client gets Go's default TLS. Nothing else does.
	client, err := root.client(xhttp.Legacy)
	if err != nil {
		return nil, nil, err
	}

	reader, err := gandi.NewReader(client, root.GandiBaseURL, token)
	if err != nil {
		return nil, nil, fmt.Errorf("Gandi client: %w", err)
	}

	writer, err := gandi.NewWriter(client, root.GandiBaseURL, token)
	if err != nil {
		return nil, nil, fmt.Errorf("Gandi client: %w", err)
	}

	return reader, writer, nil
}

func (root *rootCommand) reconciler() (*reconcile.Reconciler, error) {
	routine, err := root.required(envDesec)
	if err != nil {
		return nil, err
	}

	// apply needs this one only for a zone that does not exist yet, and
	// says so then.
	create, err := root.token(envDesecCreate)
	if err != nil {
		return nil, err
	}

	rec := &reconcile.Reconciler{}

	if rec.Registry, rec.Registrar, err = root.registrar(); err != nil {
		return nil, err
	}

	client, err := root.client(xhttp.AnyHybrid)
	if err != nil {
		return nil, err
	}

	if rec.Zones, err = desec.NewReader(client, root.DesecBaseURL, routine); err != nil {
		return nil, fmt.Errorf("deSEC client: %w", err)
	}

	if rec.Records, err = desec.NewWriter(client, root.DesecBaseURL, routine); err != nil {
		return nil, fmt.Errorf("deSEC client: %w", err)
	}

	if create != "" {
		if rec.Creation, err = desec.NewWriter(client, root.DesecBaseURL, create); err != nil {
			return nil, fmt.Errorf("deSEC client: %w", err)
		}
	}

	return rec, nil
}

// plan loads the file and computes the changes; both commands start here.
func (root *rootCommand) plan(ctx context.Context, path string) (*reconcile.Reconciler, *reconcile.Plan, error) {
	cfg, err := zones.Load(path)
	if err != nil {
		return nil, nil, fmt.Errorf("zones file: %w", err)
	}

	rec, err := root.reconciler()
	if err != nil {
		return nil, nil, err
	}

	plan, err := rec.Plan(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("planning: %w", err)
	}

	plan.Write(root.out)

	// A plan apply would refuse fails here, for plan as for apply: it is
	// printed first, the refusal on the zone's own lines, and no approval
	// is asked for a change that cannot be made.
	if err := plan.Refused(); err != nil {
		return nil, nil, fmt.Errorf("plan refused: %w", err)
	}

	return rec, plan, nil
}

func (cmd *checkCommand) Run(root *rootCommand) error {
	cfg, err := zones.Load(cmd.Zones)
	if err != nil {
		return fmt.Errorf("zones file: %w", err)
	}

	fmt.Fprintf(root.out, "%s: valid, zones: %d\n", cmd.Zones, len(cfg.Zones))

	return nil
}

func (*versionCommand) Run(root *rootCommand) error {
	if _, err := fmt.Fprintln(root.out, version); err != nil {
		return fmt.Errorf("%w: printing the version: %w", fault.ErrWriteFailure, err)
	}

	return nil
}

func (cmd *planCommand) Run(ctx context.Context, root *rootCommand) error {
	_, plan, err := root.plan(ctx, cmd.Zones)
	if err != nil {
		return err
	}

	if !plan.Empty() {
		return errChanges
	}

	return nil
}

// tokens loads the file and plans its tokens; both tokens commands start
// here. They read the admin token and no other.
func (root *rootCommand) tokens(ctx context.Context, path string, prune bool) (*tokens.Manager, *tokens.Plan, error) {
	cfg, err := zones.Load(path)
	if err != nil {
		return nil, nil, fmt.Errorf("zones file: %w", err)
	}

	admin, err := root.required(envDesecAdmin)
	if err != nil {
		return nil, nil, err
	}

	client, err := root.client(xhttp.AnyHybrid)
	if err != nil {
		return nil, nil, err
	}

	account, err := desec.NewAdmin(client, root.DesecBaseURL, admin)
	if err != nil {
		return nil, nil, fmt.Errorf("deSEC client: %w", err)
	}

	manager := &tokens.Manager{DeSEC: account}

	plan, err := manager.Plan(ctx, cfg, prune)
	if err != nil {
		return nil, nil, fmt.Errorf("planning the tokens: %w", err)
	}

	plan.Write(root.out)

	if err := plan.Refused(); err != nil {
		return nil, nil, fmt.Errorf("plan refused: %w", err)
	}

	return manager, plan, nil
}

func (cmd *tokensPlanCommand) Run(ctx context.Context, root *rootCommand) error {
	_, plan, err := root.tokens(ctx, cmd.Zones, cmd.Prune)
	if err != nil {
		return err
	}

	if !plan.Empty() {
		return errChanges
	}

	return nil
}

func (cmd *tokensApplyCommand) Run(ctx context.Context, root *rootCommand) error {
	// Before deSEC is asked anything: a directory that is refused is refused
	// whatever the account holds, and not only on the day a token is created.
	if cmd.SecretsDir != "" {
		if err := tokens.CheckSecretsDir(cmd.SecretsDir); err != nil {
			return fmt.Errorf("applying: %w", err)
		}
	}

	manager, plan, err := root.tokens(ctx, cmd.Zones, cmd.Prune)
	if err != nil {
		return err
	}

	if plan.Empty() {
		return nil
	}

	if err := manager.Apply(ctx, plan, cmd.SecretsDir); err != nil {
		return fmt.Errorf("applying: %w", err)
	}

	return nil
}

// Run needs the registrar's token and no other: the report asks deSEC
// nothing.
func (cmd *domainsCommand) Run(ctx context.Context, root *rootCommand) error {
	cfg, err := zones.Load(cmd.Zones)
	if err != nil {
		return fmt.Errorf("zones file: %w", err)
	}

	if cmd.Days < 0 {
		return fmt.Errorf("%w: --days is %d", fault.ErrInvalidArgument, cmd.Days)
	}

	registry, _, err := root.registrar()
	if err != nil {
		return err
	}

	report, err := domains.Check(ctx, registry, cfg, time.Now(), time.Duration(cmd.Days)*hoursPerDay*time.Hour)
	if err != nil {
		return fmt.Errorf("reading the registrations: %w", err)
	}

	report.Write(root.out)

	if report.Flagged() > 0 {
		return errFlagged
	}

	return nil
}

func (cmd *applyCommand) Run(ctx context.Context, root *rootCommand) error {
	rec, plan, err := root.plan(ctx, cmd.Zones)
	if err != nil {
		return err
	}

	if plan.Empty() {
		return nil
	}

	if err := rec.Apply(ctx, plan); err != nil {
		return fmt.Errorf("applying: %w", err)
	}

	return nil
}

// run parses args and runs the command, writing the plan to stdout and
// usage to stderr, and returns the exit status. env is where the tokens
// are looked up, the process environment outside a test. The context is bound to
// the interface type the Run methods take; kong binds by concrete type
// otherwise, and the one app.Main hands out is not context.Context.
func run(ctx context.Context, env func(string) string, args []string, stdout, stderr io.Writer) int {
	root := rootCommand{out: stdout, env: env}

	// kong ends a run by calling its exit function, after printing the
	// usage for --help. A test calls run, so the function cannot end the
	// process: it records the status, and run returns it as soon as the
	// parse is back. Were it ignored, kong would read the rest of the line
	// and the command on it would run: apply with --help would apply.
	exit := -1

	parser, err := kong.New(&root,
		kong.Name("dnsctl"),
		kong.Description(description),
		kong.UsageOnError(),
		kong.Writers(stdout, stderr),
		kong.Exit(func(code int) {
			if exit < 0 {
				exit = code
			}
		}),
		kong.BindTo(ctx, (*context.Context)(nil)),
	)
	if err != nil {
		fmt.Fprintln(stderr, "dnsctl:", err)

		return exitError
	}

	kctx, err := parser.Parse(args)

	if exit >= 0 {
		return exit
	}

	if err != nil {
		parser.Errorf("%s", err)

		return exitError
	}

	err = kctx.Run(&root)

	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errChanges), errors.Is(err, errFlagged):
		return exitChanges
	default:
		fmt.Fprintln(stderr, "dnsctl:", err)

		return exitError
	}
}

func main() {
	// Main runs the handlers it registered (the reporter's flush, the stores)
	// however run ends, and exits with the status an ExitError asks for,
	// silently: the changes status is 2, and every message is already printed.
	app.Main(&app.Options{Name: "dnsctl", Version: version}, func(ctx context.Context) error {
		if code := run(ctx, os.Getenv, os.Args[1:], os.Stdout, os.Stderr); code != exitOK {
			return shutdown.ExitError(code)
		}

		return nil
	})
}
