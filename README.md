# dnsctl

`dnsctl` makes [deSEC](https://desec.io) and the registrar match a zones file: the zone,
its record sets, the delegation, and the DNSSEC key published at the registrar. It talks
to both APIs itself; no third-party provider stands in between. The one registrar it
knows is Gandi.

It keeps no state: the file and the two services are compared on every run.

## Commands

```bash
dnsctl check zones.yaml    # load and validate the file; no token, no network
dnsctl plan zones.yaml     # print every change apply would make
dnsctl apply zones.yaml    # make them
dnsctl domains zones.yaml  # report each domain's registration at the registrar
dnsctl version
```

`plan` exits 0 when nothing would change and 2 when something would, as
`tofu plan -detailed-exitcode` does, so a workflow can gate on it. Any failure exits 1,
a plan `apply` would refuse among them (below).

Tokens come from the environment, never from a flag: an argument is in the process table
for every user of the machine to read, and in the shell's history. Each token is read
from its variable, or from the file named by the same variable with `_FILE` appended:

| Variable | What |
|----------|------|
| `DESEC_API_TOKEN` | A deSEC token restricted to the zones in the file. `plan` and `apply` need it. |
| `DESEC_CREATE_TOKEN` | A deSEC token whose only right is to create domains. `apply` needs it when a zone in the file does not exist yet; `plan` reports the creation without it. |
| `GANDI_PERSONAL_ACCESS_TOKEN` | A Gandi personal access token with domain management. `plan` and `apply` need it. |

The creation token is used for one call, creating a zone, and nothing else ever carries
that right. Set it for the apply that creates a zone and leave it out of every other run.

A token file holds the token on one line, and the newline at its end is dropped. The path
is anything that reads as a file, the descriptor of a shell's process substitution
included, so a token need not be written to a disk at all. A variable and its `_FILE`
both set is refused: one of the two is stale, and nothing says which.

### Tokens from 1Password

A token exported from a shell profile is inherited by every process that shell starts,
for as long as the shell lives. Give it to the one `dnsctl` process instead. Both ways
below use the [1Password CLI](https://www.1password.dev/cli/) and a
secret reference, `op://<vault>/<item>/<field>`, in place of the token.

[`op run`](https://www.1password.dev/cli/reference/commands/run/) resolves the references
it finds in an env file and sets the tokens for the command it runs, and for nothing
else. The file, `dnsctl.env` here, holds references, not tokens, so it can sit next to
the zones file:

```
DESEC_API_TOKEN=op://<vault>/<item>/<field>
GANDI_PERSONAL_ACCESS_TOKEN=op://<vault>/<item>/<field>
```

```bash
op run --env-file=dnsctl.env -- dnsctl plan zones.yaml
```

`op run` also conceals a token it resolved wherever the command prints it.

[`op read`](https://www.1password.dev/cli/reference/commands/read/) prints one secret, and
a process substitution (bash, zsh) hands it over as a file. The token goes from `op` to
`dnsctl` through a pipe: it is in no argument, no environment and no file on a disk.

```bash
DESEC_API_TOKEN_FILE=<(op read 'op://<vault>/<item>/<field>') \
GANDI_PERSONAL_ACCESS_TOKEN_FILE=<(op read 'op://<vault>/<item>/<field>') \
  dnsctl plan zones.yaml
```

The creation token comes the same way, as one more line of the env file or one more
`DESEC_CREATE_TOKEN_FILE=<(op read …)`, on the run that creates a zone.

## The zones file

```yaml
zones:
  - name: example.org
    registrar: gandi
    # phase: staged    # only while a zone signed elsewhere is being moved, below
    records:
      - subname: www
        type: CNAME
        ttl: 3600
        records: ["site.pages.dev."]
      - subname: ""
        type: MX
        ttl: 3600
        records: ["10 mail.example.net."]
```

The file is the whole zone: a record set present in DNS and absent from the file is
deleted on apply. The apex is the empty subname. The apex NS set is deSEC's own and is
never written. The record types are A, AAAA, CNAME, MX and TXT. A CNAME target and an MX
host are absolute, with the trailing dot: without it deSEC reads the name as relative to
the zone. A TTL is at least 3600, deSEC's minimum.

## What apply does, in order

1. Creates the zone at deSEC when it does not exist.
2. Writes the record sets that differ, in one request.
3. Sets the delegation at the registrar to deSEC's nameservers.
4. Publishes deSEC's key at the registrar, and withdraws every key deSEC does not have.

A zone delegated to deSEC is reconciled whole on every run. A zone whose delegation is
not deSEC's yet cannot take steps 3 and 4 in one run, and moves by phases.

## Moving a zone to deSEC

Two steps of the move are each followed by a wait, because resolvers cache what the
registry published before:

- A resolver keeps a DS record for its TTL after the registry stops serving it. If the
  zone is signed by another provider, that provider's key is at the registry as a DS. A
  delegation moved to deSEC while that DS is published, or inside its TTL after, sends
  the resolver to deSEC's answers with the old DS in hand.
- A resolver keeps a delegation for its NS records' TTL. deSEC's key published before
  that has passed meets resolvers still asking the old nameservers.

In both cases the answers do not validate, and the whole domain fails for that resolver.

So `dnsctl` refuses a plan that would, in one run:

- move the delegation while the registrar publishes a key deSEC does not have,
- move the delegation and publish deSEC's key, or
- withdraw a key deSEC does not have while the registrar publishes deSEC's key and the
  delegation is not deSEC's. No phase makes that state, a hand at the registrar does, and
  no phase leads out of it: the withdrawal would leave deSEC's DS alone over a zone
  another provider serves. Withdraw deSEC's key at the registrar by hand, then go on.

`plan` prints a refused plan with a `! refused:` line under the zone and exits 1, and
`apply` writes nothing, for that zone or any other in the file.

`dnsctl` keeps no state and cannot time a wait, so the zone's `phase` in the file says
how far the move has come, and you move it forward, one apply a phase:

| `phase` | What apply does | Wait before the next |
|---------|-----------------|----------------------|
| `staged` | Creates the zone at deSEC and writes its record sets. The registrar is not touched. | None: check the zone at deSEC's nameservers. |
| `unsigned` | Also withdraws every key at the registrar that deSEC does not have. | The DS record's TTL, from the moment the registry stops serving it. |
| `delegated` | Also moves the delegation to deSEC's nameservers. | The old delegation's NS TTL, from the moment the registry serves the new one: the larger of the TTL at the registry and in the old zone. |
| none | Also publishes deSEC's key. The zone is reconciled whole from here. | |

A zone signed elsewhere takes all of them. A domain that was never signed has no key to
withdraw: it starts at `delegated`, which carries `staged`, and loses the phase after
the wait.

Before the first apply of a zone signed elsewhere, read its plan at `staged`. It names
every key the registrar publishes that deSEC does not have, on a line that starts
`= DNSSEC key at registrar: id`. Compare them with the DS records the registry serves
(the `dig` commands below). If the registry serves a DS the plan does not list, stop:
the registrar's API does not show what the registry holds, and `dnsctl` would move the
delegation under a key it cannot see.

The provider the zone leaves keeps serving it through the whole move, and you keep its
copy there until the move is over: signed, with the key the registry has, until the
first wait has passed, since resolvers holding the DS validate its answers until then;
and answering until the second wait has passed, since resolvers holding the old
delegation still ask it. Records changed during the move are changed at both providers.

Each phase carries the ones before it, and none undoes a step already taken. `plan`
prints what a phase holds back on lines that start with `=`, each with the phase that
does it and the wait that comes first, and keeps printing them when the phase has nothing
left to change:

```
zone example.org, held at phase unsigned
  = delegation at registrar: stays ns-1.gandi.net ns-2.gandi.net; phase delegated moves it to ns1.desec.io ns2.desec.org, once the withdrawn key's DS record has expired from resolvers (its TTL, from the registry no longer serving it)
  = DNSSEC key at registrar: alg 13 ksk not published; after phase delegated, removing the phase publishes it
No changes.
```

The waits are yours to keep. `dnsctl` reads the registrar, not the registry: a registrar
takes a change at once and hands it to the registry after, so count each wait from what
the registry's own nameservers answer, with no cache in between:

```bash
dig +short NS world.                                    # the registry's nameservers, for a .world domain
dig +norecurse DS example.world @<one of them>          # gone, and its TTL while it is there
dig +norecurse NS example.world @<one of them>          # the delegation, and its TTL
```

Between `unsigned` and the end of the move the zone is not signed: resolvers treat it as
any unsigned zone.

## The registrations

A zone is served only while its domain is registered and delegated. A registration that
lapses, or a domain transferred away, takes every record down whatever the zone holds, so
`dnsctl domains` reads each domain of the file at the registrar and says what needs a
look:

```
domain example.org
    registration ends 2027-03-01, in 441 days
    auto-renew on
    transfer lock on
domain example.net
  ! registration ends 2026-12-30, in 15 days
  ! auto-renew off
  ! transfer lock off
3 to look at.
```

A line that starts with `!` is flagged:

- a registration that ends within 30 days, or `--days`, or has ended;
- auto-renew off;
- the transfer lock off, where the top-level domain offers one;
- a status under which the domain does not resolve or is on its way out: `clientHold`,
  `serverHold`, `inactive`, `redemptionPeriod`, `pendingRestore`, `pendingDelete`;
- a date or a setting the registrar's answer does not carry, which is reported as unknown
  and never as fine.

It exits 0 with nothing flagged and 2 with something, as `plan` does for changes, so a
scheduled workflow can gate on it. It needs `GANDI_PERSONAL_ACCESS_TOKEN` and no other
token, and it never writes: turning auto-renew on is a purchase, and yours to make.

## Releases

A release carries one archive per platform, `dnsctl_<version>_<os>_<arch>.tar.gz`, for
darwin/arm64, linux/amd64, linux/arm64, windows/amd64 and windows/arm64, an SBOM per
archive, and `checksums.txt` with its Sigstore bundle. Every asset has a GitHub build
provenance attestation:

```bash
gh attestation verify dnsctl_<version>_<os>_<arch>.tar.gz --repo farcloser/dnsctl \
  --signer-workflow farcloser/dnsctl/.github/workflows/release.yaml@refs/tags/v<version>
```

## Working on it

This repository is [`limen`](https://github.com/farcloser/limen)-enrolled, so the
interface is the usual one:

```bash
just lint
just test
just security
just fix
just do build go            # .build/dnsctl
just do release --local --dry-run
```

| Path | What |
|------|------|
| `cmd/dnsctl` | The command. |
| `internal/zones` | Reads and validates the zones file. |
| `internal/desec`, `internal/gandi` | The two API clients, each the slice of its API the tool uses. |
| `internal/reconcile` | Computes the plan and applies it. |
| `internal/domains` | Judges each domain's registration. |
