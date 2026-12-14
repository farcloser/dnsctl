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
dnsctl version
```

`plan` exits 0 when nothing would change and 2 when something would, as
`tofu plan -detailed-exitcode` does, so a workflow can gate on it. Any failure exits 1.

Tokens come from the environment:

| Variable | What |
|----------|------|
| `DESEC_API_TOKEN` | A deSEC token restricted to the zones in the file. `plan` and `apply` need it. |
| `DESEC_CREATE_TOKEN` | A deSEC token whose only right is to create domains. `apply` needs it when a zone in the file does not exist yet; `plan` reports the creation without it. |
| `GANDI_PERSONAL_ACCESS_TOKEN` | A Gandi personal access token with domain management. `plan` and `apply` need it. |

The creation token is used for one call, creating a zone, and nothing else ever carries
that right.

## The zones file

```yaml
zones:
  - name: example.org
    registrar: gandi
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

The key is last so that a resolver never sees a signed delegation to a zone still served
unsigned. A zone created in a run has its key published in the same run: deSEC returns
the keys on creation.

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
