# composevet

Static review of Docker Compose files. It reads `compose.yaml`,
`docker-compose.yml` and their override files without a Docker daemon and
points at the service settings that widen the blast radius: privileged
containers, the Docker socket mounted in, host networking, dangerous
capabilities, sensitive bind mounts, plaintext secrets in `environment`,
unconfined seccomp, host devices and services that still run as root or have
no resource limits.

Standard library only, with a small YAML reader for the subset Compose files
use (block mappings and sequences, inline lists, quoted scalars, comments,
block scalars).

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `privileged` | high | `privileged: true`. |
| `docker-socket-mount` | high | A volume mounts `/var/run/docker.sock`. |
| `dangerous-capability` | high | `cap_add` contains ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, SYS_RAWIO, DAC_READ_SEARCH, SYS_BOOT or MAC_ADMIN. |
| `sensitive-bind-mount` | high | A bind mount source is `/`, `/etc`, `/proc`, `/sys`, `/dev`, `/var/run`, `/run`, `/boot`, `/root` or `/home` (or a path under them). Named volumes are not reported. |
| `host-namespace` | medium | `network_mode: host`, `pid: host` or `ipc: host`. |
| `plaintext-secret-env` | medium | An `environment` entry whose name looks like a secret (password, token, api_key, ...) has a literal value. `${VAR}` references, `$VAR` references and pass-through entries without a value are fine. The value is never printed. |
| `seccomp-unconfined` | medium | `security_opt` contains `seccomp:unconfined` or `apparmor:unconfined`. |
| `runs-as-root` | medium | `user` is missing (Compose defaults to root) or resolves to uid 0 / `root`. |
| `device-mount` | medium | `devices` maps a host device into the container. |
| `image-tag-latest` | low | Image has no tag or uses `:latest`. Digest-pinned images are not reported. |
| `read-only-root-fs` | low | `read_only` is not true. |
| `missing-resource-limits` | low | No `deploy.resources.limits` and no legacy `mem_limit`/`cpus`. |
| `missing-healthcheck` | low | Service has no `healthcheck`. |

Both volume syntaxes are understood: `src:dst[:mode]` strings and the long
`{type, source, target}` mapping. `environment` works as a mapping or as a
list of `KEY=VALUE` / `KEY` entries.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m composevet --help
```

## Usage

```console
$ composevet .
$ composevet compose.yaml
$ composevet docker-compose.yml --format json
$ composevet deploy/ --fail-on medium
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file.

When a directory is given, only Compose file names are scanned:
`compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml`
and their `*.override.*` variants, plus anything named `compose.*.yaml` or
`docker-compose.*.yml`.

## Example

`examples/compose.yaml` has a privileged web service with the Docker socket,
`/etc` bind-mounted, host networking, host devices and literal secrets, plus a
worker with a literal `SECRET_KEY`. `examples/compose.clean.yaml` is a clean
pair of services.

```console
$ composevet examples/compose.yaml
HIGH compose.yaml                 dangerous-capability
       service web adds capability NET_ADMIN, SYS_ADMIN
       subject: compose service web
HIGH compose.yaml                 docker-socket-mount
       service web mounts the Docker socket (/var/run/docker.sock)
       subject: compose service web
HIGH compose.yaml                 privileged
       service web runs privileged
       subject: compose service web
HIGH compose.yaml                 sensitive-bind-mount
       service web bind-mounts sensitive path /etc to /host-etc
       subject: compose service web
MED  compose.yaml                 host-namespace
       service web uses network_mode: host
       subject: compose service web
MED  compose.yaml                 plaintext-secret-env
       environment DB_PASSWORD has a literal value; use an env_file, a secret or a variable reference
       subject: compose service web
...
summary: 4 high, 9 medium, 7 low in 2 service(s) from 1 file(s)
$ echo $?
1
```

```console
$ composevet examples/compose.clean.yaml
composevet: no findings in 2 service(s) from 1 file(s)
```

## Limits

composevet reads the YAML subset described above; anchors and aliases are kept
as plain strings and multi-line flow collections are not supported. It does
not run `docker compose config`, resolve profiles, check image contents or
talk to a registry or the Docker daemon. It is a static first pass over the
file as written.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
