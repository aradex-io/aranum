# docker/v8/ — real-daemon images for the v8 live-network sweep

This folder holds the Dockerfiles for every **locally-built real-daemon image**
that `scripts/real-network-sweep-v8.py` (the v0.36.27+ sweep) brings up on
an internal Docker network to validate aranum's service-enumeration
dispatchers against real wire protocols.

Previously these Dockerfiles lived only in `/tmp/aranum-v8-build/` — the
images could be rebuilt by hand but the repo could not reproduce them.
As of v0.36.28 they are checked in here so the v8 sweep is reproducible
end-to-end from a fresh checkout.

## Images

| Subdir | Image tag | Daemon | Dispatcher(s) served |
|---|---|---|---|
| `finger/` | `aranum-v8-finger:lab` | `inetutils-fingerd` via `inetutils-inetd` | `enum-finger.sh` |
| `telnet/` | `aranum-v8-telnet:lab` | `busybox-static telnetd` | `enum-telnet.sh` |
| `x11/`    | `aranum-v8-x11:lab` | `Xvfb -listen tcp` | `enum-x11.sh` |
| `ssdp/`   | `aranum-v8-ssdp:lab` | `minissdpd` | `enum-ssdp.sh` |
| `mdns/`   | `aranum-v8-mdns:lab` | `avahi-daemon` | `enum-mdns.sh` |
| `jsonrpc/`| `aranum-v8-jsonrpc:lab` | `jsonrpcserver 5.0.9` (PyPI) | `enum-jsonrpc.sh` (eth/btc/geth) |

Two more real-daemon images are pulled directly from Docker Hub by the
sweep script and do not need a local build — see the
`DOCKER_HUB_IMAGES` block in `scripts/real-network-sweep-v8.py`:

- `ochinchina/supervisord` — real xmlrpc endpoint at `/RPC2`
- `sonatype/nexus3` — real `artifact` dispatcher target

## Rebuild

From the repo root:

```sh
./scripts/build-v8-images.sh
```

That script wraps `docker build -t aranum-v8-<svc>:lab docker/v8/<svc>` for
each subdir and prints a success / failure line per image. Re-run it
whenever a Dockerfile changes.

## OPSEC § 9 invariants (applied to every image)

- No `--privileged` flag — none of these daemons need kernel capabilities
  beyond the defaults.
- The sweep runs every container on an `--internal` Docker network with no
  host-published ports, so the daemon is only reachable from the dispatcher
  running inside that same network namespace.
- No persistent volumes, no auto-restart, no secret injection. Each sweep
  cycle builds a fresh short-lived container and tears it down on exit.
- Dockerfiles use only Debian-stable packages or pinned PyPI versions —
  no `apt install` from third-party repos, no `curl | sh`.
