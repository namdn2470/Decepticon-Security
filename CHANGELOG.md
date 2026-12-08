# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries under **Unreleased** describe proposed changes that are not yet merged
or released. Entries move into a dated section only when the change is
actually released; the section heading records the real version and its
publication date. SaaS release identifiers and OSS package versions are
tracked independently — a SaaS release does not imply an OSS version bump,
and a merged PR does not by itself authorize a release.

## Unreleased

### Security

- **fix(openshell): bind the gateway to loopback instead of `0.0.0.0`** —
  The OpenShell gateway runs with `network_mode: host`, which bypasses
  compose's `ports:` publishing. The existing "every published port binds to
  127.0.0.1" invariant in `tests/test_compose_network_isolation.py` therefore
  could not see it: the gateway's `bind_address = "0.0.0.0:8080"` (and the
  image entrypoint's `--bind-address 0.0.0.0`, which takes precedence over
  the TOML) published the gateway's plaintext, unauthenticated user API and
  its health endpoint on `0.0.0.0:8080`/`0.0.0.0:8081`, reachable from every
  host on the LAN. The gateway now binds `127.0.0.1` only, and the compose
  service sets `OPENSHELL_BIND_ADDRESS=127.0.0.1` explicitly because the
  gateway's CLI flags and `OPENSHELL_*` environment variables take precedence
  over the TOML values.
  - Bridge-side containers (langgraph) cannot dial the host's `127.0.0.1`, so
    a new `openshell-hostfwd` sidecar binds the docker0 bridge address
    (`172.17.0.1`) and forwards to the gateway's loopback listener. A bridge
    address is not routable from the LAN, so the LAN exclusion holds while
    bridge containers keep working.
  - `make openshell-up` now points `DECEPTICON_OPENSHELL_ENDPOINT` at
    `172.17.0.1:8080` for both the Docker and Podman engines.

### Tests

- **test(compose): fence host-networked services against wildcard binds** —
  Added two invariants to `tests/test_compose_network_isolation.py`:
  - `test_host_network_services_do_not_bind_wildcard` asserts that a
    `network_mode: host` service does not fall back to a wildcard bind. For
    the gateway, `OPENSHELL_BIND_ADDRESS` must be present *and* loopback
    (an unset variable falls through to the image's `--bind-address 0.0.0.0`
    default). For the forwarder, `OPENSHELL_FWD_BIND_IP` must be present and
    must not be a wildcard.
  - `test_openshell_gateway_config_binds_loopback` asserts that both shipped
    gateway TOMLs bind `127.0.0.1` for `bind_address` and
    `health_bind_address`, keeping the operator-visible config in agreement
    with the effective bind.

### Documentation

- **docs(openshell): document the loopback bind and the forwarder** —
  `docs/deploy/openshell-gateway.md` now records the actual topology
  (langgraph → `openshell-hostfwd` → gateway) and explains why the gateway
  binds loopback, why the compose service must set `OPENSHELL_BIND_ADDRESS`
  explicitly, and why the plaintext/unauthenticated dev posture is contained
  by the loopback bind rather than by a host firewall.

### Compatibility notes

- The gateway's API and health endpoints are no longer reachable from the LAN
  or from any address other than the host's loopback and the docker0 bridge
  address. Operators who were dialing the gateway from another host on the
  LAN must either run it behind a TLS-terminating proxy or point their client
  at the loopback/bridge address through an equivalent forwarder.
- `DECEPTICON_OPENSHELL_ENDPOINT` for the `openshell` profile changes from
  `host.docker.internal:8080` (Docker) / `host.containers.internal:8080`
  (Podman) to `172.17.0.1:8080`. A custom `OPENSHELL_FWD_BIND_IP` overrides
  the bind address if the docker0 bridge uses a different subnet.
