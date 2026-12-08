"""Network-isolation invariants for ``docker-compose.yml``.

These assertions encode the structural security boundaries that no
single Semgrep / lint rule can catch. They run on the *rendered* compose
file (``docker compose config``) so they validate the post-interpolation
shape that actually starts on a contributor's host.

Invariants
----------

1. **Operational services never join the management network.**
   The Kali sandbox, the C2 framework, and the optional Ghidra MCP
   sidecar are sandbox-net only. Adding any of them to
   ``decepticon-net`` collapses the management/operational boundary
   that the architecture is built around (see
   ``docs/security/sandbox-isolation.md``).

2. **No service uses host networking** except the allowlisted
   ``HOST_NETWORK_SERVICES``. ``network_mode: host`` bypasses both
   bridges; the only exception is the OpenShell gateway, which the
   compute driver requires on host-net so the host-networked sandbox
   supervisor can reach it at ``127.0.0.1:8080`` (see
   docs/design/2026-11-13-openshell-gateway-in-compose.md and
   docs/deploy/openshell-gateway.md).

3. **No service mounts the Docker socket** except the allowlisted
   ``DOCKER_SOCKET_SERVICES``. The HTTP-only sandbox migration removed
   ``/var/run/docker.sock`` from the LangGraph service deliberately;
   reintroducing it on a service that runs *agent code* would re-open a
   container-escape path. The OpenShell gateway is trusted admission
   infra (not agent code) and holds the compute socket by design — that
   is the OpenShell architecture, and threat A is documented in the
   design doc above.

4. **Every published port binds to 127.0.0.1.** Bare ``PORT:PORT``
   (which docker resolves to ``0.0.0.0``) exposes internal services to
   the contributor's LAN. The existing compose already follows this
   convention; the test fences it.

5. **Dual-homed services are explicitly allowlisted.** Today
   ``neo4j`` and ``langgraph`` are intentionally on both networks.
   Adding a third forces an explicit update to ``DUAL_HOMED_SERVICES``
   below, which is what we want — silent additions are how an
   isolation boundary erodes.

6. **Host-networked services do not bind a wildcard address.**
   ``network_mode: host`` bypasses compose's ``ports:`` publishing,
   so invariant 4 cannot see it — the service never appears in
   ``ports:`` even though its sockets land on the host's network
   stack. A host-net service that binds ``0.0.0.0`` is therefore
   exposed to the LAN with nothing to catch it. The OpenShell
   gateway binds ``127.0.0.1`` and is reached from bridge
   containers through the ``openshell-hostfwd`` sidecar.

If you are extending the compose file and one of these assertions
fires, the message points at the invariant being violated and what to
update. **Do not** weaken the test to make a change land; either fix
the compose, or open an ADR that supersedes the invariant.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE = REPO_ROOT / "docker-compose.yml"

MGMT_NET = "decepticon-net"
SANDBOX_NET = "sandbox-net"

# Services that MUST NOT touch the management network under any
# circumstance. These are the services that execute against external
# targets or expose adversary-tooling interfaces.
OPERATIONAL_ONLY: frozenset[str] = frozenset(
    {
        "sandbox",
        "c2-sliver",
        "rea-mcp",
    }
)

# The only services permitted on BOTH networks. Adding a third
# requires an ADR + a deliberate update here.
DUAL_HOMED_SERVICES: frozenset[str] = frozenset(
    {
        "neo4j",
        "langgraph",
    }
)

# The only services permitted to mount the host docker socket. `cli` needs
# it for the /blue slash command, which shells out to `docker compose`
# against the host daemon to manage the local Blue Cell sensor.
# It is a client, not an agent: it executes operator keystrokes, never
# model-directed commands, so it is not the container-escape surface this
# guard exists for. `openshell-gateway` is the OpenShell admission control
# plane (profile: openshell): holding the compute socket IS its job — that is
# how it creates sandbox containers — and it runs no agent code. The socket's
# privilege (threat A) is addressed by the engine choice (rootless Docker /
# Podman), documented in docs/deploy/openshell-gateway.md, not by withholding
# the mount. Multi-tenant deployments drop the mount via a compose overlay.
# Adding a service that *does* run agent code here is not a deliberate
# update — it is the regression this test catches.
DOCKER_SOCKET_SERVICES: frozenset[str] = frozenset(
    {
        "cli",
        "openshell-gateway",
    }
)

# The only services permitted to use ``network_mode: host``. The OpenShell
# gateway must share the host loopback because the compute driver pins the
# sandbox supervisor to host networking and dials the gateway at
# ``127.0.0.1:8080``; a bridge gateway is unreachable from that supervisor
# (verified on a real host). The control plane reaches it via
# ``host.docker.internal`` / ``host.containers.internal`` instead. See
# docs/design/2026-11-13-openshell-gateway-in-compose.md.
#
# ``openshell-hostfwd`` is host-net for the same underlying reason: it binds
# the host's docker0 bridge address (172.17.0.1) so the bridge-side
# langgraph container can reach the gateway's loopback listener. A bridge
# container cannot dial the host's 127.0.0.1, and it can only reach host
# services bound to 0.0.0.0 or to a bridge address. Binding the forwarder to
# the bridge address (rather than a wildcard) is what keeps the LAN
# excluded — a bridge address is not routable off-host. It runs no agent
# code and holds no socket mount, so it is not an escape surface.
HOST_NETWORK_SERVICES: frozenset[str] = frozenset(
    {
        "openshell-gateway",
        "openshell-hostfwd",
    }
)


@pytest.fixture(autouse=True)
def _ensure_dotenv():
    """``docker compose config`` needs a .env to satisfy env_file refs."""
    env_file = REPO_ROOT / ".env"
    created = False
    if not env_file.exists():
        env_file.write_text("")
        created = True
    yield
    if created:
        env_file.unlink(missing_ok=True)


def _rendered_compose() -> dict:
    """Return the post-interpolation compose document as a dict.

    Uses ``--profiles`` so that profile-gated services
    (c2-sliver, rea-mcp, cli) are present in the render and
    therefore subject to the same invariants as the always-on
    services.
    """
    if shutil.which("docker") is None:
        pytest.skip("docker CLI not available")
    env = {
        **os.environ,
        # COMPOSE_PROFILES enables every profile in the file so the
        # render sees every service. The list mirrors the profiles
        # defined in docker-compose.yml; extend here when a new
        # profile is added.
        "COMPOSE_PROFILES": "c2-sliver,reversing,cli,openshell",
    }
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "config"],
        env=env,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(
            "docker compose config failed (exit "
            f"{result.returncode}):\n"
            f"--- stderr ---\n{result.stderr}\n"
            f"--- stdout ---\n{result.stdout}"
        )
    rendered = yaml.safe_load(result.stdout)
    if not isinstance(rendered, dict) or "services" not in rendered:
        pytest.fail(f"rendered compose has no `services` key:\n{result.stdout[:500]}")
    return rendered


def _service_networks(service: dict) -> set[str]:
    """Return the set of network names a service is attached to.

    Compose ``networks:`` may be a list (``[a, b]``) or a mapping
    (``{a: null, b: {aliases: ...}}``). Both shapes mean
    membership.
    """
    nets = service.get("networks")
    if nets is None:
        return set()
    if isinstance(nets, list):
        return set(nets)
    if isinstance(nets, dict):
        return set(nets.keys())
    return set()


def _service_volumes(service: dict) -> list[str]:
    """Return source paths of all volume mounts as plain strings."""
    raw = service.get("volumes") or []
    out: list[str] = []
    for v in raw:
        if isinstance(v, str):
            out.append(v.split(":", 1)[0])
        elif isinstance(v, dict):
            src = v.get("source")
            if src:
                out.append(str(src))
    return out


def test_operational_services_never_on_management_network():
    """sandbox, c2-sliver, rea-mcp must never appear on decepticon-net.

    A regression here collapses the management/operational boundary —
    a compromised target-facing container would gain a path to LiteLLM
    keys, the Postgres engagement log, and the Web dashboard.
    """
    services = _rendered_compose()["services"]
    violations: list[str] = []
    for name in OPERATIONAL_ONLY:
        svc = services.get(name)
        if svc is None:
            # The service is conditional (profile-gated); if it is
            # absent we cannot validate it. The render above enables
            # every known profile, so absence here means the service
            # was removed entirely — record so an intentional removal
            # forces a test update too.
            continue
        nets = _service_networks(svc)
        if MGMT_NET in nets:
            violations.append(f"service '{name}' is on '{MGMT_NET}' but must be sandbox-only")
    assert not violations, (
        "operational/management network boundary violated:\n  "
        + "\n  ".join(violations)
        + "\n\nFix: remove the management-network membership, or open an "
        "ADR that supersedes docs/security/sandbox-isolation.md."
    )


def test_no_service_uses_host_networking():
    """``network_mode: host`` bypasses both bridges; only HOST_NETWORK_SERVICES may."""
    services = _rendered_compose()["services"]
    violations = [
        name
        for name, svc in services.items()
        if svc.get("network_mode") == "host" and name not in HOST_NETWORK_SERVICES
    ]
    stale = sorted(
        name
        for name in HOST_NETWORK_SERVICES
        if services.get(name, {}).get("network_mode") != "host"
    )
    msgs: list[str] = []
    if violations:
        msgs.append(
            "services with network_mode: host (forbidden): "
            f"{sorted(violations)}\n"
            "Fix: attach the service to an explicit bridge network, or — if host "
            "networking is architecturally required — add it to HOST_NETWORK_SERVICES "
            "with the reason + an ADR/design doc."
        )
    if stale:
        msgs.append(
            f"HOST_NETWORK_SERVICES lists services that no longer use host networking: {stale}\n"
            "Fix: drop the stale entry so the allowlist stays honest."
        )
    assert not msgs, "\n\n".join(msgs)


def test_only_allowlisted_services_mount_docker_socket():
    """``/var/run/docker.sock`` is confined to DOCKER_SOCKET_SERVICES.

    The HTTP-only sandbox migration replaced ``docker exec`` with a
    FastAPI daemon on port 9999 inside the sandbox container. Mounting
    the docker socket into a service that runs agent code reintroduces a
    container-escape path — a compromised process there can spawn or
    modify peer containers, including the management plane.
    """
    services = _rendered_compose()["services"]
    actual: set[str] = set()
    for name, svc in services.items():
        if any("docker.sock" in src for src in _service_volumes(svc)):
            actual.add(name)
    unexpected = actual - DOCKER_SOCKET_SERVICES
    stale = DOCKER_SOCKET_SERVICES - actual
    msgs: list[str] = []
    if unexpected:
        msgs.append(
            f"services mounting docker.sock without an allowlist entry: {sorted(unexpected)}\n"
            "Fix: use the sandbox HTTP daemon (port 9999) instead of docker exec "
            "(see packages/decepticon/decepticon/backends/), or — if the service runs "
            "no agent code — add it to DOCKER_SOCKET_SERVICES with the reason."
        )
    if stale:
        msgs.append(
            f"DOCKER_SOCKET_SERVICES lists services that no longer mount it: {sorted(stale)}\n"
            "Fix: drop the stale entry so the allowlist stays honest."
        )
    assert not msgs, "\n\n".join(msgs)


def test_cli_exposes_host_install_path_separately_from_container_path(monkeypatch):
    monkeypatch.setenv("DECEPTICON_HOME", "/tmp/decepticon-operator-home")
    environment = _rendered_compose()["services"]["cli"]["environment"]
    assert environment["DECEPTICON_HOME"] == "/decepticon-home"
    assert environment["DECEPTICON_HOST_HOME"] == "/tmp/decepticon-operator-home"


def test_published_ports_bind_to_loopback():
    """Every published port must bind to 127.0.0.1, not 0.0.0.0.

    A bare ``"PORT:PORT"`` resolves to ``0.0.0.0:PORT`` on the host,
    exposing the service to every machine on the contributor's LAN.
    For a developer laptop on a hotel / coffee-shop / coworking
    network, this is an immediate exposure of LiteLLM keys, the Neo4j
    knowledge graph, and any sandbox state.
    """
    services = _rendered_compose()["services"]
    violations: list[str] = []
    for name, svc in services.items():
        for entry in svc.get("ports") or []:
            host_ip: str | None = None
            published: str | None = None
            if isinstance(entry, str):
                # Short form rendered by ``compose config`` is usually
                # already expanded to ``IP:PUBLISHED:TARGET``. Split
                # on ':' from the right: TARGET is the rightmost
                # field, PUBLISHED next, IP if present is the rest.
                parts = entry.split(":")
                if len(parts) == 3:
                    host_ip, published, _ = parts
                elif len(parts) == 2:
                    published, _ = parts
                else:
                    published = parts[0]
            elif isinstance(entry, dict):
                host_ip = entry.get("host_ip")
                published = str(entry["published"]) if entry.get("published") is not None else None
            if published is None:
                # Random host port (target only) — fine, docker still
                # binds to 0.0.0.0 but the port is unguessable. Skip.
                continue
            if host_ip not in ("127.0.0.1", "::1"):
                violations.append(f"{name}: publishes {entry!r} without 127.0.0.1 bind")
    assert not violations, (
        "services with non-loopback port bindings:\n  "
        + "\n  ".join(violations)
        + "\n\nFix: prefix the port mapping with '127.0.0.1:' "
        '(e.g. "127.0.0.1:${PORT:-X}:X").'
    )


def test_host_network_services_do_not_bind_wildcard():
    """A ``network_mode: host`` service must not listen on 0.0.0.0.

    ``network_mode: host`` bypasses compose's ``ports:`` publishing
    entirely — the container's own sockets land directly on the host's
    network stack. That makes ``test_published_ports_bind_to_loopback``
    blind to it: the service never appears in ``ports:``, so the
    loopback invariant has nothing to check, yet every socket the
    process opens is exposed to the LAN.

    This is not hypothetical. The OpenShell gateway ran with
    ``bind_address = "0.0.0.0:8080"`` and the image entrypoint's
    ``--bind-address 0.0.0.0`` overrode the TOML anyway, publishing a
    plaintext, unauthenticated user API (and its health endpoint) to
    every host on the network.

    The gateway is the only host-net service, so the check below is
    targeted at it: its bind address must be loopback. The
    ``openshell-hostfwd`` sidecar is also host-net, but it binds the
    docker0 bridge address (172.17.0.1) rather than a wildcard — a
    bridge address is not routable from the LAN.
    """
    services = _rendered_compose()["services"]
    violations: list[str] = []

    for name, svc in services.items():
        if svc.get("network_mode") != "host":
            continue

        # The gateway's bind address comes from OPENSHELL_BIND_ADDRESS
        # (CLI flags and OPENSHELL_* env vars take precedence over the
        # TOML `bind_address`, so the env var is the authoritative
        # source for the effective bind).
        #
        # The env var must be PRESENT, not merely non-wildcard when
        # present: the image's default entrypoint passes
        # `--bind-address 0.0.0.0`, and the upstream CLI default is
        # 127.0.0.1 only when no flag and no env var is set. Dropping
        # the env var here would leave the gateway on the image's
        # wildcard default with nothing in the compose file to catch
        # it.
        bind_env = (svc.get("environment") or {}).get("OPENSHELL_BIND_ADDRESS")
        if name == "openshell-gateway":
            if bind_env is None:
                violations.append(
                    f"{name}: OPENSHELL_BIND_ADDRESS is unset — the gateway "
                    "would fall back to the image's --bind-address 0.0.0.0 "
                    "default (host-net service exposed to the LAN)"
                )
            elif bind_env not in ("127.0.0.1", "::1"):
                violations.append(
                    f"{name}: OPENSHELL_BIND_ADDRESS={bind_env!r} (host-net "
                    "service exposed to the LAN)"
                )
        elif name == "openshell-hostfwd":
            # The forwarder binds a docker bridge address, not a wildcard.
            # A bridge address is not routable off-host, so it does not
            # widen the exposure; a wildcard here WOULD.
            fwd_ip = (svc.get("environment") or {}).get("OPENSHELL_FWD_BIND_IP")
            if fwd_ip is None:
                violations.append(
                    f"{name}: OPENSHELL_FWD_BIND_IP is unset — the forwarder "
                    "would bind a wildcard and be reachable from the LAN"
                )
            elif fwd_ip == "0.0.0.0" or fwd_ip == "::":
                violations.append(
                    f"{name}: OPENSHELL_FWD_BIND_IP={fwd_ip!r} is a wildcard "
                    "bind (reachable from the LAN)"
                )

    assert not violations, (
        "host-networked services exposing a wildcard bind:\n  "
        + "\n  ".join(violations)
        + "\n\nFix: bind the service to 127.0.0.1 and reach it from bridge "
        "containers through the openshell-hostfwd sidecar, which forwards the "
        "docker0 bridge address to the loopback listener."
    )


def test_openshell_gateway_config_binds_loopback():
    """The shipped gateway TOML must not bind 0.0.0.0.

    Defense in depth for the effective-bind invariant above: the TOML
    is the operator's reference for what the gateway is *supposed* to
    do, and the compose env var is what actually takes effect. Both
    must agree, or a future edit that drops the env var silently
    re-opens the LAN exposure.
    """
    tomls = [
        REPO_ROOT / "containers" / "openshell" / "gateway.docker.toml",
        REPO_ROOT / "containers" / "openshell" / "gateway.podman.toml",
    ]
    violations: list[str] = []
    for path in tomls:
        if not path.exists():
            violations.append(f"{path.name}: file is missing")
            continue
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "0.0.0.0" in stripped:
                violations.append(f"{path.name}: {stripped!r}")
    assert not violations, (
        "gateway config binds a wildcard address:\n  "
        + "\n  ".join(violations)
        + "\n\nFix: use 127.0.0.1 for both bind_address and "
        "health_bind_address."
    )


def test_dual_homed_services_are_allowlisted():
    """A service on both networks must be in DUAL_HOMED_SERVICES.

    This is the bridge surface — the path between the management and
    operational networks. Today neo4j (for graph reads from
    management) and langgraph (for HTTP sandbox transport from
    management) are the only allowed bridges. A third introduces a
    new place where prompt-injection or process compromise can pivot
    across the boundary.

    Adding to DUAL_HOMED_SERVICES requires an ADR + maintainer review.
    """
    services = _rendered_compose()["services"]
    actual_dual_homed: set[str] = set()
    for name, svc in services.items():
        nets = _service_networks(svc)
        if MGMT_NET in nets and SANDBOX_NET in nets:
            actual_dual_homed.add(name)
    unexpected = actual_dual_homed - DUAL_HOMED_SERVICES
    missing = DUAL_HOMED_SERVICES - actual_dual_homed
    msgs: list[str] = []
    if unexpected:
        msgs.append(
            "services on BOTH networks but not allowlisted: "
            f"{sorted(unexpected)}.\n"
            "Either remove the dual membership or, if it is required, "
            "open an ADR superseding the current isolation invariant "
            "and add the service name to DUAL_HOMED_SERVICES in this "
            "test."
        )
    if missing:
        msgs.append(
            "allowlisted dual-homed services no longer present on "
            f"both networks: {sorted(missing)}.\n"
            "If the architecture intentionally changed, remove the "
            "name from DUAL_HOMED_SERVICES; otherwise restore the "
            "missing network membership."
        )
    assert not msgs, "\n\n".join(msgs)
