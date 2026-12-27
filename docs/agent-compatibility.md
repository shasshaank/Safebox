# Agent Compatibility & Egress Adapter Guide

## Tested Workloads (RHEL 9 Host)

| Workload | Mode | Result | Notes |
| --- | --- | --- | --- |
| Offline local Python script/agent (`safebox wrap`) | Full 9-layer stack, `net_ns` down | Verified | Original repo untouched; `agent_failure` / timeout recorded cleanly. |
| Python project with baseline + modified + added tests (`safebox verify`) | Snapshot + immutable baseline overlay | Verified | Provenance preserved; baseline test overlay stays read-only even with writable `/workspace`. |
| Node.js project (`node test_calc.js`) | `safebox-run` full stack | Verified | Works with `/usr` RO+exec, `/etc/ld.so.cache` RO, merged-`/usr` symlinks. |
| Controlled egress via `SAFEBOX_EGRESS_SOCKET` (`AF_UNIX`) | `safebox wrap` + `egress.enabled=true` | Verified | Direct `AF_INET` bypass fails with `ENETUNREACH`; allowlist/port/prohibited-IP/limits/audit log enforced. |
| `LocalEgressBridge` (`HTTP_PROXY`/`HTTPS_PROXY` adapter) | Host loopback bridge test | Verified | Supports HTTP proxy requests and HTTPS `CONNECT` tunnel handshakes verbatim. |

## Loopback-Up Design Decision

We deliberately kept `lo` **DOWN** inside `CLONE_NEWNET` rather than adding an automatic loopback-up flag:

- Native `AF_UNIX` clients connecting to `SAFEBOX_EGRESS_SOCKET` work directly with `lo` **DOWN**, keeping the candidate network namespace completely inert (`ENETUNREACH` on all `AF_INET`/`AF_INET6` sockets).
- `LocalEgressBridge` (`python/safebox/egress.py` or `python -m safebox.egress -- <cmd>`) supports conventional `HTTP_PROXY`/`HTTPS_PROXY` clients without modifying the trusted host-side `AF_UNIX` boundary.
- If a future commercial CLI agent *must* speak `127.0.0.1` from inside `CLONE_NEWNET`, an explicit opt-in flag gated strictly on `egress.enabled=true` can be added as a separate reviewed change.

## Incompatible / Unsupported Patterns

- Commercial agents requiring unrestricted internet access, direct UDP/QUIC, raw sockets, or custom DNS resolvers inside the sandbox.
- Agents expecting host credentials (`$HOME/.ssh`, `$HOME/.config`, cloud metadata `169.254.169.254`, or API keys in environment variables) to be inherited automatically.
- Agents requiring nested namespaces (`bwrap`, `docker`, `podman`), `mount`, `ptrace`, or `unshare` (blocked by seccomp).
- Remote TLS inspection: `EgressProxy` filters by hostname, port, validated IP, and byte volume — it does **not** decrypt TLS payloads.
