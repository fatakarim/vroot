# Pocket Server & Edge Homelab Guide

Turn an unrooted ARM64 Android phone (Termux) or ARM64 Linux SBC into a low-power personal OCI container server with Compose stacks, sub-100 ms warm-boot snapshots, and LAN live migration.

> **Scope & Security Note:** This setup is designed for **personal servers, homelabs, edge nodes, and trusted internal workloads**. Do **not** use any userspace container runtime (including `vroot --sandbox`) to host untrusted multi-tenant public VPS customers — commercial multi-tenant hosting requires hardware VM isolation (KVM / microVMs). Read [SECURITY.md](../SECURITY.md) before exposing services.

---

## 1. Verify Host Readiness

```bash
vrun --version
vrun doctor
```

Confirm `Kernel Core/Fast Mode` and `Kernel --sandbox` both show `[OK]` (and check your host `page_size`: `4K`, `16K`, or `64K`).

---

## 2. Run a 3-Tier Production Stack (`Postgres + Redis + Nginx`)

Start the background daemon (Docker Engine API + internal DNS + `--restart always` & `--mem` watchdog), then launch [docker-compose.yml](../docker-compose.yml):

```bash
vrun daemon &
vrun compose -f docker-compose.yml up -d
vrun ps
```

Verify health and query PostgreSQL / Redis directly:

```bash
vrun exec db psql -U postgres -d vrootdb -c "SELECT version();"
vrun exec cache redis-cli -h cache ping
curl -I http://127.0.0.1:8080
```

Pin background workloads to efficiency cores (`--cores 0-3`) with auto-restart and a memory ceiling:

```bash
vrun run -d --sandbox --name worker --cores 0-3 --mem 256 --restart always alpine:latest /bin/sh -c 'sleep 3600'
vrun top
```

---

## 3. Scale-to-Zero & Sub-100 ms Warm-Boot (`Mini-CRIU v4`)

Pre-boot a service once, capture its live memory + FDs + pipes, and clone new instances in ~90 ms whenever needed:

```bash
# Create a warm snapshot as soon as the app prints READY
vrun warm --as app-warm --ready-log READY nginx:alpine /bin/sh -c 'echo READY; sleep 300'

# Instant clone from snapshot (supports --sandbox)
vrun restore app-warm --name app-1 --sandbox -d
```

To hibernate a running container (`0 B` RAM while idle) and resume it later:

```bash
vrun checkpoint app-1 app-saved
vrun restore app-saved --name app-1 --sandbox -d
```

---

## 4. Multi-Device Cluster & Live Migration (`vswarm` + `vrun migrate`)

Run `vswarm` worker agents across two ARM64 phones/SBCs on the same LAN, then live-migrate a running container (RAM, threads, open FDs, in-flight pipes, and OverlayFS `upper/`) without losing state:

```bash
# On Device B (destination peer):
vrun swarm agent --port 2378 --token my-secret-token

# On Device A (source):
vrun migrate app-1 http://<device-b-ip>:2378 --token my-secret-token --sandbox
```

If network transfer or remote resurrection fails (for example, wrong token or peer offline), `vrun migrate` automatically rolls back and keeps the source container running on Device A.

---

## 5. Remote Access (No Port-Forwarding Required)

On Android/Termux, expose local `vrun` ports safely to your private devices or the internet using:
- **Private mesh VPN**: Tailscale or WireGuard (recommended for admin panels, SSH, and databases).
- **Public HTTPS ingress**: Cloudflare Tunnel (`cloudflared tunnel --url http://127.0.0.1:8080`) or reverse-proxy over a WireGuard relay.
