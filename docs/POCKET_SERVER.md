<p align="center">
  <a href="../README.md"><b><code>← README</code></b></a> ·
  <a href="ARCHITECTURE.md"><code>Architecture</code></a> ·
  <a href="SYSCALL_COVERAGE.md"><code>Syscalls</code></a> ·
  <a href="COMPATIBILITY_AND_BENCHMARKS.md"><code>Benchmarks</code></a> ·
  <b><code>Pocket Server</code></b> ·
  <a href="ROADMAP.md"><code>Roadmap</code></a>
</p>

<img src="assets/divider.svg" width="100%" alt="" />

# Pocket Server & Edge Homelab Guide

Turn an unrooted (**100% Non-Root**, no VM, no QEMU) ARM64 Android phone (Termux) or ARM64 Linux SBC into a low-power personal OCI container server with Compose stacks, sub-100 ms warm-boot snapshots, and LAN live migration.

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

## 3. Serverless Scale-to-Zero (`vrun wake`), Time-Travel (`savepoint`/`rewind`) & Incremental Delta (`Mini-CRIU v7`)

Freeze a listening HTTP server (`nginx:alpine`, `python:3-alpine`, etc.) so the container sleeps at `0 B` RAM, then put `vrun wake` in front of it (by default `vrun wake` `execve`s into the `18 KB` native C non-blocking `vwake` proxy — `~560 kB` private RSS, `0` resident Python): incoming requests are buffered cleanly while the container wakes inside `--sandbox`, served with `HTTP 200 OK`, and automatically stopped back to `0 B` container RAM after idle timeout:

```bash
# 1. Boot once & freeze listening server (captures TCP_LISTEN + epoll + RAM)
vrun run -d --name ngx-src -p 18081:80 nginx:alpine nginx -g "daemon off; master_process off;"
vrun checkpoint ngx-src ngx-warm
vrun rm -f ngx-src

# 2. Launch Scale-to-Zero Holding Proxy (container stays at 0 B RAM until traffic arrives!)
vrun wake ngx-warm --port 8080 --backend-port 18081 --idle 30 --sandbox
# Optional: add --save-on-idle to live-checkpoint mutated RAM state back before sleeping!
```

For frequent checkpoints or live time-travel debugging, use **incremental page-hash delta checkpoints** (up to 99.9% smaller on disk, 0% runtime overhead):

```bash
vrun checkpoint app-1 snap-base --leave-running
vrun checkpoint app-1 snap-t1 --parent snap-base --leave-running
vrun checkpoint app-1 snap-t2 --parent snap-t1
vrun checkpoints                              # Shows delta parent chain & savings
vrun restore snap-t1 --name branch-a --sandbox -d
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

## 5. Pocket AI Server (`vrun wake --image --gpu`) & Web Control Panel (`vrun ui`)

Launch on-demand Vulkan-accelerated LLM servers (CRIU-free scale-to-zero using native `vwake`) with `--health-path /health` so `vwake` waits past `503 Loading model` until the backend returns `2xx`:

```bash
vrun wake --image pocket-llama:demo --port 8082 --backend-port 18082 --guest-port 8080 --idle 60 --health-path /health --gpu --sandbox \
  -v ~/models:/models -- /usr/bin/llama server -m /models/model.gguf --host 127.0.0.1 --port 8080 -ngl 99
```

Start the Web Control Panel (binds `127.0.0.1:9000` by default; non-loopback `--host` fails closed unless `--token` or `VRUN_UI_TOKEN` is set):

```bash
vrun ui --host 0.0.0.0 --port 9000 --token "$(head -c 24 /dev/urandom | base64)"
```

---

## 6. Remote Access (No Port-Forwarding Required)

On Android/Termux, expose local `vrun` ports safely to your private devices or the internet using:
- **Private mesh VPN**: Tailscale or WireGuard (recommended for admin panels, SSH, and databases).
- **Public HTTPS ingress**: Cloudflare Tunnel (`cloudflared tunnel --url http://127.0.0.1:8080`) or reverse-proxy over a WireGuard relay.
