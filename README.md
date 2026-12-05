# pve-vuln-lab

Automated Proxmox VE provisioner that deploys an isolated, memory-budgeted Debian 13 LXC container packed with essential vulnerable web and API targets for OSCP+, Burp Suite, and offensive security practice—complete with a lightweight web portal to monitor cgroup RAM usage and toggle heavy targets on demand.

> **Disclaimer & Attribution:** None of the vulnerable web or API applications included in this stack are developed or maintained by the author of this repository. All targets are independent open-source projects belonging to their respective creators and communities—this repository simply orchestrates and packages them conveniently together for local OSCP+ training on Proxmox VE infrastructure.

## Architecture & Security Model

* **Unprivileged Debian 13 LXC (`nesting=1,keyctl=1`)**: Runs Docker Engine cleanly without full KVM VM overhead (\~1.5 GiB baseline RAM for all 5 core targets).

* **Network Isolation (`vmbr1` + `pve-firewall`)**: Places the lab on a dedicated subnet (`10.99.0.0/24` by default) with native stateful Proxmox VE firewall rules (`/etc/pve/firewall/<CTID>.fw`) that block any new connections initiated from the vulnerable containers back into your local LAN (`192.168.1.0/24` or your configured `<LAN_SUBNET>`), while permitting return traffic and outbound image pulls.

* **Hard Memory Caps & Profiles**: Every container enforces strict `mem_limit` and JVM/V8 heap ceilings so Java/Node targets never OOM-kill the host.

## Included Targets

| Port | Target | Profile | Focus Area | Default / Setup Notes | 
| ----- | ----- | ----- | ----- | ----- | 
| `:80` | **Lab Portal** | `core` | Live cgroup RAM telemetry & profile toggles | Web UI (`http://10.99.0.10/`) | 
| `:8001` | **DVWA** | `core` | Classic PHP/MySQL (SQLi, File Upload, LFI/RFI, CMDi) | `admin` / `password` (click Create/Reset DB) | 
| `:8002` | **bWAPP** | `core` | 100+ PHP/MySQL flaws (XXE, SSRF, Deserialization) | `bee` / `bug` (run `/install.php` once) | 
| `:8003` | **OWASP Juice Shop** | `core` | Modern Node/Angular SPA (JWT, NoSQLi, Prototype Pollution) | Register or SQLi admin | 
| `:8004` | **VAmPI** | `core` | Python/Flask REST API (OWASP API Top 10, BOLA/IDOR) | Swagger: `/ui/` | Spec: `/openapi.json` | Init: `/createdb` | 
| `:8005` | **DVGA** | `core` | GraphQL (Introspection, Batching, Auth Bypass) | GraphiQL UI | 
| `:8006` | **WebGoat** | `extra` | Java/Spring Boot guided lessons | Case-sensitive `/WebGoat` | 
| `:8007` | **WebWolf** | `extra` | Attacker landing/catch server for WebGoat | Case-sensitive `/WebWolf` | 
| `:8008` | **Mutillidae II** | `extra` | Classic LAMP stack | Click Reset DB on first load | 

## Quick Start (Proxmox VE Host)

```
git clone https://github.com/mjvanovm/pve-vuln-lab.git
cd pve-vuln-lab
chmod +x install.sh
./install.sh

```

### Headless / Non-Interactive Deployment

```
NONINTERACTIVE=1 CTID=130 CT_IP=10.99.0.10/24 LAN_SUBNET=192.168.1.0/24 ./install.sh

```

## Accessing the Lab Subnet

1. **Routed LAN Access (Recommended)**: Add a static route on your primary router (`Destination: 10.99.0.0/24`, `Gateway: <PVE_LAN_IP>`) so workstations can reach `http://10.99.0.10` directly without double-NAT.

2. **Direct VM Access (Kali VM)**: Attach a second virtual NIC (`net1`) to your Kali VM on `vmbr1` with a static IP in `10.99.0.0/24` (no gateway).

## Proxmox ZFS Host Tip

If your Proxmox host uses ZFS alongside multiple LXCs, cap `zfs_arc_max` (e.g., `4294967296` for 4 GiB) in `/etc/modprobe.d/zfs.conf` so ZFS slab cache yields RAM cleanly without pushing containers into swap.

> **Firewall Note:** When isolation is enabled, `install.sh` enables the cluster firewall (`enable: 1` in `/etc/pve/firewall/cluster.fw`) and writes per-container rules to `/etc/pve/firewall/<CTID>.fw` with `firewall=1` on `net0`. You can inspect or customize these rules anytime in the Proxmox Web UI under **CT → Firewall**.
