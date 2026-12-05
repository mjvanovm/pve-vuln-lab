#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# PVE Vuln-Lab: Isolated Swiss-Army Vulnerable Web & API LXC Provisioner
# ==============================================================================

RD="\033[01;31m"
GN="\033[1;92m"
YW="\033[33m"
BL="\033[36m"
CL="\033[m"

msg_info() { echo -e "${BL}[INFO]${CL} $1"; }
msg_ok()   { echo -e "${GN}[OK]${CL}   $1"; }
msg_warn() { echo -e "${YW}[WARN]${CL} $1"; }
msg_err()  { echo -e "${RD}[ERR]${CL}  $1" >&2; exit 1; }

[[ $EUID -ne 0 ]] && msg_err "Run this script as root on the Proxmox VE host."
command -v pct >/dev/null 2>&1 || msg_err "pct not found. Must be executed on a Proxmox VE node."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ------------------------------------------------------------------------------
# Network Helper: Derives LAB_SUBNET, GW_IP, and CIDR_MASK from CT_IP
# ------------------------------------------------------------------------------
derive_network() {
  local cidr="$1"
  [[ "$cidr" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)/([0-9]+)$ ]] \
    || msg_err "Invalid IPv4 CIDR format: '$cidr' (expected e.g. 10.99.0.10/24)"

  local prefix="${BASH_REMATCH[1]}"
  local host_octet="${BASH_REMATCH[2]}"
  CIDR_MASK="${BASH_REMATCH[3]}"
  BARE_IP="${prefix}.${host_octet}"
  LAB_SUBNET="${prefix}.0/${CIDR_MASK}"
  GW_IP="${GW_IP:-${prefix}.1}"
}

detect_lan_subnet() {
  local def_if
  def_if=$(ip -4 route show default | awk '{print $5; exit}')
  if [[ -n "$def_if" ]]; then
    ip -4 route show dev "$def_if" scope link | awk '{print $1; exit}'
  fi
}

# ------------------------------------------------------------------------------
# Defaults (Single Source of Truth)
# ------------------------------------------------------------------------------
CTID="${CTID:-$(pvesh get /cluster/nextid)}"
HOSTNAME="${HOSTNAME:-vuln-apps}"
CORES="${CORES:-4}"
MEMORY="${MEMORY:-4096}"
SWAP="${SWAP:-512}"
DISK_SIZE="${DISK_SIZE:-24}"
STORAGE="${STORAGE:-local-lvm}"
TPL_STORAGE="${TPL_STORAGE:-local}"
BRIDGE="${BRIDGE:-vmbr1}"
CT_IP="${CT_IP:-10.99.0.10/24}"
NAMESERVER="${NAMESERVER:-1.1.1.1}"
LAN_SUBNET="${LAN_SUBNET:-$(detect_lan_subnet)}"
LAN_SUBNET="${LAN_SUBNET:-192.168.1.0/24}"
SETUP_ISOLATION="${SETUP_ISOLATION:-yes}"
NONINTERACTIVE="${NONINTERACTIVE:-0}"

# ------------------------------------------------------------------------------
# Interactive Whiptail Wizard (Prompts once per unique parameter)
# ------------------------------------------------------------------------------
if [[ "$NONINTERACTIVE" != "1" ]] && command -v whiptail >/dev/null 2>&1; then
  whiptail --title "PVE Vuln-Lab Provisioner" --yesno \
    "Deploy an isolated, memory-capped Debian 13 LXC hosting DVWA, bWAPP, OWASP Juice Shop, VAmPI, DVGA, WebGoat/WebWolf, Mutillidae II, and the live Lab Portal?\n\nContinue?" 11 68 || exit 0

  CTID=$(whiptail --inputbox "Container ID (CTID):" 8 52 "$CTID" 3>&1 1>&2 2>&3)
  HOSTNAME=$(whiptail --inputbox "Container Hostname:" 8 52 "$HOSTNAME" 3>&1 1>&2 2>&3)
  CORES=$(whiptail --inputbox "CPU Cores:" 8 52 "$CORES" 3>&1 1>&2 2>&3)
  MEMORY=$(whiptail --inputbox "RAM (MiB):" 8 52 "$MEMORY" 3>&1 1>&2 2>&3)
  DISK_SIZE=$(whiptail --inputbox "RootFS Disk Size (GB):" 8 52 "$DISK_SIZE" 3>&1 1>&2 2>&3)
  STORAGE=$(whiptail --inputbox "RootFS Storage Pool:" 8 52 "$STORAGE" 3>&1 1>&2 2>&3)
  BRIDGE=$(whiptail --inputbox "Target Bridge (isolated bridge recommended):" 8 52 "$BRIDGE" 3>&1 1>&2 2>&3)
  CT_IP=$(whiptail --inputbox "Container CIDR IP (Subnet & .1 Gateway auto-derived):" 8 58 "$CT_IP" 3>&1 1>&2 2>&3)

  derive_network "$CT_IP"

  if whiptail --yesno "Configure bridge $BRIDGE (GW $GW_IP/$CIDR_MASK) + Proxmox VE firewall blocking $LAB_SUBNET -> your local LAN?" 9 68; then
    SETUP_ISOLATION="yes"
    LAN_SUBNET=$(whiptail --inputbox "Local LAN Subnet to protect (auto-detected):" 8 55 "$LAN_SUBNET" 3>&1 1>&2 2>&3)
  else
    SETUP_ISOLATION="no"
  fi
else
  derive_network "$CT_IP"
fi

pct status "$CTID" >/dev/null 2>&1 && msg_err "CTID $CTID already exists."

# ------------------------------------------------------------------------------
# 1. Optional Isolated Bridge & Native Proxmox VE Firewall (pve-firewall)
# ------------------------------------------------------------------------------
FW_FLAG=""
if [[ "$SETUP_ISOLATION" == "yes" ]]; then
  FW_FLAG=",firewall=1"

  if ! grep -q "iface $BRIDGE" /etc/network/interfaces; then
    msg_info "Creating isolated bridge $BRIDGE ($GW_IP/$CIDR_MASK) in /etc/network/interfaces..."
    cat << EOF >> /etc/network/interfaces

auto $BRIDGE
iface $BRIDGE inet static
    address $GW_IP/$CIDR_MASK
    bridge-ports none
    bridge-stp off
    bridge-fd 0
EOF
    ifreload -a
    msg_ok "Bridge $BRIDGE brought up."
  else
    msg_warn "Bridge $BRIDGE already exists in /etc/network/interfaces; skipping creation."
  fi

  msg_info "Enabling IPv4 forwarding..."
  echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-vuln-lab.conf
  sysctl -q --system

  msg_info "Configuring native Proxmox VE firewall rules for CT $CTID..."
  mkdir -p /etc/pve/firewall
  if ! grep -q "^enable:" /etc/pve/firewall/cluster.fw 2>/dev/null; then
    printf "[OPTIONS]\nenable: 1\n" >> /etc/pve/firewall/cluster.fw
  else
    sed -i 's/^enable:.*/enable: 1/' /etc/pve/firewall/cluster.fw
  fi

  cat << EOF > "/etc/pve/firewall/${CTID}.fw"
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT

[RULES]
# Block container-initiated traffic to local LAN (return packets for established sessions remain allowed)
OUT DROP -dest ${LAN_SUBNET} -log nolog

# Allow inbound access from isolated lab subnet and routed local LAN
IN ACCEPT -source ${LAB_SUBNET} -log nolog
IN ACCEPT -source ${LAN_SUBNET} -log nolog
EOF
  pve-firewall restart
  msg_ok "Proxmox VE firewall rules active (/etc/pve/firewall/${CTID}.fw)."
fi

# ------------------------------------------------------------------------------
# 2. Fetch Latest Debian 13 LXC Template & Provision Unprivileged CT
# ------------------------------------------------------------------------------
msg_info "Checking for Debian 13 LXC template on $TPL_STORAGE..."
TPL=$(pveam list "$TPL_STORAGE" | awk '/debian-13-standard/ {print $1}' | tail -n 1)
if [[ -z "$TPL" ]]; then
  pveam update >/dev/null
  TPL_NAME=$(pveam available --section system | awk '/debian-13-standard/ {print $2}' | tail -n 1)
  [[ -z "$TPL_NAME" ]] && msg_err "Unable to locate debian-13-standard template in pveam."
  msg_info "Downloading $TPL_NAME..."
  pveam download "$TPL_STORAGE" "$TPL_NAME" >/dev/null
  TPL="$TPL_STORAGE:vztmpl/$TPL_NAME"
fi
msg_ok "Using template: $TPL"

msg_info "Creating unprivileged LXC $CTID ($HOSTNAME @ $CT_IP)..."
pct create "$CTID" "$TPL" \
  --hostname "$HOSTNAME" \
  --cores "$CORES" \
  --memory "$MEMORY" \
  --swap "$SWAP" \
  --storage "$STORAGE" \
  --rootfs "$STORAGE:$DISK_SIZE" \
  --net0 "name=eth0,bridge=$BRIDGE,ip=$CT_IP,gw=$GW_IP${FW_FLAG}" \
  --nameserver "$NAMESERVER" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --onboot 1 >/dev/null

pct start "$CTID"
msg_ok "CT $CTID started."

sleep 4

# ------------------------------------------------------------------------------
# 3. Install Docker Engine & Deploy Stack Inside CT
# ------------------------------------------------------------------------------
msg_info "Installing Docker Engine & Compose plugin inside CT $CTID..."
pct exec "$CTID" -- bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  CODENAME=$(. /etc/os-release && echo "$VERSION_CODENAME")
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian ${CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
  systemctl enable -q --now docker
  mkdir -p /opt/vuln-apps/portal
'
msg_ok "Docker Engine installed."

msg_info "Pushing stack files into /opt/vuln-apps..."
pct push "$CTID" "$SCRIPT_DIR/stack/docker-compose.yml" /opt/vuln-apps/docker-compose.yml
pct push "$CTID" "$SCRIPT_DIR/stack/portal/Dockerfile" /opt/vuln-apps/portal/Dockerfile
pct push "$CTID" "$SCRIPT_DIR/stack/portal/app.py" /opt/vuln-apps/portal/app.py

msg_info "Pulling core images, building Lab Portal, and pre-caching extra profile..."
pct exec "$CTID" -- bash -c '
  set -e
  cd /opt/vuln-apps
  docker compose up -d --build
  docker compose --profile extra create
'
msg_ok "Core targets + Lab Portal running; extra targets pre-pulled and stopped."

echo -e "\n${GN}====================================================================${CL}"
echo -e "${GN} PVE Vuln-Lab Deployment Complete (CT $CTID / $HOSTNAME)${CL}"
echo -e "${GN}====================================================================${CL}"
echo -e " Lab Portal UI : ${BL}http://${BARE_IP}/${CL}"
echo -e " DVWA          : ${BL}http://${BARE_IP}:8001/login.php${CL}  (admin / password)"
echo -e " bWAPP         : ${BL}http://${BARE_IP}:8002/login.php${CL}  (bee / bug — run /install.php once)"
echo -e " Juice Shop    : ${BL}http://${BARE_IP}:8003/${CL}"
echo -e " VAmPI         : ${BL}http://${BARE_IP}:8004/ui/${CL}        (/openapi.json | /createdb)"
echo -e " DVGA          : ${BL}http://${BARE_IP}:8005/${CL}"
echo -e " WebGoat       : ${BL}http://${BARE_IP}:8006/WebGoat${CL}    (Extra Profile)"
echo -e " WebWolf       : ${BL}http://${BARE_IP}:8007/WebWolf${CL}    (Extra Profile)"
echo -e " Mutillidae II : ${BL}http://${BARE_IP}:8008/${CL}           (Extra Profile)"
echo -e "\n${YW}Routing Reminder:${CL} Add a static route on your LAN router for ${LAB_SUBNET} -> <PVE_LAN_IP>."
