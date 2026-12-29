#!/bin/bash
set -euo pipefail

find_vpn_iface() {
  ip -4 -o addr show 2>/dev/null \
    | awk '{ iface=$2; sub(/@.*/, "", iface); if (iface ~ /^(tun|tap)[0-9]+$/) { print iface, $4; exit } }'
}

vpn_config="${HTB_OVPN_CONFIG:-}"
vpn_pid_file="/run/openvpn.pid"
vpn_log_file="/run/openvpn.log"
vpn_status_file="/run/openvpn.status"
tail_pid=""
worker_pid=""

stop_children() {
  if [[ -n "$worker_pid" ]]; then
    kill -TERM "$worker_pid" 2>/dev/null || true
  fi
  if [[ -r "$vpn_pid_file" ]]; then
    kill "$(cat "$vpn_pid_file")" 2>/dev/null || true
  fi
  if [[ -n "$tail_pid" ]]; then
    kill "$tail_pid" 2>/dev/null || true
  fi
}

if [[ -n "$vpn_config" ]]; then
  if [[ ! -x /usr/sbin/openvpn && ! -x /usr/sbin/openvpn3 ]]; then
    echo "HTB_OVPN_CONFIG is set, but OpenVPN is missing. Rebuild with INSTALL_HTB_VPN=true." >&2
    exit 1
  fi
  if [[ ! -r "$vpn_config" ]]; then
    echo "OpenVPN config is not readable: $vpn_config" >&2
    exit 1
  fi
  if [[ ! -c /dev/net/tun ]]; then
    echo "/dev/net/tun is unavailable; enable the HTB Compose override on a Docker host that supports TUN passthrough." >&2
    exit 1
  fi

  vpn_dir="$(dirname "$vpn_config")"
  : > "$vpn_log_file"
  tail -n +1 -f "$vpn_log_file" >&2 &
  tail_pid=$!
  trap stop_children INT TERM EXIT

  openvpn --cd "$vpn_dir" --config "$vpn_config" --daemon --writepid "$vpn_pid_file" --status "$vpn_status_file" 5 --log "$vpn_log_file"

  ready=0
  vpn_iface=""
  vpn_cidr=""
  for _ in $(seq 1 60); do
    if [[ -r "$vpn_pid_file" ]] && ! kill -0 "$(cat "$vpn_pid_file")" 2>/dev/null; then
      sleep 0.2
      echo "OpenVPN exited before the tunnel became ready; check the mounted profile ($vpn_config) and credentials." >&2
      exit 1
    fi

    iface_info="$(find_vpn_iface || true)"
    if [[ -n "$iface_info" ]]; then
      vpn_iface="${iface_info%% *}"
      vpn_cidr="${iface_info#* }"
      if grep -q "Initialization Sequence Completed" "$vpn_log_file" 2>/dev/null || ip -4 route show dev "$vpn_iface" 2>/dev/null | grep -q " via "; then
        ready=1
        break
      fi
    fi
    sleep 1
  done
  if [[ "$ready" != 1 ]]; then
    echo "OpenVPN did not complete tunnel initialization within 60 seconds." >&2
    exit 1
  fi
  echo "HTB VPN is up on ${vpn_iface}: ${vpn_cidr}"
fi

if [[ -z "$vpn_config" ]]; then
  exec /usr/local/bin/sandbox-worker "$@"
fi

/usr/local/bin/sandbox-worker "$@" &
worker_pid=$!
wait "$worker_pid"
