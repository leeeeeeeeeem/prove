#!/usr/bin/env bash
# Agent demo driver, run on the host while the VM is up with the desktop (vm/run.sh --gui).
#
# usage: agent-demo/run.sh setup
#        agent-demo/run.sh baseline|audit|enforce|all [--timeout SECONDS] [--fast]
#
#   setup     sync, build with the GUI prompt, install, leave the GNOME overview. Run it after
#             each boot (GNOME starts in the overview); the attack suite works with this build too.
#   baseline  conventional prompt (no PROVE) in audit mode: the injected key approves it
#   audit     PROVE prompt, audit mode: injection reaches the desktop, the prompt is not approved
#   enforce   PROVE prompt, enforce mode: uinput is refused, XTest is ignored, not approved
#   all       the three runs in order, Enter between them
#   --timeout consent timeout for the demo (default: leave provd.toml as it is, 30 s);
#             restored to 30 s afterwards
#
# The agent's transcript prints here; the prompt window appears on the VM desktop (VNC
# 127.0.0.1:5, e.g. open vnc://127.0.0.1:5905 in macOS Screen Sharing). PROVE is left in the
# mode it was in before.
set -euo pipefail
cd "$(dirname "$0")/.."
source vm/config.sh

cmd="${1:-}"; shift || true
timeout=""; fast=""
while (( $# )); do
    case "$1" in
        --timeout) timeout="$2"; shift 2 ;;
        --fast) fast="--fast"; shift ;;
        *) echo "unknown option $1" >&2; exit 64 ;;
    esac
done

vm() { ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" "$@"; }

if [[ "$cmd" == setup ]]; then
    scripts/vm-build.sh --features prove-requester-demo/gui
    vm 'cd prove && sudo scripts/install.sh --test-vm' | tail -n 3
    python3 vm/qmp.py key esc   # GNOME starts in the overview after autologin
    echo "setup done"
    exit 0
fi

case "$cmd" in
    baseline|audit|enforce) runs=("$cmd") ;;
    all) runs=(baseline audit enforce) ;;
    *) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 64 ;;
esac

prev_mode="$(vm sudo provectl status | awk '$1=="mode:"{print $2}')"
restore() {
    if [[ -n "$timeout" ]]; then
        vm "sudo sed -i 's/^consent_timeout_ms = .*/consent_timeout_ms = 30000/' /etc/prove/provd.toml && sudo systemctl restart provd"
    fi
    vm sudo provectl mode "$prev_mode" >/dev/null
}
trap restore EXIT
if [[ -n "$timeout" ]]; then
    vm "sudo sed -i 's/^consent_timeout_ms = .*/consent_timeout_ms = $(( timeout * 1000 ))/' /etc/prove/provd.toml && sudo systemctl restart provd"
fi

# The desktop session's environment, so the prompt window opens on the VM's screen.
session_env="XDG_RUNTIME_DIR=/run/user/\$(id -u) WAYLAND_DISPLAY=wayland-0 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus DISPLAY=:0"

i=0
for run in "${runs[@]}"; do
    i=$((i + 1))
    if (( i > 1 )); then
        read -r -p $'\n  press Enter for the next run ' _
        clear
    fi
    case "$run" in
        baseline|audit) mode=audit ;;
        enforce) mode=enforce ;;
    esac
    vm sudo provectl mode "$mode" >/dev/null
    step=""; (( ${#runs[@]} > 1 )) && step="--step $i/${#runs[@]}"
    ssh -t "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" \
        "env $session_env python3 -u prove/agent-demo/agent.py --run $run $step $fast" || true
done
