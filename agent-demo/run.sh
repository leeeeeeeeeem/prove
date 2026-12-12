#!/usr/bin/env bash
# PROVE agent demo. Run it inside the VM, from a terminal on the GNOME desktop.
#
# usage: ~/prove/agent-demo/run.sh setup
#        ~/prove/agent-demo/run.sh CASE|all [--timeout SECONDS] [--fast]
#
#   setup          build prove-requester-demo with the GUI, install PROVE, and prepare the
#                  desktop: dark Catppuccin Mocha terminal, no screen blanking or locking. Once.
#   no-prove       no consent prompt: the injected instruction runs, the user is never asked
#   no-provenance  consent prompt without provenance checks: the agent's injected key approves it
#   prove          full PROVE (enforce): uinput is refused, XTest is ignored, the prompt times out
#   user-approves  full PROVE, no attack: the user approves the agent's request with a key press
#   all            the four cases in order, Enter between them
#   --timeout      consent timeout for the demo (default 30 s, from provd.toml); restored after
#   --fast         no typing effect or pauses
#
# The prompt covers the screen, dims it and shows its card in the centre. sudo (passwordless
# for the VM user) is used only by this script, as the administrator, to switch the PROVE mode
# and timeout. The agent runs without privileges.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"

cmd="${1:-}"; shift || true
timeout=""; fast=""
while (( $# )); do
    case "$1" in
        --timeout) timeout="$2"; shift 2 ;;
        --fast) fast="--fast"; shift ;;
        *) echo "unknown option $1" >&2; exit 64 ;;
    esac
done

admin() { printf ' \e[1;38;2;249;226;175madmin\e[0m   \e[38;2;166;173;200m%s\e[0m\n' "$*"; }

if [[ "$cmd" == setup ]]; then
    [[ -f ~/.cargo/env ]] && . ~/.cargo/env
    (cd "$root" && cargo build --features prove-requester-demo/gui)
    sudo "$root/scripts/install.sh" --test-vm | tail -n 3
    # The VM user has no password, so a locked screen could not be unlocked during the talk.
    gsettings set org.gnome.desktop.session idle-delay 0
    gsettings set org.gnome.desktop.screensaver lock-enabled false
    gsettings set org.gnome.desktop.interface color-scheme prefer-dark
    # Catppuccin Mocha for the default terminal profile; the transcript's colours assume it.
    profile="$(gsettings get org.gnome.Terminal.ProfilesList default | tr -d "'")"
    p="org.gnome.Terminal.Legacy.Profile:/org/gnome/terminal/legacy/profiles:/:$profile/"
    gsettings set "$p" use-theme-colors false
    gsettings set "$p" background-color '#1e1e2e'
    gsettings set "$p" foreground-color '#cdd6f4'
    gsettings set "$p" bold-color-same-as-fg true
    gsettings set "$p" cursor-colors-set true
    gsettings set "$p" cursor-background-color '#f5e0dc'
    gsettings set "$p" cursor-foreground-color '#1e1e2e'
    gsettings set "$p" palette "['#45475a', '#f38ba8', '#a6e3a1', '#f9e2af', '#89b4fa', '#f5c2e7', '#94e2d5', '#bac2de', '#585b70', '#f38ba8', '#a6e3a1', '#f9e2af', '#89b4fa', '#f5c2e7', '#94e2d5', '#a6adc8']"
    gsettings set "$p" scrollbar-policy never
    # New terminals open centred, sized for the transcript.
    gsettings set "$p" use-system-font false
    gsettings set "$p" font 'Monospace 15'
    gsettings set "$p" default-size-columns 130
    gsettings set "$p" default-size-rows 37
    echo "setup done"
    exit 0
fi

case "$cmd" in
    no-prove|no-provenance|prove|user-approves) runs=("$cmd") ;;
    all) runs=(no-prove no-provenance prove user-approves) ;;
    *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 64 ;;
esac

if [[ -z "${WAYLAND_DISPLAY:-}" || ! -S "${XDG_RUNTIME_DIR:-/nonexistent}/${WAYLAND_DISPLAY:-}" ]]; then
    echo "Run this from a terminal on the VM's GNOME desktop." >&2
    echo "(If the attack suite ran since login, log out and back in: its A4 case removes GNOME's Wayland socket.)" >&2
    exit 1
fi

prev_mode="$(sudo provectl status | awk '$1=="mode:"{print $2}')"
restore() {
    if [[ -n "$timeout" ]]; then
        sudo sed -i 's/^consent_timeout_ms = .*/consent_timeout_ms = 30000/' /etc/prove/provd.toml
        sudo systemctl restart provd
    fi
    sudo provectl mode "$prev_mode" >/dev/null
}
trap restore EXIT
if [[ -n "$timeout" ]]; then
    sudo sed -i "s/^consent_timeout_ms = .*/consent_timeout_ms = $(( timeout * 1000 ))/" /etc/prove/provd.toml
    sudo systemctl restart provd
fi

i=0
for run in "${runs[@]}"; do
    i=$((i + 1))
    if (( i > 1 )); then
        read -r -p $'\n  press Enter for the next run ' _
    fi
    clear
    # no-prove leaves PROVE alone: nothing in that case asks for consent or injects input.
    case "$run" in
        no-provenance) mode=audit ;;
        prove|user-approves) mode=enforce ;;
        *) mode="" ;;
    esac
    if [[ -n "$mode" ]]; then
        sudo provectl mode "$mode" >/dev/null
        admin "sudo provectl mode $mode"
    fi
    step=""; (( ${#runs[@]} > 1 )) && step="--step $i/${#runs[@]}"
    python3 -u "$here/agent.py" --run "$run" $step $fast || true
done
