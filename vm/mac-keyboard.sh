#!/usr/bin/env bash
# Make the VM desktop match a Mac with the macOS "Italian - Pro" layout, viewed over VNC with a
# client that sends raw key positions (TigerVNC). Run once on a running VM with the desktop;
# it takes effect at the next GNOME login (vm/stop.sh && vm/run.sh --gui).
#
#  - keyboard layout "Italian (macOS Pro)": Italian with both Option keys as AltGr (as on macOS),
#    Option+5 = ~, and the two keys Apple ISO keyboards report swapped (\| left of 1, <> right of
#    left Shift) put back in place
#  - Cmd+C / Cmd+V copy and paste in the terminal (Cmd arrives as Super); Super+V no longer
#    opens the notification list (Super+M still does)
set -euo pipefail
source "$(dirname "$0")/config.sh"
ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" bash -s <<'EOF'
set -euo pipefail
sudo tee /usr/share/X11/xkb/symbols/itmacpro >/dev/null <<'XKB'
// macOS "Italian - Pro" on an Apple ISO keyboard, as QEMU receives it over VNC.
// Apple ISO keyboards report the key left of 1 and the key right of left Shift swapped
// relative to a PC keyboard, so <LSGT> and <TLDE> are swapped here.
default partial alphanumeric_keys
xkb_symbols "basic" {
    include "it(basic)"
    name[Group1] = "Italian (macOS Pro)";
    key <LSGT> {[ backslash, bar, grave ]};
    key <TLDE> {[ less, greater ]};
    key <AE05> {[ 5, percent, asciitilde ]};
    include "level3(alt_switch)"
};
XKB
# GNOME only offers layouts listed in the xkb registry.
sudo python3 - <<'PY'
p = "/usr/share/X11/xkb/rules/evdev.xml"
s = open(p).read()
if "<name>itmacpro</name>" not in s:
    entry = ("    <layout>\n      <configItem>\n        <name>itmacpro</name>\n"
             "        <shortDescription>it</shortDescription>\n"
             "        <description>Italian (macOS Pro)</description>\n"
             "        <languageList><iso639Id>ita</iso639Id></languageList>\n"
             "      </configItem>\n    </layout>\n")
    i = s.index("<layoutList>") + len("<layoutList>\n")
    open(p, "w").write(s[:i] + entry + s[i:])
PY
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
gsettings set org.gnome.desktop.input-sources sources "[('xkb', 'itmacpro')]"
gsettings set org.gnome.shell.keybindings toggle-message-tray "['<Super>m']"
kb=org.gnome.Terminal.Legacy.Keybindings:/org/gnome/terminal/legacy/keybindings/
gsettings set "$kb" copy '<Super>c'
gsettings set "$kb" paste '<Super>v'
EOF
echo "done; takes effect at the next login (vm/stop.sh && vm/run.sh --gui)"
