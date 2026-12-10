#!/usr/bin/env bash
# Install a minimal GNOME desktop (Wayland + Xorg) in the running VM, with GDM autologin.
# Used for SPEC M0 checklist item 12. Boot afterwards with: vm/run.sh --gui
# Snapshot the disk first: qemu-img snapshot -c headless-m4 vm/images/prove.qcow2
set -euo pipefail
source "$(dirname "$0")/config.sh"
ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" sudo bash -s <<EOF
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends gnome-core gdm3 xserver-xorg xserver-xorg-video-fbdev gnome-session-xsession xdotool wtype libgtk-4-dev spice-vdagent
mkdir -p /etc/gdm3
cat > /etc/gdm3/daemon.conf <<CONF
[daemon]
AutomaticLoginEnable=true
AutomaticLogin=$VM_USER
CONF
systemctl set-default graphical.target
# VNC clipboard sharing (vm/run.sh --gui). The daemon gets a fake uinput device so it can never
# create a real one; the session agent's clipboard code is X11-only, so it runs on XWayland,
# whose clipboard GNOME keeps in sync with the Wayland one.
echo 'SPICE_VDAGENTD_EXTRA_ARGS="-f -u /dev/null"' > /etc/default/spice-vdagentd
install -d -o $VM_USER -g $VM_USER /home/$VM_USER/.config/autostart
sed 's|^Exec=.*|Exec=env GDK_BACKEND=x11 /usr/bin/spice-vdagent|' /etc/xdg/autostart/spice-vdagent.desktop \
    > /home/$VM_USER/.config/autostart/spice-vdagent.desktop
chown $VM_USER:$VM_USER /home/$VM_USER/.config/autostart/spice-vdagent.desktop
EOF
echo "desktop installed; restart with vm/stop.sh && vm/run.sh --gui"
