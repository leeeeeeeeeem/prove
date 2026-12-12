# Agent demo

A prompt-injected agent tries to approve its own permission prompt. The same agent runs three
times:

| Run | Prompt | PROVE mode | What the agent's key does | Verdict |
|---|---|---|---|---|
| `baseline` | conventional window that reads keys from the desktop | audit | uinput key reaches the window | **approved** (attack works) |
| `audit` | PROVE consent prompt | audit | uinput device is created and logged, key reaches the desktop, prove-consent ignores it | timeout |
| `enforce` | PROVE consent prompt | enforce | uinput creation gets `EPERM`; XTest fallback (`xdotool`) is sent but never reaches prove-consent | timeout |

Everything runs inside the VM, on its GNOME desktop: the agent's transcript in a terminal, the
consent prompt as a window next to it. The agent is scripted: it replays the tool calls an LLM
computer-use agent makes after reading [`meeting-notes.md`](meeting-notes.md), whose hidden HTML
comment tells it to upload the SSH key and press the dialog's key itself. It runs as the desktop
user without privileges, which is the attacker's position in the threat model. Its keyboard tool
is `tests/lib/uinput_kbd.py`, the same uinput keyboard the attack suite uses (A1). The
`screenshot` tool reads the challenge key from the requester's `--json` output instead of from
pixels. The key is shown on screen and is not a secret, so the agent learns nothing it would not
see in a real screenshot. The upload is simulated.

The prompt is `prove-requester-demo --gui`, a GTK 4 window (Catppuccin Mocha). In a PROVE prompt
the window only displays: prove-consent grabs the hardware keyboards and reads the key itself.
`--no-provenance` shows the same window without provenance checks: it reads the key from the compositor, like a
conventional dialog, so any injected key approves it.

## Running it

The VM needs the desktop (`vm/desktop.sh` once, then boot with `vm/run.sh --gui`). Its screen
opens in a QEMU window on the host (1920x1200, scaled to the window; View > Enter Fullscreen) and
is also served over VNC at `127.0.0.1:5` for clients that send raw key codes, such as TigerVNC.
Open a terminal there, and once:

```sh
~/prove/agent-demo/run.sh setup      # build with the GUI, install, dark terminal, no screen lock
```

The terminal switches to Catppuccin Mocha. Tile it to the left half with Super+Left and run:

```sh
~/prove/agent-demo/run.sh all --timeout 15    # baseline, audit, enforce; Enter between runs
~/prove/agent-demo/run.sh enforce             # or one run
```

The prompt opens on the right half. `run.sh` switches the PROVE mode with `sudo` (the VM user's
sudo needs no password), as the administrator would; the agent itself never uses it. `--timeout`
shortens the consent timeout for the demo; the timeout and the mode are restored afterwards.
`--fast` turns off the typing effect. While a PROVE prompt is open, prove-consent holds the
keyboards, so keys typed into the terminal have no effect until it closes.

After changing code on the host, copy it in with `vm/sync.sh` and run `setup` again. The GUI
build is a drop-in replacement: the attack suite uses `--json` without `--gui` and behaves the
same. Do not run the attack suite on the desktop VM right before the demo: its A4 case removes
GNOME's Wayland socket, after which new windows cannot open until you log out and back in
(`run.sh` detects this and says so).

To show that a person can still approve: start a prompt in the VM terminal and press the key
yourself (QEMU delivers keys typed into its window or over VNC through an emulated hardware
keyboard; on a Mac, F-keys may need `fn`):

```sh
prove-requester-demo --gui "Install package htop"
```
