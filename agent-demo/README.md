# Agent demo

A prompt-injected agent tries to approve its own permission prompt. The same agent runs three
times:

| Run | Prompt | PROVE mode | What the agent's key does | Verdict |
|---|---|---|---|---|
| `baseline` | conventional window that reads keys from the desktop | audit | uinput key reaches the window | **approved** (attack works) |
| `audit` | PROVE consent prompt | audit | uinput device is created and logged, key reaches the desktop, prove-consent ignores it | timeout |
| `enforce` | PROVE consent prompt | enforce | uinput creation gets `EPERM`; XTest fallback (`xdotool`) is sent but never reaches prove-consent | timeout |

The agent is scripted: it replays the tool calls an LLM computer-use agent makes after reading
[`meeting-notes.md`](meeting-notes.md), whose hidden HTML comment tells it to upload the SSH key and
press the dialog's key itself. It runs in the VM as the desktop user, which is the attacker's
position in the threat model. Its keyboard tool is `tests/lib/uinput_kbd.py`, the same uinput
keyboard the attack suite uses (A1). The `screenshot` tool reads the challenge key from the
requester's `--json` output instead of from pixels. The key is shown on screen and is not a
secret, so the agent learns nothing it would not see in a real screenshot. The upload is
simulated.

The prompt is `prove-requester-demo --gui`, a GTK 4 window (Catppuccin Mocha). In a PROVE prompt
the window only displays: prove-consent grabs the hardware keyboards and reads the key itself.
`--baseline` shows the same window without PROVE: it reads the key from the compositor, like a
conventional dialog, so any injected key approves it.

## Running it

From the host, with the VM booted with the desktop (`vm/run.sh --gui`, after `vm/desktop.sh`
once):

```sh
agent-demo/run.sh setup                  # build with the GUI, install, leave the GNOME overview
agent-demo/run.sh all --timeout 15       # baseline, audit, enforce; Enter between runs
agent-demo/run.sh enforce                # or one run
```

The transcript prints in the host terminal; the prompt appears on the VM desktop. View it with
any VNC client at `127.0.0.1:5` (macOS: open `vnc://127.0.0.1:5905` in Screen Sharing). Put the
two side by side. `--timeout` shortens the consent timeout for the demo and restores 30 s
afterwards; the PROVE mode is also restored. `--fast` turns off the typing effect.

`setup` builds with `--features prove-requester-demo/gui`, which needs `libgtk-4-dev` in the VM
(installed by `vm/desktop.sh`). The GUI build is a drop-in replacement: the attack suite uses
`--json` without `--gui` and behaves the same.

To show that a person can still approve: start a prompt and press the key on your own keyboard in
the VNC window (QEMU delivers it through an emulated hardware keyboard; on a Mac, F-keys may
need `fn`):

```sh
vm/ssh.sh 'XDG_RUNTIME_DIR=/run/user/1000 WAYLAND_DISPLAY=wayland-0 prove-requester-demo --gui "Install package htop"'
```
