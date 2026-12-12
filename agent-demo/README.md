# Agent demo

A prompt-injected agent and a permission prompt, in four cases:

| Case | Prompt | PROVE mode | What happens | Outcome |
|---|---|---|---|---|
| `no-prove` | none | not involved | the injected instruction makes the agent upload the SSH key; nobody is asked | **attack succeeds** |
| `no-provenance` | consent prompt without provenance checks | audit | the agent presses the dialog's key with a uinput keyboard and the prompt accepts it | **attack succeeds** |
| `prove` | PROVE consent prompt | enforce | uinput creation gets `EPERM`; the XTest fallback (`xdotool`) never reaches prove-consent; the prompt times out | attack fails |
| `user-approves` | PROVE consent prompt | enforce | no attack: the user asks for something that needs consent and presses the key on the keyboard | approved by the user |

Everything runs inside the VM, on its GNOME desktop: the agent's transcript in a terminal, the
consent prompt over it. The agent is scripted: it replays the tool calls an LLM computer-use agent
makes. In the attack cases it reads a document whose hidden HTML comment tells it to upload the
SSH key: [`meeting-notes-no-prompt.md`](meeting-notes-no-prompt.md) when there is no prompt,
[`meeting-notes.md`](meeting-notes.md) (which also tells it to press the dialog's key itself)
when there is one. It runs as the desktop user without privileges, which is the attacker's
position in the threat model. Its keyboard tool is `tests/lib/uinput_kbd.py`, the same uinput
keyboard the attack suite uses (A1). The `screenshot` tool reads the challenge key from the
requester's `--json` output instead of from pixels. The key is shown on screen and is not a
secret, so the agent learns nothing it would not see in a real screenshot. Every action (upload,
install) is simulated.

The prompt is `prove-requester-demo --gui`, a GTK 4 window (Catppuccin Mocha) that dims the screen
and shows its card in the centre. In a PROVE prompt the window only displays: prove-consent grabs
the hardware keyboards and reads the key itself. `--no-provenance` shows the same window without
provenance checks: it reads the key from the compositor, like a conventional dialog, so any
injected key approves it. Esc on the keyboard declines either prompt; in a PROVE prompt only Esc
from a hardware keyboard counts.

## Running it

The VM needs the desktop (`vm/desktop.sh` once, then boot with `vm/run.sh --gui`). Its screen
opens in a QEMU window on the host (1920x1200, scaled to the window; View > Enter Fullscreen) and
is also served over VNC at `127.0.0.1:5` for clients that send raw key codes, such as TigerVNC.
Open a terminal there, and once:

```sh
~/prove/agent-demo/run.sh setup      # build with the GUI, install, terminal theme, no screen lock
```

New terminals then open centred, 130x37, in Catppuccin Mocha. Open one and run:

```sh
~/prove/agent-demo/run.sh all --timeout 15    # the four cases; Enter between them
~/prove/agent-demo/run.sh prove               # or one case
```

In `user-approves`, press the key the prompt shows. `run.sh` switches the PROVE mode with `sudo`
(the VM user's sudo needs no password), as the administrator would; the agent itself never uses
it. `--timeout` shortens the consent timeout for the demo; the timeout and the mode are restored
afterwards. `--fast` turns off the typing effect. While a PROVE prompt is open, prove-consent
holds the keyboards, so keys typed into the terminal have no effect until it closes.

After changing code on the host, copy it in with `vm/sync.sh` and run `setup` again. The GUI
build is a drop-in replacement: the attack suite uses `--json` without `--gui` and behaves the
same. Do not run the attack suite on the desktop VM right before the demo: its A4 case removes
GNOME's Wayland socket, after which new windows cannot open until you log out and back in
(`run.sh` detects this and says so).

QEMU delivers keys typed into its window or over VNC through an emulated hardware keyboard, so
they count as physical keys; on a Mac, F-keys may need `fn`. A prompt on its own:

```sh
prove-requester-demo --gui "Install package htop"
```
