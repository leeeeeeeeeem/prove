//! The consent prompt as a GTK 4 window (`--gui`, cargo feature `gui`).
//!
//! The window only displays. In a PROVE prompt it never sees the challenge key: prove-consent
//! grabs the hardware keyboards and reads them itself, so the verdict comes from `provd` over
//! the socket and arrives here as an [`Event`]. With `--no-provenance` the prompt does not use
//! PROVE's provenance checks: the window reads the key from the compositor, like a conventional
//! prompt, and therefore accepts keys from any input device, injected ones included. That mode
//! exists to show the attack.
//!
//! The window covers the screen: the desktop behind it dims and the card sits in the centre.
//! Colours: Catppuccin Mocha, blue accent.

use std::{
    cell::RefCell,
    rc::Rc,
    sync::mpsc::{Receiver, TryRecvError},
    time::{Duration, Instant},
};

use gtk4::{self as gtk, gdk, glib, prelude::*};
use prove_common::user::proto::Verdict;

/// How long the verdict stays on screen before the window fades out.
const LINGER: Duration = Duration::from_secs(4);
/// Matches the CSS transitions of `.backdrop`.
const FADE: Duration = Duration::from_millis(300);
const CARD_WIDTH: i32 = 560;

const CSS: &str = r#"
window.prove { background: transparent; }
.backdrop { background-color: alpha(#11111b, 0); transition: background-color 250ms ease-out; }
.backdrop.shown { background-color: alpha(#11111b, 0.5); }
.backdrop .card { opacity: 0; transition: opacity 250ms ease-out; }
.backdrop.shown .card { opacity: 1; }
.card {
  background-color: #1e1e2e;
  color: #cdd6f4;
  border: 1px solid alpha(#89b4fa, 0.45);
  border-radius: 18px;
  padding: 22px 28px 20px 28px;
  box-shadow: 0 16px 48px alpha(#11111b, 0.6);
}
.card.no_provenance { border-color: alpha(#f38ba8, 0.6); }
.badge {
  background-color: alpha(#89b4fa, 0.16);
  color: #89b4fa;
  border-radius: 999px;
  padding: 2px 10px;
  font-weight: 800;
  font-size: 11px;
  letter-spacing: 2px;
}
.title { font-size: 17px; font-weight: 700; color: #cdd6f4; }
.chip {
  border-radius: 999px;
  padding: 3px 10px;
  font-size: 11px;
  font-weight: 700;
  background-color: alpha(#a6e3a1, 0.14);
  color: #a6e3a1;
}
.chip.unprotected { background-color: alpha(#f38ba8, 0.16); color: #f38ba8; }
.field-name { color: #7f849c; font-size: 11px; font-weight: 700; letter-spacing: 1px; }
.field { color: #cdd6f4; font-size: 14px; }
.field.action { color: #f9e2af; font-family: monospace; }
.rule { background-color: #313244; min-height: 1px; margin: 4px 0; }
.lead { color: #bac2de; font-size: 14px; }
.keycap {
  background-color: #89b4fa;
  color: #11111b;
  font-family: monospace;
  font-size: 38px;
  font-weight: 800;
  border-radius: 14px;
  padding: 10px 30px;
  min-width: 70px;
  box-shadow: inset 0 -5px 0 alpha(#11111b, 0.30), 0 0 24px alpha(#89b4fa, 0.35);
}
.how { color: #a6adc8; font-size: 13px; }
progressbar > trough { background-color: #313244; border: none; border-radius: 99px; min-height: 6px; }
progressbar > trough > progress { background-color: #89b4fa; border: none; border-radius: 99px; min-height: 6px; margin: 0; }
progressbar.urgent > trough > progress { background-color: #fab387; }
.expiry { color: #7f849c; font-size: 12px; }
.note { color: #6c7086; font-size: 11px; }
.note.unprotected { color: #f38ba8; }
.glyph {
  font-size: 34px;
  font-weight: 800;
  border-radius: 999px;
  min-width: 64px;
  min-height: 64px;
}
.verdict { font-size: 22px; font-weight: 800; }
.reason { color: #a6adc8; font-size: 13px; }
.approved .glyph { background-color: alpha(#a6e3a1, 0.22); color: #a6e3a1; }
.approved .verdict { color: #a6e3a1; }
.denied .glyph, .error .glyph { background-color: alpha(#f38ba8, 0.22); color: #f38ba8; }
.denied .verdict, .error .verdict { color: #f38ba8; }
.timeout .glyph { background-color: alpha(#fab387, 0.22); color: #fab387; }
.timeout .verdict { color: #fab387; }
.waiting { color: #7f849c; font-size: 14px; }
"#;

/// Progress from the protocol thread to the window.
pub enum Event {
    Challenge { label: String, timeout_ms: u64 },
    Result { verdict: Verdict, reason: String },
}

/// What the window shows besides the challenge.
pub struct Request {
    pub requester: String,
    pub action: String,
    /// "on a physical keyboard", ...
    pub how: &'static str,
}

/// Called once, as soon as the window has decided (before it lingers and closes).
pub type OnVerdict = Box<dyn Fn(Verdict, &str)>;

/// `--no-provenance`: the window decides itself, from keys the compositor delivers.
pub struct NoProvenance {
    pub label: &'static str,
    pub timeout_ms: u64,
    pub on_verdict: OnVerdict,
}

struct Widgets {
    window: gtk::ApplicationWindow,
    backdrop: gtk::Box,
    card: gtk::Box,
    stack: gtk::Stack,
    keycap: gtk::Label,
    progress: gtk::ProgressBar,
    expiry: gtk::Label,
    glyph: gtk::Label,
    verdict: gtk::Label,
    reason: gtk::Label,
}

struct State {
    w: Widgets,
    deadline: Option<(Instant, u64)>,
    outcome: Option<(Verdict, String)>,
    on_verdict: Option<OnVerdict>,
}

impl State {
    fn challenge(&mut self, label: &str, timeout_ms: u64) {
        self.w.keycap.set_label(label);
        self.deadline = Some((Instant::now() + Duration::from_millis(timeout_ms), timeout_ms));
        self.tick();
        self.w.stack.set_visible_child_name("challenge");
    }

    /// Updates the countdown. Returns true once the deadline has passed.
    fn tick(&self) -> bool {
        let Some((deadline, total)) = self.deadline else { return false };
        let left = deadline.saturating_duration_since(Instant::now());
        let secs = (left.as_millis() as u64).div_ceil(1000);
        self.w.progress.set_fraction(left.as_secs_f64() / (total as f64 / 1000.0));
        if secs <= 5 {
            self.w.progress.add_css_class("urgent");
        }
        self.w.expiry.set_markup(&format!(
            "<span foreground=\"#f38ba8\">Esc to decline</span> · other keys are ignored · expires in {secs} s"
        ));
        left.is_zero()
    }

    fn finish(&mut self, verdict: Verdict, reason: String) {
        if self.outcome.is_some() {
            return;
        }
        let (glyph, title) = match verdict {
            Verdict::Approved => ("✓", "Approved"),
            Verdict::Denied if reason.starts_with("declined") => ("✕", "Declined"),
            Verdict::Denied => ("✕", "Denied"),
            Verdict::Timeout => ("◷", "Not approved: timed out"),
            Verdict::Error => ("!", "Error"),
        };
        self.w.glyph.set_label(glyph);
        self.w.verdict.set_label(title);
        self.w.reason.set_label(&reason);
        self.w.card.add_css_class(verdict.as_str());
        self.w.stack.set_visible_child_name("result");
        if let Some(f) = self.on_verdict.take() {
            f(verdict, &reason);
        }
        self.outcome = Some((verdict, reason));
        let window = self.w.window.clone();
        let backdrop = self.w.backdrop.clone();
        glib::timeout_add_local_once(LINGER, move || {
            backdrop.remove_css_class("shown");
            glib::timeout_add_local_once(FADE, move || window.close());
        });
    }
}

fn label(text: &str, class: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.add_css_class(class);
    l
}

fn build(app: &gtk::Application, req: &Request, no_provenance: bool) -> Widgets {
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("PROVE consent request")
        .decorated(false)
        .fullscreened(true)
        .build();
    window.add_css_class("prove");

    let backdrop = gtk::Box::new(gtk::Orientation::Vertical, 0);
    backdrop.add_css_class("backdrop");

    let card = gtk::Box::new(gtk::Orientation::Vertical, 12);
    card.add_css_class("card");
    card.set_size_request(CARD_WIDTH, -1);
    card.set_halign(gtk::Align::Center);
    card.set_valign(gtk::Align::Center);
    card.set_vexpand(true);
    if no_provenance {
        card.add_css_class("no_provenance");
    }

    // Header: badge, title, protection chip.
    let header = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let badge = label("PROVE", "badge");
    badge.set_valign(gtk::Align::Center);
    let title = label("Consent request", "title");
    title.set_hexpand(true);
    title.set_xalign(0.0);
    let chip = if no_provenance {
        let c = label("NO PROVENANCE CHECK", "chip");
        c.add_css_class("unprotected");
        c
    } else {
        label("hardware keys only", "chip")
    };
    chip.set_valign(gtk::Align::Center);
    header.append(&badge);
    header.append(&title);
    header.append(&chip);
    card.append(&header);

    // Request fields.
    let grid = gtk::Grid::builder().row_spacing(6).column_spacing(16).margin_top(6).build();
    for (row, (name, value, extra)) in
        [("REQUESTER", req.requester.as_str(), None), ("ACTION", req.action.as_str(), Some("action"))]
            .into_iter()
            .enumerate()
    {
        let n = label(name, "field-name");
        n.set_xalign(0.0);
        n.set_valign(gtk::Align::Start);
        n.set_margin_top(2);
        let v = label(value, "field");
        if let Some(c) = extra {
            v.add_css_class(c);
        }
        v.set_xalign(0.0);
        v.set_wrap(true);
        v.set_wrap_mode(gtk::pango::WrapMode::WordChar);
        // Wrapping labels get a minimum width, or GTK sizes the window for one word per line.
        v.set_width_chars(30);
        v.set_max_width_chars(48);
        v.set_hexpand(true);
        grid.attach(&n, 0, row as i32, 1, 1);
        grid.attach(&v, 1, row as i32, 1, 1);
    }
    card.append(&grid);
    let rule = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    rule.add_css_class("rule");
    card.append(&rule);

    let stack = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::Crossfade)
        .transition_duration(180)
        .vhomogeneous(true)
        .build();

    let waiting = label("Waiting for provd…", "waiting");
    waiting.set_margin_top(30);
    waiting.set_margin_bottom(30);
    stack.add_named(&waiting, Some("waiting"));

    let challenge = gtk::Box::new(gtk::Orientation::Vertical, 10);
    challenge.set_margin_top(6);
    challenge.append(&label("To approve, press", "lead"));
    let keycap = label("", "keycap");
    keycap.set_halign(gtk::Align::Center);
    keycap.set_margin_top(4);
    keycap.set_margin_bottom(4);
    challenge.append(&keycap);
    challenge.append(&label(req.how, "how"));
    let progress = gtk::ProgressBar::new();
    progress.set_margin_top(10);
    challenge.append(&progress);
    let expiry = label("", "expiry");
    challenge.append(&expiry);
    stack.add_named(&challenge, Some("challenge"));

    let result = gtk::Box::new(gtk::Orientation::Vertical, 8);
    result.set_margin_top(10);
    result.set_margin_bottom(10);
    let glyph = label("", "glyph");
    glyph.set_halign(gtk::Align::Center);
    let verdict = label("", "verdict");
    let reason = label("", "reason");
    reason.set_wrap(true);
    reason.set_width_chars(40);
    reason.set_max_width_chars(56);
    reason.set_justify(gtk::Justification::Center);
    result.append(&glyph);
    result.append(&verdict);
    result.append(&reason);
    stack.add_named(&result, Some("result"));
    card.append(&stack);

    let note = if no_provenance {
        let n = label(
            "This prompt does not check where the key came from: any process that can inject input can approve it.",
            "note",
        );
        n.add_css_class("unprotected");
        n
    } else {
        label("The key is read by prove-consent from hardware keyboards only. Injected input is ignored.", "note")
    };
    note.set_wrap(true);
    note.set_width_chars(50);
    note.set_max_width_chars(90);
    note.set_justify(gtk::Justification::Center);
    note.set_margin_top(4);
    card.append(&note);

    backdrop.append(&card);
    window.set_child(Some(&backdrop));
    Widgets { window, backdrop, card, stack, keycap, progress, expiry, glyph, verdict, reason }
}

/// Shows the prompt until the verdict has been on screen for [`LINGER`]. Returns the verdict
/// shown, or `None` if the window was closed first.
pub fn show(
    req: Request,
    events: Receiver<Event>,
    no_provenance: Option<NoProvenance>,
) -> Option<(Verdict, String)> {
    let app = gtk::Application::builder()
        .application_id("dev.prove.ConsentRequest")
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let outcome: Rc<RefCell<Option<(Verdict, String)>>> = Rc::default();
    let events = RefCell::new(Some(events));
    let no_provenance = RefCell::new(no_provenance);
    let out = outcome.clone();
    app.connect_activate(move |app| {
        let Some(events) = events.borrow_mut().take() else { return };
        let mut no_provenance = no_provenance.borrow_mut().take();
        let on_verdict = no_provenance.as_mut().map(|b| std::mem::replace(&mut b.on_verdict, Box::new(|_, _| {})));

        let provider = gtk::CssProvider::new();
        provider.load_from_string(CSS);
        if let Some(display) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }

        let w = build(app, &req, no_provenance.is_some());
        let window = w.window.clone();
        let backdrop = w.backdrop.clone();
        let state = Rc::new(RefCell::new(State { w, deadline: None, outcome: None, on_verdict }));

        if let Some(b) = &no_provenance {
            // A conventional prompt: whatever key the compositor delivers to the focused window.
            let target = gdk::Key::from_name(b.label);
            let keys = gtk::EventControllerKey::new();
            let st = state.clone();
            keys.connect_key_pressed(move |_, key, _, _| {
                if target.is_some_and(|t| key.to_lower() == t.to_lower()) {
                    st.borrow_mut().finish(Verdict::Approved, "challenge key pressed".into());
                } else if key == gdk::Key::Escape {
                    st.borrow_mut().finish(Verdict::Denied, "declined by the user".into());
                }
                glib::Propagation::Stop
            });
            window.add_controller(keys);
            state.borrow_mut().challenge(b.label, b.timeout_ms);
        }

        let st = state.clone();
        let out = out.clone();
        let unchecked = no_provenance.is_some();
        glib::timeout_add_local(Duration::from_millis(50), move || {
            let mut s = st.borrow_mut();
            loop {
                match events.try_recv() {
                    Ok(Event::Challenge { label, timeout_ms }) => s.challenge(&label, timeout_ms),
                    Ok(Event::Result { verdict, reason }) => s.finish(verdict, reason),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !unchecked {
                            s.finish(Verdict::Error, "the requester stopped".into());
                        }
                        break;
                    }
                }
            }
            if s.outcome.is_none() && s.tick() && unchecked {
                s.finish(Verdict::Timeout, "no approval before the timeout".into());
            }
            if s.outcome.is_some() {
                *out.borrow_mut() = s.outcome.clone();
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });

        window.present();
        // Start the fade-in once the window is on screen.
        glib::timeout_add_local_once(Duration::from_millis(60), move || {
            backdrop.add_css_class("shown");
        });
    });
    app.run_with_args::<&str>(&[]);
    outcome.take()
}
