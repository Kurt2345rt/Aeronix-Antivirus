//! The main window: wires the Slint pages to the engine.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use aeronix_core::scanner::{self, Finding, ScanJob};
use aeronix_core::{
    browsers, checkup, defender, guard, hardening, history, hosts, log, monitors, network, paths, processes, quarantine, rewind, services, settings, shell,
    signature, signatures, startup, web, trust::TrustState, updater,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};

use crate::tray::{Tray, TrayCommand};
use crate::*;

type Ui = AppWindow;

// ---------------------------------------------------------------- state kept on the UI thread

struct Shared {
    confirm: RefCell<Option<Box<dyn FnOnce(&Ui)>>>,
    findings: Rc<VecModel<FindingRow>>,
    activity: Rc<VecModel<ActivityItem>>,
    procs: RefCell<Vec<processes::Proc>>,
    /// Process groups (lower-case names) the user has expanded.
    expanded: RefCell<std::collections::HashSet<String>>,
    svcs: RefCell<Vec<services::SvcInfo>>,
    startup: RefCell<Vec<startup::StartupItem>>,
    checks: RefCell<Vec<checkup::Check>>,
    toast_timer: Timer,
    log_offset: Cell<u64>,
    visible: Cell<bool>,
    hint_shown: Cell<bool>,
    /// Scans started from the window. Several may run at once.
    jobs: RefCell<Vec<(i32, ScanJob)>>,
    /// Dangerous sites warned about (newest first) and when, so clicks on a notification are only
    /// accepted for sites Aeronix really warned about.
    warnings: RefCell<Vec<WebWarning>>,
    warned: RefCell<std::collections::HashMap<String, std::time::Instant>>,
    next_job: Cell<i32>,
    tray: RefCell<Option<Tray>>,
}

thread_local! {
    static S: Shared = Shared {
        confirm: RefCell::new(None),
        findings: Rc::new(VecModel::default()),
        activity: Rc::new(VecModel::default()),
        procs: RefCell::new(Vec::new()),
        expanded: RefCell::new(std::collections::HashSet::new()),
        svcs: RefCell::new(Vec::new()),
        startup: RefCell::new(Vec::new()),
        checks: RefCell::new(Vec::new()),
        toast_timer: Timer::default(),
        log_offset: Cell::new(0),
        visible: Cell::new(false),
        hint_shown: Cell::new(false),
        jobs: RefCell::new(Vec::new()),
        warnings: RefCell::new(Vec::new()),
        warned: RefCell::new(std::collections::HashMap::new()),
        next_job: Cell::new(1),
        tray: RefCell::new(None),
    };
}

fn st(ui: &Ui) -> AppState<'_> {
    ui.global::<AppState>()
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn s(x: impl AsRef<str>) -> SharedString {
    SharedString::from(x.as_ref())
}

fn num(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

fn file_name(p: &str) -> String {
    Path::new(p).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.to_string())
}

fn ago(t: chrono::NaiveDateTime) -> String {
    let now = chrono::Local::now().naive_local();
    let mins = (now - t).num_minutes();
    match mins {
        m if m < 1 => "Just now".into(),
        m if m < 60 => format!("{m} min ago"),
        m if m < 24 * 60 => format!("{} h ago", m / 60),
        m if m < 48 * 60 => "Yesterday".into(),
        m => format!("{} days ago", m / (24 * 60)),
    }
}

// ---------------------------------------------------------------- overlays

fn toast(ui: &Ui, text: impl AsRef<str>, tone: i32) {
    let a = st(ui);
    a.set_toast_text(s(text));
    a.set_toast_tone(tone);
    a.set_toast_visible(true);
    let weak = ui.as_weak();
    S.with(|sh| {
        sh.toast_timer.start(TimerMode::SingleShot, Duration::from_millis(4500), move || {
            if let Some(ui) = weak.upgrade() {
                st(&ui).set_toast_visible(false);
            }
        })
    });
}

fn result_toast(ui: &Ui, r: Result<(), String>, ok: &str) {
    match r {
        Ok(()) => toast(ui, ok, 1),
        Err(e) => toast(ui, e, 3),
    }
}

fn ask(ui: &Ui, title: &str, text: &str, button: &str, danger: bool, action: impl FnOnce(&Ui) + 'static) {
    S.with(|sh| *sh.confirm.borrow_mut() = Some(Box::new(action)));
    let a = st(ui);
    a.set_confirm_title(s(title));
    a.set_confirm_text(s(text));
    a.set_confirm_button(s(button));
    a.set_confirm_danger(danger);
    a.set_confirm_visible(true);
}

fn notice(ui: &Ui, title: &str, text: &str, tone: i32) {
    let a = st(ui);
    a.set_notice_title(s(title));
    a.set_notice_text(s(text));
    a.set_notice_tone(tone);
    a.set_notice_visible(true);
}

/// Runs `work` on a background thread, then `done` on the UI thread.
fn bg<T: Send + 'static>(weak: &Weak<Ui>, busy: Option<&str>, work: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(&Ui, T) + Send + 'static) {
    let has_busy = busy.is_some();
    if let (Some(b), Some(ui)) = (busy, weak.upgrade()) {
        st(&ui).set_busy(true);
        st(&ui).set_busy_text(s(b));
    }
    let w = weak.clone();
    std::thread::spawn(move || {
        let r = work();
        let _ = w.upgrade_in_event_loop(move |ui| {
            if has_busy {
                st(&ui).set_busy(false);
            }
            done(&ui, r);
        });
    });
}

fn show(ui: &Ui) {
    let _ = ui.show();
    S.with(|sh| sh.visible.set(true));
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE};
    let title = aeronix_core::win::wide("Aeronix Antivirus");
    unsafe {
        let h = FindWindowW(std::ptr::null(), title.as_ptr());
        if !h.is_null() {
            ShowWindow(h, SW_RESTORE);
            SetForegroundWindow(h);
        }
    }
}

// ---------------------------------------------------------------- data → UI

fn modules_model() -> Vec<Module> {
    let info: &[(&str, &str, &str, &str)] = &[
        ("realtime", "Real-time protection", "Checks programs and scripts the moment they are created or changed on any fixed drive.", "pulse"),
        ("usb", "USB scanning", "Scans removable drives as soon as they are plugged in.", "usb"),
        ("canary", "Ransomware guard", "Decoy files and mass-rename detection catch encryption early.", "eye"),
        ("autoquarantine", "Auto-quarantine", "Moves confirmed malware into the encrypted vault without asking.", "vault"),
        ("dailyscan", "Daily quick scan", "Runs a quick scan once a day after noon.", "calendar"),
        ("autoupdate", "Threat updates", "Fetches the phishing-site list daily and your signed feed every 12 hours.", "download"),
        ("watchdog", "Tamper protection", "The service alerts and reopens Aeronix if it is killed, and checks its own file.", "lock"),
        ("blocktrackers", "Tracker blocking", "Blocks common advertising and analytics trackers system-wide.", "ban"),
    ];
    info.iter().map(|(k, n, d, i)| Module { key: s(k), name: s(n), desc: s(d), icon: s(i), on: settings::get(k) }).collect()
}

fn finding_row(f: &Finding) -> FindingRow {
    FindingRow {
        path: s(&f.path),
        name: s(file_name(&f.path)),
        verdict: s(f.verdict.as_str()),
        reason: s(&f.reason),
        hash: s(&f.hash),
        trust: if f.trust.state == TrustState::Unknown { SharedString::default() } else { s(f.trust.describe()) },
        quarantined: f.quarantined,
        time: s(f.time.map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()),
    }
}

fn activity_item(line: &str) -> ActivityItem {
    let (ts, rest) = if line.len() > 21 && line.is_char_boundary(19) { (&line[..19], line[19..].trim_start()) } else { ("", line) };
    let svc = rest.starts_with(log::SERVICE_TAG);
    let msg = rest.trim_start_matches(log::SERVICE_TAG);
    let lower = msg.to_lowercase();
    let tone = if msg.starts_with("ALERT:") {
        3
    } else if ["failed", "could not", "cannot", "refused", "not applied"].iter().any(|k| lower.contains(k)) {
        2
    } else if ["quarantined", "completed", "installed", "started", "up to date", "restored", "blocked", "trusted"].iter().any(|k| lower.contains(k)) {
        1
    } else {
        0
    };
    let time = match chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S") {
        Ok(t) if t.date() == chrono::Local::now().date_naive() => t.format("%H:%M").to_string(),
        Ok(t) => t.format("%b %d, %H:%M").to_string(),
        Err(_) => String::new(),
    };
    let text = msg.trim_start_matches("ALERT: ").to_string();
    ActivityItem { time: s(time), text: s(if svc { format!("{text}  (service)") } else { text }), tone }
}

fn refresh_status(ui: &Ui) {
    let a = st(ui);
    let mods = modules_model();
    let realtime = settings::get("realtime");
    let svc_running = services::own_running();
    a.set_service_running(svc_running);
    a.set_service_installed(services::own_installed());
    a.set_modules(model(mods));
    let lockdown = signature::lockdown_active();
    a.set_lockdown(lockdown);
    a.set_chainbreaker(settings::get("chainbreaker"));
    a.set_shadowguard(settings::get("shadowguard"));
    a.set_web_monitor(settings::get("webmonitor"));
    a.set_rewind_auto(settings::get("rewind"));
    a.set_rewind_last(s(rewind::last_snapshot().map(ago).unwrap_or_else(|| "Never".into())));

    let scans = history::recent_scans(100_000);
    let total: usize = scans.iter().map(|r| r.files).sum();
    a.set_stat_scanned(s(num(total as u64)));
    a.set_stat_threats(s(num(history::all_detections().len() as u64)));
    let q = quarantine::count() as i32;
    a.set_stat_quarantine(q);
    a.set_stat_signatures(s(if signatures::loading() { "Loading".to_string() } else { num(signatures::count() as u64) }));
    a.set_stat_last_scan(s(scans.first().map(|r| ago(r.time)).unwrap_or_else(|| "Never".into())));
    a.set_stat_events(s(if svc_running && !monitors::running() { "In service".to_string() } else { num(monitors::events_seen()) }));

    let open_findings = S.with(|sh| sh.findings.iter().filter(|f| !f.quarantined).count());
    // "Protected" needs a quick or full scan that ran to the end. A stopped scan, or a scan of
    // one folder or file, does not show the rest of the PC is clean.
    let whole_pc = |r: &&history::ScanRecord| {
        let l = r.label.to_lowercase();
        !r.stopped && (l.starts_with("quick") || l.starts_with("full") || l.starts_with("daily quick"))
    };
    let last_complete = scans.iter().find(whole_pc);
    let only_stopped = last_complete.is_none() && scans.iter().any(|r| r.stopped);
    let scan_overdue = last_complete.map(|r| chrono::Local::now().naive_local().signed_duration_since(r.time).num_days() > 14).unwrap_or(false);
    let running_now = any_scan_running();
    let (status, title, text) = if lockdown {
        (1, "Lockdown is on", "This PC is cut off from every network. Release Lockdown on the Protection page once the threat is handled.")
    } else if !realtime {
        (2, "Real-time protection is off", "Files are not being checked as they arrive. Turn real-time protection back on.")
    } else if open_findings > 0 {
        (1, "Threats need your review", "Some detected files were not removed automatically. Open Scan to decide what to do.")
    } else if !hardening::is_elevated() {
        (1, "Running with limited rights", "Some protection features need administrator rights. Start Aeronix as administrator.")
    } else if last_complete.is_none() && running_now {
        (1, "First scan in progress", "Aeronix will show you as protected once this scan finishes.")
    } else if only_stopped {
        (1, "Finish a scan", "Your last scan was stopped before it finished. Run a quick scan to the end to confirm your PC is clean.")
    } else if last_complete.is_none() {
        (1, "Run your first scan", "Real-time protection is on. A quick scan checks files that were already on this PC.")
    } else if scan_overdue {
        (1, "Scan overdue", "Your last complete scan was more than two weeks ago. Run a quick scan to stay protected.")
    } else if svc_running {
        (0, "You're protected", "Real-time protection and the background service are watching your PC.")
    } else {
        (0, "You're protected", "Real-time protection is on. Turn on 'Start with Windows' to keep it running when this window is closed.")
    };
    a.set_status(status);
    a.set_status_title(s(title));
    a.set_status_text(s(text));
    S.with(|sh| {
        if let Some(t) = sh.tray.borrow().as_ref() {
            t.set_tooltip(&format!("Aeronix Antivirus - {title}"));
        }
    });
}

fn refresh_recent(ui: &Ui) {
    // Repeated messages (one per start, for example) collapse into one line with a count.
    let recent: Vec<ActivityItem> = S.with(|sh| {
        let mut out: Vec<(ActivityItem, usize)> = Vec::new();
        for item in sh.activity.iter() {
            if let Some((last, n)) = out.last_mut() {
                if last.text == item.text {
                    *n += 1;
                    continue;
                }
            }
            if out.len() == 8 {
                break;
            }
            out.push((item, 1));
        }
        out.into_iter().map(|(mut i, n)| {
            if n > 1 {
                i.text = s(format!("{}  (x{n})", i.text));
            }
            i
        }).collect()
    });
    st(ui).set_recent(model(recent));
}

fn refresh_scan_history(ui: &Ui) {
    let rows = history::recent_scans(50)
        .into_iter()
        .map(|r| ScanRow {
            time: s(r.time.format("%b %d, %H:%M").to_string()),
            label: s(capitalize(&r.label)),
            files: s(num(r.files as u64)),
            findings: r.findings as i32,
            duration: s(duration(r.seconds)),
            stopped: r.stopped,
            by_service: r.role == "service",
        })
        .collect();
    st(ui).set_scan_history(model(rows));
}

fn capitalize(t: &str) -> String {
    let mut c = t.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn duration(secs: f64) -> String {
    let s = secs.round() as u64;
    if s >= 3600 { format!("{}h {:02}m", s / 3600, (s % 3600) / 60) } else { format!("{}:{:02}", s / 60, s % 60) }
}

fn refresh_vault(ui: &Ui) {
    let rows = quarantine::list()
        .into_iter()
        .map(|v| VaultRow { id: s(&v.id), name: s(file_name(&v.original_path)), path: s(&v.original_path), reason: s(&v.reason), date: s(&v.date), size: s(size(v.size)) })
        .collect();
    st(ui).set_vault(model(rows));
    st(ui).set_stat_quarantine(quarantine::count() as i32);
}

fn refresh_firewall_lists(ui: &Ui) {
    let a = st(ui);
    a.set_blocked_ips(model(settings::blocked_ips().into_iter().map(|ip| TextRow { text: s(ip), sub: SharedString::default() }).collect()));
    a.set_blocked_apps(model(settings::blocked_apps().into_iter().map(|p| TextRow { text: s(file_name(&p)), sub: s(p) }).collect()));
}

fn refresh_web(ui: &Ui) {
    let a = st(ui);
    a.set_blocked_sites(model(settings::blocked_sites().into_iter().map(|d| TextRow { sub: s(format!("Also blocks www.{d}")), text: s(d) }).collect()));
    a.set_trackers(settings::get("blocktrackers"));
    a.set_web_monitor(settings::get("webmonitor"));
    a.set_web_seen(WEB_SEEN.load(std::sync::atomic::Ordering::Relaxed) as i32);
    a.set_web_threat_count(web::threat_count() as i32);
    a.set_web_found_count(web::auto_subdomains().len() as i32);
    a.set_web_dns_bypass(s(web::browsers_with_own_dns().join(", ")));
    a.set_web_warnings(model(S.with(|sh| sh.warnings.borrow().clone())));
    a.set_browser_available(browser_exe().is_some());
    web::export_browser_feed(); // the browser runs with normal rights and reads this copy
}

/// Aeronix Browser next to this program (in development, the debug build beside it).
fn browser_exe() -> Option<std::path::PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let names: &[&str] = if cfg!(debug_assertions) { &[aeronix_core::BROWSER_EXE, "aeronix-browser.exe"] } else { &[aeronix_core::BROWSER_EXE] };
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file()).or_else(|| {
        // Installed on its own with AeronixBrowserSetup.exe (per user).
        let k = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\AeronixBrowser").ok()?;
        let loc: String = k.get_value("InstallLocation").ok()?;
        Some(std::path::PathBuf::from(loc).join(aeronix_core::BROWSER_EXE)).filter(|p| p.is_file())
    })
}

// ---------------------------------------------------------------- website monitoring

/// Distinct site names seen in the DNS cache since start (shown so the user can tell it works).
static WEB_SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Watches the Windows DNS cache: blocks new addresses of blocked sites and tracker networks, and
/// warns about dangerous sites with a Windows notification.
fn start_web_monitor(weak: Weak<Ui>) {
    std::thread::Builder::new()
        .name("aeronix-webmonitor".into())
        .spawn(move || {
            // Names already cached at start were looked up before Aeronix was watching.
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut first = true;
            let mut known = web::threat_count();
            loop {
                if !first {
                    std::thread::sleep(Duration::from_millis(1500));
                }
                web::reload_public(); // the service may have downloaded a newer list
                let count = web::threat_count();
                if count != known {
                    known = count; // show the new number, and hand the lists to the browser
                    let _ = weak.upgrade_in_event_loop(|ui| refresh_web(&ui));
                }
                let names = web::dns_cache_names();
                let mut subs = Vec::new();
                for n in names {
                    if !seen.insert(n.clone()) {
                        continue;
                    }
                    WEB_SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if web::needs_blocking(&n) {
                        subs.push(n);
                        continue;
                    }
                    if first || !settings::get("webmonitor") {
                        continue;
                    }
                    let target = web::block_target(&n);
                    if settings::blocked_sites().iter().any(|b| web::is_within(&n, b)) {
                        continue; // already blocked
                    }
                    if let Some(t) = web::classify(&n) {
                        let _ = weak.upgrade_in_event_loop(move |ui| on_web_warning(&ui, t, target));
                    }
                }
                first = false;
                if !subs.is_empty() {
                    let added = web::add_auto_subdomains(&subs);
                    if added > 0 {
                        match hosts::apply() {
                            Ok(()) => log::write(format!("Web protection blocked {added} more address(es) of blocked sites, such as {}", subs[0])),
                            Err(e) => log::write(format!("Web protection could not block new addresses: {e}")),
                        }
                    }
                }
                if seen.len() > 50_000 {
                    seen.clear();
                }
            }
        })
        .ok();
}

fn on_web_warning(ui: &Ui, t: web::Threat, target: String) {
    let fresh = S.with(|sh| {
        let mut w = sh.warned.borrow_mut();
        let recent = w.get(&t.host).map(|at| at.elapsed() < Duration::from_secs(600)).unwrap_or(false);
        w.insert(t.host.clone(), std::time::Instant::now());
        !recent
    });
    if !fresh {
        return;
    }
    log::warn(format!("Dangerous website: {} - {}", t.host, t.reason));
    S.with(|sh| {
        let mut list = sh.warnings.borrow_mut();
        list.retain(|w| w.host != t.host.as_str());
        list.insert(0, WebWarning {
            host: s(&t.host),
            reason: s(&t.reason),
            level: t.level as i32,
            time: s(chrono::Local::now().format("%H:%M").to_string()),
            target: s(&target),
        });
        list.truncate(30);
    });
    crate::toast::dangerous_site(&t.host, &t.reason, t.level, &target);
    if st(ui).get_page() == 5 {
        refresh_web(ui);
    }
}

/// Block or allow a site Aeronix warned about (from the Web page or a notification button).
fn resolve_warning(ui: &Ui, action: &str, host: &str) {
    let warned = S.with(|sh| sh.warned.borrow().get(host).map(|at| at.elapsed() < Duration::from_secs(24 * 3600)).unwrap_or(false));
    if !warned {
        return; // only sites Aeronix warned about can be acted on from outside the window
    }
    S.with(|sh| sh.warnings.borrow_mut().retain(|w| w.host != host));
    match action {
        "block" => {
            let target = web::block_target(host);
            match hosts::clean_domain(&target) {
                Ok(d) => {
                    settings::add_blocked_site(&d);
                    let msg = format!("{d} is blocked");
                    bg(&ui.as_weak(), Some("Blocking website..."), hosts::apply, move |ui, r| {
                        result_toast(ui, r, &msg);
                        refresh_web(ui);
                    });
                }
                Err(e) => toast(ui, e, 3),
            }
        }
        _ => {
            web::allow(host);
            toast(ui, &format!("{host} allowed. Aeronix will not warn about it again."), 1);
            refresh_web(ui);
        }
    }
}

/// Clicks on notification buttons, passed on by the `--toast` helper process.
fn handle_toast_requests(ui: &Ui) {
    for (action, host) in crate::toast::take_requests() {
        match action.as_str() {
            "block" | "allow" => {
                show(ui);
                st(ui).set_page(5);
                resolve_warning(ui, &action, &host);
                refresh_page(ui, 5);
            }
            _ => {
                show(ui);
                st(ui).set_page(5);
                refresh_page(ui, 5);
            }
        }
    }
}

fn cmp_text(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

/// Process rows grouped by program, like Task Manager: a program with several processes gets
/// one parent row (totals) that expands to show each process.
fn apply_process_filter(ui: &Ui) {
    use std::cmp::Ordering;
    use std::collections::HashMap;
    let a = st(ui);
    let tab = a.get_proc_tab();
    let col = a.get_proc_sort().to_string();
    let desc = a.get_proc_desc();
    S.with(|sh| {
        let all = sh.procs.borrow();
        let expanded = sh.expanded.borrow();
        let want = match tab {
            1 => Some("App"),
            2 => Some("Background"),
            3 => Some("Windows"),
            _ => None,
        };
        struct Group<'a> {
            key: String,
            items: Vec<&'a processes::Proc>,
            cpu: f64,
            mem: u64,
            threads: u64,
            pid: u32,
            category: &'static str,
        }
        let mut groups: Vec<Group> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for p in all.iter().filter(|p| want.map(|w| p.category == w).unwrap_or(true)) {
            let key = p.name.to_lowercase();
            let i = *index.entry(key.clone()).or_insert_with(|| {
                groups.push(Group { key, items: Vec::new(), cpu: 0.0, mem: 0, threads: 0, pid: u32::MAX, category: p.category });
                groups.len() - 1
            });
            let g = &mut groups[i];
            g.cpu += p.cpu;
            g.mem += p.memory_mb;
            g.threads += p.threads as u64;
            g.pid = g.pid.min(p.pid);
            if p.category == "App" {
                g.category = "App";
            }
            g.items.push(p);
        }
        let order = |x: Ordering| if desc { x.reverse() } else { x };
        let by_proc = |x: &&processes::Proc, y: &&processes::Proc| {
            order(match col.as_str() {
                "name" => cmp_text(&x.name, &y.name).then(x.pid.cmp(&y.pid)),
                "type" => x.category.cmp(y.category),
                "pid" => x.pid.cmp(&y.pid),
                "cpu" => x.cpu.partial_cmp(&y.cpu).unwrap_or(Ordering::Equal),
                "threads" => x.threads.cmp(&y.threads),
                _ => x.memory_mb.cmp(&y.memory_mb),
            })
        };
        groups.sort_by(|x, y| {
            order(match col.as_str() {
                "name" => x.key.cmp(&y.key),
                "type" => x.category.cmp(y.category).then(x.key.cmp(&y.key)),
                "pid" => x.pid.cmp(&y.pid),
                "cpu" => x.cpu.partial_cmp(&y.cpu).unwrap_or(Ordering::Equal),
                "threads" => x.threads.cmp(&y.threads),
                _ => x.mem.cmp(&y.mem),
            })
        });
        let row = |p: &processes::Proc, depth: i32| ProcRow {
            pid: p.pid as i32,
            name: s(&p.name),
            path: s(&p.path),
            memory: s(format!("{} MB", num(p.memory_mb))),
            cpu: s(format!("{:.1}%", p.cpu)),
            cpu_value: p.cpu as f32,
            threads: p.threads as i32,
            category: s(p.category),
            protected: processes::is_protected(p.pid, &p.name),
            group: s(p.name.to_lowercase()),
            depth,
            children: 0,
            expanded: false,
            has_icon: false,
            icon: Default::default(),
        };
        let with_icon = |mut r: ProcRow| {
            if let Some(img) = crate::icons::image(&r.path) {
                r.icon = img;
                r.has_icon = true;
            }
            r
        };
        let mut rows: Vec<ProcRow> = Vec::new();
        for mut g in groups {
            if g.items.len() == 1 {
                rows.push(with_icon(row(g.items[0], 0)));
                continue;
            }
            g.items.sort_by(by_proc);
            let open = expanded.contains(&g.key);
            let first = g.items[0];
            rows.push(with_icon(ProcRow {
                pid: first.pid as i32,
                name: s(&first.name),
                path: s(g.items.iter().map(|p| p.path.as_str()).find(|p| !p.is_empty()).unwrap_or("")),
                memory: s(format!("{} MB", num(g.mem))),
                cpu: s(format!("{:.1}%", g.cpu)),
                cpu_value: g.cpu as f32,
                threads: g.threads as i32,
                category: s(g.category),
                protected: g.items.iter().any(|p| processes::is_protected(p.pid, &p.name)),
                group: s(&g.key),
                depth: 0,
                children: g.items.len() as i32,
                expanded: open,
                has_icon: false,
                icon: Default::default(),
            }));
            if open {
                rows.extend(g.items.iter().map(|p| with_icon(row(p, 1))));
            }
        }
        let mem: u64 = all.iter().map(|p| p.memory_mb).sum();
        let apps = all.iter().filter(|p| p.category == "App").count();
        a.set_proc_summary(s(format!("{} processes  ·  {} apps  ·  {} MB in use", all.len(), apps, num(mem))));
        a.set_processes(model(rows));
    });
}

fn apply_service_filter(ui: &Ui) {
    use std::cmp::Ordering;
    let a = st(ui);
    let tab = a.get_svc_tab();
    let col = a.get_svc_sort().to_string();
    let desc = a.get_svc_desc();
    S.with(|sh| {
        let all = sh.svcs.borrow();
        let mut list: Vec<&services::SvcInfo> = all
            .iter()
            .filter(|v| match tab {
                0 => !v.from_windows,
                1 => v.suspicious,
                2 => v.status == "Running",
                _ => true,
            })
            .collect();
        list.sort_by(|x, y| {
            let o: Ordering = match col.as_str() {
                "status" => cmp_text(&x.status, &y.status).then(cmp_text(&x.display, &y.display)),
                "startup" => cmp_text(&x.startup, &y.startup).then(cmp_text(&x.display, &y.display)),
                _ => cmp_text(&x.display, &y.display),
            };
            if desc { o.reverse() } else { o }
        });
        let rows: Vec<SvcRow> = list
            .into_iter()
            .map(|v| SvcRow {
                name: s(&v.name),
                display: s(&v.display),
                status: s(&v.status),
                startup: s(&v.startup),
                path: s(&v.path),
                suspicious: v.suspicious,
                windows: v.from_windows,
                protected: services::is_protected(&v.name),
            })
            .collect();
        let running = all.iter().filter(|v| v.status == "Running").count();
        let sus = all.iter().filter(|v| v.suspicious).count();
        a.set_svc_summary(s(format!("{} services  ·  {} running  ·  {} suspicious", all.len(), running, sus)));
        a.set_services(model(rows));
    });
}

fn apply_startup_view(ui: &Ui) {
    let a = st(ui);
    let col = a.get_startup_sort().to_string();
    let desc = a.get_startup_desc();
    S.with(|sh| {
        let items = sh.startup.borrow();
        let mut idx: Vec<usize> = (0..items.len()).collect();
        idx.sort_by(|&x, &y| {
            let (x, y) = (&items[x], &items[y]);
            let o = match col.as_str() {
                "location" => cmp_text(&x.location, &y.location).then(cmp_text(&x.name, &y.name)),
                _ => cmp_text(&x.name, &y.name),
            };
            if desc { o.reverse() } else { o }
        });
        let rows = idx
            .into_iter()
            .map(|i| {
                let it = &items[i];
                StartupRow { index: i as i32, location: s(&it.location), name: s(&it.name), command: s(&it.command) }
            })
            .collect();
        a.set_startup_items(model(rows));
    });
}

/// Column header click: same column flips the direction, a new column starts with the
/// natural direction (largest first for numbers, A to Z for text). An empty column re-applies.
fn on_sort(ui: &Ui, page: i32, col: &str) {
    let a = st(ui);
    if !col.is_empty() {
        let numeric = matches!(col, "cpu" | "memory" | "threads");
        match page {
            6 => {
                let same = a.get_proc_sort() == col;
                a.set_proc_desc(if same { !a.get_proc_desc() } else { numeric });
                a.set_proc_sort(s(col));
            }
            7 => {
                let same = a.get_startup_sort() == col;
                a.set_startup_desc(if same { !a.get_startup_desc() } else { false });
                a.set_startup_sort(s(col));
            }
            8 => {
                let same = a.get_svc_sort() == col;
                a.set_svc_desc(if same { !a.get_svc_desc() } else { false });
                a.set_svc_sort(s(col));
            }
            _ => {}
        }
    }
    match page {
        6 => apply_process_filter(ui),
        7 => apply_startup_view(ui),
        8 => apply_service_filter(ui),
        _ => {}
    }
}
fn refresh_settings(ui: &Ui) {
    let a = st(ui);
    a.set_exclusions(model(
        settings::exclusions().into_iter().map(|e| TextRow { sub: s(settings::exclusion_risk(&e).unwrap_or_default()), text: s(e) }).collect(),
    ));
    a.set_trusted_count(settings::trusted().len() as i32);
    a.set_update_url(s(settings::update_url()));
    a.set_update_text(s(updater::last_text()));
    a.set_defender_available(defender::available());
}

fn refresh_activity(ui: &Ui) {
    let det: Vec<FindingRow> = history::all_detections().iter().rev().take(500).map(finding_row).collect();
    st(ui).set_detections(model(det));
}

fn refresh_page(ui: &Ui, page: i32) {
    let weak = ui.as_weak();
    match page {
        0 => {
            refresh_status(ui);
            refresh_recent(ui);
        }
        1 => refresh_scan_history(ui),
        2 => {
            refresh_status(ui);
            refresh_recent(ui);
        }
        3 => {
            refresh_vault(ui);
            refresh_rewind(ui);
        }
        4 => {
            refresh_firewall_lists(ui);
            bg(&weak, None, || (network::connections(), network::firewall_enabled(), strict_inbound()), |ui, (conns, fw, strict)| {
                let rows = conns
                    .into_iter()
                    .map(|c| ConnRow { process: s(c.process), pid: c.pid as i32, remote: s(c.remote), port: c.remote_port as i32, local: s(c.local) })
                    .collect();
                let a = st(ui);
                a.set_connections(model(rows));
                a.set_firewall_state(s(match fw {
                    Some(true) => "On for all profiles",
                    Some(false) => "Off for at least one profile",
                    None => "State unknown",
                }));
                a.set_strict_inbound(strict);
            });
        }
        5 => refresh_web(ui),
        6 => bg(&weak, None, || {
            let list = processes::list();
            crate::icons::warm(list.iter().map(|p| p.path.as_str()));
            list
        }, |ui, list| {
            S.with(|sh| *sh.procs.borrow_mut() = list);
            apply_process_filter(ui);
        }),
        7 => {
            let items = startup::list();
            S.with(|sh| *sh.startup.borrow_mut() = items);
            apply_startup_view(ui);
            bg(&weak, None, startup::auto_start_enabled, |ui, on| st(ui).set_autostart(on));
        }
        8 => bg(&weak, None, services::enumerate, |ui, list| {
            S.with(|sh| *sh.svcs.borrow_mut() = list);
            apply_service_filter(ui);
        }),
        10 => {
            st(ui).set_ext_loading(true);
            bg(&weak, None, browsers::installed_extensions, |ui, list| {
                let a = st(ui);
                a.set_ext_high(list.iter().filter(|e| e.risk == browsers::Risk::High).count() as i32);
                a.set_ext_medium(list.iter().filter(|e| e.risk == browsers::Risk::Medium).count() as i32);
                a.set_extensions(model(
                    list.into_iter()
                        .map(|e| ExtRow { browser: s(e.browser), name: s(e.name), version: s(e.version), risk: s(e.risk.as_str()), why: s(e.why) })
                        .collect(),
                ));
                a.set_ext_loading(false);
            });
        }
        11 => refresh_activity(ui),
        12 => {
            refresh_settings(ui);
            bg(&weak, None, startup::auto_start_enabled, |ui, on| st(ui).set_autostart(on));
        }
        _ => {}
    }
}

fn strict_inbound() -> bool {
    let o = shell::run_raw("netsh.exe", "advfirewall show allprofiles firewallpolicy", Duration::from_secs(20));
    o.ok() && o.text.to_lowercase().contains("blockinboundalways")
}

// ---------------------------------------------------------------- scanning

/// At most this many scans from the window at once (plus a daily or USB scan from the service).
const MAX_SCANS: usize = 3;

fn running_jobs() -> Vec<(i32, ScanJob)> {
    S.with(|sh| sh.jobs.borrow().iter().filter(|(_, j)| j.running()).cloned().collect())
}

fn any_scan_running() -> bool {
    !running_jobs().is_empty() || monitors::BACKGROUND_JOB.running()
}

fn start_scan(ui: &Ui, label: &str, roots: Vec<PathBuf>) {
    let running = running_jobs();
    if running.iter().any(|(_, j)| j.label() == label) {
        toast(ui, "That scan is already running.", 2);
        return;
    }
    if running.len() >= MAX_SCANS {
        toast(ui, &format!("{MAX_SCANS} scans are already running. Wait for one to finish."), 2);
        return;
    }
    if running.is_empty() && !monitors::BACKGROUND_JOB.running() {
        S.with(|sh| sh.findings.set_vec(Vec::new()));
    }
    let job = ScanJob::new();
    let id = S.with(|sh| {
        let id = sh.next_job.get();
        sh.next_job.set(id + 1);
        sh.jobs.borrow_mut().retain(|(_, j)| j.running());
        sh.jobs.borrow_mut().push((id, job.clone()));
        id
    });
    let w = ui.as_weak();
    job.on_found(move |f| {
        let f = f.clone();
        let _ = w.upgrade_in_event_loop(move |ui| add_finding(&ui, &f));
    });
    let w = ui.as_weak();
    job.on_done(move || {
        let _ = w.upgrade_in_event_loop(move |ui| finish_scan(&ui, id));
    });
    st(ui).set_scan_result(SharedString::default());
    if job.start(label, roots, settings::get("autoquarantine"), false) {
        tick_scan(ui);
    }
}

fn add_finding(ui: &Ui, f: &Finding) {
    S.with(|sh| {
        let row = finding_row(f);
        if !sh.findings.iter().any(|r| r.path == row.path) {
            sh.findings.insert(0, row);
        }
    });
    let _ = ui;
}

fn tick_scan(ui: &Ui) {
    let mut all = running_jobs();
    if monitors::BACKGROUND_JOB.running() {
        all.push((0, monitors::BACKGROUND_JOB.clone()));
    }
    let a = st(ui);
    let rate_text = |j: &ScanJob| {
        let r = j.files_per_second();
        if r > 0.0 { format!("{} /s", num(r as u64)) } else { String::new() }
    };
    a.set_active_scans(model(
        all.iter()
            .map(|(id, j)| ActiveScan {
                id: *id,
                label: s(capitalize(&j.label())),
                current: s(j.current()),
                files: s(num(j.scanned() as u64)),
                found: j.found() as i32,
                rate: s(rate_text(j)),
            })
            .collect(),
    ));
    a.set_scan_count(all.len() as i32);
    // The big panel follows the newest scan.
    if let Some((_, j)) = all.last() {
        a.set_scan_label(s(capitalize(&j.label())));
        a.set_scan_current(s(j.current()));
        a.set_scan_files(s(num(j.scanned() as u64)));
        a.set_scan_found(j.found() as i32);
        a.set_scan_elapsed(s(duration(j.elapsed_ms() as f64 / 1000.0)));
        a.set_scan_rate(s(rate_text(j)));
    }
    a.set_scan_running(!all.is_empty());
}

fn finish_scan(ui: &Ui, id: i32) {
    let Some(job) = S.with(|sh| sh.jobs.borrow().iter().find(|(i, _)| *i == id).map(|(_, j)| j.clone())) else { return };
    let found = job.found();
    let name = capitalize(&job.label());
    let msg = if job.cancelled() {
        format!("{name} scan stopped after {} files", num(job.scanned() as u64))
    } else if found == 0 {
        format!("{name} scan: no threats in {} files", num(job.scanned() as u64))
    } else {
        format!("{name} scan: {found} threat(s) found")
    };
    tick_scan(ui);
    if !any_scan_running() {
        // Keep the last numbers on screen once everything is done.
        let a = st(ui);
        a.set_scan_files(s(num(job.scanned() as u64)));
        a.set_scan_found(found as i32);
        a.set_scan_elapsed(s(duration(job.elapsed_ms() as f64 / 1000.0)));
        a.set_scan_result(s(&msg));
    }
    toast(ui, &msg, if found == 0 { 1 } else { 3 });
    S.with(|sh| sh.jobs.borrow_mut().retain(|(i, j)| *i != id && j.running()));
    refresh_scan_history(ui);
    refresh_status(ui);
}
// ---------------------------------------------------------------- actions

fn on_module(ui: &Ui, key: &str, on: bool) {
    let apply = {
        let key = key.to_string();
        move |ui: &Ui| {
            settings::set_by_name(&key, on);
            if key == "blocktrackers" {
                bg(&ui.as_weak(), Some("Updating website blocking..."), hosts::apply, |ui, r| {
                    result_toast(ui, r, "Website blocking updated");
                    refresh_web(ui);
                });
            }
            refresh_status(ui);
        }
    };
    if !on && (key == "realtime" || key == "watchdog") {
        let what = if key == "realtime" { "Real-time protection" } else { "Tamper protection" };
        ask(ui, &format!("Turn off {what}?"), "Your PC will be less protected until you turn it back on.", "Turn off", true, apply);
    } else {
        apply(ui);
    }
}

fn on_finding(ui: &Ui, action: &str, path: &str, hash: &str) {
    let weak = ui.as_weak();
    match action {
        "quarantine" => {
            let reason = S.with(|sh| sh.findings.iter().find(|r| r.path == path).map(|r| r.reason.to_string())).unwrap_or_else(|| "Detected threat".into());
            let p = path.to_string();
            bg(&weak, Some("Moving to quarantine..."), move || quarantine::add(Path::new(&p), &reason).map(|_| p), |ui, r| match r {
                Ok(p) => {
                    S.with(|sh| {
                        for i in 0..sh.findings.row_count() {
                            let mut row = sh.findings.row_data(i).unwrap();
                            if row.path == p.as_str() {
                                row.quarantined = true;
                                sh.findings.set_row_data(i, row);
                            }
                        }
                    });
                    toast(ui, "Moved to quarantine", 1);
                    refresh_status(ui);
                }
                Err(e) => toast(ui, e, 3),
            });
        }
        "trust" => {
            let (p, h) = (path.to_string(), hash.to_string());
            ask(ui, "Trust this file?", &format!("{}\n\nAeronix will stop flagging this exact file. Only do this if you know where it came from.", p), "Trust file", false, move |ui| {
                settings::trust(&h);
                S.with(|sh| {
                    if let Some(i) = sh.findings.iter().position(|r| r.path == p.as_str()) {
                        sh.findings.remove(i);
                    }
                });
                toast(ui, "File trusted", 1);
                refresh_status(ui);
            });
        }
        "defender" => {
            let p = path.to_string();
            bg(&weak, Some("Asking Microsoft Defender..."), move || defender::scan_file(Path::new(&p)), |ui, (threat, msg)| {
                notice(ui, "Microsoft Defender", &msg, if threat { 3 } else { 1 });
            });
        }
        "virustotal" => match guard::virustotal(hash) {
            Some(url) => {
                shell::open_url(&url);
            }
            None => toast(ui, "No file hash is available for this item.", 2),
        },
        "reveal" => {
            if !shell::reveal(Path::new(path)) {
                toast(ui, "Could not open the folder.", 2);
            }
        }
        _ => {}
    }
}

fn on_vault(ui: &Ui, action: &str, id: &str) {
    let id = id.to_string();
    match action {
        "restore" | "trust-restore" => {
            let trust = action == "trust-restore";
            ask(
                ui,
                if trust { "Trust and restore this file?" } else { "Restore this file?" },
                if trust {
                    "The file goes back to where it was and will not be flagged again. Only do this if you are sure it is safe."
                } else {
                    "The file goes back to where it was. If it is still detected, real-time protection may quarantine it again."
                },
                "Restore",
                true,
                move |ui| {
                    result_toast(ui, quarantine::restore(&id, trust), "File restored");
                    refresh_vault(ui);
                },
            );
        }
        "delete" => ask(ui, "Delete this file permanently?", "The encrypted copy is destroyed. This cannot be undone.", "Delete", true, move |ui| {
            quarantine::delete(&id);
            toast(ui, "Deleted from quarantine", 1);
            refresh_vault(ui);
        }),
        "delete-all" => ask(ui, "Empty the quarantine?", "Every quarantined file is destroyed. This cannot be undone.", "Delete all", true, |ui| {
            for v in quarantine::list() {
                quarantine::delete(&v.id);
            }
            toast(ui, "Quarantine emptied", 1);
            refresh_vault(ui);
        }),
        _ => {}
    }
}

fn on_signature(ui: &Ui, action: &str, arg: &str) {
    match action {
        "lockdown" if arg == "on" => {
            ask(
                ui,
                "Engage Lockdown?",
                "Every inbound and outbound connection is blocked: internet, local network, file sharing and remote access. Aeronix keeps protecting the PC offline. Release Lockdown here when the threat is handled.",
                "Engage Lockdown",
                true,
                |ui| {
                    bg(&ui.as_weak(), Some("Engaging Lockdown..."), signature::engage_lockdown, |ui, r| {
                        result_toast(ui, r, "Lockdown engaged: this PC is offline");
                        refresh_status(ui);
                    });
                },
            );
        }
        "lockdown" => bg(&ui.as_weak(), Some("Releasing Lockdown..."), signature::release_lockdown, |ui, r| {
            result_toast(ui, r, "Lockdown released: network access restored");
            refresh_status(ui);
        }),
        "shadowguard" => {
            let on = arg == "on";
            let apply = move |ui: &Ui| {
                settings::set("shadowguard", on);
                toast(ui, if on { "Shadow Guard armed" } else { "Shadow Guard turned off" }, if on { 1 } else { 2 });
                refresh_status(ui);
            };
            if on {
                apply(ui);
            } else {
                ask(ui, "Turn off Shadow Guard?", "Programs will be able to delete snapshots and backups, which ransomware does before encrypting files.", "Turn off", true, apply);
                refresh_status(ui);
            }
        }
        "webmonitor" => {
            settings::set("webmonitor", arg == "on");
            toast(ui, if arg == "on" { "Site Watch is on" } else { "Site Watch is off" }, if arg == "on" { 1 } else { 2 });
            refresh_status(ui);
        }
        "chainbreaker" => {
            let on = arg == "on";
            let apply = move |ui: &Ui| {
                settings::set("chainbreaker", on);
                toast(ui, if on { "Chain Breaker armed" } else { "Chain Breaker turned off" }, if on { 1 } else { 2 });
                refresh_status(ui);
            };
            if on {
                apply(ui);
            } else {
                ask(ui, "Turn off Chain Breaker?", "Documents that start PowerShell or other script tools will no longer be stopped.", "Turn off", true, apply);
                refresh_status(ui); // puts the toggle back if the question is cancelled
            }
        }
        "sweep" => {
            bg(
                &ui.as_weak(),
                Some("Finding running programs..."),
                || {
                    let mut seen = std::collections::HashSet::new();
                    processes::list()
                        .into_iter()
                        .filter(|p| !p.path.is_empty() && seen.insert(p.path.to_lowercase()))
                        .map(|p| PathBuf::from(p.path))
                        .filter(|p| p.is_file())
                        .collect::<Vec<_>>()
                },
                |ui, files| {
                    if files.is_empty() {
                        toast(ui, "No running programs could be read.", 2);
                        return;
                    }
                    start_scan(ui, "live sweep", files);
                    st(ui).set_page(1);
                },
            );
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- Rewind

fn refresh_rewind(ui: &Ui) {
    let a = st(ui);
    a.set_rewind_auto(settings::get("rewind"));
    a.set_rewind_last(s(rewind::last_snapshot().map(ago).unwrap_or_else(|| "Never".into())));
    bg(&ui.as_weak(), None, rewind::list, |ui, snaps| {
        let rows = snaps
            .iter()
            .map(|sn| SnapRow {
                id: s(&sn.id),
                label: s(sn.created.map(|t| t.format("%a %b %d, %H:%M").to_string()).unwrap_or_else(|| "Snapshot".into())),
                sub: s(format!("{}  ·  {}", if sn.drive.is_empty() { "Unknown drive".to_string() } else { format!("Drive {}", sn.drive) }, sn.created.map(ago).unwrap_or_default())),
            })
            .collect();
        st(ui).set_snapshots(model(rows));
    });
}

fn on_rewind(ui: &Ui, action: &str, arg: &str) {
    let weak = ui.as_weak();
    match action {
        "auto" => {
            settings::set("rewind", arg == "on");
            refresh_rewind(ui);
            refresh_status(ui);
        }
        "snapshot" => {
            st(ui).set_rewind_busy(true);
            bg(&weak, Some("Taking a snapshot. This can take a minute..."), || rewind::create("taken by the user"), |ui, r| {
                st(ui).set_rewind_busy(false);
                result_toast(ui, r, "Snapshot taken");
                refresh_rewind(ui);
                refresh_status(ui);
            });
        }
        "restore-file" | "restore-folder" => {
            let folder = action == "restore-folder";
            let picked = if folder {
                rfd::FileDialog::new().set_title("Choose the folder to bring back (its current location)").pick_folder()
            } else {
                rfd::FileDialog::new().set_title("Choose the file to bring back (its current location)").pick_file()
            };
            let Some(target) = picked.map(settings::strip_verbatim) else { return };
            let id = arg.to_string();
            bg(
                &weak,
                Some("Restoring from the snapshot..."),
                move || {
                    let snap = rewind::list().into_iter().find(|sn| sn.id == id).ok_or_else(|| "That snapshot no longer exists.".to_string())?;
                    rewind::restore(&snap, &target)
                },
                |ui, r| match r {
                    Ok(dest) => {
                        notice(ui, "Restored", &format!("The snapshot copy was saved as:\n\n{}", dest.display()), 1);
                        let _ = shell::reveal(&dest);
                    }
                    Err(e) => toast(ui, e, 3),
                },
            );
        }
        _ => {}
    }
}

fn on_firewall(ui: &Ui, action: &str, arg: &str) {
    let weak = ui.as_weak();
    let arg = arg.trim().to_string();
    match action {
        "block-ip" => {
            if arg.is_empty() {
                toast(ui, "Enter an IP address first.", 2);
                return;
            }
            if let Err(e) = network::validate(&arg) {
                toast(ui, e, 3);
                return;
            }
            ask(ui, "Block this address?", &format!("All traffic to and from {arg} will be blocked by Windows Firewall."), "Block", true, move |ui| {
                bg(&ui.as_weak(), Some("Adding firewall rule..."), move || network::block_ip(&arg), |ui, r| {
                    result_toast(ui, r, "Address blocked");
                    refresh_firewall_lists(ui);
                });
            });
        }
        "unblock-ip" => bg(&weak, Some("Removing firewall rule..."), move || network::unblock_ip(&arg), |ui, r| {
            result_toast(ui, r, "Address unblocked");
            refresh_firewall_lists(ui);
        }),
        "block-app" => {
            let Some(p) = rfd::FileDialog::new().set_title("Choose a program to block").add_filter("Programs", &["exe"]).pick_file() else { return };
            let p = settings::strip_verbatim(p).display().to_string();
            bg(&weak, Some("Adding firewall rule..."), move || network::block_program(&p), |ui, r| {
                result_toast(ui, r, "Program blocked from the internet");
                refresh_firewall_lists(ui);
            });
        }
        "unblock-app" => bg(&weak, Some("Removing firewall rule..."), move || network::unblock_program(&arg), |ui, r| {
            result_toast(ui, r, "Program unblocked");
            refresh_firewall_lists(ui);
        }),
        "strict" => {
            let on = arg == "on";
            let run = move |ui: &Ui| {
                bg(&ui.as_weak(), Some("Changing firewall policy..."), move || network::set_strict_inbound(on), move |ui, r| {
                    if r.is_ok() {
                        st(ui).set_strict_inbound(on);
                    }
                    result_toast(ui, r, if on { "All incoming connections are blocked" } else { "Windows default inbound policy restored" });
                });
            };
            if on {
                ask(ui, "Block all incoming connections?", "File sharing, remote desktop and some games or chat apps that accept incoming connections will stop working until you turn this off.", "Block all", true, run);
            } else {
                run(ui);
            }
        }
        "lookup" => {
            if network::validate(&arg).is_ok() {
                shell::open_url(&format!("https://www.virustotal.com/gui/ip-address/{arg}"));
            }
        }
        _ => {}
    }
}

fn on_web(ui: &Ui, action: &str, arg: &str) {
    let weak = ui.as_weak();
    fn after(ui: &Ui, r: Result<(), String>, ok: &str) {
        result_toast(ui, r, ok);
        refresh_web(ui);
    }
    match action {
        "add" => match hosts::clean_domain(arg) {
            Ok(d) => {
                settings::add_blocked_site(&d);
                let msg = format!("{d} is blocked");
                bg(&weak, Some("Updating website blocking..."), hosts::apply, move |ui, r| after(ui, r, &msg));
            }
            Err(e) => toast(ui, e, 3),
        },
        "remove" => {
            settings::remove_blocked_site(arg);
            let msg = format!("{arg} is unblocked");
            bg(&weak, Some("Updating website blocking..."), hosts::apply, move |ui, r| after(ui, r, &msg));
        }
        "monitor" => {
            settings::set("webmonitor", arg == "on");
            toast(ui, if arg == "on" { "Website monitoring is on" } else { "Website monitoring is off" }, if arg == "on" { 1 } else { 2 });
            refresh_web(ui);
        }
        "browser" => match browser_exe() {
            // Started through Explorer so it runs with the user's normal rights, not as administrator.
            Some(p) => match std::process::Command::new(paths::windows().join("explorer.exe")).arg(&p).spawn() {
                Ok(_) => toast(ui, "Opening Aeronix Browser", 1),
                Err(e) => toast(ui, &format!("Could not open Aeronix Browser: {e}"), 3),
            },
            None => toast(ui, "Aeronix Browser is not installed. Run AeronixSetup again to add it.", 3),
        },
        "warn-block" => resolve_warning(ui, "block", arg),
        "warn-allow" => resolve_warning(ui, "allow", arg),
        "test" => {
            bg(&weak, Some("Testing website blocking..."), web::test_blocking, |ui, (ok, total, failed)| {
                let a = st(ui);
                if total == 0 {
                    a.set_web_test_result(s("Nothing to test yet: block a site or turn on tracker blocking first."));
                    a.set_web_test_tone(2);
                } else if failed.is_empty() {
                    a.set_web_test_result(s(format!("Working: all {total} test addresses are blocked on this PC.")));
                    a.set_web_test_tone(1);
                } else {
                    a.set_web_test_result(s(format!(
                        "{ok} of {total} blocked. Still reachable: {}. A VPN or a program with its own DNS can bypass the hosts file.",
                        failed.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                    )));
                    a.set_web_test_tone(3);
                }
            });
        }
        "import" => {
            let Some(p) = rfd::FileDialog::new().set_title("Choose a list of dangerous sites (hosts file or one domain per line)").add_filter("Text lists", &["txt", "hosts", "csv"]).pick_file() else { return };
            bg(&weak, Some("Importing threat list..."), move || std::fs::read_to_string(&p).map(|t| web::import_threats(&t, "imported threat list")).map_err(|e| e.to_string()), |ui, r| {
                match r {
                    Ok(n) => toast(ui, &format!("{n} new dangerous site(s) added"), 1),
                    Err(e) => toast(ui, &format!("Could not read the list: {e}"), 3),
                }
                refresh_web(ui);
            });
        }
        "update-list" => {
            bg(&weak, Some("Downloading the phishing-site list..."), aeronix_core::blocklist::refresh, |ui, r| {
                match r {
                    Ok(n) => toast(ui, &format!("Phishing-site list updated: {} sites", num(n as u64)), 1),
                    Err(e) => toast(ui, &e, 3),
                }
                refresh_web(ui);
            });
        }
        "fix-dns" => {
            let browsers = web::browsers_with_own_dns().join(", ");
            ask(
                ui,
                "Let Aeronix see your browser's lookups?",
                &format!("{browsers} will look up sites through Windows instead of their own Secure DNS, so website monitoring sees every site you open. Encrypted DNS set in Windows Settings keeps working. The browser may show \"Managed by your organization\"; uninstalling Aeronix undoes this."),
                "Change setting",
                false,
                |ui| {
                    bg(&ui.as_weak(), Some("Changing browser settings..."), web::route_browsers_through_windows, |ui, r| {
                        result_toast(ui, r, "Done. Restart your browser to apply it.");
                        refresh_web(ui);
                    });
                },
            );
        }
        "trackers" => {
            settings::set("blocktrackers", arg == "on");
            bg(&weak, Some("Updating website blocking..."), hosts::apply, |ui, r| {
                after(ui, r, "Tracker blocking updated");
                refresh_status(ui);
            });
        }
        _ => {}
    }
}

fn on_process(ui: &Ui, action: &str, pid: i32, name: &str, path: &str) {
    match action {
        "kill" => {
            let name = name.to_string();
            ask(ui, &format!("End {name}?"), "Unsaved work in this program will be lost.", "End process", true, move |ui| {
                result_toast(ui, processes::kill(pid as u32, &name), "Process ended");
                refresh_page(ui, 6);
            });
        }
        "kill-group" => {
            let name = name.to_string();
            let pids: Vec<u32> = S.with(|sh| sh.procs.borrow().iter().filter(|p| p.name.eq_ignore_ascii_case(&name)).map(|p| p.pid).collect());
            ask(
                ui,
                &format!("End all {} {name} processes?", pids.len()),
                "Unsaved work in this program will be lost.",
                "End all",
                true,
                move |ui| {
                    let mut ended = 0;
                    let mut last_err = None;
                    for pid in pids {
                        match processes::kill(pid, &name) {
                            Ok(()) => ended += 1,
                            Err(e) => last_err = Some(e),
                        }
                    }
                    match last_err {
                        Some(e) if ended == 0 => toast(ui, &e, 3),
                        Some(e) => toast(ui, &format!("Ended {ended} process(es). {e}"), 2),
                        None => toast(ui, &format!("Ended {ended} process(es)"), 1),
                    }
                    refresh_page(ui, 6);
                },
            );
        }
        "scan" => {
            start_scan(ui, &format!("file {}", file_name(path)), vec![PathBuf::from(path)]);
            st(ui).set_page(1);
            refresh_page(ui, 1);
        }
        "reveal" => {
            shell::reveal(Path::new(path));
        }
        _ => {}
    }
}

fn on_startup(ui: &Ui, action: &str, index: i32) {
    if action != "disable" {
        return;
    }
    let Some(item) = S.with(|sh| sh.startup.borrow().get(index as usize).cloned()) else { return };
    ask(ui, &format!("Stop {} from starting with Windows?", item.name), &format!("{}\n\n{}", item.location, item.command), "Disable", true, move |ui| {
        result_toast(ui, startup::disable(&item), "Removed from startup");
        refresh_page(ui, 7);
    });
}

fn on_service(ui: &Ui, action: &str, name: &str) {
    let name = name.to_string();
    let run = move |ui: &Ui, action: String| {
        let n = name.clone();
        bg(&ui.as_weak(), Some("Changing service..."), move || match action.as_str() {
            "start" => services::start(&n),
            "stop" => services::stop(&n),
            "disable" => services::set_startup(&n, "disabled"),
            "manual" => services::set_startup(&n, "demand"),
            _ => Ok(()),
        }, |ui, r| {
            result_toast(ui, r, "Service updated");
            refresh_page(ui, 8);
        });
    };
    match action {
        "stop" | "disable" => {
            let a = action.to_string();
            ask(ui, if action == "stop" { "Stop this service?" } else { "Disable this service?" }, "Programs that depend on it may stop working.", if action == "stop" { "Stop" } else { "Disable" }, true, move |ui| run(ui, a));
        }
        _ => run(ui, action.to_string()),
    }
}

fn on_checkup(ui: &Ui, action: &str, index: i32) {
    let weak = ui.as_weak();
    match action {
        "run" => {
            st(ui).set_checkup_running(true);
            bg(&weak, None, checkup::run, |ui, checks| show_checks(ui, checks));
        }
        "fix" => {
            let Some(fix) = S.with(|sh| sh.checks.borrow().get(index as usize).and_then(|c| c.fix)) else { return };
            st(ui).set_checkup_running(true);
            bg(&weak, Some("Applying fix..."), move || (checkup::apply(fix), checkup::run()), |ui, (r, checks)| {
                result_toast(ui, r, "Fixed");
                show_checks(ui, checks);
            });
        }
        "open-security" => {
            shell::open_settings("windowsdefender:");
        }
        _ => {}
    }
}

fn show_checks(ui: &Ui, checks: Vec<checkup::Check>) {
    let known = checks.iter().filter(|c| c.known).count();
    let ok = checks.iter().filter(|c| c.ok).count();
    let issues = checks.iter().filter(|c| c.known && !c.ok).count();
    let fixable = checks.iter().filter(|c| c.fix.is_some()).count();
    let mut sorted: Vec<(usize, &checkup::Check)> = checks.iter().enumerate().collect();
    sorted.sort_by_key(|(_, c)| (c.ok, !c.known));
    let rows = sorted
        .iter()
        .map(|(i, c)| CheckRow {
            index: *i as i32,
            area: s(c.area.as_str()),
            name: s(&c.name),
            status: s(&c.status),
            advice: s(&c.advice),
            ok: c.ok,
            known: c.known,
            fixable: c.fix.is_some(),
        })
        .collect();
    let a = st(ui);
    a.set_checks(model(rows));
    a.set_checkup_score(if known == 0 { -1 } else { (ok * 100 / known) as i32 });
    a.set_checkup_summary(s(if issues == 0 {
        "No problems found. Windows security settings look good.".to_string()
    } else {
        format!("{issues} issue(s) found{}.", if fixable > 0 { format!(", {fixable} can be fixed here") } else { String::new() })
    }));
    a.set_checkup_running(false);
    S.with(|sh| *sh.checks.borrow_mut() = checks);
}

fn on_settings(ui: &Ui, action: &str, arg: &str) {
    let weak = ui.as_weak();
    match action {
        "autostart" => {
            let on = arg == "on";
            bg(&weak, Some(if on { "Installing the protection service..." } else { "Removing the protection service..." }), move || {
                startup::set_auto_start(on)?;
                if on {
                    services::own_install(&paths::installed_exe())
                } else {
                    services::own_remove();
                    Ok(())
                }
            }, move |ui, r| {
                result_toast(ui, r, if on { "Aeronix starts with Windows and the protection service is running" } else { "Aeronix no longer starts with Windows" });
                st(ui).set_autostart(startup::auto_start_enabled());
                refresh_status(ui);
            });
        }
        "start-service" => bg(&weak, Some("Starting the protection service..."), services::own_start, |ui, _| {
            refresh_status(ui);
            toast(ui, if services::own_running() { "Protection service started" } else { "The service did not start. See Activity for details." }, if services::own_running() { 1 } else { 3 });
        }),
        "add-exclusion" => {
            let Some(p) = rfd::FileDialog::new().set_title("Choose a folder to exclude").pick_folder() else { return };
            let folder = settings::strip_verbatim(p).display().to_string();
            let risk = settings::exclusion_risk(&folder);
            let add = move |ui: &Ui| {
                result_toast(ui, settings::add_exclusion(&folder), "Exclusion added");
                refresh_settings(ui);
            };
            match risk {
                Some(risk) => ask(ui, "Exclude a risky folder?", &risk, "Exclude anyway", true, add),
                None => add(ui),
            }
        }
        "remove-exclusion" => {
            settings::remove_exclusion(arg);
            refresh_settings(ui);
        }
        "clear-trusted" => ask(ui, "Reset all trusted files?", "Files you marked as trusted will be checked again.", "Reset", true, |ui| {
            settings::clear_trusted();
            refresh_settings(ui);
            toast(ui, "Trusted files reset", 1);
        }),
        "set-url" => {
            result_toast(ui, settings::set_update_url(arg), "Feed address saved");
            refresh_settings(ui);
        }
        "update" => bg(&weak, Some("Checking for signature updates..."), updater::update, |ui, r| {
            toast(ui, &r.message, if r.ok { 1 } else { 2 });
            refresh_settings(ui);
            refresh_status(ui);
        }),
        "import" => {
            let Some(p) = rfd::FileDialog::new().set_title("Import SHA-256 signatures").add_filter("Text", &["txt", "csv"]).pick_file() else { return };
            bg(&weak, Some("Importing signatures..."), move || std::fs::read_to_string(&p).map(|t| signatures::import(t.lines())), |ui, r| {
                match r {
                    Ok(n) => toast(ui, format!("Imported {} new signature(s)", num(n as u64)), 1),
                    Err(e) => toast(ui, format!("Could not read the file: {e}"), 3),
                }
                refresh_status(ui);
            });
        }
        "defender" => {
            let kind = arg.to_string();
            if kind == "offline" {
                ask(ui, "Restart into an offline scan?", "Windows restarts immediately and Microsoft Defender scans before Windows loads (about 15 minutes). Save your work first.", "Restart now", true, move |ui| {
                    bg(&ui.as_weak(), Some("Starting offline scan..."), defender::offline_scan, |ui, r| {
                        if let Err(e) = r {
                            toast(ui, e, 3);
                        }
                    });
                });
                return;
            }
            bg(&weak, Some("Microsoft Defender is working..."), move || match kind.as_str() {
                "quick" => defender::scan(defender::ScanKind::Quick),
                "full" => defender::scan(defender::ScanKind::Full),
                _ => defender::update(),
            }, |ui, msg| notice(ui, "Microsoft Defender", &msg, if msg.contains("found threats") { 3 } else { 1 }));
        }
        "open-data" => {
            shell::reveal(&paths::data_dir());
        }
        "clear-history" => ask(ui, "Clear scan history?", "The list of past scans is deleted. Detections are kept.", "Clear", true, |ui| {
            history::clear_scans();
            refresh_scan_history(ui);
            refresh_status(ui);
        }),
        "clear-detections" => ask(ui, "Clear the detection history?", "Quarantined files are not affected.", "Clear", true, |ui| {
            history::clear_detections();
            refresh_activity(ui);
            refresh_status(ui);
        }),
        "uninstall" => ask(ui, "Uninstall Aeronix Antivirus?", "The uninstall wizard will open and this window will close.", "Continue", true, |_| {
            let exe = if paths::installed_exe().is_file() { paths::installed_exe() } else { std::env::current_exe().unwrap_or_default() };
            if std::process::Command::new(exe).arg("--uninstall").spawn().is_ok() {
                exit_app(false);
            }
        }),
        _ => {}
    }
}

/// Leaves deliberately (the service's tamper protection must not treat this as an attack).
fn exit_app(_from_user: bool) {
    guard::mark_clean_exit();
    S.with(|sh| sh.jobs.borrow().iter().for_each(|(_, j)| j.stop()));
    monitors::stop();
    S.with(|sh| sh.tray.borrow_mut().take());
    let _ = slint::quit_event_loop();
}

// ---------------------------------------------------------------- startup

/// Lets a second launch bring the existing window to the front.
fn show_event_name() -> Vec<u16> {
    aeronix_core::win::wide(&format!("Local\\AeronixAntivirus.Show{}", preview_suffix()))
}

fn signal_existing() {
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let n = show_event_name();
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, n.as_ptr());
        if !h.is_null() {
            SetEvent(h);
            windows_sys::Win32::Foundation::CloseHandle(h);
        }
    }
}

fn listen_for_show(weak: Weak<Ui>) {
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    let n = show_event_name();
    let h = unsafe { CreateEventW(std::ptr::null(), 0, 0, n.as_ptr()) };
    if h.is_null() {
        return;
    }
    let h = aeronix_core::win::Handle(h);
    std::thread::spawn(move || loop {
        let h = &h;
        if unsafe { WaitForSingleObject(h.0, INFINITE) } != 0 {
            break;
        }
        let _ = weak.upgrade_in_event_loop(|ui| show(&ui));
    });
}

/// Debug previews with their own --data-dir get their own instance lock, so they can run
/// next to an installed copy. Release builds always share one lock.
fn preview_suffix() -> &'static str {
    if cfg!(debug_assertions) && std::env::args().any(|a| a.starts_with("--data-dir=")) { ".Preview" } else { "" }
}

pub fn run(background: bool) -> anyhow::Result<()> {
    let (_lock, first) = hardening::single_instance(&format!("Global\\AeronixAntivirus.Single{}", preview_suffix()));
    if !first {
        signal_existing();
        return Ok(());
    }
    aeronix_core::init(paths::Role::Ui)?;
    guard::clear_marker();
    log::load_history();

    let ui = AppWindow::new()?;
    let a = st(&ui);
    a.set_version(s(aeronix_core::VERSION));
    a.set_elevated(hardening::is_elevated());
    S.with(|sh| {
        a.set_findings(ModelRc::from(sh.findings.clone()));
        a.set_activity(ModelRc::from(sh.activity.clone()));
        let mut lines = log::recent();
        lines.reverse();
        sh.activity.set_vec(lines.iter().map(|l| activity_item(l)).collect::<Vec<_>>());
        sh.log_offset.set(log::file_len());
    });

    // ---- callbacks
    let w = ui.as_weak();
    a.on_navigate(move |p| {
        if let Some(ui) = w.upgrade() {
            st(&ui).set_page(p);
            refresh_page(&ui, p);
        }

    });
    let w = ui.as_weak();
    a.on_refresh(move |p| {
        if let Some(ui) = w.upgrade() {
            match p {
                6 if S.with(|sh| !sh.procs.borrow().is_empty()) => {
                    apply_process_filter(&ui);
                    refresh_page(&ui, 6);
                }
                8 if S.with(|sh| !sh.svcs.borrow().is_empty()) => apply_service_filter(&ui),
                _ => refresh_page(&ui, p),
            }
        }
    });
    let w = ui.as_weak();
    a.on_toggle_module(move |k, v| {
        if let Some(ui) = w.upgrade() {
            on_module(&ui, &k, v);
        }
    });
    let w = ui.as_weak();
    a.on_start_scan(move |kind| {
        let Some(ui) = w.upgrade() else { return };
        match kind.as_str() {
            "quick" => start_scan(&ui, "quick", scanner::quick_roots()),
            "full" => start_scan(&ui, "full", scanner::full_roots()),
            "folder" => {
                if let Some(p) = rfd::FileDialog::new().set_title("Choose a folder to scan").pick_folder() {
                    let p = settings::strip_verbatim(p);
                    start_scan(&ui, &format!("folder {}", p.display()), vec![p]);
                }
            }
            "file" => {
                if let Some(p) = rfd::FileDialog::new().set_title("Choose a file to scan").pick_file() {
                    let p = settings::strip_verbatim(p);
                    start_scan(&ui, &format!("file {}", file_name(&p.display().to_string())), vec![p]);
                }
            }
            _ => {}
        }
    });
    a.on_stop_scan(|| {
        // The big panel's Stop button: the newest scan.
        if let Some((_, j)) = running_jobs().last() {
            j.stop();
        } else {
            monitors::BACKGROUND_JOB.stop();
        }
    });
    a.on_stop_scan_id(|id| {
        if id == 0 {
            monitors::BACKGROUND_JOB.stop();
        } else if let Some((_, j)) = running_jobs().iter().find(|(i, _)| *i == id) {
            j.stop();
        }
    });
    let w = ui.as_weak();
    a.on_finding_action(move |act, p, h| {
        if let Some(ui) = w.upgrade() {
            on_finding(&ui, &act, &p, &h);
        }
    });
    let w = ui.as_weak();
    a.on_vault_action(move |act, id| {
        if let Some(ui) = w.upgrade() {
            on_vault(&ui, &act, &id);
        }
    });
    let w = ui.as_weak();
    a.on_rewind_action(move |act, arg| {
        if let Some(ui) = w.upgrade() {
            on_rewind(&ui, &act, &arg);
        }
    });
    let w = ui.as_weak();
    a.on_signature_action(move |act, arg| {
        if let Some(ui) = w.upgrade() {
            on_signature(&ui, &act, &arg);
        }
    });
    let w = ui.as_weak();
    a.on_firewall_action(move |act, arg| {
        if let Some(ui) = w.upgrade() {
            on_firewall(&ui, &act, &arg);
        }
    });
    let w = ui.as_weak();
    a.on_web_action(move |act, arg| {
        if let Some(ui) = w.upgrade() {
            on_web(&ui, &act, &arg);
        }
    });
    let w = ui.as_weak();
    a.on_process_action(move |act, pid, name, path| {
        if let Some(ui) = w.upgrade() {
            on_process(&ui, &act, pid, &name, &path);
        }
    });
    let w = ui.as_weak();
    a.on_sort_by(move |page, col| {
        if let Some(ui) = w.upgrade() {
            on_sort(&ui, page, &col);
        }
    });
    let w = ui.as_weak();
    a.on_proc_expand(move |key| {
        let Some(ui) = w.upgrade() else { return };
        S.with(|sh| {
            let mut e = sh.expanded.borrow_mut();
            let key = key.to_string();
            if !e.remove(&key) {
                e.insert(key);
            }
        });
        apply_process_filter(&ui);
    });
    let w = ui.as_weak();
    a.on_startup_action(move |act, i| {
        if let Some(ui) = w.upgrade() {
            on_startup(&ui, &act, i);
        }
    });
    let w = ui.as_weak();
    a.on_service_action(move |act, n| {
        if let Some(ui) = w.upgrade() {
            on_service(&ui, &act, &n);
        }
    });
    let w = ui.as_weak();
    a.on_checkup_action(move |act, i| {
        if let Some(ui) = w.upgrade() {
            on_checkup(&ui, &act, i);
        }
    });
    let w = ui.as_weak();
    a.on_settings_action(move |act, arg| {
        if let Some(ui) = w.upgrade() {
            on_settings(&ui, &act, &arg);
        }
    });
    let w = ui.as_weak();
    a.on_confirm_result(move |ok| {
        let Some(ui) = w.upgrade() else { return };
        st(&ui).set_confirm_visible(false);
        let action = S.with(|sh| sh.confirm.borrow_mut().take());
        if let (true, Some(f)) = (ok, action) {
            f(&ui);
        }
    });
    let w = ui.as_weak();
    a.on_close_notice(move || {
        if let Some(ui) = w.upgrade() {
            st(&ui).set_notice_visible(false);
        }
    });
    a.on_open_url(|u| {
        shell::open_url(&u);
    });

    // ---- scan job events (worker thread → UI thread)

    let w = ui.as_weak();
    monitors::on_detected(move |f| {
        let f = f.clone();
        let _ = w.upgrade_in_event_loop(move |ui| add_finding(&ui, &f));
    });
    let w = ui.as_weak();
    monitors::BACKGROUND_JOB.on_found(move |f| {
        let f = f.clone();
        let _ = w.upgrade_in_event_loop(move |ui| add_finding(&ui, &f));
    });
    let w = ui.as_weak();
    settings::ConfigWatcher::on_reloaded(move || {
        let _ = w.upgrade_in_event_loop(|ui| {
            refresh_status(&ui);
            let p = st(&ui).get_page();
            if p == 12 || p == 5 || p == 4 {
                refresh_page(&ui, p);
            }
        });
    });

    // ---- close button hides to the tray
    ui.window().on_close_requested(move || {
        S.with(|sh| sh.visible.set(false));
        if !S.with(|sh| sh.hint_shown.replace(true)) {
            log::write("Aeronix keeps protecting you from the notification area. Use Exit in the tray menu to close it.");
        }
        slint::CloseRequestResponse::HideWindow
    });

    // ---- Windows notifications and website monitoring
    crate::toast::register();
    web::export_browser_feed();
    start_web_monitor(ui.as_weak());

    // ---- tray
    match Tray::new() {
        Ok(t) => S.with(|sh| *sh.tray.borrow_mut() = Some(t)),
        Err(e) => log::write(format!("Tray icon unavailable: {e}")),
    }

    // ---- timers
    let fast = Timer::default();
    let w = ui.as_weak();
    fast.start(TimerMode::Repeated, Duration::from_millis(200), move || {
        let Some(ui) = w.upgrade() else { return };
        handle_toast_requests(&ui);
        let cmds = S.with(|sh| sh.tray.borrow().as_ref().map(|t| t.poll()).unwrap_or_default());
        for c in cmds {
            match c {
                TrayCommand::Open => show(&ui),
                TrayCommand::QuickScan => {
                    show(&ui);
                    st(&ui).set_page(1);
                    refresh_page(&ui, 1);
                    start_scan(&ui, "quick", scanner::quick_roots());
                }
                TrayCommand::Exit => {
                    show(&ui);
                    let protected = services::own_running();
                    ask(
                        &ui,
                        "Exit Aeronix?",
                        if protected {
                            "The window closes. The protection service keeps protecting your PC in the background."
                        } else {
                            "Real-time protection stops until Aeronix is opened again."
                        },
                        "Exit",
                        !protected,
                        |_| exit_app(true),
                    );
                }
            }
        }
    });

    let scan_timer = Timer::default();
    let w = ui.as_weak();
    scan_timer.start(TimerMode::Repeated, Duration::from_millis(400), move || {
        let Some(ui) = w.upgrade() else { return };
        let running = any_scan_running();
        if running || st(&ui).get_scan_running() {
            tick_scan(&ui);
        }
    });

    let slow = Timer::default();
    let w = ui.as_weak();
    let mut ticks: u64 = 0;
    slow.start(TimerMode::Repeated, Duration::from_secs(2), move || {
        let Some(ui) = w.upgrade() else { return };
        ticks += 1;
        // activity written by this window and by the service
        let mut off = S.with(|sh| sh.log_offset.get());
        let lines = log::read_new(&mut off);
        S.with(|sh| sh.log_offset.set(off));
        if !lines.is_empty() {
            let mut alert = None;
            S.with(|sh| {
                for l in &lines {
                    let item = activity_item(l);
                    if item.tone == 3 {
                        alert = Some(item.text.to_string());
                    }
                    sh.activity.insert(0, item);
                }
                while sh.activity.row_count() > 400 {
                    sh.activity.remove(sh.activity.row_count() - 1);
                }
            });
            refresh_recent(&ui);
            if let Some(text) = alert {
                // Dangerous-site warnings already have their own notification with buttons.
                let has_own = text.starts_with("Dangerous website:");
                if !S.with(|sh| sh.visible.get()) && !has_own && !crate::toast::info("Aeronix Antivirus alert", &text) {
                    show(&ui);
                    st(&ui).set_page(0);
                    refresh_page(&ui, 0);
                }
                toast(&ui, text, 3);
            }
        }
        if ticks % 3 == 0 {
            guard::heartbeat();
        }
        // The service takes over real-time protection when it runs; otherwise the window does it.
        if ticks % 5 == 1 {
            let svc = services::own_running();
            if svc && monitors::running() {
                monitors::stop();
            } else if !svc && !monitors::running() {
                monitors::start();
            }
            if st(&ui).get_page() == 0 || st(&ui).get_page() == 2 {
                refresh_status(&ui);
            }
        }
        if st(&ui).get_page() == 6 && ticks % 2 == 0 {
            refresh_page(&ui, 6);
        }
    });

    refresh_status(&ui);
    refresh_recent(&ui);
    listen_for_show(ui.as_weak());
    if cfg!(debug_assertions) {
        // Preview aid: AERONIX_PAGE=<index> opens that page first.
        if let Some(p) = std::env::var("AERONIX_PAGE").ok().and_then(|v| v.parse::<i32>().ok()) {
            st(&ui).set_page(p);
            refresh_page(&ui, p);
        }
        // Preview aid: AERONIX_SCAN=quick,full starts those scans at launch.
        if let Ok(kinds) = std::env::var("AERONIX_SCAN") {
            for k in kinds.split(',') {
                match k.trim() {
                    "quick" => start_scan(&ui, "quick", scanner::quick_roots()),
                    "full" => start_scan(&ui, "full", scanner::full_roots()),
                    _ => {}
                }
            }
        }
    }

    if !background {
        show(&ui);
    }
    // Keep running in the tray after the window is hidden.
    slint::run_event_loop_until_quit()?;
    drop((fast, scan_timer, slow));
    Ok(())
}
