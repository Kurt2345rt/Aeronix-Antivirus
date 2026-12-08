//! Gaming mode in the window: the switch, the sidebar, the animation, and what the limiters do to
//! the tabs. The limiters themselves are in limits.rs.

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::json;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{GetProcessExtendedInfosCompletedHandler, TrySuspendCompletedHandler};
use windows::core::{Interface, BOOL};
use wry::WebViewExtWindows;

use crate::{limits, pages, App, Ev, Mode, Tab};

mod sidebar;
mod card;
pub(crate) mod keys;
mod tune;

const SPLASH_ON: Duration = Duration::from_millis(1600);
const SPLASH_OFF: Duration = Duration::from_millis(900);


#[derive(Default)]
pub struct Gaming {
    side: sidebar::Side,
    /// Open only while typing sounds are in use.
    keys: Option<keys::Player>,
    pub side_anim: Option<(Instant, f64, f64)>,
    /// The full-screen program that switched gaming mode on by itself.
    game: Option<u32>,
    /// Gaming mode was switched off by hand while this program ran: leave it off until it closes.
    held_off: Option<u32>,
    away: bool,
    /// Auto tune: what is playing and how hard the processor limit is being pushed.
    tune: tune::Tune,
    playing_here: Option<tune::Flag>,
    /// A video or music is playing in one of the browser's windows.
    media: bool,
    /// The processor cap last asked for (None: not asked yet).
    cap: Option<Option<u32>>,
    sampled: Option<Instant>,
    cpu_time: Option<u64>,
    times: HashMap<u32, u64>,
    cpu: f64,
    memory: u64,
    speed: f64,
    pub received: Rc<Cell<u64>>,
    pub downloads: limits::Downloads,
    /// Processor percent and memory of each of the browser's processes.
    by_process: HashMap<u32, (f64, u64)>,
    /// Which process draws which page: (process, the page's top frame).
    pub frames: Vec<(u32, u32)>,
    asked_frames: Option<Instant>,
    /// Programs started from a web page that are part of the browser's job.
    outsiders: Vec<String>,
    slept: Option<Instant>,
    splash_ends: Option<Instant>,
    /// Numbers the animations, so a late "close" from an old one leaves the new one alone.
    pub splash: u64,
}

fn set_muted(core: &ICoreWebView2, muted: bool) {
    unsafe {
        if let Ok(w) = core.cast::<ICoreWebView2_8>() {
            let _ = w.SetIsMuted(muted);
        }
    }
}

fn playing_audio(t: &Tab) -> bool {
    let mut on = BOOL::default();
    unsafe {
        if let Ok(w) = t.view.webview().cast::<ICoreWebView2_8>() {
            let _ = w.IsDocumentPlayingAudio(&mut on);
        }
    }
    on.as_bool()
}

/// The id the engine gives the tab's page, to match it to a process.
fn frame_id(t: &Tab) -> Option<u32> {
    let mut id = 0;
    unsafe { t.view.webview().cast::<ICoreWebView2_20>().ok()?.FrameId(&mut id).ok()? };
    Some(id)
}

impl App {
    pub(crate) fn gaming_on(&self) -> bool {
        self.settings.b("gaming_mode") || self.gx.game.is_some()
    }

    /// Gaming mode is on and the limiters apply right now.
    fn limiting(&self) -> bool {
        self.gaming_on() && (!self.settings.b("gx_only_away") || self.gx.away)
    }

    /// How many tabs may be open, and how that was worked out. `None`: no limit. It follows the
    /// limiters' settings, also while they rest because the browser is in front.
    pub(crate) fn tab_cap(&self) -> Option<(usize, String)> {
        let s = &self.settings;
        if !self.gaming_on() || !s.b("gx_tab_cap") {
            return None;
        }
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as i64;
        let (ram, cpu) = limits::tab_shares(s.b("gx_ram_on").then(|| s.n("gx_ram")), s.b("gx_cpu_on").then(|| s.n("gx_cpu")), threads);
        let cap = [ram, cpu].into_iter().flatten().min()?;
        let mut why = Vec::new();
        if let Some(n) = ram {
            why.push(format!("RAM {:.1} GB allows {n}", s.n("gx_ram") as f64 / 1024.0));
        }
        if let Some(n) = cpu {
            why.push(format!("CPU {}% of {threads} threads allows {n}", s.n("gx_cpu")));
        }
        Some((cap as usize, why.join(", ")))
    }

    /// The tabs that count toward the limit. Settings and History are the browser's own.
    pub(crate) fn tabs_counted(&self) -> usize {
        self.tabs.iter().filter(|t| !crate::own_page(&t.url)).count()
    }

    pub(crate) fn room_for_tab(&self) -> bool {
        self.tab_cap().is_none_or(|(cap, _)| self.tabs_counted() < cap)
    }

    /// Says why no tab opened, and offers the way out.
    pub(crate) fn tab_limit_notice(&mut self) {
        let Some((cap, why)) = self.tab_cap() else { return };
        let items = vec![
            json!({"head": format!("Tab limit: {cap} tabs")}),
            json!({"note": format!("{why}.")}),
            json!({"note": "Close a tab to open another one."}),
            crate::sep(),
            crate::item("gx-limits", "", "Change the limits", ""),
            crate::item("gx-nocap", "", "Turn the tab limit off", ""),
        ];
        let (w, top) = (self.size().0, self.edge() + self.top_h());
        self.show_menu(items, (w - 244.0) / 2.0, top + 8.0);
    }

    /// Performance mode's frame rate and tallest video (0 for any), or nothing while it is off.
    pub(crate) fn perf_wanted(&self) -> Option<(u32, u32)> {
        let s = &self.settings;
        (self.gaming_on() && s.b("gx_perf")).then(|| (s.s("gx_perf_fps").parse().unwrap_or(30), s.s("gx_perf_res").parse().unwrap_or(0)))
    }

    pub(crate) fn toggle_gaming(&mut self) {
        let on = !self.gaming_on();
        if !on {
            self.gx.held_off = self.gx.game.take();
        }
        self.settings.set_any("gaming_mode", &json!(on));
        self.gaming_splash(on);
        self.apply_settings();
        self.refresh_pages();
    }

    /// New tab pages show the gaming backgrounds, and the Gaming settings are locked while gaming
    /// mode is off, so both hear about a change at once.
    pub(crate) fn refresh_pages(&mut self) {
        self.lists_changed();
        for t in self.tabs.iter().filter(|t| t.url.starts_with("https://aeronix.newtab") || t.url.starts_with(crate::SETTINGS)) {
            let _ = t.view.evaluate_script("window.__refresh && __refresh()");
        }
    }

    /// The animation over the whole window.
    fn gaming_splash(&mut self, on: bool) {
        let (w, h) = self.size();
        if !self.settings.b("animations") || self.fullscreen || w < 2.0 {
            return;
        }
        let s = &self.settings;
        let mut chips = Vec::new();
        if s.b("gx_perf") {
            chips.push(format!("{} FPS", s.s("gx_perf_fps")));
        }
        if s.b("gx_cpu_on") && s.n("gx_cpu") < 100 {
            chips.push(format!("CPU {}%", s.n("gx_cpu")));
        }
        if s.b("gx_ram_on") {
            chips.push(format!("RAM {:.1} GB", s.n("gx_ram") as f64 / 1024.0));
        }
        if s.b("gx_net_on") {
            chips.push(format!("NET {:.1} MB/s", s.n("gx_net_down") as f64 / 1024.0));
        }
        let lasts = if on { SPLASH_ON } else { SPLASH_OFF };
        let ms = lasts.as_millis() as u64;
        self.gx.splash += 1;
        let data = json!({"on": on, "chips": chips, "ms": ms, "id": self.gx.splash});
        self.app_menu_open = false;
        self.gx.splash_ends = Some(Instant::now() + lasts);
        self.show_overlay(Mode::Splash, 0.0, 0.0, w, h, format!("showSplash({data})"));
    }

    /// Brings the processor cap, network speeds, muting and the sidebar in line with the settings.
    /// Safe to call at any time; only changes are sent.
    pub(crate) fn apply_gaming(&mut self) {
        let on = self.gaming_on();
        self.side_switched(on);
        self.sync_side();
        if !on {
            self.gx.keys = None;
            let asleep: Vec<usize> = (0..self.tabs.len()).filter(|i| self.tabs[*i].asleep).collect();
            if !asleep.is_empty() {
                for i in asleep {
                    self.wake_tab(i);
                }
                self.apply_memory();
            }
        }
        let limiting = self.limiting();
        let s = &self.settings;
        let (auto, now) = (s.b("gx_auto_tune"), Instant::now());
        // Not while the animation plays, which a busy page under a low cap would slow to a crawl.
        // Auto tune lifts it while something plays, and raises it for a page that struggles.
        let cap = (limiting && self.mode != Mode::Splash && s.b("gx_cpu_on") && self.gx.outsiders.is_empty() && !(auto && self.gx.media))
            .then(|| if auto { self.gx.tune.limit(s.n("gx_cpu") as u32) } else { s.n("gx_cpu") as u32 })
            .filter(|&percent| percent < 100);
        if self.gx.cap != Some(cap) {
            limits::set_cpu(cap);
            self.gx.cap = Some(cap);
        }
        let net = limiting && s.b("gx_net_on");
        let calm = self.perf_wanted();
        // Pages report their traffic only while it is used: by the network limiter, or by the speed
        // meter in an open sidebar panel. Otherwise a playing video is left alone.
        let watch = net || (on && self.gx.side.open);
        for t in &self.tabs {
            let front = self.page_visible(t.id);
            let core = t.view.webview();
            let slowed = net && !(auto && self.gx.tune.playing(t.id, now)); // a video keeps full speed
            t.net.set(&core, watch, limits::tab_speed(slowed, s.n("gx_net_down"), front), limits::tab_speed(slowed, s.n("gx_net_up"), front));
            crate::perf::apply(&t.view, &core, &t.calm_script, calm);
            set_muted(&core, t.muted || (on && (self.gx.side.mute_all || (s.b("gx_mute") && !front))));
        }
        // Sidebar apps keep their sound in the background, so music carries on.
        for (_, t) in &self.gx.side.apps {
            let core = t.view.webview();
            let slowed = net && !(auto && self.gx.tune.playing(t.id, now));
            t.net.set(&core, watch, limits::tab_speed(slowed, s.n("gx_net_down"), false), limits::tab_speed(slowed, s.n("gx_net_up"), false));
            crate::perf::apply(&t.view, &core, &t.calm_script, calm);
            set_muted(&core, t.muted || self.gx.side.mute_all);
        }
    }

    // ------------------------------------------------------------------ tabs asleep

    fn can_sleep(&self, t: &Tab) -> bool {
        !self.page_visible(t.id) && !t.asleep && !t.loading && !pages::is_internal(&t.url) && !playing_audio(t) && t.id != self.popped && !self.gx.downloads.busy(t.id)
    }

    /// Freezes a background tab and asks the engine to give back its memory. It carries on where
    /// it was when selected.
    pub(crate) fn sleep_tab(&mut self, id: u32) -> bool {
        let Some(i) = self.tab_index(id) else { return false };
        if !self.can_sleep(&self.tabs[i]) {
            return false;
        }
        self.tabs[i].asleep = true;
        let core = self.tabs[i].view.webview();
        unsafe {
            if let Ok(w) = core.cast::<ICoreWebView2_19>() {
                let _ = w.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
            }
            if let Ok(w) = core.cast::<ICoreWebView2_3>() {
                let handler = TrySuspendCompletedHandler::create(Box::new(|_, ok| {
                    if cfg!(debug_assertions) {
                        eprintln!("tab suspended: {ok}");
                    }
                    Ok(())
                }));
                let _ = w.TrySuspend(&handler);
            }
        }
        self.push_state();
        true
    }

    pub(crate) fn wake_tab(&mut self, i: usize) {
        if !self.tabs[i].asleep {
            return;
        }
        self.tabs[i].asleep = false;
        unsafe {
            if let Ok(w) = self.tabs[i].view.webview().cast::<ICoreWebView2_3>() {
                let _ = w.Resume();
            }
        }
    }

    // ------------------------------------------------------------------ once a second

    pub(crate) fn gaming_tick(&mut self) {
        self.keys_rest();
        // The animation closes itself; this covers a page that never answered.
        if self.mode == Mode::Splash && self.gx.splash_ends.is_none_or(|t| Instant::now() > t + Duration::from_millis(900)) {
            self.hide_overlay(true);
        }
        if self.gx.sampled.is_some_and(|t| t.elapsed() < Duration::from_millis(950)) {
            return;
        }
        let seconds = self.gx.sampled.replace(Instant::now()).map(|t| t.elapsed().as_secs_f64());

        let mut changed = false;
        let was_on = self.gaming_on();
        let away = limits::away();
        if away != self.gx.away {
            self.gx.away = away;
            changed = was_on;
        }
        let auto = self.settings.b("gx_auto");
        if self.gx.game.is_some_and(|p| !auto || !limits::is_running(p)) {
            self.gx.game = None;
            changed = true;
        }
        if self.gx.held_off.is_some_and(|p| !limits::is_running(p)) {
            self.gx.held_off = None;
        }
        if auto && !self.gaming_on() && away && limits::full_screen_running() {
            let front = limits::front_process();
            if self.gx.held_off != Some(front) {
                self.gx.game = Some(front);
                changed = true;
            }
        }

        if !self.gaming_on() {
            self.gx.cpu_time = None;
            self.gx.times.clear();
            self.gx.received.set(0);
            self.gx.outsiders.clear();
            self.gx.tune = Default::default();
            self.gx.playing_here = None;
            self.gx.media = false;
            if changed {
                self.gaming_changed();
            }
            return;
        }

        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
        let percent = |ticks: u64, seconds: f64| (ticks as f64 / 1e7 / seconds / cores * 100.0).min(100.0);
        let own = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase())).unwrap_or_default();
        let (mut memory, mut times, mut by_process, mut outsiders) = (0u64, HashMap::new(), HashMap::new(), Vec::new());
        for pid in limits::processes() {
            let Some(p) = limits::inspect(pid) else { continue };
            let used = match (self.gx.times.get(&pid), seconds) {
                (Some(before), Some(s)) => percent(p.cpu_time.saturating_sub(*before), s),
                _ => 0.0,
            };
            memory += p.memory;
            by_process.insert(pid, (used, p.memory));
            times.insert(pid, p.cpu_time);
            if !limits::is_own_program(&p.name, &own) && !outsiders.contains(&p.name) {
                outsiders.push(p.name);
            }
        }
        let total = limits::total_cpu_time();
        self.gx.cpu = match (self.gx.cpu_time, total, seconds) {
            (Some(before), Some(now), Some(s)) => percent(now.saturating_sub(before), s),
            _ => by_process.values().map(|p| p.0).sum(),
        };
        self.gx.cpu_time = total;
        self.gx.times = times;
        self.gx.by_process = by_process;
        self.gx.memory = memory;
        self.gx.speed = self.gx.received.replace(0) as f64 / seconds.unwrap_or(1.0).max(0.2);
        changed |= outsiders != self.gx.outsiders;
        self.gx.outsiders = outsiders;

        self.auto_tune();

        // Over the memory limit: one more tab goes to sleep, longest unused first.
        let limit = self.settings.n("gx_ram") as u64 * 1024 * 1024;
        if self.limiting() && self.settings.b("gx_ram_on") && memory > limit && self.gx.slept.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            // Auto tune leaves a video you paused a moment ago awake.
            let (auto, now) = (self.settings.b("gx_auto_tune"), Instant::now());
            let next = self.tabs.iter().filter(|t| self.can_sleep(t) && !(auto && self.gx.tune.played_lately(t.id, now))).min_by_key(|t| t.used).map(|t| t.id);
            if let Some(id) = next {
                self.sleep_tab(id);
                self.gx.slept = Some(Instant::now());
            }
        }
        if changed {
            self.gaming_changed();
        } else {
            self.apply_gaming();
        }
        if self.gx.side.open && self.gx.asked_frames.is_none_or(|t| t.elapsed() > Duration::from_secs(3)) {
            self.request_frames();
        }
        self.push_side();
    }

    /// Once a second: what is making sound, and is the browser straining against its limit.
    fn auto_tune(&mut self) {
        if !self.settings.b("gx_auto_tune") {
            self.gx.tune = Default::default();
            self.gx.playing_here = None;
            self.gx.media = false;
            return;
        }
        let now = Instant::now();
        let (mute_all, mute_back) = (self.gx.side.mute_all, self.settings.b("gx_mute"));
        // A page you cannot hear, other than the one in front, is not worth easing the limits for.
        let tabs = self.tabs.iter().map(|t| (t, self.page_visible(t.id) || !(t.muted || mute_all || mute_back)));
        let apps = self.gx.side.apps.iter().map(|(_, t)| (t, !(t.muted || mute_all)));
        let heard: Vec<(u32, bool)> = tabs.chain(apps).map(|(t, counts)| (t.id, counts && playing_audio(t))).collect();
        for &(page, audible) in &heard {
            self.gx.tune.listen(page, audible, now);
        }
        self.gx.tune.keep_only(&heard.iter().map(|h| h.0).collect::<Vec<_>>());
        if !self.gx.tune.any_playing(now) {
            self.gx.playing_here = None;
        } else if self.gx.playing_here.is_none() {
            self.gx.playing_here = tune::Flag::raise();
        }
        self.gx.media = tune::Flag::is_up();
        if !self.gx.media && self.limiting() && self.settings.b("gx_cpu_on") {
            self.gx.tune.measure(self.settings.n("gx_cpu") as u32, self.gx.cpu, !self.gx.away);
        }
    }

    fn gaming_changed(&mut self) {
        self.apply_gaming();
        self.refresh_pages();
    }

    /// Asks the engine which process draws which page; the answer arrives as Ev::Frames.
    fn request_frames(&mut self) {
        self.gx.asked_frames = Some(Instant::now());
        let Some(t) = self.tabs.first() else { return };
        let proxy = self.proxy.clone();
        let handler = GetProcessExtendedInfosCompletedHandler::create(Box::new(move |_, list| {
            let Some(list) = list else { return Ok(()) };
            let mut found = Vec::new();
            unsafe {
                let mut count = 0;
                list.Count(&mut count)?;
                for i in 0..count {
                    let info = list.GetValueAtIndex(i)?;
                    let mut pid = 0;
                    info.ProcessInfo()?.ProcessId(&mut pid)?;
                    // The collection must outlive its iterator, which does not hold on to it.
                    let collection = info.AssociatedFrameInfos()?;
                    let frames = collection.GetIterator()?;
                    let mut more = BOOL::default();
                    frames.HasCurrent(&mut more)?;
                    while more.as_bool() {
                        let mut frame = frames.GetCurrent()?;
                        // Up to the page the frame is part of.
                        while let Ok(parent) = frame.cast::<ICoreWebView2FrameInfo2>().and_then(|f| f.ParentFrameInfo()) {
                            frame = parent;
                        }
                        let mut id = 0;
                        if let Ok(f) = frame.cast::<ICoreWebView2FrameInfo2>() {
                            f.FrameId(&mut id)?;
                            found.push((pid as u32, id));
                        }
                        frames.MoveNext(&mut more)?;
                    }
                }
            }
            let _ = proxy.send_event(Ev::Frames(found));
            Ok(())
        }));
        unsafe {
            if let Ok(env) = t.view.webview().cast::<ICoreWebView2_2>().and_then(|w| w.Environment()).and_then(|e| e.cast::<ICoreWebView2Environment13>()) {
                let _ = env.GetProcessExtendedInfos(&handler);
            }
        }
    }

    /// Processor and memory of each tab. A process shared by several pages is split between them.
    fn tab_usage(&self) -> HashMap<u32, (f64, u64)> {
        self.usage_from(&self.gx.by_process)
    }

    fn usage_from(&self, by_process: &HashMap<u32, (f64, u64)>) -> HashMap<u32, (f64, u64)> {
        let frames: Vec<(u32, u32)> = self.tabs.iter().filter_map(|t| frame_id(t).map(|f| (t.id, f))).collect();
        let mut users: HashMap<u32, Vec<u32>> = HashMap::new();
        for (pid, frame) in &self.gx.frames {
            if let Some((tab, _)) = frames.iter().find(|(_, f)| f == frame) {
                let list = users.entry(*pid).or_default();
                if !list.contains(tab) {
                    list.push(*tab);
                }
            }
        }
        let mut usage: HashMap<u32, (f64, u64)> = HashMap::new();
        for (pid, tabs) in users {
            let Some((cpu, memory)) = by_process.get(&pid) else { continue };
            for tab in &tabs {
                let u = usage.entry(*tab).or_default();
                u.0 += cpu / tabs.len() as f64;
                u.1 += memory / tabs.len() as u64;
            }
        }
        usage
    }

    // ------------------------------------------------------------------ downloads

    /// How often `pace` should run while something downloads.
    pub(crate) fn pace_every(&self) -> Duration {
        Duration::from_millis(if self.limiting() && self.settings.b("gx_net_on") { 50 } else { 250 })
    }

    pub(crate) fn pace(&mut self) {
        let limit = (self.limiting() && self.settings.b("gx_net_on")).then(|| self.settings.n("gx_net_down") as f64 * 1024.0);
        let (arrived, finished) = self.gx.downloads.pace(limit);
        self.gx.received.set(self.gx.received.get() + arrived);
        for done in finished {
            self.download_finished(done);
        }
        self.measure_downloads();
    }

    /// Twice a second: how far each download is and how fast it goes.
    fn measure_downloads(&mut self) {
        let mut changed = false;
        for (path, got, total, paused) in self.gx.downloads.progress() {
            let Some(d) = self.downloads.iter_mut().find(|d| d.path == path && d.state == "downloading") else { continue };
            let p = &mut d.progress;
            let seconds = p.measured.map(|t| t.elapsed().as_secs_f64());
            if seconds.is_some_and(|s| s < 0.5) && p.paused == paused {
                continue;
            }
            if let Some(s) = seconds.filter(|s| *s > 0.0) {
                let now = got.saturating_sub(p.got) as f64 / s;
                // Smoothed, so the number does not jump about.
                p.speed = if paused { 0.0 } else if p.speed > 0.0 { p.speed * 0.6 + now * 0.4 } else { now };
            }
            (p.got, p.total, p.paused, p.measured) = (got, total, paused, Some(Instant::now()));
            changed = true;
        }
        if changed {
            self.push_state();
        }
    }
}
