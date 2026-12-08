//! Gaming's performance mode: pages draw less often, so the game keeps more of the machine.
//! You pick the frames a second: 15, 24, 30 or 60.
//! - Video: below 60, a site that asks what the browser can play is told "nothing above 30", so
//!   it sends its 30 fps version (YouTube does). Sites make no slower video than that, and a site
//!   that never asks keeps its own rate.
//! - Scripted animation (`requestAnimationFrame`) and CSS animations run at the picked rate, the
//!   moving backgrounds of the new tab page included.
//! - Resolution: you may also cap how sharp video is. This works on YouTube's player (its pages and
//!   the videos other sites embed); other players give a page no way to set it.

use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2;
use wry::WebView;

use crate::guard;

const SCRIPT: &str = r#"
(() => {
  if (window.__aeronixCalm) { window.__aeronixCalm(__FPS__, __RES__); return; }
  let fps = __FPS__; // 0 is off
  let res = __RES__; // the tallest picture wanted, 0 for any

  // Video: below 60, turn down everything above 30 frames a second.
  const most = () => fps && fps < 60 ? 30 : Infinity;
  const fast = (type) => { const m = /framerate=([\d.]+)/.exec(String(type)); return !!m && +m[1] > most(); };
  if (window.MediaSource) {
    const supported = MediaSource.isTypeSupported.bind(MediaSource);
    MediaSource.isTypeSupported = (type) => !fast(type) && supported(type);
  }
  const canPlay = HTMLMediaElement.prototype.canPlayType;
  HTMLMediaElement.prototype.canPlayType = function (type) { return fast(type) ? '' : canPlay.call(this, type); };
  const media = navigator.mediaCapabilities;
  if (media && media.decodingInfo) {
    const info = media.decodingInfo.bind(media);
    media.decodingInfo = (c) => c && c.video && c.video.framerate > most() ? Promise.resolve({ supported: false, smooth: false, powerEfficient: false }) : info(c);
  }

  // Resolution: YouTube's player can be told which one to play. It would also remember that as your
  // own choice, so what it had remembered is put straight back.
  const LABEL = { 1080: 'hd1080', 720: 'hd720', 480: 'large', 360: 'medium' };
  const KEPT = 'yt-player-quality';
  const tell = (player, quality) => {
    const stores = [];
    try { for (const store of [localStorage, sessionStorage]) stores.push([store, store.getItem(KEPT)]); } catch (e) {}
    player.setPlaybackQualityRange(quality, quality);
    for (const [store, was] of stores) { if (was === null) store.removeItem(KEPT); else store.setItem(KEPT, was); }
  };
  const capped = new WeakSet();
  const cap = () => {
    for (const player of document.querySelectorAll('.html5-video-player')) {
      if (typeof player.setPlaybackQualityRange !== 'function') continue;
      if (fps && res) { tell(player, LABEL[res]); capped.add(player); }
      else if (capped.has(player)) { tell(player, 'auto'); capped.delete(player); }
    }
  };
  document.addEventListener('loadedmetadata', cap, true);
  document.addEventListener('playing', cap, true);

  // Scripted animation: only some of the screen's frames.
  const frame = window.requestAnimationFrame.bind(window), drop = window.cancelAnimationFrame.bind(window);
  const OURS = 1000000000; // above any number the browser handed out before this ran
  let waiting = new Map(), running = null, next = OURS, ticking = false, last = 0;
  const tick = (now) => {
    if (fps && now - last < 1000 / fps - 3) { frame(tick); return; }
    last = now;
    ticking = false;
    running = waiting;
    waiting = new Map();
    running.forEach((call) => { try { call(now); } catch (e) { setTimeout(() => { throw e; }); } });
    running = null;
  };
  window.requestAnimationFrame = (call) => {
    if (typeof call !== 'function') return frame(call);
    waiting.set(++next, call);
    if (!ticking) { ticking = true; frame(tick); }
    return next;
  };
  window.cancelAnimationFrame = (id) => {
    if (id <= OURS) { drop(id); return; }
    waiting.delete(id);
    if (running) running.delete(id);
  };

  // CSS animations and transitions: move in steps. Their own pace is put back when this goes off.
  const before = new WeakMap();
  const step = () => {
    for (const a of document.getAnimations()) {
      try {
        const timing = a.effect.getTiming();
        if (!fps) { if (before.has(a)) { a.effect.updateTiming({ easing: before.get(a) }); before.delete(a); } continue; }
        if (before.has(a) || typeof timing.duration !== 'number' || !timing.duration) continue;
        before.set(a, timing.easing);
        a.effect.updateTiming({ easing: 'steps(' + Math.max(1, Math.round(timing.duration * fps / 1000)) + ', end)' });
      } catch (e) {}
    }
  };
  let due = 0;
  const soon = () => { if (fps && !due) due = setTimeout(() => { due = 0; step(); }, 30); };
  document.addEventListener('animationstart', soon, true);
  document.addEventListener('transitionrun', soon, true);
  let watch = setInterval(step, 1000);

  Object.defineProperty(window, '__aeronixCalm', { value: (value, sharp) => {
    clearInterval(watch);
    fps = 0;
    step(); // back to their own pace first, then to the new one
    fps = +value || 0;
    res = +sharp || 0;
    if (fps) { watch = setInterval(step, 1000); step(); }
    cap();
  } });
})();
"#;

const OFF: &str = "window.__aeronixCalm && window.__aeronixCalm(0, 0)";

/// Brings one page in line: pages it loads from now on, and the one it is showing. `wanted` is
/// (frames a second, tallest video or 0), and `None` while performance mode is off.
pub fn apply(view: &WebView, core: &ICoreWebView2, slot: &guard::ScriptSlot, wanted: Option<(u32, u32)>) {
    let text = wanted.map(|(fps, res)| SCRIPT.replace("__FPS__", &fps.to_string()).replace("__RES__", &res.to_string())).unwrap_or_default();
    if slot.borrow().0 == text {
        return;
    }
    let now = if text.is_empty() { OFF.to_string() } else { text.clone() };
    guard::set_script(core, slot, text);
    let _ = view.evaluate_script(&now);
}
