/* The new tab widgets. Uses $, post, esc, S, PRIVATE and later() from the page. The browser fetches
   the weather and news; this only draws them. */
'use strict';

let W = { weather: null, news: null, sources: [] };
const drawn = { weather: '', cal: '', news: '' };
let choosingPlace = false, choosingNews = false, picked = null, monthShift = 0, placeNote = '';

const widgetsOn = () => (S && S.settings.widgets ? S.settings.widgets.split(',') : []);
function saveSetting(key, value) {
  S.settings[key] = value;
  post({ cmd: 'nt-set', key, value });
  renderWidgets();
}
/* Redraws a card only when what it shows has changed, so typing and scrolling are not disturbed. */
function draw(name, id, key, html) {
  if (drawn[name] === key) return false;
  drawn[name] = key;
  // A list you have scrolled stays where it was: ticking a news source redraws the card.
  const scrolled = [...$(id).querySelectorAll('[id]')].filter((e) => e.scrollTop).map((e) => [e.id, e.scrollTop]);
  $(id).innerHTML = html();
  for (const [list, top] of scrolled) if ($(list)) $(list).scrollTop = top;
  return true;
}

/* ---- weather */
const ICON = (cls, body) => '<svg class="' + cls + '" viewBox="0 0 24 24">' + body + '</svg>';
const CLOUD = '<path d="M7 18h10a4 4 0 0 0 .4-8A6 6 0 0 0 6 9.500 4.300 4.300 0 0 0 7 18z"/>';
const SKY = {
  sun: () => ICON('sun-c', '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.600 5.600l1.4 1.400M17 17l1.400 1.400M18.400 5.600L17 7M7 17l-1.400 1.400"/>'),
  moon: () => ICON('moon-c', '<path d="M20 14.500A8 8 0 0 1 9.500 4a8 8 0 1 0 10.500 10.500z"/>'),
  partly: () => ICON('cloud-c', '<circle class="sun-c" cx="8" cy="8" r="3" stroke="#ffcf4d"/><path d="M9 20h8.500a3.500 3.500 0 0 0 .2-7A5 5 0 0 0 8.300 12 4 4 0 0 0 9 20z"/>'),
  cloud: () => ICON('cloud-c', CLOUD),
  fog: () => ICON('cloud-c', '<path d="M4 8h16M3 12h14M6 16h15M8 20h9"/>'),
  rain: () => ICON('rain-c', '<path d="M7 15h10a4 4 0 0 0 .4-8A6 6 0 0 0 6 6.500 4.300 4.300 0 0 0 7 15z"/><path d="M8 18l-1 3M12.500 18l-1 3M17 18l-1 3"/>'),
  snow: () => ICON('snow-c', '<path d="M7 15h10a4 4 0 0 0 .4-8A6 6 0 0 0 6 6.500 4.300 4.300 0 0 0 7 15z"/><path d="M8 19v.01M12 21v.01M16 19v.01"/>'),
  storm: () => ICON('storm-c', '<path d="M7 15h10a4 4 0 0 0 .4-8A6 6 0 0 0 6 6.500 4.300 4.300 0 0 0 7 15z"/><path d="M12.500 15l-2.500 4h3l-2 3.500"/>'),
};
/* The weather codes used by Open-Meteo. */
function sky(code, night) {
  if (code <= 1) return [night ? 'moon' : 'sun', code ? 'Mostly clear' : 'Clear'];
  if (code === 2) return ['partly', 'Partly cloudy'];
  if (code === 3) return ['cloud', 'Cloudy'];
  if (code <= 48) return ['fog', 'Fog'];
  if (code <= 57) return ['rain', 'Drizzle'];
  if (code <= 67) return ['rain', 'Rain'];
  if (code <= 77) return ['snow', 'Snow'];
  if (code <= 82) return ['rain', 'Rain showers'];
  if (code <= 86) return ['snow', 'Snow showers'];
  return ['storm', 'Thunderstorm'];
}
const dayName = (date) => new Date(date + 'T12:00').toLocaleDateString(undefined, { weekday: 'short' });

/* The picture behind the weather: sky, sun or moon, clouds, rain, snow, fog and lightning. */
function scene(kind, night) {
  // Spread out the same way every time, so a redraw does not jump about.
  const bits = (n, cls) => Array.from({ length: n }, (_, i) => '<i class="' + cls + '" style="--x:' + ((i * 37 + 11) % 101) + '%;--y:' + ((i * 53 + 7) % 97) + '%;--d:' + ((i * 29) % 23) / 10 + 's"></i>').join('');
  const clear = kind === 'sun' || kind === 'moon' || kind === 'partly';
  let out = night && clear ? bits(24, 'wstar') : '';
  if (clear) out += night ? '<b class="wmoon"></b>' : '<b class="wsun"></b>';
  if (['partly', 'cloud', 'rain', 'storm', 'snow'].includes(kind)) out += '<b class="wcl w1"></b><b class="wcl w2"></b>' + (kind === 'partly' ? '' : '<b class="wcl w3"></b>');
  if (kind === 'rain' || kind === 'storm') out += bits(28, 'wdrop');
  if (kind === 'snow') out += bits(32, 'wflake') + '<b class="wground"></b>';
  if (kind === 'fog') out += '<b class="wmist w1"></b><b class="wmist w2"></b><b class="wmist w3"></b><b class="wmist w4"></b>';
  if (kind === 'storm') out += '<b class="wflash"></b>';
  return '<div class="wscene sc-' + kind + (night ? ' night' : '') + '" aria-hidden="true">' + out + '</div>';
}

function weatherCard() {
  const saved = S.settings.weather_place, unit = S.settings.weather_unit;
  const got = W.weather && W.weather.key === saved + '|' + unit ? W.weather.data : null;
  if (!saved || choosingPlace) {
    $('w-weather').classList.remove('scened');
    if (draw('weather', 'w-weather', 'setup' + !!saved, () =>
      '<div class="whead"><h4>Weather</h4>' + (saved ? '<button class="wbtn" data-w="place-cancel">Cancel</button>' : '') + '</div>' +
      '<div class="wsearch"><input id="city" placeholder="Type your city" maxlength="60" spellcheck="false" autocomplete="off"><button class="wbtn primary" data-w="search">Find</button></div>' +
      '<button class="wbtn" data-w="locate" style="align-self:flex-start">Use my location</button>' +
      '<div id="places"></div><div class="wnote">The place goes to open-meteo.com, and its country to date.nager.at for holidays.</div>') && placeNote) $('places').innerHTML = '<div class="wmsg">' + esc(placeNote) + '</div>';
    return;
  }
  draw('weather', 'w-weather', JSON.stringify([saved, unit, got]), () => {
    const name = got ? got.place : saved.split(',').slice(2).join(',');
    $('w-weather').classList.toggle('scened', !!got && !got.error);
    const head = '<div class="whead"><h4>' + esc(name || 'Weather') + '</h4><button class="wbtn" data-w="unit" title="Switch °C and °F">°' + unit.toUpperCase() + '</button><button class="wbtn" data-w="place">Change</button></div>';
    if (!got) return head + '<div class="wmsg">Getting the weather…</div>';
    if (got.error) return head + '<div class="wmsg">' + esc(got.error) + '</div>';
    const [icon, words] = sky(got.code, got.day === 0);
    const num = (n) => (n === null || n === undefined ? '–' : n);
    return scene(icon, got.day === 0) + head + '<div class="wnow">' + SKY[icon]() + '<div><div class="wtemp">' + num(got.temp) + '<sup>°' + unit.toUpperCase() + '</sup></div><div class="wsky">' + words + '</div></div></div>' +
      '<div class="wfacts"><span>Feels like<b>' + num(got.feels) + '°</b></span><span>Humidity<b>' + num(got.humidity) + '%</b></span><span>Wind<b>' + num(got.wind) + ' km/h</b></span></div>' +
      '<div class="wdays">' + got.days.slice(1, 4).map((d) => '<div>' + esc(dayName(d.date)) + SKY[sky(d.code)[0]]() + '<b>' + num(d.max) + '° <span style="opacity:.6">' + num(d.min) + '°</span></b></div>').join('') + '</div>' +
      '<div class="wby"><a href="https://open-meteo.com/">Weather by Open-Meteo.com</a></div>';
  });
}
function findPlaces() {
  const text = $('city').value.trim();
  if (text.length < 2) { $('city').focus(); return; }
  placeNote = '';
  $('places').innerHTML = '<div class="wmsg">Searching…</div>';
  post({ cmd: 'place-search', text });
}
window.__places = (r) => {
  const box = $('places');
  if (!box) return;
  if (r.error || !r.found.length) { box.innerHTML = '<div class="wmsg">' + esc(r.error || 'No city with that name.') + '</div>'; return; }
  box.innerHTML = r.found.map((p) => '<button data-w="pick" data-v="' + esc(p.value) + '" data-c="' + esc(p.country) + '" data-r="' + esc(p.region) + '">' + esc(p.name) + '<small>' + esc(p.more) + '</small></button>').join('');
};
function choosePlace(value, country, region) {
  choosingPlace = false; placeNote = '';
  // Holidays follow the city, unless you chose another country yourself or turned them off.
  const followed = !S.settings.holiday_country || S.settings.holiday_country === S.settings.weather_country;
  if (country && followed) saveSetting('holiday_country', country);
  saveSetting('weather_country', country || '');
  saveSetting('weather_region', region || '');
  saveSetting('weather_place', value);
}
function locate() {
  const fail = (why) => { const box = $('places'); if (box) box.innerHTML = '<div class="wmsg">' + why + '</div>'; };
  if (!navigator.geolocation) { fail('Not available. Type your city instead.'); return; }
  fail('Asking Windows where you are…');
  // Rounded to about a kilometre: enough for the weather.
  navigator.geolocation.getCurrentPosition(
    (p) => choosePlace(p.coords.latitude.toFixed(2) + ',' + p.coords.longitude.toFixed(2) + ',My location'),
    () => fail('Could not get your location. Allow it, or turn on Location in Windows, or type your city.'),
    { timeout: 12000, maximumAge: 600000 });
}

/* ---- calendar and holidays */
// The countries date.nager.at has holidays for.
const COUNTRIES = ('AD AG AI AL AM AO AR AT AU AW AX BA BB BD BE BF BG BH BI BJ BL BM BO BQ BR BS BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GW GY HK HN HR HT HU ' +
  'ID IE IM IQ IS IT JE JM JP KE KH KI KM KN KR KY KZ LC LI LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MN MP MQ MR MS MT MW MX MZ NA NC NE NF NG NI NL NO NR NU NZ PA PE PF PG PH PL PM PN PR PT PW PY RO RS RU RW SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TK TN TO TR TT TV TZ UA UG US UY VA VC VE VG VI VN VU WF WS YE ZA ZM ZW').split(' ');
let showingHolidays = false, addingDay = false;
const countryName = (code) => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code); } catch (e) { return code; } };
const isoDay = (d) => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
const shortDay = (date) => new Date(date + 'T12:00').toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
// The country of the chosen city, else the one Windows is set to.
const countryGuess = () => [S.settings.weather_country, W.region].find((c) => COUNTRIES.includes(c)) || '';
function holidayData() {
  const code = S.settings.holiday_country;
  return COUNTRIES.includes(code) && W.holidays && W.holidays.key.startsWith(code + '|') ? W.holidays.data : null;
}

// The chosen city's own part of the country, when holidays are shown for that country.
function cityRegion() {
  const [id, name] = (S.settings.weather_region || '').split('|');
  return id && id.startsWith(S.settings.holiday_country + '-') ? { id, name } : null;
}
// Days you added yourself, saved as "06-24 City day;..."; they come back every year.
const myDays = () => (S.settings.my_days || '').split(';').filter((e) => /^\d\d-\d\d /.test(e)).map((e) => ({ entry: e, day: e.slice(0, 5), name: e.slice(6) }));
/* The country's days (without other regions' ones once the city's region is known) and yours,
   from the day given, in order. Each of yours is listed once. */
function daysFrom(got, from) {
  const mine = cityRegion();
  const out = ((got && got.days) || []).filter((h) => h.date >= from && (h.all || !mine || (h.regions || []).includes(mine.id)));
  for (const d of myDays()) {
    for (let year = +from.slice(0, 4); year < +from.slice(0, 4) + 5; year++) {
      const date = year + '-' + d.day;
      // 29 February only exists in some years.
      if (date >= from && isoDay(new Date(year, +d.day.slice(0, 2) - 1, +d.day.slice(3))) === date) { out.push({ date, name: d.name, own: d.entry }); break; }
    }
  }
  return out.sort((a, b) => a.date.localeCompare(b.date));
}

/* The line under the month: the next holiday, or the way to turn them on. */
function holidayLine(code, got, from) {
  const line = (what, text) => '<button class="hline" data-w="' + what + '">' + text + '</button>';
  const next = daysFrom(got, from)[0];
  const named = next && line('holidays', '<i class="hdot' + (next.own ? ' own' : '') + '"></i><span><b>' + esc(shortDay(next.date)) + '</b> ' + esc(next.name) + '</span>');
  if (!code) return countryGuess() ? line('holidays-on', '<span>+ Show holidays in ' + esc(countryName(countryGuess())) + '</span>') : line('holidays', '<span>+ Show holidays</span>');
  if (code === 'off') return named || line('holidays', '<span>Holidays are off</span>');
  if (!got) return line('holidays', '<span>Getting holidays…</span>');
  if (got.error) return line('holidays', '<span>' + esc(got.error) + '</span>');
  return named || line('holidays', '<span>No more holidays listed</span>');
}

function holidayList(code, got) {
  if (addingDay) {
    draw('cal', 'w-cal', 'add', () => '<div class="whead"><h4>Add my day</h4><button class="wbtn" data-w="day-cancel">Back</button></div>' +
      '<input id="dayname" maxlength="40" placeholder="Name, like City fiesta" spellcheck="false" autocomplete="off"><input id="daydate" type="date" aria-label="Date" value="' + isoDay(new Date()) + '">' +
      '<button class="wbtn primary" data-w="day-save">Save</button><div class="wmsg"></div><div class="wnote">For your city\'s own day or a birthday. It comes back every year and stays on this PC.</div>');
    return;
  }
  const today = isoDay(new Date());
  draw('cal', 'w-cal', JSON.stringify(['list', code, got, today, countryGuess(), S.settings.weather_region, S.settings.my_days]), () => {
    const chosen = COUNTRIES.includes(code) ? code : '';
    const picked = chosen || (code ? '' : countryGuess());
    const names = COUNTRIES.map((c) => [c, countryName(c)]).sort((a, b) => a[1].localeCompare(b[1]));
    const mine = cityRegion();
    const rows = daysFrom(chosen ? got : null, today).slice(0, 25).map((h) => {
      const more = h.own ? 'My day' : [h.local !== h.name ? h.local : '', h.all ? '' : mine ? mine.name : 'some regions only'].filter(Boolean).join(' · ');
      return '<div><b' + (h.own ? ' class="own"' : '') + '>' + esc(shortDay(h.date)) + '</b><span>' + esc(h.name) + '<small>' + esc(more) + '</small></span>' +
        (h.own ? '<button data-w="day-remove" data-v="' + esc(h.own) + '" title="Remove" aria-label="Remove ' + esc(h.name) + '">×</button>' : '') + '</div>';
    }).join('');
    let body = rows ? '<div id="hlist">' + rows + '</div>' : '';
    if (!code && picked) body = '<div class="wmsg"><button class="wbtn primary" data-w="holidays-set">Show holidays</button></div>';
    else if (chosen && !got) body = '<div class="wmsg">Getting holidays…</div>';
    else if (chosen && got.error) body = '<div class="wmsg">' + esc(got.error) + '</div>';
    else if (!body) body = '<div class="wmsg">' + (chosen ? 'No more holidays listed.' : 'Pick a country to see its holidays.') + '</div>';
    return '<div class="whead"><h4>Holidays</h4><button class="wbtn" data-w="holidays-close">Calendar</button></div>' +
      '<select id="country" aria-label="Country">' + (picked ? '' : '<option value="" selected disabled>Choose a country</option>') + '<option value="off">No holidays</option>' +
      names.map(([c, n]) => '<option value="' + c + '"' + (c === picked ? ' selected' : '') + '>' + esc(n) + '</option>').join('') + '</select>' +
      body + '<div class="wfoot"><span class="wnote">' + (mine ? 'With ' + esc(mine.name) + "'s own days." : 'Only the country is sent, to date.nager.at.') + '</span><button class="wbtn" data-w="day-add">+ My day</button></div>';
  });
}

function saveDay() {
  const name = $('dayname').value.replace(/[;\x00-\x1f\s]+/g, ' ').trim(), date = $('daydate').value;
  if (!name || !date) { (name ? $('daydate') : $('dayname')).focus(); return; }
  const list = myDays().map((d) => d.entry).concat(date.slice(5) + ' ' + name.slice(0, 40));
  const all = list.join(';');
  if (list.length > 20 || all.length > 1200) { document.querySelector('#w-cal .wmsg').textContent = 'That is as many as fit. Remove one first.'; return; }
  addingDay = false;
  saveSetting('my_days', all);
}

function calendarCard() {
  const code = S.settings.holiday_country, got = holidayData();
  if (showingHolidays) { holidayList(code, got); return; }
  const today = new Date(), shown = new Date(today.getFullYear(), today.getMonth() + monthShift, 1);
  draw('cal', 'w-cal', JSON.stringify([shown.getTime(), today.toDateString(), code, got, countryGuess(), S.settings.weather_region, S.settings.my_days]), () => {
    // Weeks start on the day your region uses.
    let first = 7;
    try { const l = new Intl.Locale(navigator.language); first = ((l.getWeekInfo ? l.getWeekInfo() : l.weekInfo) || {}).firstDay || 7; } catch (e) {}
    const start = new Date(shown);
    start.setDate(1 - ((shown.getDay() - (first % 7) + 7) % 7));
    const holidays = {};
    for (const h of daysFrom(got, isoDay(shown))) (holidays[h.date] = holidays[h.date] || []).push(h);
    // Yours also show in months and years the list above has passed.
    const own = {};
    for (const d of myDays()) (own[d.day] = own[d.day] || []).push(d.name);
    let cells = '';
    for (let i = 0; i < 7; i++) cells += '<i>' + new Date(start.getFullYear(), start.getMonth(), start.getDate() + i).toLocaleDateString(undefined, { weekday: 'narrow' }) + '</i>';
    for (let i = 0; i < 42; i++) {
      const d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
      const inMonth = d.getMonth() === shown.getMonth();
      const national = inMonth ? (holidays[isoDay(d)] || []).filter((h) => !h.own).map((h) => h.name) : [];
      const mine = (inMonth && own[isoDay(d).slice(5)]) || [];
      const named = national.concat(mine);
      const cls = [inMonth ? '' : 'out', inMonth && d.toDateString() === today.toDateString() ? 'today' : '', national.length ? 'hol' : mine.length ? 'own' : ''].filter(Boolean).join(' ');
      cells += '<span class="' + cls + '"' + (named.length ? ' title="' + esc(named.join(', ')) + '"' : '') + '>' + d.getDate() + '</span>';
    }
    return '<div class="whead"><h4>' + esc(shown.toLocaleDateString(undefined, { month: 'long', year: 'numeric' })) + '</h4>' +
      (monthShift ? '<button class="wbtn" data-w="month" data-v="0">Today</button>' : '') +
      '<button class="wbtn" data-w="month" data-v="-1" title="Previous month">‹</button><button class="wbtn" data-w="month" data-v="1" title="Next month">›</button></div><div class="cal">' + cells + '</div>' +
      holidayLine(code, got, isoDay(monthShift ? shown : today));
  });
}
/* ---- news */
const ago = (seconds) => {
  if (!seconds) return '';
  const m = Math.max(1, Math.round((Date.now() / 1000 - seconds) / 60));
  return m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' d ago';
};
/* Stands in for a headline without a picture. */
const letterTile = (source) => '<span class="thumb none">' + esc(source.replace(/^The /, '').charAt(0)) + '</span>';
function newsCard() {
  const chosen = S.settings.news_sources;
  if (!chosen || choosingNews) {
    if (!picked) picked = new Set(chosen ? chosen.split(',') : []);
    const groups = [...new Set(W.sources.map((s) => s.group))];
    draw('news', 'w-news', 'pick' + [...picked].join() + W.sources.length + !!chosen, () =>
      '<div class="whead"><h4>Choose your news</h4>' + (chosen ? '<button class="wbtn" data-w="news-cancel">Cancel</button>' : '') + '</div>' +
      '<div id="sources">' + groups.map((g) => '<h5>' + esc(g) + '</h5><div>' + W.sources.filter((s) => s.group === g).map((s) =>
        '<button data-w="source" data-v="' + s.id + '" class="' + (picked.has(s.id) ? 'on' : '') + '" aria-pressed="' + picked.has(s.id) + '">' + esc(s.name) + '</button>').join('') + '</div>').join('') + '</div>' +
      '<div class="wfoot"><span class="wnote">Headlines and pictures come straight from the sites you tick.</span><button class="wbtn primary" data-w="news-save">Show news</button></div>');
    return;
  }
  const got = W.news && W.news.key === chosen ? W.news.data : null;
  // The minute in the key keeps "5 min ago" honest.
  draw('news', 'w-news', JSON.stringify([chosen, got, Math.floor(Date.now() / 300000)]), () => {
    const head = '<div class="whead"><h4>Latest news</h4><button class="wbtn" data-w="news-choose">Sources</button></div>';
    if (!got) return head + '<div class="wmsg">Getting the news…</div>';
    if (got.error) return head + '<div class="wmsg">' + esc(got.error) + '</div>';
    const picture = (n) => (n.image ? '<img class="thumb" src="' + esc(n.image) + '" data-s="' + esc(n.source) + '" alt="" loading="lazy" referrerpolicy="no-referrer">' : letterTile(n.source));
    return head + '<div id="headlines">' + got.items.map((n) => '<a href="' + esc(n.url) + '">' + picture(n) + '<div><span>' + esc(n.title) + '</span><small>' + esc(n.source) + (n.time ? ' · ' + ago(n.time) : '') + '</small></div></a>').join('') + '</div>';
  });
}

/* ---- all of it */
function renderWidgets() {
  if (!S) return;
  const on = widgetsOn(), show = !PRIVATE && S.settings.newtab_widgets && on.length > 0;
  $('widgets').hidden = !show;
  document.body.classList.toggle('compact', show);
  if (!show) return;
  $('w-weather').hidden = !on.includes('weather');
  $('w-cal').hidden = !on.includes('calendar');
  $('w-news').hidden = !on.includes('news');
  if (on.includes('weather')) weatherCard();
  if (on.includes('calendar')) calendarCard();
  if (on.includes('news')) newsCard();
}
async function loadWidgets() {
  try { W = await (await fetch('/api/widgets', { cache: 'no-store' })).json(); } catch (e) { return; }
  renderWidgets();
}
window.__widgets = loadWidgets;
const askWidgets = () => { if (!PRIVATE && !document.hidden) post({ cmd: 'widgets' }); };

$('widgets').addEventListener('click', (e) => {
  const b = e.target.closest('[data-w]');
  if (!b) return;
  const what = b.dataset.w, v = b.dataset.v;
  if (what === 'search') findPlaces();
  else if (what === 'locate') locate();
  else if (what === 'pick') choosePlace(v, b.dataset.c, b.dataset.r);
  else if (what === 'place') { choosingPlace = true; renderWidgets(); $('city').focus(); }
  else if (what === 'place-cancel') { choosingPlace = false; placeNote = ''; renderWidgets(); }
  else if (what === 'unit') saveSetting('weather_unit', S.settings.weather_unit === 'c' ? 'f' : 'c');
  else if (what === 'month') { monthShift = +v ? monthShift + +v : 0; renderWidgets(); }
  else if (what === 'holidays') { showingHolidays = true; renderWidgets(); }
  else if (what === 'holidays-close') { showingHolidays = false; renderWidgets(); }
  else if (what === 'day-add') { addingDay = true; renderWidgets(); $('dayname').focus(); }
  else if (what === 'day-cancel') { addingDay = false; renderWidgets(); }
  else if (what === 'day-save') saveDay();
  else if (what === 'day-remove') saveSetting('my_days', myDays().map((d) => d.entry).filter((e) => e !== v).join(';'));
  else if (what === 'holidays-on') saveSetting('holiday_country', countryGuess());
  else if (what === 'holidays-set') saveSetting('holiday_country', $('country').value);
  else if (what === 'source') { if (!picked.delete(v)) picked.add(v); renderWidgets(); }
  else if (what === 'news-choose') { choosingNews = true; picked = null; renderWidgets(); }
  else if (what === 'news-cancel') { choosingNews = false; picked = null; renderWidgets(); }
  else if (what === 'news-save') {
    const list = W.sources.map((s) => s.id).filter((id) => picked.has(id)).join(',');
    choosingNews = false; picked = null;
    saveSetting('news_sources', list);
  }
});
// A picture that will not load gives way to the letter.
$('widgets').addEventListener('error', (e) => { if (e.target.matches && e.target.matches('img.thumb')) e.target.outerHTML = letterTile(e.target.dataset.s || ''); }, true);
$('widgets').addEventListener('change', (e) => { if (e.target.id === 'country') saveSetting('holiday_country', e.target.value); });
$('widgets').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.id === 'city') findPlaces(); else if (e.key === 'Enter' && e.target.id === 'dayname') saveDay(); });

loadWidgets();
askWidgets();
setInterval(askWidgets, 60000);
document.addEventListener('visibilitychange', askWidgets);
