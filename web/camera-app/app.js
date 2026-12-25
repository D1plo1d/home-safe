// The camera's app: what it sees now, and what it has seen. One line of time passes under a
// needle: drag it to go back, let go and it plays from there, and at its end it is live again.

const $ = (id) => document.getElementById(id);
const { encode, decode } = proto, { KEY, FOLLOWS, JPEG } = film;
const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR;

// ---- The device ----

const waiting = new Map();
let asked = 0;
const send = (what) => new Promise((resolve, reject) => {
  const id = ++asked;
  waiting.set(id, { resolve, reject });
  parent.postMessage({ homeSecure: 1, id, ...what }, "*");
});
/** Asks the camera something: `ask({ state: {} })` gives what is in its answer. */
async function ask(what) {
  const bytes = encode(says.Request, what), request = new Uint8Array(bytes.length + 1);
  request[0] = 0x60;
  request.set(bytes, 1);
  const answer = await send({ request });
  if (answer[0] !== 0) throw new Error("The camera did not understand that. It may need an update.");
  const { state, piece, refused } = decode(says.Answer, answer.subarray(1));
  if (refused === says.Refusal.NOT_THE_OWNER) throw new Error("Only the owner can change that.");
  if (refused !== undefined) throw new Error("That recording is gone.");
  return state ?? piece;
}
addEventListener("message", ({ source, data }) => {
  if (source !== parent || data?.homeSecure !== 1) return;
  if (data.name) $("name").textContent = document.title = data.name;
  const one = waiting.get(data.id);
  if (one) {
    waiting.delete(data.id);
    if (data.error) one.reject(new Error(data.error)); else one.resolve(new Uint8Array(data.response));
  }
  // 'M': the camera has something new to say.
  if (data.event && new Uint8Array(data.event)[0] === 77) look();
});

// ---- What there is ----

let state = null, films = [], since = 0;
/** The time at the camera, in its own words. */
const now = () => (state.now || Date.now() - since) + (performance.now() - since);
const end = (one) => (one.number === state.recording ? Math.max(one.from, now() - 1500) : one.from + one.lasts);

let looking = null, again = false;
async function look() {
  if (looking) { again = true; return looking; }
  looking = (async () => {
    do {
      again = false;
      try {
        state = await ask({ state: {} });
        since = performance.now();
        if (!state.now) state.now = Date.now();
        place();
        show();
      } catch (error) { tell(error.message); }
    } while (again);
  })();
  await looking;
  looking = null;
}

/** Puts the recordings on the line. Some are from before the camera knew the date: they go
    right before what came after them. */
function place() {
  let next = state.now;
  films = state.films.toReversed().map((one) => {
    const from = one.began || next - one.lasts - 1000;
    next = from;
    return { ...one, from, guessed: !one.began };
  }).sort((a, b) => a.from - b.from);
}

/** The recording that has this moment, or the first after it. */
const filmAt = (moment) => films.find((one) => end(one) > moment);

const tell = (words) => { $("says").textContent = words; };
const note = (words = "") => { $("note").textContent = words; };

// ---- Showing it ----

// Where the needle is: `null` is now. And what is going on there.
let at = null, playing = true, stop = () => {}, going = 0, span = HOUR;

const clock = (moment, more = {}) => new Date(moment).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", ...more });
const dayOf = (moment) => new Date(moment).setHours(0, 0, 0, 0);
const dayName = (day) => {
  const ago = Math.round((dayOf(now()) - day) / DAY);
  return ago === 0 ? "Today" : ago === 1 ? "Yesterday" : new Date(day).toLocaleDateString([], ago < 7 ? { weekday: "long" } : { day: "numeric", month: "short" });
};

const PLAY = '<path d="M8 5.5v13l10.5-6.5z" fill="currentColor" stroke-width="1.2"/>', PAUSE = '<path d="M9 6v12M15 6v12" stroke-width="2.4"/>';

/** What is around the picture. */
function show() {
  const { Eye, Card } = says, { off, liveOnly } = state.settings, any = films.length > 0;
  const live = at === null;
  $("replay").hidden = !any;
  $("when").hidden = live && state.eye !== Eye.WORKS;
  $("when").firstChild.hidden = !live;
  $("when").lastChild.textContent = live ? "Live" : `${dayOf(at) === dayOf(now()) ? "" : `${dayName(dayOf(at))}, `}${clock(at, { second: "2-digit" })}`;
  $("play").innerHTML = `<svg viewBox="0 0 24 24">${playing ? PAUSE : PLAY}</svg>`;
  $("play").ariaLabel = playing ? "Pause" : "Play";
  if (live) {
    if (state.eye === Eye.WORKS) { if (!stopped) watch(); }
    else {
      still();
      const { width, height } = $("picture");
      $("picture").getContext("2d").clearRect(0, 0, width, height);
      tell({ [Eye.OFF]: "The camera is off.", [Eye.NONE]: "No camera is plugged in.", [Eye.BEGINS]: "The camera is starting…", [Eye.FAILS]: state.trouble || "This camera does not work here." }[state.eye] ?? "One moment…");
    }
  }
  note(state.card === Card.LOST ? "The card has failed or was taken out. Put one in and start the camera again to record."
    : off ? "" : liveOnly ? "Nothing is being recorded." : state.card === Card.NO_CARD ? "Put an SD card in and start the camera again to record." : "");
  if (any) { days(); draw(); }
}

function days() {
  const first = dayOf(films[0].from), today = dayOf(now()), here = dayOf(at ?? now()), all = [];
  for (let day = today; day >= first; day = dayOf(day - DAY / 2)) if (films.some((one) => one.from < day + DAY && end(one) > day)) all.push(day);
  const chips = [`<button class="chip" data-day="" aria-pressed="${at === null}">Live</button>`, ...all.map((day) => `<button class="chip" data-day="${day}" aria-pressed="${at !== null && day === here}">${dayName(day)}</button>`)].join("");
  if ($("days").dataset.are !== chips) { $("days").dataset.are = chips; $("days").innerHTML = chips; }
}

let stopped = null;
function still() { stopped?.(); stopped = null; }
/** What the camera sees now. */
function watch() {
  halt();
  at = null;
  playing = true;
  tell("");
  still();
  stopped = film.live($("picture"), tell);
}

/** Ends whatever is played from the card. */
function halt() { going += 1; stop(); stop = () => {}; }

/** The frames of a recording from a moment on, as they come from the card. */
async function* read(one, moment, over) {
  let next = { film: one.number, at: 0, ms: Math.max(0, Math.round(moment - one.from)) }, rest = new Uint8Array(0);
  while (!over()) {
    const piece = await ask({ read: next });
    const all = new Uint8Array(rest.length + piece.bytes.length);
    all.set(rest);
    all.set(piece.bytes, rest.length);
    const view = new DataView(all.buffer);
    // It begins with eight bytes that say what it is.
    let from = piece.at === 0 && !rest.length ? 8 : 0;
    while (from + 9 <= all.length) {
      const kind = all[from], length = view.getUint32(from + 1), ms = view.getUint32(from + 5);
      if (!length || kind > FOLLOWS) return;
      if (from + 9 + length > all.length) break;
      yield { kind, ms, moment: one.from + ms, bytes: all.slice(from + 9, from + 9 + length) };
      from += 9 + length;
    }
    rest = all.slice(from);
    next = { film: one.number, at: piece.at + piece.bytes.length };
    if (piece.over) {
      if (one.number !== state.recording) return;
      // It is still being recorded.
      await pause(500);
    }
  }
}
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

/** Shows the moment under the needle, and goes on from there if it plays. */
async function from(moment) {
  halt();
  still();
  const mine = going, over = () => mine !== going, one = filmAt(moment);
  if (!one) return watch();
  // Between two recordings there is nothing: on to the next.
  at = Math.max(moment, one.from);
  show();
  const screen = new film.Screen($("picture"), () => { if (!over()) tell("This part of the recording is damaged."); });
  stop = () => screen.close();
  let zero = null, count = 0, shown = 0;
  // Some seconds are fetched ahead, so that it does not stutter.
  const ready = [], room = 90;
  let done = false, wake = () => {}, failed = null;
  (async () => {
    try {
      for await (const frame of read(one, at, over)) {
        ready.push(frame);
        wake();
        while (ready.length > room && !over()) await pause(50);
      }
    } catch (error) { failed = error; }
    done = true;
    wake();
  })();
  try {
    while (!over()) {
      const frame = ready.shift();
      if (!frame) {
        if (failed) throw failed;
        if (done) break;
        await Promise.race([new Promise((r) => { wake = r; }), pause(1000)]);
        continue;
      }
      count += 1;
      // Those before the moment are only needed by the ones after them.
      screen.quiet = frame.moment < moment - 20 && !!ready.length;
      if (!screen.quiet && shown) {
        while (!playing && !over()) { zero = null; await pause(60); }
        // Each is shown as long after the last as it was taken after it.
        zero ??= performance.now() - at;
        const wait = zero + frame.moment - performance.now();
        // It could not keep up: it does not hurry after.
        if (wait < -500) zero -= wait;
        if (wait > 2) await pause(wait);
        if (over()) return;
      }
      const drawn = screen.show(frame.bytes, frame.kind, count);
      if (screen.quiet) continue;
      // The first is waited for; from then on the decoder may be a few behind.
      if (!shown) { await Promise.race([drawn, pause(3000)]); tell(""); }
      shown += 1;
      if (over()) return;
      at = frame.moment;
      if (shown % 5 === 1) show();
    }
  } catch (error) {
    if (!over()) tell(error.message);
    return;
  }
  if (over()) return;
  // On with the next.
  const next = films.find((other) => other.from > one.from);
  if (next) from(next.from); else watch();
}

// ---- The line of time ----

const line = $("time"), pen = line.getContext("2d");
const colour = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
function draw() {
  const wide = line.clientWidth, high = line.clientHeight, sharp = devicePixelRatio || 1;
  if (!wide) return;
  if (line.width !== Math.round(wide * sharp)) Object.assign(line, { width: Math.round(wide * sharp), height: Math.round(high * sharp) });
  pen.setTransform(sharp, 0, 0, sharp, 0, 0);
  pen.clearRect(0, 0, wide, high);
  const middle = at ?? now(), left = middle - span / 2, x = (moment) => ((moment - left) / span) * wide;
  const top = 34, tall = 26;
  pen.fillStyle = colour("--line");
  pen.beginPath(); pen.roundRect(-20, top, wide + 40, tall, 0); pen.globalAlpha = .45; pen.fill(); pen.globalAlpha = 1;
  for (const one of films) {
    const a = x(one.from), b = x(end(one));
    if (b < -5 || a > wide + 5) continue;
    pen.fillStyle = colour("--accent");
    pen.globalAlpha = one.guessed ? .4 : .85;
    // Those that follow each other are one, to look at.
    pen.fillRect(a - .5, top, Math.max(2, b - a + 1), tall);
  }
  pen.globalAlpha = 1;
  // Times as far apart as there is room for.
  const step = [MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR].find((s) => (s / span) * wide > 74) ?? DAY;
  pen.font = `500 12.5px ${getComputedStyle(document.body).fontFamily}`;
  pen.textAlign = "center";
  const midnight = dayOf(left);
  for (let t = midnight + Math.floor((left - midnight) / step) * step; t < left + span + step; t += step) {
    pen.fillStyle = colour("--muted");
    pen.fillText(clock(t), x(t), 22);
    pen.globalAlpha = .5;
    pen.fillRect(x(t) - .5, top - 6, 1, 4);
    pen.globalAlpha = 1;
  }
  const at_ = wide / 2;
  pen.fillStyle = colour("--ink");
  pen.beginPath(); pen.roundRect(at_ - 1.25, top - 7, 2.5, tall + 14, 1.25); pen.fill();
  line.ariaValueText = at === null ? "Live" : $("when").textContent;
}

// Dragged by a finger, spread by two, or turned by a wheel.
const fingers = new Map();
let pulled = null, peek = 0;
const clamp = (moment) => Math.max(films[0]?.from ?? now(), Math.min(now(), moment));
line.addEventListener("pointerdown", (e) => {
  line.setPointerCapture(e.pointerId);
  fingers.set(e.pointerId, e.clientX);
  line.classList.add("held");
  pulled ??= { at: at ?? now(), moved: 0 };
  if (fingers.size === 1) { halt(); still(); }
});
line.addEventListener("pointermove", (e) => {
  if (!fingers.has(e.pointerId) || !pulled) return;
  const before = fingers.get(e.pointerId), others = [...fingers].filter(([id]) => id !== e.pointerId).map(([, x]) => x);
  fingers.set(e.pointerId, e.clientX);
  if (others.length) {
    const was = Math.abs(before - others[0]), is = Math.abs(e.clientX - others[0]);
    if (was > 20 && is > 20) span = Math.max(5 * MINUTE, Math.min(DAY, span * was / is));
  } else {
    pulled.moved += Math.abs(e.clientX - before);
    pulled.at = clamp(pulled.at - (e.clientX - before) / line.clientWidth * span);
    at = pulled.at;
  }
  show();
  glance();
});
/** While it is dragged: the nearest picture that can be shown by itself. */
async function glance() {
  if (peek || at === null) return;
  peek = 1;
  const mine = going, wanted = at, one = filmAt(wanted);
  try {
    if (one) for await (const frame of read(one, wanted, () => mine !== going || !pulled)) {
      const screen = new film.Screen($("picture"));
      await Promise.race([screen.show(frame.bytes, frame.kind, 1).then(() => screen.decoder?.flush()), pause(500)]).catch(() => {});
      screen.close();
      tell("");
      break;
    }
  } catch { /* The next one may do. */ }
  peek = 0;
  if (pulled && at !== wanted && mine === going) glance();
}
const let_go = (e) => {
  if (!fingers.delete(e.pointerId) || fingers.size) return;
  line.classList.remove("held");
  const { at: to, moved } = pulled;
  pulled = null;
  // A tap goes where it was.
  if (moved < 5) return go((at ?? now()) + ((e.clientX - line.getBoundingClientRect().left) / line.clientWidth - .5) * span);
  go(to);
};
line.addEventListener("pointerup", let_go);
line.addEventListener("pointercancel", let_go);
line.addEventListener("wheel", (e) => { e.preventDefault(); if (e.ctrlKey || Math.abs(e.deltaY) > Math.abs(e.deltaX)) span = Math.max(5 * MINUTE, Math.min(DAY, span * Math.exp(e.deltaY / 400))); else go((at ?? now()) + e.deltaX / line.clientWidth * span); draw(); }, { passive: false });
line.addEventListener("keydown", (e) => {
  const step = { ArrowLeft: -10_000, ArrowRight: 10_000, PageUp: -HOUR, PageDown: HOUR }[e.key];
  if (step) { e.preventDefault(); go((at ?? now()) + step); }
  if (e.key === "+" || e.key === "-") { span = Math.max(5 * MINUTE, Math.min(DAY, span * (e.key === "+" ? .5 : 2))); draw(); }
});
new ResizeObserver(() => { if (state && films.length) draw(); }).observe(line);

/** Goes to a moment. Close to now is now. */
function go(moment) {
  if (moment > now() - 2500) { watch(); show(); return; }
  playing = true;
  from(clamp(moment));
}

$("days").addEventListener("click", ({ target }) => {
  const day = target.closest("[data-day]")?.dataset.day;
  if (day === undefined) return;
  if (day === "") { watch(); return show(); }
  // The same time on that day, if there is something then.
  const time = (at ?? now()) - dayOf(at ?? now()), one = filmAt(Number(day)), moment = Number(day) + time;
  const there = films.some((f) => f.from <= moment && end(f) > moment);
  go(there && moment < now() - 5000 ? moment : one.from > Number(day) ? one.from : Number(day));
});
$("back").addEventListener("click", () => go((at ?? now()) - 10_000));
$("play").addEventListener("click", () => {
  if (at === null) {
    // What was just to be seen.
    playing = false;
    from(clamp(now() - 1600));
  } else playing = !playing;
  show();
});
$("wide").addEventListener("click", () => (document.fullscreenElement ? document.exitFullscreen() : $("stage").requestFullscreen?.()));
$("wide").hidden = !document.fullscreenEnabled;

// ---- Sheets ----

const sheet = $("sheet"), CLOSE = '<button class="icon" data-close aria-label="Close"><svg viewBox="0 0 24 24"><path d="m7 7 10 10M17 7 7 17"/></svg></button>';
sheet.addEventListener("click", (e) => { if (e.target === sheet || e.target.closest("[data-close]")) sheet.close(); });
const size = (bytes) => (bytes < 1e9 ? `${Math.max(1, Math.round(bytes / 1e6))} MB` : `${(bytes / 1e9).toFixed(1)} GB`);

let sure = false;
function settings() {
  const { off, liveOnly, days } = state.settings, may = state.owner ? "" : "disabled", bytes = films.reduce((sum, one) => sum + one.bytes, 0);
  const long = films.reduce((sum, one) => sum + one.lasts, 0), hours = long / HOUR;
  const words = hours < 1 ? `${Math.max(1, Math.round(long / MINUTE))} min` : hours < 48 ? `${Math.round(hours)} hours` : `${Math.round(hours / 24)} days`;
  sheet.innerHTML = `<header><h2>Settings</h2>${CLOSE}</header>
    <div class="group"><label><span>Camera</span><input type="checkbox" id="on" ${off ? "" : "checked"} ${may}></label>
      <label><span>Record<small>${state.card === says.Card.GOOD ? "All the time, to the card" : "Needs an SD card"}</small></span><input type="checkbox" id="records" ${liveOnly ? "" : "checked"} ${may}></label></div>
    <div class="group"><label><span>Keep recordings</span><select id="days-kept" ${may}>${[[0, "Until the card is full"], [1, "1 day"], [3, "3 days"], [7, "1 week"], [30, "30 days"]].map(([n, name]) => `<option value="${n}" ${n === days ? "selected" : ""}>${name}</option>`).join("")}</select></label>
      ${films.length ? `<div><span>On the card<small>${words}, ${size(bytes)}</small></span></div><button class="danger" id="forget" ${may}>${sure ? "Yes, delete every recording" : "Delete all recordings"}</button>` : ""}</div>
    <p>${state.owner ? "When the card is full, the oldest makes way for the newest. Only this camera can read what is on it." : "Only the owner can change these."}</p>`;
  if (!sheet.open) sheet.showModal();
}
$("gear").addEventListener("click", () => { sure = false; if (state) settings(); });
async function change(what) {
  try {
    await ask(what);
    await look();
  } catch (error) { note(error.message); }
  if (sheet.open) settings();
}
sheet.addEventListener("change", () => {
  if (!$("on")) return;
  if (!$("on").checked) { halt(); at = null; }
  change({ set: { off: !$("on").checked, liveOnly: !$("records").checked, days: Number($("days-kept").value) } });
});
sheet.addEventListener("click", ({ target }) => {
  if (target.id === "forget") {
    if (!sure) { sure = true; return settings(); }
    sure = false;
    halt();
    at = null;
    still();
    change({ forgetAll: {} });
  }
  const long = Number(target.closest("[data-save]")?.dataset.save);
  if (long) save(long);
});

/** A video of what comes next from the needle on; live, of what was just to be seen. */
$("save").addEventListener("click", () => {
  if (at !== null) playing = false;
  show();
  const what = at === null ? "The last" : `From ${clock(at, { second: "2-digit" })}`;
  sheet.innerHTML = `<header><h2>Save a video</h2>${CLOSE}</header><div class="group">${[[30, "30 seconds"], [60, at === null ? "minute" : "1 minute"], [300, "5 minutes"]].map(([s, name]) => `<button data-save="${s * 1000}">${what}${at === null ? " " : ", "}${name}</button>`).join("")}</div>`;
  sheet.showModal();
});
async function save(long) {
  const begins = Math.max(films[0].from, at ?? now() - 1500 - long), ends = begins + long, all = [];
  const says_ = (words) => { sheet.innerHTML = `<header><h2>Save a video</h2>${CLOSE}</header><p>${words}</p>`; };
  says_("Getting it…");
  try {
    let one = filmAt(begins);
    // One video has pictures of one kind and size: it ends where the recording does, unless
    // the next goes on without a break.
    while (one && one.from < ends) {
      for await (const frame of read(one, Math.max(begins, one.from), () => !sheet.open)) {
        if (frame.moment > ends) break;
        all.push({ ...frame, ms: frame.moment - (all[0]?.moment ?? frame.moment) });
        if (all.length % 30 === 0) says_(`Getting it · ${Math.min(99, Math.round(100 * (frame.moment - begins) / long))}%`);
      }
      if (!sheet.open) return;
      const next = films.find((other) => other.from > one.from);
      one = next && next.from - end(one) < 2000 ? next : null;
    }
    if (!all.length) throw new Error("There is nothing recorded there.");
    says_("Making the video…");
    const kinds = all.filter(({ kind }) => (kind === JPEG) === (all[0].kind === JPEG));
    const video = film.mp4(all[0].kind === JPEG ? await film.encoded(kinds) : kinds);
    const when = new Date(begins), two = (n) => String(n).padStart(2, "0"), date = [when.getFullYear(), two(when.getMonth() + 1), two(when.getDate())].join("-");
    // A phone hands files on only when asked for by a touch.
    sheet.innerHTML = `<header><h2>Save a video</h2>${CLOSE}</header><div class="group"><button id="hand">Save it<span>${size(video.length)}</span></button></div>`;
    await new Promise((resolve) => { $("hand").onclick = resolve; sheet.addEventListener("close", resolve, { once: true }); });
    if (!sheet.open) return;
    await send({ picture: video, name: `${$("name").textContent} ${date} ${[when.getHours(), when.getMinutes(), when.getSeconds()].map(two).join("-")}`, how: "save" });
    sheet.close();
  } catch (error) { says_(error.message); }
}

// Time goes on.
setInterval(() => { if (state && at === null && !pulled && films.length) draw(); }, 1000);
setInterval(look, 30_000);
look();
