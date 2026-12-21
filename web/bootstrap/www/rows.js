// A list whose rows are handled the way phones handle them: tap a row to
// open it, press and hold to pick it up and drag it somewhere else, swipe
// it to the left to take it away. "Edit" shows the same as buttons (a red
// minus to take a row away, a handle to drag or to move with the arrow
// keys) for anyone who does not know the gestures or does not use touch.
//
// The list changes in place, with no new screen: rows slide aside for the
// one being moved, and one taken away folds up. What it means is the
// caller's (`moved`, `removed`); it is told after the fact.

const HOLD_MS = 400;
// How far a finger may wander before a press is a scroll or a swipe.
const SLOP = 8;
// A swipe this far shows the Remove button; past half the row, it removes.
const REVEAL = 104;

export function rows(ul, items, { label, detail = null, open, moved, removed }) {
  ul.classList.add("rows");
  ul.replaceChildren(...items.map((item) => row(item)));
  renumber();

  function row(item) {
    const li = document.createElement("li");
    li.innerHTML = `<button class="behind" tabindex="-1">Remove</button>
      <div class="face">
        <button class="minus" type="button"><span aria-hidden="true"></span></button>
        <button class="open" type="button"></button>
        <button class="handle" type="button"><span aria-hidden="true"></span></button>
      </div>`;
    li.item = item;
    const name = label(item);
    li.querySelector(".open").textContent = name;
    // A second line under the name, when there is one to say.
    const more = detail?.(item);
    if (more) {
      const small = document.createElement("small");
      small.textContent = more;
      li.querySelector(".open").append(small);
    }
    li.querySelector(".minus").setAttribute("aria-label", `Remove ${name}`);
    li.querySelector(".handle").setAttribute("aria-label", `Move ${name}. Arrow keys move it up or down.`);
    li.querySelector(".open").addEventListener("click", (event) => {
      if (li.dataset.gesture || ul.classList.contains("editing")) return event.preventDefault();
      if (li.classList.contains("swiped")) return close(li);
      open(item);
    });
    li.querySelector(".behind").addEventListener("click", () => take(li));
    li.querySelector(".minus").addEventListener("click", () => take(li));
    li.querySelector(".handle").addEventListener("keydown", (event) => {
      const by = { ArrowUp: -1, ArrowDown: 1 }[event.key];
      if (!by) return;
      event.preventDefault();
      const from = index(li);
      const to = from + by;
      if (to < 0 || to >= ul.children.length) return;
      ul.insertBefore(li, by < 0 ? ul.children[to] : ul.children[to].nextSibling);
      renumber();
      li.querySelector(".handle").focus();
      moved(from, to);
    });
    gestures(li);
    return li;
  }

  function index(li) { return [...ul.children].indexOf(li); }

  // Tests and links find rows by place.
  function renumber() {
    [...ul.children].forEach((li, i) => {
      li.querySelector(".open").id = `device${i}`;
      li.querySelector(".minus").id = `minus${i}`;
      li.querySelector(".handle").id = `handle${i}`;
    });
  }

  // How far a row is slid open: its end draws back, its start stays.
  function slide(li, px) {
    if (px) li.style.setProperty("--shift", `${px}px`);
    else li.style.removeProperty("--shift");
  }

  function close(li) {
    li.classList.remove("swiped");
    slide(li, 0);
  }

  // Folds the row away, then says so.
  function take(li) {
    const at = index(li);
    if (at < 0) return;
    li.style.height = `${li.offsetHeight}px`;
    li.classList.add("going");
    requestAnimationFrame(() => { li.style.height = "0px"; });
    setTimeout(() => {
      li.remove();
      renumber();
    }, 220);
    removed(li.item, at);
  }

  function gestures(li) {
    const face = li.querySelector(".face");
    let start = null;
    let mode = "";
    let timer = 0;
    let dy = 0;
    let target = 0;

    const reset = () => {
      clearTimeout(timer);
      start = null;
      mode = "";
      // A click that ends a gesture is not a tap.
      setTimeout(() => { delete li.dataset.gesture; }, 0);
    };

    const lift = (event) => {
      mode = "drag";
      li.dataset.gesture = "1";
      [...ul.children].forEach((other) => other !== li && close(other));
      close(li);
      li.classList.add("lifted");
      ul.classList.add("sorting");
      navigator.vibrate?.(8);
      try { face.setPointerCapture(event.pointerId); } catch {}
      target = index(li);
    };

    face.addEventListener("pointerdown", (event) => {
      if (event.button > 0 || start) return;
      start = { x: event.clientX, y: event.clientY, id: event.pointerId };
      mode = "";
      dy = 0;
      // The handle picks the row up at once; anywhere else, holding does.
      if (event.target.closest(".handle")) {
        event.preventDefault();
        lift(event);
      } else if (!ul.classList.contains("editing")) {
        timer = setTimeout(() => lift(event), HOLD_MS);
      }
    });

    face.addEventListener("pointermove", (event) => {
      if (!start || event.pointerId !== start.id) return;
      const dx = event.clientX - start.x;
      dy = event.clientY - start.y;
      if (!mode) {
        if (Math.abs(dy) > SLOP && Math.abs(dy) >= Math.abs(dx)) return reset();
        if (Math.abs(dx) > SLOP && !ul.classList.contains("editing")) {
          clearTimeout(timer);
          mode = "swipe";
          li.classList.add("swiping");
          li.dataset.gesture = "1";
          [...ul.children].forEach((other) => other !== li && close(other));
          try { face.setPointerCapture(event.pointerId); } catch {}
        }
      }
      if (mode === "swipe") {
        const base = li.classList.contains("swiped") ? -REVEAL : 0;
        slide(li, Math.min(0, base + dx));
      }
      if (mode === "drag") drag();
    });

    const drag = () => {
      const all = [...ul.children];
      const from = all.indexOf(li);
      const step = li.offsetHeight + parseFloat(getComputedStyle(ul).rowGap || "0");
      // Not past the ends of the list.
      dy = Math.max(-from * step, Math.min((all.length - 1 - from) * step, dy));
      li.style.transform = `translateY(${dy}px)`;
      target = Math.max(0, Math.min(all.length - 1, from + Math.round(dy / step)));
      all.forEach((other, i) => {
        if (other === li) return;
        const shift = from < target && i > from && i <= target ? -step
          : target < from && i >= target && i < from ? step : 0;
        other.style.transform = shift ? `translateY(${shift}px)` : "";
      });
    };

    const end = (event) => {
      if (!start || event.pointerId !== start.id) return;
      clearTimeout(timer);
      const dx = event.clientX - start.x;
      if (mode === "swipe") {
        li.classList.remove("swiping");
        const base = li.classList.contains("swiped") ? -REVEAL : 0;
        const at = base + dx;
        if (at < -li.offsetWidth / 2) {
          li.classList.add("swiped");
          slide(li, -li.offsetWidth);
          take(li);
        } else if (at < -REVEAL / 2) {
          li.classList.add("swiped");
          slide(li, -REVEAL);
        } else {
          close(li);
        }
      } else if (mode === "drag") {
        const from = index(li);
        const all = [...ul.children];
        // Let it settle into its place, then make that the order.
        const step = li.offsetHeight + parseFloat(getComputedStyle(ul).rowGap || "0");
        li.style.transform = `translateY(${(target - from) * step}px)`;
        li.classList.remove("lifted");
        setTimeout(() => {
          ul.classList.add("still");
          all.forEach((other) => { other.style.transform = ""; });
          if (target !== from) ul.insertBefore(li, target > from ? all[target].nextSibling : all[target]);
          renumber();
          ul.offsetHeight; // the order changes with nothing moving
          ul.classList.remove("still", "sorting");
          if (target !== from) moved(from, target);
        }, 160);
      }
      reset();
    };
    face.addEventListener("pointerup", end);
    face.addEventListener("pointercancel", (event) => {
      if (mode === "drag" || mode === "swipe") return end(event);
      reset();
    });
    // While a row is held, the page does not scroll under the finger.
    face.addEventListener("touchmove", (event) => { if (mode) event.preventDefault(); }, { passive: false });
    face.addEventListener("contextmenu", (event) => { if (mode || start) event.preventDefault(); });
  }

  return {
    edit(on) {
      ul.classList.toggle("editing", on);
      [...ul.children].forEach(close);
    },
  };
}
