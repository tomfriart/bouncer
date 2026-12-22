// Moving between screens: the new one takes the place of the old one in one go, so nothing
// blinks. On the same screen the keyboard, what you typed, what you opened and what you
// pressed stay where they were.

const controls = "a[href], button, input, select, textarea, summary";
const visible = (nodes) => nodes.flatMap((n) => n.nodeType === 1 ? [n, ...n.querySelectorAll(controls)] : []).filter((x) => x.matches(controls) && x.getClientRects().length);
// what a control is called: numbers in its words may have changed
const called = (x) => x.tagName + " " + (x.id || x.getAttribute("href") || x.getAttribute("aria-label") || x.textContent.replace(/\d[\d,.]*/g, "").trim());

// twin finds x, a control of the old nodes, in the new ones
function twin(x, old, now) {
  const same = (nodes) => visible(nodes).filter((y) => called(y) === called(x));
  return same(now)[same(old).indexOf(x)] || null;
}

// what you opened or closed: each such button has a name on its screen in data-keep
const isOpen = (x) => x.tagName === "SUMMARY" ? x.parentElement.open : x.getAttribute("aria-expanded") === "true";
export const opened = (view) => Object.fromEntries([...view.querySelectorAll("[data-keep]")].map((x) => [x.dataset.keep, isOpen(x)]));
export function reopen(view, was) {
  for (const x of view.querySelectorAll("[data-keep]")) {
    if (!(x.dataset.keep in was) || was[x.dataset.keep] === isOpen(x)) continue;
    if (x.tagName === "SUMMARY") x.parentElement.open = was[x.dataset.keep]; else x.click();
  }
}

// what you typed in a form and didn't send yet: its fields have a name in data-typed
function typed(old, view) {
  for (const x of old.querySelectorAll("[data-typed]")) {
    const to = view.querySelector(`[data-typed="${x.dataset.typed}"]`);
    if (!to || to.value === x.value) continue;
    to.value = x.value;
    to.dispatchEvent(new Event(x.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
    try { to.setSelectionRange(x.selectionStart, x.selectionEnd); } catch { /* a date or a list has no caret */ }
  }
}

// around puts the new view around the search box you are typing in: the box itself is never
// touched, or a phone would put its keyboard away
function around(box, twinBox, old, view) {
  for (let a = box, b = twinBox; a !== old; a = a.parentNode, b = b.parentNode) {
    const all = [...b.parentNode.childNodes], i = all.indexOf(b);
    for (const x of [...a.parentNode.childNodes]) if (x !== a) x.remove();
    a.before(...all.slice(0, i));
    a.after(...all.slice(i + 1));
  }
}

// what you pressed last: Safari gives a button no focus. One in a dialog doesn't count, the one that
// opened it does.
let pressed = null;
document.addEventListener("click", (e) => { if (e.isTrusted && !e.target.closest?.("dialog")) pressed = e.target.closest?.(controls) || null; }, true);
const top = (x) => x.getBoundingClientRect().top + scrollY;
const onScreen = (x) => { const r = x.getBoundingClientRect(); return x.getClientRects().length > 0 && r.bottom > 0 && r.top < innerHeight; };

// swap shows view in place of old. near: the same kind of screen, so the control you used may be
// on it too; stay: the same place, so what you typed stays; y: how far down it starts; open: what
// was opened there. It gives back the view that is on screen now.
export function swap(main, old, view, { near, stay, y, open }) {
  const had = old?.contains(document.activeElement) ? document.activeElement : null;
  let held = stay ? (old.contains(pressed) ? pressed : had) : null;
  if (held && !onScreen(held)) held = null;
  const was = held && top(held), box = view.querySelector("[data-search]");
  let now = view;
  pressed = null;
  if (open) reopen(view, open);
  if (stay && had?.matches("[data-search]") && box && had.sent === box.value) {
    around(had, box, old, view);
    now = old;
    held = held === had ? had : null;
  } else {
    main.append(view); // both are there for a moment, so the focus goes from one to the other
    if (stay) typed(old, view);
    const to = near && had ? twin(had, [old], [view]) : null;
    held = held && twin(held, [old], [view]);
    to?.focus({ preventScroll: true });
    if (old && (had || !near) && document.activeElement !== to) main.focus({ preventScroll: true });
    old?.remove();
  }
  const want = Math.max(0, held ? y + top(held) - was : y);
  if (Math.abs(scrollY - want) > 1) scrollTo(0, want);
  return now;
}

// selecting says if you have text selected in box, to copy it: what a timer draws can wait then
export const selecting = (box) => { const s = getSelection(); return !s.isCollapsed && box.contains(s.anchorNode); };

// fill puts new parts in a box; the keyboard stays on the control it was on
export function fill(box, ...parts) {
  const old = [...box.childNodes], had = box.contains(document.activeElement) ? document.activeElement : null;
  if (!had) { box.replaceChildren(...parts); return; }
  box.append(...parts);
  twin(had, old, [...box.childNodes].slice(old.length))?.focus({ preventScroll: true });
  for (const x of old) x.remove();
}
