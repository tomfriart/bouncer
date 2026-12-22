// Parts the settings pages share: a form that counts its changes for the save
// bar, and the inputs that go in it.
import { el, toast, asTyped, reload } from "./lib.js";

// A settings form. Each field has a key, a group (changes are counted per group:
// a level and the counts it sets are one change) and its first value; the save
// bar shows while any differs. onSave gets the changed keys; when it ends
// without throwing, the page is drawn again from what bouncer saved.
export function settingsForm(onSave) {
  const fields = [];
  const id = "sf" + Math.random().toString(36).slice(2, 8);
  const count = el("span", { class: "small", style: "font-weight: 600" });
  const save = el("button", { type: "submit", form: id, class: "btn s", style: "background: var(--bg); color: var(--tx); border-color: var(--bg)" }, "Save");
  const bar = el("div", { role: "status", class: "row savebar", style: "position: sticky; align-self: flex-end; gap: 12px; background: var(--tx); color: var(--bg); border-radius: 12px; padding: 8px 8px 8px 16px; box-shadow: 0 8px 24px rgba(0,0,0,.25); flex-wrap: nowrap; display: none" },
    count, el("button", { type: "button", class: "btn s", style: "background: transparent; color: var(--bg); border-color: var(--tx2)", onclick: () => f.undo() }, "Undo"), save);
  let busy = false;
  const form = el("form", { id, class: "col", style: "gap: 16px; flex: 1; min-width: 0", onsubmit: async (e) => {
    e.preventDefault();
    if (busy) return;
    const keys = f.changedKeys();
    if (!keys.length) return;
    busy = true; save.disabled = true;
    try {
      if (await onSave(new Set(keys)) !== false) { f.rebase(); reload(); }
    } catch (err) { toast(err.message, true); }
    busy = false; save.disabled = false;
  } });
  const update = () => {
    const n = f.groups();
    bar.style.display = n ? "flex" : "none";
    bar.classList.toggle("on", n > 0);
    count.textContent = n === 1 ? "1 change not saved" : n + " changes not saved";
  };
  form.addEventListener("input", update);
  form.addEventListener("change", update);
  const f = {
    form, bar, update,
    // field registers a value to watch; get and set work on strings
    field(key, get, set, group) {
      const x = { key, get, set, group: group || key, init: get() };
      fields.push(x);
      return x;
    },
    changed: (key) => fields.some((x) => x.key === key && x.get() !== x.init),
    changedKeys: () => [...new Set(fields.filter((x) => x.get() !== x.init).map((x) => x.key))],
    groups: () => new Set(fields.filter((x) => x.get() !== x.init).map((x) => x.group)).size,
    undo() { for (const x of fields) x.set(x.init); form.dispatchEvent(new Event("change", { bubbles: true })); update(); },
    rebase() { for (const x of fields) x.init = x.get(); update(); },
    dirty: () => f.groups() > 0,
  };
  return f;
}

// a segmented control that keeps its value: get() and set(v); picking fires an input event
export function segIn(label, opts, cur, onPick) {
  let val = cur;
  const box = el("div", { class: "seg", role: "radiogroup", "aria-label": label });
  const draw = () => {
    for (const b of box.children) {
      const on = b.dataset.v === val;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on);
    }
  };
  for (const [v, l] of opts) {
    box.append(el("button", { type: "button", role: "radio", "data-v": v, onclick: () => {
      if (val === v) return;
      box.set(v);
      if (onPick) onPick(v);
      box.dispatchEvent(new Event("input", { bubbles: true }));
    } }, l));
  }
  box.get = () => val;
  box.set = (v) => { val = v; draw(); };
  draw();
  return box;
}

export const numIn = (value, label, min, max, more) => el("input", { class: "in n", type: "number", inputmode: "numeric", value, min, max, required: true, "aria-label": label, ...more });

// a list, one entry per line
export function listIn(f, key, label, values, hint, more) {
  const ta = el("textarea", { class: "in ta", rows: more?.rows || 6, ...asTyped, autocomplete: "off", placeholder: more?.placeholder }, (values || []).join("\n"));
  const fld = f.field(key, () => ta.value.trim(), (v) => { ta.value = v; });
  return { ta, fld, box: el("label", { class: "f" }, label, ta, hint ? el("span", { class: "small muted", style: "font-weight: 400" }, hint) : null) };
}
// lines reads a list back: entries keep their spaces when keep is set (exploit strings like ";cat ")
export const lines = (ta, keep) => ta.value.split("\n").filter((x) => x.trim()).map((x) => keep ? x : x.trim());

export const check = (label, on, more) => {
  const cb = el("input", { type: "checkbox", checked: on, style: "width: 18px; height: 18px; accent-color: var(--ac); flex: none", ...more });
  return { cb, box: el("label", { class: "row small check", style: "gap: 8px; flex-wrap: nowrap" }, cb, label) };
};

// a row of a card: a name and a line under it on the left, a control on the right
export const line = (name, hint, ctl) => el("div", { class: "li" },
  el("div", { class: "col", style: "gap: 2px; flex: 1 1 220px" }, el("b", {}, name), hint ? el("span", { class: "small muted" }, hint) : null), ctl);

// the card heading with a line under it, as in the mockups
export function head(id, title, sub, extra) {
  return el("div", { class: "hd" }, el("div", { class: "col", style: "gap: 2px" }, el("h2", { id }, title), sub ? el("span", { class: "small muted" }, sub) : null), extra);
}

// stack makes a table that on a phone turns into blocks, each value under the name of its column. The
// roles keep it a table for screen readers, also when its rows aren't laid out as rows.
export function stack(table) {
  const names = [...table.querySelectorAll("th")].map((x) => x.textContent);
  table.classList.add("stack");
  for (const [sel, role] of [["thead, tbody", "rowgroup"], ["tr", "row"], ["th", "columnheader"], ["td", "cell"]]) for (const x of table.querySelectorAll(sel)) x.setAttribute("role", role);
  table.setAttribute("role", "table");
  for (const tr of table.tBodies[0].rows) [...tr.cells].forEach((td, i) => { td.dataset.label ??= names[i]; });
  return table;
}

export const modeOpts = [["enforce", "Enforce"], ["watch", "Watch"], ["off", "Off"]];
export const modeSel = (label, cur) => el("select", { class: "in s", "aria-label": label }, modeOpts.map(([v, l]) => el("option", { value: v, selected: v === cur }, l)));
