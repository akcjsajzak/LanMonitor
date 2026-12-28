"use strict";

// Ask before anything that cannot be undone.
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-confirm]");
  if (button && !window.confirm(button.dataset.confirm)) event.preventDefault();
});

// "Select all", and a bulk button that stays off until something is selected.
function syncChecks(form) {
  const boxes = [...form.querySelectorAll("input[name=ids]")];
  const checked = boxes.filter((box) => box.checked).length;
  const all = form.querySelector("[data-check-all]");
  const button = form.querySelector("[data-needs-check]");
  if (all) {
    all.disabled = boxes.length === 0;
    all.checked = boxes.length > 0 && checked === boxes.length;
    all.indeterminate = checked > 0 && checked < boxes.length;
  }
  if (button) {
    button.disabled = checked === 0;
    button.hidden = boxes.length === 0;
  }
}
document.addEventListener("change", (event) => {
  const form = event.target.form;
  if (!form) return;
  if (event.target.matches("[data-check-all]")) {
    for (const box of form.querySelectorAll("input[name=ids]")) box.checked = event.target.checked;
  }
  syncChecks(form);
});
for (const button of document.querySelectorAll("[data-needs-check]")) syncChecks(button.form);

// A background refresh must not wipe a half-typed name...
document.addEventListener("htmx:beforeRequest", (event) => {
  if (event.detail.requestConfig.verb !== "get") return;
  const typing = [...event.target.querySelectorAll("input:not([type=hidden])")].some(
    (input) => input === document.activeElement || input.value !== input.defaultValue,
  );
  if (typing) event.preventDefault();
});
// ...or fold up what you had open.
let open = [];
document.addEventListener("htmx:beforeSwap", () => {
  open = [...document.querySelectorAll("details[id][open]")].map((element) => element.id);
});
document.addEventListener("htmx:afterSwap", () => {
  for (const id of open) document.getElementById(id)?.setAttribute("open", "");
});
