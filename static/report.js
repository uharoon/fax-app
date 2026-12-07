(() => {
  "use strict";
  // Show each time in the reader's own time zone, keeping the exact UTC time alongside it.
  const local = new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "long" });
  const utc = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" });
  for (const el of document.querySelectorAll("time[datetime]")) {
    const when = new Date(el.getAttribute("datetime"));
    if (Number.isNaN(when.getTime())) continue;
    el.textContent = local.format(when);
    el.title = `${utc.format(when)} UTC`;
  }
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const note = document.getElementById("tz-note");
  if (note && zone) note.textContent = `Times are shown in the ${zone} time zone.`;

  const button = document.getElementById("print");
  if (button) button.addEventListener("click", () => window.print());
})();
