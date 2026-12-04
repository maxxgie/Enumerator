
(() => {
  const doc = document;
  doc.querySelectorAll("[data-subtab]").forEach(btn => {
    btn.addEventListener("click", () => {
      const page = btn.closest("[data-subtabs]");
      page.querySelectorAll("[data-subtab]").forEach(b => b.classList.toggle("active", b === btn));
      page.querySelectorAll(".subtab-body").forEach(body => { body.hidden = body.dataset.body !== btn.dataset.subtab; });
    });
  });

  const toggle = doc.getElementById("theme-toggle");
  if (toggle) toggle.addEventListener("click", () => {
    const next = doc.body.dataset.theme === "dark" ? "light" : "dark";
    doc.body.dataset.theme = next;
    try { localStorage.setItem("mock-theme", next); } catch (e) {}
  });
  try { const saved = localStorage.getItem("mock-theme"); if (saved) doc.body.dataset.theme = saved; } catch (e) {}

  doc.querySelectorAll("[data-filter]").forEach(input => {
    input.addEventListener("input", () => {
      const table = doc.getElementById(input.dataset.filter);
      if (!table) return;
      const needle = input.value.toLowerCase();
      table.querySelectorAll("tbody tr").forEach(tr => {
        tr.hidden = needle !== "" && !tr.textContent.toLowerCase().includes(needle);
      });
      const count = table.closest(".subtab-inner")?.querySelector("[data-count]");
      if (count) {
        const shown = Array.from(table.querySelectorAll("tbody tr")).filter(tr => !tr.hidden).length;
        count.textContent = shown + " of " + table.querySelectorAll("tbody tr").length + " rows";
      }
    });
  });

  doc.querySelectorAll("table[data-rows]").forEach(table => {
    table.querySelectorAll("tbody tr").forEach(tr => {
      tr.addEventListener("click", () => {
        table.querySelectorAll("tr.selected").forEach(x => x.classList.remove("selected"));
        tr.classList.add("selected");
        const head = Array.from(table.querySelectorAll("thead th")).map(th => th.textContent.trim());
        const body = doc.getElementById("detail-body");
        if (!body) return;
        body.innerHTML = '<div class="kv">' + Array.from(tr.children).map((td, i) =>
          `<div>${head[i] || ""}</div><div>${td.innerHTML}</div>`).join("") + "</div>";
      });
    });
  });
})();
