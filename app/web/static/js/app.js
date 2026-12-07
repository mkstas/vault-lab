(function () {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  const themeForm = document.getElementById("theme-form");
  const themeToggle = document.getElementById("theme-toggle");
  if (themeForm && themeToggle) {
    themeForm.addEventListener("submit", function (event) {
      event.preventDefault();
      const current =
        document.documentElement.getAttribute("data-theme") || "light";
      const nextTheme = current === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", nextTheme);
      document.cookie = `theme=${nextTheme}; path=/; max-age=${365 * 24 * 3600}; SameSite=Lax`;
      themeToggle.textContent =
        nextTheme === "dark" ? "Светлая тема" : "Тёмная тема";
      const hiddenThemeInput = themeForm.querySelector('input[name="theme"]');
      if (hiddenThemeInput) {
        hiddenThemeInput.value = nextTheme === "dark" ? "light" : "dark";
      }
      fetch("/web/theme", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "X-CSRF-Token": getCsrfToken(),
        },
        body: `theme=${encodeURIComponent(nextTheme)}`,
      }).catch(function () {});
    });
  }

  const searchInput = document.getElementById("user-search");
  const tableContainer = document.getElementById("users-table-container");
  const totalEl = document.getElementById("users-total-count");
  if (searchInput && tableContainer) {
    let timer = null;
    searchInput.addEventListener("input", function () {
      clearTimeout(timer);
      const q = searchInput.value.trim();
      timer = setTimeout(async function () {
        try {
          const url = `/web/admin/users?q=${encodeURIComponent(q)}&partial=1`;
          const resp = await fetch(url, {
            headers: { "X-Requested-With": "fetch" },
          });
          if (!resp.ok) return;
          const data = await resp.json();
          if (typeof data.html === "string") {
            tableContainer.innerHTML = data.html;
          }
          if (totalEl && typeof data.total === "number") {
            totalEl.textContent = String(data.total);
          }
        } catch (_err) {}
      }, 300);
    });
  }

  const statsRoot = document.getElementById("admin-stats");
  if (statsRoot) {
    setInterval(async function () {
      try {
        const resp = await fetch("/web/admin/stats");
        if (!resp.ok) return;
        const data = await resp.json();
        for (const [key, val] of Object.entries(data)) {
          const node = statsRoot.querySelector(`[data-stat="${key}"]`);
          if (node && (typeof val === "number" || typeof val === "string")) {
            node.textContent = String(val);
          }
        }
      } catch (_err) {}
    }, 30000);
  }
})();
