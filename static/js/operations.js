(() => {
  const root = document.documentElement;
  const toggle = document.getElementById("theme");
  let theme = "dark";
  try { theme = localStorage.getItem("cybershield-theme") === "light" ? "light" : "dark"; } catch {}
  function apply() {
    root.dataset.theme = theme;
    toggle.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
    toggle.firstChild.textContent = theme === "dark" ? "☀ " : "☾ ";
  }
  apply();
  toggle.addEventListener("click", () => {
    theme = theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("cybershield-theme", theme); } catch {}
    apply();
  });
  for (const form of document.querySelectorAll("form")) {
    form.addEventListener("submit", () => {
      const button = form.querySelector("button[type=submit]");
      if (button) { button.disabled = true; button.textContent = "Analyzing…"; }
    });
  }
  window.addEventListener("pageshow", () => {
    for (const button of document.querySelectorAll("button[type=submit]:disabled")) {
      button.disabled = false;
      button.textContent = button.form.querySelector("[name=method]").value === "sample" ? "Run sample scan →" : "Analyze capture →";
    }
  });
})();