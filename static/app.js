(() => {
  const storageKey = "local-triage-theme";

  function preferredTheme() {
    const stored = window.localStorage.getItem(storageKey);
    return stored === "black" ? "black" : "light";
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const label = document.getElementById("themeLabel");
    const toggle = document.getElementById("themeToggle");
    if (label) {
      label.textContent = theme === "black" ? "Black" : "Light";
    }
    if (toggle) {
      toggle.setAttribute("aria-pressed", theme === "black" ? "true" : "false");
    }
  }

  applyTheme(preferredTheme());

  document.addEventListener("DOMContentLoaded", () => {
    const input = document.getElementById("fileInput");
    const fileName = document.getElementById("fileName");
    const toggle = document.getElementById("themeToggle");

    if (input && fileName) {
      input.addEventListener("change", () => {
        fileName.textContent = input.files && input.files[0] ? input.files[0].name : "No file selected";
      });
    }

    if (toggle) {
      toggle.addEventListener("click", () => {
        const nextTheme = document.documentElement.dataset.theme === "black" ? "light" : "black";
        window.localStorage.setItem(storageKey, nextTheme);
        applyTheme(nextTheme);
      });
    }

    document.querySelectorAll("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", (event) => {
        const message = form.getAttribute("data-confirm");
        if (message && !window.confirm(message)) {
          event.preventDefault();
        }
      });
    });
  });
})();
