// Applied before first paint so the page never flashes the wrong theme.
(function () {
  "use strict";
  try {
    var saved = localStorage.getItem("pathos-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      document.documentElement.setAttribute("data-theme", "light");
    }
  } catch (e) {
    /* storage blocked: keep the default dark theme */
  }
})();
