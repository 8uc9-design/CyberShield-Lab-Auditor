/* Applies the saved (or system) theme before first paint to avoid a flash. External file: the page CSP forbids inline scripts. */
(function () {
  var t = null;
  try { t = localStorage.getItem("cybershield.theme"); } catch (e) { /* storage disabled */ }
  if (t !== "light" && t !== "dark") t = window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  try { var l = localStorage.getItem("cybershield.lang"); if (l === "ar") { document.documentElement.lang = "ar"; document.documentElement.dir = "rtl"; } } catch (e) { /* ignore */ }
})();
