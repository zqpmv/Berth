// Applied before first paint to avoid a theme flash. auto | light | dark.
(function () {
  try {
    var t = localStorage.getItem("cp-theme") || "auto";
    document.documentElement.setAttribute("data-theme", t);
  } catch (e) {}
})();
