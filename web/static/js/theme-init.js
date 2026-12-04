/* Apply the saved colour scheme before the first paint. */
(function () {
    "use strict";
    var stored = null;
    try {
        stored = window.localStorage.getItem("pm.theme");
    } catch (error) {
        stored = null;
    }
    var theme = stored === "dark" || stored === "light"
        ? stored
        : (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-bs-theme", theme);
})();
