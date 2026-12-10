(function () {
  "use strict";

  const STORAGE_KEY = "redvault_sidebar_collapsed";

  function applySavedSidebarState() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "1" && window.innerWidth > 820) {
        document.body.classList.add("rv-sidebar-collapsed");
      }
    } catch (_) {
      // Ignora restricoes de storage do navegador
    }
  }

  function toggleSidebarCollapse() {
    const isCollapsed = document.body.classList.toggle("rv-sidebar-collapsed");
    try {
      window.localStorage.setItem(STORAGE_KEY, isCollapsed ? "1" : "0");
    } catch (_) {
      // Ignora restricoes de storage do navegador
    }
  }

  function toggleMobileSidebar() {
    document.body.classList.toggle("rv-mobile-nav-open");
  }

  document.addEventListener("DOMContentLoaded", function () {
    applySavedSidebarState();

    const collapseBtn = document.querySelector("[data-rv-toggle-collapse]");
    if (collapseBtn) {
      collapseBtn.addEventListener("click", toggleSidebarCollapse);
    }

    const mobileBtn = document.querySelector("[data-rv-toggle-mobile]");
    if (mobileBtn) {
      mobileBtn.addEventListener("click", toggleMobileSidebar);
    }

    const searchInput = document.querySelector("[data-rv-global-search]");
    if (searchInput) {
      document.addEventListener("keydown", function (event) {
        if (event.key === "/" && document.activeElement !== searchInput && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
          event.preventDefault();
          searchInput.focus();
        }
      });
    }
  });
})();
