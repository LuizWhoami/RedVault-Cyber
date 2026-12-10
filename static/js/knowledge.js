(function () {
  "use strict";

  const VAR_KEYS = ["IP", "DOMAIN", "PORT", "URL", "WORDLIST"];

  function currentVarValues() {
    const values = {};
    VAR_KEYS.forEach((key) => {
      const input = document.querySelector(`[data-rv-var="${key}"]`);
      const val = input ? input.value.trim() : "";
      values[key] = val || `{${key}}`;
    });
    return values;
  }

  function applyTemplateVars(templateText, values) {
    let result = templateText;
    VAR_KEYS.forEach((key) => {
      const token = `{${key}}`;
      result = result.split(token).join(values[key]);
    });
    return result;
  }

  function refreshAllCommands() {
    const values = currentVarValues();
    document.querySelectorAll("[data-rv-cmd-text]").forEach((el) => {
      const raw = el.getAttribute("data-rv-raw-cmd") || el.textContent;
      if (!el.getAttribute("data-rv-raw-cmd")) {
        el.setAttribute("data-rv-raw-cmd", raw);
      }
      el.textContent = applyTemplateVars(raw, values);
    });
  }

  function copyText(text, btn) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        const prev = btn.textContent;
        btn.textContent = "Copiado";
        window.setTimeout(() => {
          btn.textContent = prev;
        }, 1200);
      }).catch(() => fallbackCopy(text, btn));
    } else {
      fallbackCopy(text, btn);
    }
  }

  function fallbackCopy(text, btn) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      const prev = btn.textContent;
      btn.textContent = "Copiado";
      window.setTimeout(() => {
        btn.textContent = prev;
      }, 1200);
    } finally {
      document.body.removeChild(ta);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-rv-var]").forEach((input) => {
      input.addEventListener("input", refreshAllCommands);
    });

    document.querySelectorAll("[data-rv-copy-cmd]").forEach((btn) => {
      btn.addEventListener("click", function () {
        const selector = btn.getAttribute("data-rv-copy-cmd");
        const target = selector ? document.querySelector(selector) : null;
        const text = target ? target.textContent : "";
        if (text) {
          copyText(text, btn);
        }
      });
    });

    refreshAllCommands();
  });
})();
