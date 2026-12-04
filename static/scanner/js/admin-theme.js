(function () {
  "use strict";

  function enhanceActionDropdown() {
    var select = document.querySelector('#changelist .actions select[name="action"]');
    if (!select) return;
    var firstOption = select.querySelector('option[value=""]');
    if (firstOption) {
      firstOption.textContent = "Choose an action";
    }
  }

  function enhanceClassificationSelect() {
    var wrap = document.querySelector("[data-classification-wrap]");
    if (!wrap) return;
    var select = wrap.querySelector("select");
    if (!select) return;

    function syncStatus() {
      var val = (select.value || "safe").toLowerCase();
      wrap.setAttribute("data-status", val);
    }

    syncStatus();
    select.addEventListener("change", syncStatus);
  }

  function enhanceFileInputs() {
    var fileInputs = document.querySelectorAll('.field-uploaded_file input[type="file"]');
    fileInputs.forEach(function (input) {
      if (input.dataset.pgEnhanced) return;
      input.dataset.pgEnhanced = "1";

      var picker = document.createElement("div");
      picker.className = "pg-admin-file-picker";

      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pg-admin-file-btn";
      btn.innerHTML =
        '<svg viewBox="0 0 24 24" aria-hidden="true">' +
        '<path d="M12 16V4M7 9l5-5 5 5M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>' +
        "</svg><span>Choose file</span>";

      var nameSpan = document.createElement("span");
      nameSpan.className = "pg-admin-file-name";
      nameSpan.textContent = "No file chosen";

      input.classList.add("pg-admin-native-file-input");
      input.parentNode.insertBefore(picker, input);
      picker.appendChild(btn);
      picker.appendChild(nameSpan);
      picker.appendChild(input);

      btn.addEventListener("click", function () {
        input.click();
      });

      input.addEventListener("change", function () {
        if (input.files && input.files.length > 0) {
          nameSpan.textContent = input.files[0].name;
          nameSpan.classList.add("has-file");
        } else {
          nameSpan.textContent = "No file chosen";
          nameSpan.classList.remove("has-file");
        }
      });
    });
  }

  function enhanceSelectors() {
    var selectors = document.querySelectorAll(".selector");
    selectors.forEach(function (selector) {
      if (selector.dataset.pgEnhanced) return;
      selector.dataset.pgEnhanced = "1";

      // Replace filter labels with clean search icon SVGs
      selector.querySelectorAll(".selector-filter label").forEach(function (lbl) {
        lbl.innerHTML =
          '<svg viewBox="0 0 24 24" aria-hidden="true">' +
          '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>' +
          "</svg>";
      });

      // Replace arrow button text with crisp SVGs
      var addBtn = selector.querySelector(".selector-add");
      var removeBtn = selector.querySelector(".selector-remove");
      if (addBtn) {
        addBtn.innerHTML =
          '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
      }
      if (removeBtn) {
        removeBtn.innerHTML =
          '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>';
      }

      // Add subtle shorter helper text inside headers if default Django verbose text is present
      var availHelp = selector.querySelector(".selector-available-title .helptext");
      if (availHelp && availHelp.textContent.indexOf("permissions") !== -1) {
        availHelp.textContent = "Choose permissions, then select the arrow to add them.";
      }
      var chosenHelp = selector.querySelector(".selector-chosen-title .helptext");
      if (chosenHelp && chosenHelp.textContent.indexOf("permissions") !== -1) {
        chosenHelp.textContent = "Select permissions, then use the arrow to remove them.";
      }

      // Empty state overlay inside Chosen box
      var chosenBox = selector.querySelector(".selector-chosen");
      var chosenSelect = chosenBox ? chosenBox.querySelector("select") : null;
      if (chosenBox && chosenSelect) {
        var wrap = document.createElement("div");
        wrap.className = "pg-selector-select-wrap";
        chosenSelect.parentNode.insertBefore(wrap, chosenSelect);
        wrap.appendChild(chosenSelect);

        var emptyState = document.createElement("div");
        emptyState.className = "pg-selector-empty";
        var fieldLabel = selector.closest(".field-permissions")
          ? "No permissions chosen yet"
          : "No items chosen yet";
        emptyState.innerHTML =
          '<span class="pg-selector-empty-icon" aria-hidden="true">' +
          '<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>' +
          "</span><span>" +
          fieldLabel +
          "</span>";
        wrap.appendChild(emptyState);

        function syncEmptyState() {
          var hasOptions = chosenSelect.options && chosenSelect.options.length > 0;
          emptyState.hidden = hasOptions;
        }

        syncEmptyState();
        selector.addEventListener("click", function () {
          setTimeout(syncEmptyState, 0);
        });
        selector.addEventListener("dblclick", function () {
          setTimeout(syncEmptyState, 0);
        });
        selector.addEventListener("keyup", function () {
          setTimeout(syncEmptyState, 0);
        });
        selector.addEventListener("keydown", function () {
          setTimeout(syncEmptyState, 0);
        });
        chosenSelect.addEventListener("change", syncEmptyState);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    enhanceActionDropdown();
    enhanceClassificationSelect();
    enhanceFileInputs();
  });

  window.addEventListener("load", function () {
    enhanceSelectors();
  });
})();
