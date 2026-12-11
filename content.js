// Content script for SOC Analyst Toolkit
// This script runs on all web pages to enhance functionality

(function() {
  "use strict";

  // Check if we're already injected
  if (window.socToolkitInjected) return;
  window.socToolkitInjected = true;

  // Global state for snippet system (the snippet list itself is read from
  // chrome.storage on demand in showSnippetsForCopy)
  let snippetSystemEnabled = false;
  // Resolves once the persisted setting has been read, so a toggle that
  // arrives right after injection flips the real value, not the default.
  let settingsReady = Promise.resolve();

  // All page-visible UI lives inside one CLOSED shadow root: page scripts can
  // see the host element but cannot query snippet names/previews inside it.
  let uiHost = null;
  let uiRoot = null;

  const UI_STYLES = `
    :host { all: initial; }
    .soc-toolkit-notification {
      position: fixed;
      top: 20px;
      right: 20px;
      color: #f9fafb;
      padding: 12px 16px;
      border-radius: 8px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      font-weight: 500;
      z-index: 2147483647;
      box-shadow: 0 8px 25px rgba(0, 0, 0, 0.4);
      border-left: 4px solid #3b82f6;
      background: #1e3a8a;
      max-width: 320px;
      word-wrap: break-word;
      transition: all 0.3s ease;
      opacity: 0;
      transform: translateX(100%);
    }
    .soc-toolkit-notification.visible { opacity: 1; transform: translateX(0); }
    .soc-toolkit-notification.success { background: #065f46; border-left-color: #10b981; }
    .soc-toolkit-notification.error { background: #7f1d1d; border-left-color: #ef4444; }
    .soc-toolkit-notification.warning { background: #78350f; border-left-color: #f59e0b; }
    .soc-notification-row { display: flex; align-items: center; gap: 8px; }
    .soc-notification-icon { font-size: 16px; }
    .soc-snippet-list {
      position: fixed;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%);
      background: #1f2937;
      color: #f9fafb;
      padding: 20px;
      border-radius: 12px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
      font-size: 13px;
      z-index: 2147483647;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6);
      border: 1px solid #374151;
      max-width: 500px;
      max-height: 400px;
      overflow-y: auto;
      backdrop-filter: blur(8px);
    }
    .soc-snippet-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; border-bottom: 1px solid #374151; padding-bottom: 12px; }
    .soc-snippet-header h3 { margin: 0; color: #10b981; font-size: 16px; }
    .soc-snippet-hint { font-size: 11px; color: #9ca3af; }
    .soc-snippet-card { margin-bottom: 12px; padding: 8px; background: #374151; border-radius: 6px; border-left: 3px solid #10b981; cursor: pointer; transition: background-color 0.2s; }
    .soc-snippet-card:hover { background: #4b5563; }
    .soc-snippet-row { display: flex; gap: 12px; align-items: flex-start; }
    .soc-snippet-col { flex: 1; }
    .soc-snippet-title { font-weight: 600; color: #e5e7eb; margin-bottom: 4px; display: flex; align-items: center; gap: 8px; }
    .soc-snippet-preview { color: #9ca3af; font-size: 12px; line-height: 1.4; }
    .soc-snippet-footer { margin-top: 16px; padding-top: 12px; border-top: 1px solid #374151; text-align: center; color: #6b7280; font-size: 11px; }
  `;

  function getUiRoot() {
    if (!uiHost) {
      // Custom tag + inline reset so generic page rules (div {display:none})
      // cannot hide or restyle the host.
      uiHost = document.createElement('soc-toolkit-ui');
      uiHost.style.cssText = 'all: initial !important; display: block !important;';
      uiRoot = uiHost.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = UI_STYLES;
      uiRoot.appendChild(style);
    }
    // Re-attach if the page removed the host (it cannot reach inside it).
    if (!uiHost.isConnected) {
      (document.body || document.documentElement).appendChild(uiHost);
    }
    return uiRoot;
  }

  // Listen for messages from the popup and background script
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "copyToClipboard") {
      // Reply only once the async clipboard write has settled.
      copyToClipboard(request.text).then(
        (result) => sendResponse(result),
        (err) => sendResponse({ success: false, error: String(err && err.message ? err.message : err) })
      );
      return true; // Keep the channel open for the async reply
    }
    if (request.action === "toggleSnippets") {
      toggleSnippetSystem().then(
        (enabled) => sendResponse({ success: true, enabled }),
        (err) => sendResponse({ success: false, error: String(err && err.message ? err.message : err) })
      );
      return true; // Keep the channel open for the async reply
    }
    return false; // No async response needed
  });

  // Simple snippet system setup
  function setupSnippetSystem() {
    settingsReady = loadSnippetSettings(); // Load user settings

    // Keep this tab's copy in sync when another tab or the popup changes it.
    if (chrome.storage && chrome.storage.onChanged && chrome.storage.onChanged.addListener) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== 'local' || !changes.socSettings) return;
        const next = changes.socSettings.newValue || {};
        snippetSystemEnabled = next.snippetSystemEnabled === true;
      });
    }

    // Add keyboard shortcuts. Match on event.code (physical key) so macOS
    // Ctrl+Option, which changes event.key, still works. Ignore synthetic
    // events: page scripts must not be able to drive the snippet UI.
    document.addEventListener('keydown', (event) => {
      if (!event.isTrusted) return;
      if (!event.ctrlKey || !event.altKey) return;

      // Ctrl+Alt+S: Toggle snippet system
      if (event.code === 'KeyS') {
        event.preventDefault();
        toggleSnippetSystem();
      }

      // Ctrl+Alt+L: Show snippets list for copying
      if (event.code === 'KeyL') {
        event.preventDefault();
        showSnippetsForCopy();
      }
    }, true);

  }

  // Clipboard: MV3 targets (Chrome 88+, Firefox 128+) always ship
  // navigator.clipboard — no execCommand fallback needed.
  async function copyToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      showPageNotification('📋 Copied to clipboard!', 'success');
      return { success: true };
    } catch (err) {
      console.error('SOC Toolkit: Failed to copy to clipboard:', err);
      showPageNotification('❌ Failed to copy.', 'error');
      return { success: false, error: String(err && err.message ? err.message : err) };
    }
  }

  // Toggle snippet system
  async function toggleSnippetSystem() {
    await settingsReady;
    snippetSystemEnabled = !snippetSystemEnabled;
    const enabled = snippetSystemEnabled;

    // Save the setting. socSettings is a shared object (popup writes other
    // keys), so re-read right before the write and merge only our key.
    try {
      chrome.storage.local.get(['socSettings'], (result) => {
        if (chrome.runtime.lastError) {
          console.warn('SOC Toolkit: Could not read settings before save:', chrome.runtime.lastError.message);
          return;
        }
        const settings = Object.assign({}, result && result.socSettings, { snippetSystemEnabled: enabled });
        chrome.storage.local.set({ socSettings: settings });
      });
    } catch (e) {
      console.warn('SOC Toolkit: Could not save snippet system setting:', e);
    }

    const status = enabled ? "enabled" : "disabled";
    const icon = enabled ? "✅" : "❌";
    showPageNotification(`${icon} Snippet system ${status}`, enabled ? 'success' : 'warning');
    return enabled;
  }

  // Enhanced page notification with better styling
  function showPageNotification(message, type = 'info', duration = 3000) {
    const root = getUiRoot();
    // Remove any existing notifications
    const existing = root.querySelector('.soc-toolkit-notification');
    if (existing) {
      existing.remove();
    }

    const notification = document.createElement("div");
    const variant = ['success', 'error', 'warning'].includes(type) ? type : 'info';
    notification.className = `soc-toolkit-notification ${variant}`;

    const row = document.createElement('div');
    row.className = 'soc-notification-row';
    const icon = document.createElement('span');
    icon.className = 'soc-notification-icon';
    icon.textContent = '🛡️';
    const text = document.createElement('span');
    text.textContent = String(message == null ? '' : message);
    row.appendChild(icon);
    row.appendChild(text);
    notification.appendChild(row);

    root.appendChild(notification);

    // Animate in
    requestAnimationFrame(() => {
      notification.classList.add('visible');
    });

    // Auto-remove after duration
    setTimeout(() => {
      if (notification.parentNode) {
        notification.classList.remove('visible');
        setTimeout(() => {
          if (notification.parentNode) {
            notification.parentNode.removeChild(notification);
          }
        }, 300);
      }
    }, duration);
  }

  // Load snippet system setting on startup. Resolves when the read settles.
  function loadSnippetSettings() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['socSettings'], (result) => {
          const settings = (result && result.socSettings) || {};
          snippetSystemEnabled = settings.snippetSystemEnabled === true;
          resolve();
        });
      } catch (e) {
        console.warn('SOC Toolkit: Could not load snippet settings:', e);
        snippetSystemEnabled = false;
        resolve();
      }
    });
  }

  // Show available snippets for copying
  async function showSnippetsForCopy() {
    await settingsReady;
    if (!snippetSystemEnabled) {
      showPageNotification("❌ Snippet system is disabled. Press Ctrl+Alt+S to enable.", 'warning', 4000);
      return;
    }

    try {
      chrome.storage.local.get(['snippets'], (result) => {
        const loadedSnippets = (result && result.snippets) || [];

        if (loadedSnippets.length === 0) {
          showPageNotification("📝 No snippets found. Create some in the SOC Toolkit popup!", 'info', 4000);
          return;
        }

        const root = getUiRoot();

        // Remove any existing snippet list
        const existing = root.querySelector('.soc-snippet-list');
        if (existing) {
          existing.remove();
          return; // Toggle off if already showing
        }

        const listContainer = document.createElement("div");
        listContainer.className = 'soc-snippet-list';

        // Build the list using safe DOM APIs (no innerHTML, no inline handlers)
        const header = document.createElement('div');
        header.className = 'soc-snippet-header';
        const headerTitle = document.createElement('h3');
        headerTitle.textContent = '🛡️ Copy Snippets';
        const headerHint = document.createElement('span');
        headerHint.className = 'soc-snippet-hint';
        headerHint.textContent = 'Ctrl+Alt+L to toggle';
        header.appendChild(headerTitle);
        header.appendChild(headerHint);
        listContainer.appendChild(header);

        loadedSnippets.forEach((snippet, index) => {
          const title = snippet.name || `Snippet ${index + 1}`;
          const preview = (snippet.content || '').substring(0, 60) + (snippet.content && snippet.content.length > 60 ? '...' : '');

          const card = document.createElement('div');
          card.className = 'soc-snippet-card';
          card.setAttribute('data-snippet-index', String(index));

          const row = document.createElement('div');
          row.className = 'soc-snippet-row';

          const col = document.createElement('div');
          col.className = 'soc-snippet-col';

          const titleRow = document.createElement('div');
          titleRow.className = 'soc-snippet-title';
          const titleIcon = document.createElement('span');
          titleIcon.textContent = '📋';
          const titleText = document.createElement('span');
          titleText.textContent = title;
          titleRow.appendChild(titleIcon);
          titleRow.appendChild(titleText);

          const previewEl = document.createElement('div');
          previewEl.className = 'soc-snippet-preview';
          previewEl.textContent = preview;

          col.appendChild(titleRow);
          col.appendChild(previewEl);
          row.appendChild(col);
          card.appendChild(row);
          listContainer.appendChild(card);
        });

        const footer = document.createElement('div');
        footer.className = 'soc-snippet-footer';
        footer.textContent = 'Click any snippet to copy to clipboard • Press Esc to close';
        listContainer.appendChild(footer);

        const closeOnEscape = (e) => {
          if (!e.isTrusted) return;
          if (e.key === 'Escape') closeList();
        };
        const closeList = () => {
          listContainer.remove();
          document.removeEventListener('keydown', closeOnEscape);
        };

        // Click handler (event delegation; replaces inline onclick + onmouseover)
        listContainer.addEventListener('click', (e) => {
          if (!e.isTrusted) return;
          const card = e.target.closest('[data-snippet-index]');
          if (card) {
            const idx = parseInt(card.getAttribute('data-snippet-index'), 10);
            const snippet = loadedSnippets[idx];
            if (snippet && snippet.content) {
              // Copy the raw content — the old processSnippetContent() call
              // referenced a function that was never defined and threw on click.
              copyToClipboard(snippet.content);
              closeList();
            }
            return;
          }
          if (e.target === listContainer) {
            closeList();
          }
        });

        document.addEventListener('keydown', closeOnEscape);

        root.appendChild(listContainer);

        // Auto-remove after 15 seconds
        setTimeout(() => {
          if (listContainer.parentNode) {
            closeList();
          }
        }, 15000);
      });
    } catch (e) {
      console.error('SOC Toolkit: Error showing snippets:', e);
      showPageNotification("❌ Error loading snippets", 'error');
    }
  }

  // Initialize snippet system
  setupSnippetSystem();

})();
