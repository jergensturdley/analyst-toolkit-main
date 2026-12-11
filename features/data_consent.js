// Firefox built-in data collection consent for auto-enrich.
//
// The Firefox build declares
//   browser_specific_settings.gecko.data_collection_permissions =
//     { required: ["none"], optional: ["websiteContent"] }
// Manual enrichment is a single deliberate click on one indicator (implicit
// consent under AMO policy 6.2.2.2). Auto-enrich sends indicators without a
// per-indicator click, so it needs the optional "websiteContent" data
// permission, requested when the user turns auto-enrich on and re-checked
// before every auto-enrich run (the user can revoke it in about:addons).
//
// Chrome and Firefox before 140 have no data_collection permissions; there the
// module reports "unsupported" and the in-app consent dialog stays the only
// gate, which is also what AMO requires for older Firefox versions.
(function (root) {
  'use strict';

  const DATA_TYPE = 'websiteContent';

  function permissionsApi() {
    const b = root.browser && root.browser.permissions;
    if (b && typeof b.request === 'function') return b;
    return null;
  }

  // Resolves true when this browser understands data_collection permissions.
  async function detect() {
    const api = permissionsApi();
    if (!api || typeof api.getAll !== 'function') return false;
    try {
      const all = await api.getAll();
      return !!all && Array.isArray(all.data_collection);
    } catch (e) {
      return false;
    }
  }

  async function isGranted() {
    const api = permissionsApi();
    if (!api) return false;
    try {
      return await api.contains({ data_collection: [DATA_TYPE] });
    } catch (e) {
      return false;
    }
  }

  // MUST be called synchronously inside a user-input handler (no await before
  // it), or Firefox rejects the request. Returns a promise of true/false.
  function request() {
    const api = permissionsApi();
    if (!api) return Promise.resolve(false);
    try {
      return Promise.resolve(api.request({ data_collection: [DATA_TYPE] })).then((ok) => ok === true, () => false);
    } catch (e) {
      return Promise.resolve(false);
    }
  }

  function onRevoked(callback) {
    const api = permissionsApi();
    if (!api || !api.onRemoved || typeof api.onRemoved.addListener !== 'function') return;
    api.onRemoved.addListener((removed) => {
      const dc = removed && removed.data_collection;
      if (Array.isArray(dc) && dc.includes(DATA_TYPE)) callback();
    });
  }

  const SocDataConsent = { DATA_TYPE, detect, isGranted, request, onRevoked };
  root.SocDataConsent = SocDataConsent;
  if (typeof module !== 'undefined' && module.exports) module.exports = SocDataConsent;
})(typeof globalThis !== 'undefined' ? globalThis : this);
